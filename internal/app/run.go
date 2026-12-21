// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bifroest-dashboard/bifroest/web"
)

// New wires an App from validated settings (no network access, no goroutines).
func New(set *Settings, logger *log.Logger) (*App, error) {
	dir := set.DataDir
	keyPath := filepath.Join(dir, "secrets", "session_key")
	_, kerr := os.Lstat(keyPath)
	keyMissing := errors.Is(kerr, os.ErrNotExist)
	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}
	sessS, err := NewSealer(key, "session")
	if err != nil {
		return nil, err
	}
	flowS, err := NewSealer(key, "auth-flow")
	if err != nil {
		return nil, err
	}
	trustedProxies = set.TrustedProxies
	if err := os.MkdirAll(filepath.Join(dir, "users"), 0o700); err != nil {
		return nil, fmt.Errorf("users: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "owner.json")); err == nil {
		logger.Printf("warning: %s is a v1 data dir (owner.json); run 'bifroest migrate-v1 -from <copy of it>' into a new data dir", dir)
	}
	inst, err := LoadInstance(dir, logger.Printf)
	if err != nil {
		return nil, err
	}
	secS, err := NewSealer(key, "instance-secrets")
	if err != nil {
		return nil, err
	}
	a := &App{set: *set, csp: buildCSP(set.IssuerOrigin()), idp: idpBinding(set.Issuer, set.ClientID), sess: sessS, flow: flowS, now: time.Now, logger: logger,
		authRL: newLimiter(30, time.Minute), editRL: newLimiter(240, time.Minute), adminRL: newLimiter(120, time.Minute),
		bulk: make(chan struct{}, 2), inst: inst, fetch: NewSafeClient(), web: web.FS, libRL: newLimiter(600, time.Minute)}
	a.lib = NewIconLibrary(set, a.logf)
	if a.i18n, err = loadCatalogs(a.web); err != nil {
		return nil, err
	}
	a.users = NewUsers(dir, set.Limits, a.logf)
	a.users.template = inst.CopyTemplate
	a.prov = NewProvider(set.Issuer, set.ClientID, set.ClientSecret, nil)
	a.secS = secS
	// the 0.1.0 secrets are folded before any source is added (legacy_kuma below, migrate-v1), so a new
	// source can never inherit a stored secret that happens to carry its id. A fold that cannot complete
	// (e.g. the session key was missing and has just been created) changes nothing and is reported; the
	// instance starts anyway and those sources have no secret until the admin restores the key.
	if keyMissing && !inst.Get().SecretsFolded {
		if _, err := os.Lstat(filepath.Join(dir, legacySecretsFile)); err == nil {
			a.logf("error: secrets/session_key was missing and a new key was created, but %s (from release 0.1.0) holds status source secrets sealed with the old key. They are kept unchanged and not used; stop Bifröst, restore the old secrets/session_key from your backup and start again", legacySecretsFile)
		}
	}
	if _, err := foldLegacySecrets(inst, secS, a.logf); err != nil {
		return nil, err
	}
	if moved, err := inst.MigrateLegacy(set.AdminGroup); err != nil {
		return nil, fmt.Errorf("migrate legacy_kuma: %w", err)
	} else if moved {
		a.logf("status: migrated legacy_kuma into status source %q (visible to admins only until changed)", legacySourceID)
	}
	inst.PruneTemplateDirs()
	a.sources = NewSources(a.logf)
	a.applySources()
	return a, nil
}

// Run serves until SIGTERM/SIGINT.
func Run(set *Settings, logger *log.Logger) error {
	a, err := New(set, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	a.sources.Start(ctx)
	a.purgeTrash()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		daily := time.NewTicker(24 * time.Hour)
		defer daily.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.users.ReloadLoaded() // hot reload of manual edits, loaded users only
			case <-daily.C:
				a.purgeTrash()
			}
		}
	}()
	srv := &http.Server{Addr: set.Listen, Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 32 << 10, ErrorLog: log.New(logDiscard{}, "", 0)}
	logger.Printf("bifroest listening on %s (hosts %s, issuer %s, limits %d links/%d categories/%d MB icons per user)", set.Listen,
		strings.Join(set.Hosts, ","), set.IssuerOrigin(), set.Limits.Links, set.Limits.Categories, set.Limits.IconsBytes>>20)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

func (a *App) purgeTrash() {
	if _, err := a.users.PurgeTrash(); err != nil {
		a.logf("users: trash purge failed: %v", err)
	}
}

type logDiscard struct{}

func (logDiscard) Write(p []byte) (int, error) { return len(p), nil }
