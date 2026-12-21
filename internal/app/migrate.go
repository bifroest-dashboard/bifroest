// SPDX-License-Identifier: AGPL-3.0-only

package app

// migrate-v1: copy a single-user v1 data dir (owner.json, links.json, backups/, icons/, ui.json) into the
// multi-user layout users/<uid>/. The source is only ever read (through os.Root, so symlinks cannot point
// outside it). Author: Capri

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

type MigrateResult struct {
	UID      string
	Username string
	Links    int
	Backups  int
	Icons    int
	Kuma     bool
}

// errUnsuitable: a source file is not a regular file or too large (content to skip, unlike a read error).
var errUnsuitable = errors.New("not a regular file of acceptable size")

func readRootFile(r *os.Root, name string, max int64) ([]byte, error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", name, errUnsuitable)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s: too large: %w", name, errUnsuitable)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func readRootDir(r *os.Root, name string) ([]fs.DirEntry, error) {
	f, err := r.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// MigrateV1 migrates the v1 data dir `from` into set.DataDir. An existing target user is always refused (no
// in-place replace): the admin deletes that user first, so no step ever has to remove a user.
func MigrateV1(set *Settings, from string, logf func(string, ...any)) (*MigrateResult, error) {
	src, err := os.OpenRoot(from)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	defer src.Close()
	ob, err := readRootFile(src, "owner.json", 64<<10)
	if err != nil {
		return nil, fmt.Errorf("source owner.json: %w", err)
	}
	var owner struct {
		Sub      string `json:"sub"`
		Username string `json:"username"`
		PinnedAt string `json:"pinned_at"`
	}
	if err := json.Unmarshal(ob, &owner); err != nil || owner.Sub == "" {
		return nil, errors.New("source owner.json: no sub")
	}
	// the user id is derived from the sub, and logins only accept subs validSub allows: a user migrated with
	// any other sub could never log in. Checked before anything is written; the sub is never altered.
	if !validSub(owner.Sub) {
		return nil, fmt.Errorf("source owner.json: sub %q is not accepted at login (1-255 printable ASCII characters, no spaces); nothing was migrated", clip(owner.Sub, 64))
	}
	lb, err := readRootFile(src, "links.json", maxConfigSize)
	if err != nil {
		return nil, fmt.Errorf("source links.json: %w", err)
	}
	cfg, err := ParseConfig(lb) // drops the kuma field
	if err != nil {
		return nil, fmt.Errorf("source links.json: %w", err)
	}
	var legacy struct {
		Kuma *KumaRef `json:"kuma"`
	}
	if err := json.Unmarshal(lb, &legacy); err != nil { // ParseConfig accepted it, so this cannot fail
		return nil, fmt.Errorf("source links.json: %w", err)
	}

	uid := UserID(set.Issuer, owner.Sub)
	res := &MigrateResult{UID: uid, Username: clip(owner.Username, 100), Links: len(cfg.Links)}
	users := NewUsers(set.DataDir, set.Limits, logf)
	if err := os.MkdirAll(users.usersDir(), 0o700); err != nil {
		return nil, err
	}
	target := users.userDir(uid)
	if _, err := os.Lstat(target); err == nil {
		return nil, fmt.Errorf("target users/%s already exists; nothing was migrated. Delete that user first (admin panel: Users, delete; it moves to the trash), or with Bifröst stopped move %s out of the data dir, then run migrate-v1 again", uid, target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("target users/%s: %w", uid, err)
	}
	// the migrated links.json must load with the same limits as every other one (the conversion of the
	// v1 monitor ids makes the file larger than the input), checked before anything is written
	data, err := encodeConfig(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := ParseConfig(data); err != nil {
		return nil, fmt.Errorf("migrated links.json would not load (%v); shrink the v1 dashboard (fewer links or shorter texts) and run migrate-v1 again; nothing was migrated", err)
	}
	// the v1 status page becomes the status source "legacy" (admins only until an admin changes it); the links'
	// old "monitor": <id> refer to it as {"source": "legacy", "monitor": "<id>"}. Checked up front, applied
	// only after the user is in place.
	usesLegacy := legacy.Kuma != nil && legacy.Kuma.Valid()
	for _, l := range cfg.Links {
		usesLegacy = usesLegacy || (l.Status != nil && l.Status.Source == legacySourceID)
	}
	for _, c := range set.StatusSources {
		if usesLegacy && c.ID == legacySourceID {
			return nil, fmt.Errorf("bifroest.yaml already defines a status source with id %q, which the migrated dashboard needs for the v1 status page; rename that source first (nothing was migrated)", legacySourceID)
		}
	}
	var inst *Instance
	var legacySrc SourceConfig
	if legacy.Kuma != nil && legacy.Kuma.Valid() {
		if inst, err = LoadInstance(set.DataDir, logf); err != nil {
			return nil, err
		}
		// a 0.1.0 data dir: fold its stored secrets first (as every start does), so the source added below
		// can never inherit a stored secret that happens to carry its id
		if err := foldBeforeMigrate(set.DataDir, inst, logf); err != nil {
			return nil, err
		}
		legacySrc = legacySource(*legacy.Kuma, set.AdminGroup)
		check := legacySrc
		check.normalize()
		if err := check.Validate(); err != nil {
			return nil, fmt.Errorf("v1 status page: %w", err)
		}
		if err := addLegacySource(&InstanceData{StatusSources: append([]SourceConfig(nil), inst.Get().StatusSources...)}, legacySrc, len(set.StatusSources)); err != nil {
			return nil, err
		}
	}

	// Everything is built in a temp dir next to the target (same file system) and becomes visible with one
	// rename, so a half-migrated user never exists.
	tmp, err := os.MkdirTemp(users.usersDir(), ".migrate-"+uid+"-")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return nil, err
	}
	// files in tmp are staging: tmp is synced as a whole before it is committed, so a not durable write is fine
	if err := acceptCommitted(atomicWrite(filepath.Join(tmp, "links.json"), data, 0o600), logf); err != nil {
		return nil, err
	}
	// backups: only well-formed names, re-validated, written fresh (0600)
	ents, err := readRootDir(src, "backups")
	if err != nil {
		return nil, fmt.Errorf("source backups: %w", err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !backupNameRe.MatchString(e.Name()) {
			continue
		}
		b, err := readRootFile(src, filepath.Join("backups", e.Name()), maxConfigSize)
		if errors.Is(err, errUnsuitable) {
			logf("migrate: skipping backup %s: %v", e.Name(), err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("source backup %s: %w", e.Name(), err)
		}
		if _, err := ParseConfig(b); err != nil {
			logf("migrate: skipping invalid backup %s: %v", e.Name(), err)
			continue
		}
		if err := os.MkdirAll(filepath.Join(tmp, "backups"), 0o700); err != nil {
			return nil, err
		}
		if err := acceptCommitted(atomicWrite(filepath.Join(tmp, "backups", e.Name()), b, 0o600), logf); err != nil {
			return nil, err
		}
		if info, err := e.Info(); err == nil { // keep the backup time shown in the versions list
			if err := os.Chtimes(filepath.Join(tmp, "backups", e.Name()), info.ModTime(), info.ModTime()); err != nil {
				logf("migrate: keeping the time of backup %s failed: %v", e.Name(), err)
			}
		} else {
			logf("migrate: time of backup %s unknown: %v", e.Name(), err)
		}
		res.Backups++
	}
	// icons: name pattern + content sniffing, like uploads
	icons, err := OpenIconDir(filepath.Join(tmp, "icons"))
	if err != nil {
		return nil, err
	}
	ents, err = readRootDir(src, "icons")
	if err != nil {
		return nil, fmt.Errorf("source icons: %w", err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !iconRe.MatchString(e.Name()) {
			continue
		}
		b, err := readRootFile(src, filepath.Join("icons", e.Name()), maxIconBytes)
		if errors.Is(err, errUnsuitable) {
			logf("migrate: skipping icon %s: %v", e.Name(), err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("source icon %s: %w", e.Name(), err)
		}
		if _, err := SniffIcon(b); err != nil {
			logf("migrate: skipping invalid icon %s: %v", e.Name(), err)
			continue
		}
		if err := acceptCommitted(icons.Write(e.Name(), b), logf); err != nil {
			return nil, err
		}
		res.Icons++
	}
	switch ub, err := readRootFile(src, "ui.json", 4096); {
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, errUnsuitable):
		logf("migrate: skipping ui.json: %v", err)
	case err != nil:
		return nil, fmt.Errorf("source ui.json: %w", err)
	default:
		var p UIPrefs
		if err := json.Unmarshal(ub, &p); err != nil || !p.valid() {
			logf("migrate: skipping invalid ui.json (look settings start at the defaults)")
			break
		}
		if err := NewUIStore(tmp, logf).Set(p); err != nil {
			return nil, err
		}
	}
	created := time.Now().UTC().Truncate(time.Second)
	if t, err := time.Parse(time.RFC3339, owner.PinnedAt); err == nil {
		created = t.UTC()
	}
	if err := writeProfile(tmp, Profile{Username: res.Username, Name: res.Username, Created: created, SessionGen: 1, Incarnation: newIncarnation()}, logf); err != nil {
		return nil, err
	}
	for _, d := range []string{filepath.Join(tmp, "backups"), filepath.Join(tmp, "icons"), tmp} {
		if err := syncDir(d); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	// users/ may have been created above: its own entry must be durable before a user inside it is committed
	if err := syncDir(set.DataDir); err != nil {
		return nil, err
	}

	// Commit order (each step is one atomic rename): 1) instance.json gains the source "legacy", 2) the new
	// user dir moves into place. Every crash point leaves a state that loads: before 1) nothing changed; after
	// 1) there is one extra admin-only source and no user (a re-run reuses the source); after 2) the migration
	// is complete. A failure before 2)'s rename rolls 1) back (best effort; if that fails too, the extra source
	// stays and is reported). 2) only runs once 1) is durable: if 1)'s directory sync failed, the data dir is
	// synced again, and if that fails too 1) is rolled back and the migration stops. A user dir that is visible
	// but whose directory sync failed counts as done (logged).
	var restore func() error
	if inst != nil {
		cur := inst.Get()
		prevKuma := cur.LegacyKuma
		var prevLegacy *SourceConfig
		for _, c := range cur.StatusSources {
			if c.ID == legacySourceID {
				c := c
				prevLegacy = &c
			}
		}
		restore = func() error {
			return inst.Update(func(d *InstanceData) error {
				d.LegacyKuma = prevKuma
				out := d.StatusSources[:0]
				for _, c := range d.StatusSources {
					if c.ID != legacySourceID {
						out = append(out, c)
					} else if prevLegacy != nil {
						out = append(out, *prevLegacy)
					}
				}
				d.StatusSources = out
				return nil
			})
		}
		err := inst.updateRaw(func(d *InstanceData) error {
			d.LegacyKuma = nil
			return addLegacySource(d, legacySrc, len(set.StatusSources))
		})
		if errors.Is(err, errCommittedNotDurable) {
			// the user dir must not be committed on top of an instance.json that may still be lost: sync again
			logf("migrate: %v; syncing the data dir again", err)
			if serr := syncDir(set.DataDir); serr != nil {
				msg := "removed again"
				if rerr := restore(); rerr != nil {
					logf("migrate: restoring instance.json failed: %v", rerr)
					msg = fmt.Sprintf("removing it again failed: %v", rerr)
				}
				return nil, fmt.Errorf("instance.json: the status source %q was saved, but syncing the data dir failed (%v), so the user was not moved into place (the source was %s); nothing else was migrated, run migrate-v1 again", legacySourceID, serr, msg)
			}
		} else if err != nil {
			return nil, fmt.Errorf("instance.json: %w", err)
		}
		res.Kuma = true
	}
	err = commitRename(tmp, target)
	if errors.Is(err, errNotCommitted) {
		if restore == nil {
			return nil, err
		}
		if rerr := restore(); rerr != nil {
			logf("migrate: restoring instance.json failed: %v", rerr)
			return nil, fmt.Errorf("%w (instance.json keeps the status source %q: restoring it failed: %v)", err, legacySourceID, rerr)
		}
		return nil, err
	}
	ok = true
	acceptCommitted(err, logf) // visible: the migration is done even if the directory sync failed
	return res, nil
}

// addLegacySource replaces or appends the source "legacy" (within the 50-source cap incl. bifroest.yaml ones).
func addLegacySource(d *InstanceData, src SourceConfig, yamlSources int) error {
	for i, c := range d.StatusSources {
		if c.ID == legacySourceID {
			d.StatusSources[i] = src
			return nil
		}
	}
	if len(d.StatusSources)+yamlSources >= maxSources {
		return fmt.Errorf("too many status sources to add the v1 status page as source %q (max %d)", legacySourceID, maxSources)
	}
	d.StatusSources = append(d.StatusSources, src)
	return nil
}

// foldBeforeMigrate folds a 0.1.0 instance-secrets.json into instance.json (foldLegacySecrets with the
// instance's session key) before migrate-v1 changes the source list. Nothing to do if there is no such file
// or it was folded already. It never creates a session key (a new key could not open the stored secrets) and
// refuses unless the fold completes, so migrate-v1 never runs next to a pending fold.
func foldBeforeMigrate(dir string, inst *Instance, logf func(string, ...any)) error {
	if inst.Get().SecretsFolded {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(dir, legacySecretsFile)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("%s: %w", legacySecretsFile, err)
	}
	key, err := loadKey(filepath.Join(dir, "secrets", "session_key"))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s (from release 0.1.0) holds status source secrets, but secrets/session_key, the key that opens them, is missing; nothing was migrated. Restore secrets/session_key from your backup and run migrate-v1 again (if the key is lost: start Bifröst, set those secrets again in the admin panel, move %s out of the data dir, then run migrate-v1 again)", legacySecretsFile, legacySecretsFile)
	}
	if err != nil {
		return fmt.Errorf("session key: %w", err)
	}
	secS, err := NewSealer(key, "instance-secrets")
	if err != nil {
		return err
	}
	done, err := foldLegacySecrets(inst, secS, logf)
	if err != nil {
		return err
	}
	if !done {
		return fmt.Errorf("%s (from release 0.1.0) could not be folded into instance.json (see the error above); nothing was migrated. Fix that first, then run migrate-v1 again", legacySecretsFile)
	}
	return nil
}
