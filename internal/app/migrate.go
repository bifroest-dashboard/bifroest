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

// testHookMigrateSwap: tests simulate a failure after the new user dir is complete, before the swap.
var testHookMigrateSwap func() error

type MigrateResult struct {
	UID      string
	Username string
	Links    int
	Backups  int
	Icons    int
	Kuma     bool
}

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
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s: too large", name)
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

// MigrateV1 migrates the v1 data dir `from` into set.DataDir. An existing target user is refused unless
// force is set (then the old target is moved to the trash first).
func MigrateV1(set *Settings, from string, force bool, logf func(string, ...any)) (*MigrateResult, error) {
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
	_ = json.Unmarshal(lb, &legacy)

	uid := UserID(set.Issuer, owner.Sub)
	res := &MigrateResult{UID: uid, Username: clip(owner.Username, 100), Links: len(cfg.Links)}
	users := NewUsers(set.DataDir, set.Limits, logf)
	if err := os.MkdirAll(users.usersDir(), 0o700); err != nil {
		return nil, err
	}
	target := users.userDir(uid)
	_, err = os.Lstat(target)
	replace := err == nil
	if replace && !force {
		return nil, fmt.Errorf("target users/%s exists (use -force to replace it; the old one goes to the trash)", uid)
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

	// Everything is built in a temp dir next to the target (same file system); the existing user is moved to
	// the trash only once the new one is complete, so a failed run never loses the current data.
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
	data, err := encodeConfig(cfg)
	if err != nil {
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
		if err != nil {
			return nil, err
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
			os.Chtimes(filepath.Join(tmp, "backups", e.Name()), info.ModTime(), info.ModTime())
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
		if err != nil {
			logf("migrate: skipping icon %s: %v", e.Name(), err)
			continue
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
	if ub, err := readRootFile(src, "ui.json", 4096); err == nil {
		var p UIPrefs
		if json.Unmarshal(ub, &p) == nil && p.valid() {
			if err := NewUIStore(tmp, logf).Set(p); err != nil {
				return nil, err
			}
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

	// Commit order (each step is one atomic rename): 1) instance.json gains the source "legacy", 2) the old
	// user moves to the trash, 3) the new user dir moves into place. A failure before a step's rename leaves
	// that step undone and the earlier ones are rolled back; a step that is visible but whose directory sync
	// failed counts as done (logged), so nothing a visible file references is ever removed. A crash after 1)
	// leaves an extra admin-only source (a re-run reuses it); after 2) the old user is in trash/ and a re-run
	// without -force completes the migration.
	var prevLegacy *SourceConfig
	var prevKuma *KumaRef
	if inst != nil {
		cur := inst.Get()
		prevKuma = cur.LegacyKuma
		for _, c := range cur.StatusSources {
			if c.ID == legacySourceID {
				c := c
				prevLegacy = &c
			}
		}
		if err := inst.Update(func(d *InstanceData) error {
			d.LegacyKuma = nil
			return addLegacySource(d, legacySrc, len(set.StatusSources))
		}); err != nil {
			return nil, fmt.Errorf("instance.json: %w", err)
		}
		res.Kuma = true
	}
	// undoInstance rolls step 1 back after a later step failed before its commit.
	undoInstance := func(cause error) error {
		if inst == nil {
			return cause
		}
		rerr := inst.Update(func(d *InstanceData) error {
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
		if rerr != nil {
			logf("migrate: restoring instance.json failed: %v", rerr)
			return fmt.Errorf("%w (instance.json keeps the status source %q: restoring it failed: %v)", cause, legacySourceID, rerr)
		}
		return cause
	}
	if testHookMigrateSwap != nil {
		if err := testHookMigrateSwap(); err != nil {
			return nil, undoInstance(err)
		}
	}
	trashed := ""
	if replace {
		if trashed, err = users.Delete(uid); err != nil {
			return nil, undoInstance(fmt.Errorf("move existing target to trash: %w", err))
		}
	}
	err = commitRename(tmp, target)
	if errors.Is(err, errNotCommitted) {
		if trashed != "" { // put the old user back
			if rerr := commitRename(filepath.Join(users.trashDir(), trashed), target); errors.Is(rerr, errNotCommitted) {
				logf("migrate: restoring users/%s from trash/%s failed: %v", uid, trashed, rerr)
				return nil, undoInstance(fmt.Errorf("%w (old user remains in trash/%s: %v)", err, trashed, rerr))
			}
		}
		return nil, undoInstance(err)
	}
	ok = true
	acceptCommitted(err, logf) // visible: the migration is done even if the directory sync failed
	if trashed != "" {
		logf("migrate: existing users/%s moved to trash/%s", uid, trashed)
	}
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
