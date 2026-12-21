// SPDX-License-Identifier: AGPL-3.0-only

package app

// Secrets of UI-managed status sources (API keys, auth values). Each one is sealed with AES-256-GCM (key
// derived from the session key, purpose "instance-secrets", bound to the source id) and stored in the source's
// own instance.json entry (secret_sealed), so one atomic write changes definition and secret together.
// Write-only through the API: nothing ever returns or logs a secret or its sealed form. Author: Capri
//
// Release 0.1.0 kept the sealed values in a separate instance-secrets.json; foldLegacySecrets moves them into
// instance.json once at startup (and before migrate-v1 adds a source), and a later start removes the old file.
// The fold is all or nothing and never destroys anything: if a stored secret cannot be opened (missing or
// replaced session key) or the file is not what 0.1.0 wrote, nothing is moved, the file stays untouched and
// every start reports it until the admin restores the key (or removes the file).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	legacySecretsFile = "instance-secrets.json"
	// maxLegacySecretsFile caps the read of the 0.1.0 file. Its writer stored at most one sealed secret of at
	// most maxSealedLen characters per source (maxSources); legacySecretsWorstCase(maxSources) is about 1.6 MiB,
	// the cap leaves room for several times that. A larger file is not read: the fold is deferred, never failed.
	maxLegacySecretsFile = 8 << 20
	// maxLegacyEntries bounds the entries read from the 0.1.0 file (and the counts stored after the fold).
	maxLegacyEntries = 1000
)

// legacySecretsWorstCase is the size of the largest instance-secrets.json the 0.1.0 writer could produce for
// n sources: json.MarshalIndent with two spaces, ids of up to 48 characters, sealed values of maxSealedLen
// characters (base64url, never escaped).
func legacySecretsWorstCase(n int) int {
	return len("{\n  \"version\": 1,\n  \"sources\": {\n") + n*len("    \"\": \"\",\n") + n*(48+maxSealedLen) + len("  }\n}\n")
}

var targetRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// secretTarget identifies where a source sends its secret (type, URLs, auth scheme). A deferred fold only gives
// an old secret to a source whose target is unchanged since the deferral.
func secretTarget(c SourceConfig) string {
	type tgt struct {
		U string
		I bool
	}
	f := struct {
		T, U, S, A, AU, AH string
		Tg                 []tgt
	}{T: c.Type, U: c.URL, S: c.Slug, A: c.Auth, AU: c.AuthUser, AH: c.AuthHeader}
	for _, t := range c.Targets {
		f.Tg = append(f.Tg, tgt{t.URL, t.InsecureTLS})
	}
	b, _ := json.Marshal(f)
	h := sha256.Sum256(append([]byte("bifroest-secret-target\x00"), b...))
	return hex.EncodeToString(h[:16])
}

func secretAAD(id string) string { return "source/" + id }

// sealHash identifies a secret in memory (poller restart detection) without keeping it in the signature.
func sealHash(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte("bifroest-secret\x00" + s))
	return hex.EncodeToString(h[:8])
}

// sealSecret seals v for source id ("" stays "": no secret).
func sealSecret(s *Sealer, id, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	return s.Seal(v, secretAAD(id))
}

// openSecret opens a source's sealed secret ("" = none).
func openSecret(s *Sealer, c SourceConfig) (string, error) {
	if c.SecretSealed == "" {
		return "", nil
	}
	var v string
	if err := s.Open(c.SecretSealed, secretAAD(c.ID), &v); err != nil {
		return "", errors.New("sealed secret unreadable (session key changed?)")
	}
	return v, nil
}

// readLegacySecrets reads the 0.1.0 file (os.ErrNotExist if there is none). Anything 0.1.0 could not have
// written (no regular file, too large, other JSON, too many entries) is an error.
func readLegacySecrets(dir string) (map[string]string, error) {
	p := filepath.Join(dir, legacySecretsFile)
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > maxLegacySecretsFile {
		return nil, fmt.Errorf("larger than %d MiB", maxLegacySecretsFile>>20)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLegacySecretsFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLegacySecretsFile {
		return nil, fmt.Errorf("larger than %d MiB", maxLegacySecretsFile>>20)
	}
	var lf struct {
		Version int               `json:"version"`
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, err
	}
	if lf.Version != 1 || lf.Sources == nil {
		return nil, errors.New("not the format of release 0.1.0")
	}
	if len(lf.Sources) > maxLegacyEntries {
		return nil, fmt.Errorf("more than %d entries", maxLegacyEntries)
	}
	return lf.Sources, nil
}

// foldPlan is what a fold would do with the current instance data.
type foldPlan struct {
	move       map[string]string // source id -> sealed secret to store
	kept       []string          // readable, not moved: the old file stays for them
	unreadable []string          // cannot be opened: the fold must not happen
	skipped    int               // unknown source, or the source has its own readable secret
	notes      []string
}

func planFold(d InstanceData, entries map[string]string, s *Sealer, oversized func(string) bool) foldPlan {
	p := foldPlan{move: map[string]string{}}
	var deferred map[string]string // id -> target when the fold was deferred; nil = first attempt
	if d.LegacySecretsDeferred != nil {
		deferred = map[string]string{}
		for _, r := range d.LegacySecretsDeferred.Sources {
			deferred[r.ID] = r.Target
		}
	}
	known := map[string]bool{}
	for _, c := range d.StatusSources {
		known[c.ID] = true
		sealed, ok := entries[c.ID]
		if !ok {
			continue
		}
		target, existed := deferred[c.ID]
		if deferred != nil && !existed {
			p.skipped++
			p.notes = append(p.notes, fmt.Sprintf("status: source %q was created after the fold was deferred; its id's stored 0.1.0 secret is not given to it", c.ID))
			continue
		}
		probe := c
		probe.SecretSealed = sealed
		if _, err := openSecret(s, probe); err != nil || !sealedRe.MatchString(sealed) {
			p.unreadable = append(p.unreadable, c.ID)
			continue
		}
		if c.SecretSealed != "" {
			if _, err := openSecret(s, c); err == nil {
				p.skipped++
				p.notes = append(p.notes, fmt.Sprintf("status: source %q has a secret set since; its stored 0.1.0 secret is not used", c.ID))
				continue
			}
		}
		if deferred != nil && target != secretTarget(c) {
			p.kept = append(p.kept, c.ID)
			p.notes = append(p.notes, fmt.Sprintf("error: status: source %q was changed (address or authentication) after the fold was deferred, so its stored 0.1.0 secret is not given to it; %s is kept for it", c.ID, legacySecretsFile))
			continue
		}
		if len(sealed) > maxSealedLen || oversized(c.ID) { // an oversized source is only stored unchanged
			p.kept = append(p.kept, c.ID)
			p.notes = append(p.notes, fmt.Sprintf("error: status: the secret of source %q could not be moved into instance.json; %s is kept for it", c.ID, legacySecretsFile))
			continue
		}
		p.move[c.ID] = sealed
	}
	var unknown []string
	for id := range entries {
		if !known[id] {
			unknown = append(unknown, id)
		}
	}
	sort.Strings(unknown)
	for _, id := range unknown {
		p.skipped++
		p.notes = append(p.notes, fmt.Sprintf("status: dropping the stored secret of unknown source %q", clip(id, 48)))
	}
	return p
}

// errFoldChanged: the instance data changed between planning and writing the fold (cannot happen at startup).
var errFoldChanged = errors.New("instance data changed during the fold")

// foldLegacySecrets moves the sealed secrets of instance-secrets.json (0.1.0) into the sources' entries in
// instance.json with one write that also sets secrets_folded, and reports whether no fold is pending any more
// (done). It only folds when every stored secret of a known source opens with the current key; otherwise (or
// if the file is unusable) nothing is moved, the file stays untouched, the sources as they are now are
// recorded in legacy_secrets_deferred (so a source created or redirected later never receives an old secret)
// and an error is logged at every start. err is only a failed instance.json write.
//
// The old file is never removed in the run that folds it (that commit may not be durable yet): a later start
// removes it (cleanupLegacySecrets) after a successful sync of the data dir. Once secrets_folded is set the old
// file is never read again, so a secret cleared later can never come back from it. A readable secret that
// cannot be moved is never discarded: its source is listed in legacy_secrets_kept and the old file stays.
func foldLegacySecrets(inst *Instance, s *Sealer, logf func(string, ...any)) (done bool, err error) {
	if inst.Get().SecretsFolded {
		cleanupLegacySecrets(inst, logf)
		return true, nil
	}
	entries, err := readLegacySecrets(inst.dir)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		logf("error: status: %s (from release 0.1.0) cannot be read (%v); it is kept unchanged and nothing was moved, so the status sources have no stored secret. Replace it with the file from your backup and start again, or set the secrets again in the admin panel and move the file out of the data dir", legacySecretsFile, err)
		return false, deferLegacyFold(inst)
	}
	p := planFold(inst.Get(), entries, s, inst.Oversized)
	if len(p.unreadable) > 0 {
		logf("error: status: %d stored secret(s) in %s (from release 0.1.0), of source(s) %s, cannot be opened with the current secrets/session_key (missing or replaced?). Nothing was moved and the file is kept unchanged; until then these sources have no secret. Stop Bifröst, restore the secrets/session_key that belongs to this file from your backup and start again. If that key is lost, set the secrets again in the admin panel and move %s out of the data dir", len(p.unreadable), legacySecretsFile, strings.Join(p.unreadable, ", "), legacySecretsFile)
		return false, deferLegacyFold(inst)
	}
	err = inst.Update(func(d *InstanceData) error {
		p = planFold(*d, entries, s, inst.Oversized)
		if len(p.unreadable) > 0 {
			return errFoldChanged
		}
		for i := range d.StatusSources {
			if v, ok := p.move[d.StatusSources[i].ID]; ok {
				d.StatusSources[i].SecretSealed = v
			}
		}
		d.SecretsFolded = true
		d.LegacySecretsKept = p.kept
		d.LegacySecretsDeferred = nil
		d.LegacySecretsResult = &LegacyFoldCounts{Moved: len(p.move), Kept: len(p.kept), Skipped: p.skipped}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("moving %s into instance.json: %w", legacySecretsFile, err)
	}
	for _, n := range p.notes {
		logf("%s", n)
	}
	logf("status: folded %s into instance.json: %d secret(s) moved, %d kept in the old file, %d skipped; the old file is removed at a later start unless secrets were kept", legacySecretsFile, len(p.move), len(p.kept), p.skipped)
	return true, nil
}

// deferLegacyFold records the current sources once (legacy_secrets_deferred); an existing record is kept.
func deferLegacyFold(inst *Instance) error {
	if inst.Get().LegacySecretsDeferred != nil {
		return nil
	}
	err := inst.Update(func(d *InstanceData) error {
		def := &LegacyDeferral{Sources: []LegacySourceRef{}}
		for _, c := range d.StatusSources {
			def.Sources = append(def.Sources, LegacySourceRef{ID: c.ID, Target: secretTarget(c)})
		}
		d.LegacySecretsDeferred = def
		return nil
	})
	if err != nil {
		return fmt.Errorf("recording the deferred fold of %s: %w", legacySecretsFile, err)
	}
	return nil
}

// cleanupLegacySecrets removes the folded 0.1.0 file at a start after the fold. It first makes the current
// instance.json (secrets_folded) durable with a data dir sync; if that fails the file stays. Best effort:
// failures are logged and never block startup.
func cleanupLegacySecrets(inst *Instance, logf func(string, ...any)) {
	p := filepath.Join(inst.dir, legacySecretsFile)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return
	} else if err != nil {
		logf("status: checking the old %s failed (it is no longer read): %v", legacySecretsFile, err)
		return
	}
	if inst.Get().LegacySecretsResult == nil {
		// secrets_folded without fold counts was set by an unreleased pre-0.1.1 build whose fold could mark the
		// file as folded without moving undecryptable secrets. Never delete it automatically and never re-import
		// it (secrets cleared since then must not come back): the admin checks it by hand.
		logf("error: status: %s is kept: it was marked as folded by an earlier development build without a fold record, so some of its secrets may not have been moved. Check the status sources in the admin panel, set missing secrets again, then delete the file", legacySecretsFile)
		return
	}
	if kept := inst.Get().LegacySecretsKept; len(kept) > 0 {
		logf("error: status: %s is kept because the secrets of source(s) %s (%d) could not be moved into instance.json; set them again in the admin panel, then delete the file", legacySecretsFile, strings.Join(kept, ", "), len(kept))
		return
	}
	if err := syncDir(inst.dir); err != nil {
		logf("status: not removing the old %s yet, syncing the data dir failed: %v", legacySecretsFile, err)
		return
	}
	if err := os.Remove(p); err != nil {
		logf("status: removing the old %s failed (it is no longer read): %v", legacySecretsFile, err)
		return
	}
	if err := syncDir(inst.dir); err != nil {
		logf("status: syncing the data dir after removing %s failed: %v", legacySecretsFile, err)
	}
	r := inst.Get().LegacySecretsResult
	logf("status: removed the old %s (its fold moved %d secret(s) into instance.json, kept %d, skipped %d)", legacySecretsFile, r.Moved, r.Kept, r.Skipped)
}
