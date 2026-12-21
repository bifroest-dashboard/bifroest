// SPDX-License-Identifier: AGPL-3.0-only

package app

// Secrets of UI-managed status sources (API keys, auth values). Each one is sealed with AES-256-GCM (key
// derived from the session key, purpose "instance-secrets", bound to the source id) and stored in the source's
// own instance.json entry (secret_sealed), so one atomic write changes definition and secret together.
// Write-only through the API: nothing ever returns or logs a secret or its sealed form. Author: Capri
//
// Release 0.1.0 kept the sealed values in a separate instance-secrets.json; foldLegacySecrets moves them into
// instance.json once at startup (and before migrate-v1 adds a source), and a later start removes the old file.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const legacySecretsFile = "instance-secrets.json"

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

// foldLegacySecrets moves the sealed secrets of instance-secrets.json (0.1.0) into the sources' entries in
// instance.json with one write that also sets secrets_folded. The old file is never removed in the run that
// folds it (that commit may not be durable yet): a later start removes it (cleanupLegacySecrets) after a
// successful sync of the data dir. Once secrets_folded is set the old file is never read again, so a secret
// cleared later can never come back from it. A readable secret that cannot be moved is never discarded: its
// source is listed in legacy_secrets_kept and the old file stays for the admin.
func foldLegacySecrets(inst *Instance, s *Sealer, logf func(string, ...any)) error {
	if inst.Get().SecretsFolded {
		cleanupLegacySecrets(inst, logf)
		return nil
	}
	p := filepath.Join(inst.dir, legacySecretsFile)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", legacySecretsFile, err)
	}
	if len(b) > 1<<20 {
		return fmt.Errorf("%s too large", legacySecretsFile)
	}
	var f struct {
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("%s: %w", legacySecretsFile, err)
	}
	moved := 0
	var kept []string
	err = inst.Update(func(d *InstanceData) error {
		moved, kept = 0, nil
		known := map[string]bool{}
		for i := range d.StatusSources {
			c := &d.StatusSources[i]
			known[c.ID] = true
			sealed, ok := f.Sources[c.ID]
			if !ok || c.SecretSealed != "" {
				continue
			}
			probe := *c
			probe.SecretSealed = sealed
			if _, err := openSecret(s, probe); err != nil || !sealedRe.MatchString(sealed) {
				logf("status: secret of source %q unreadable (session key changed?), please set it again", c.ID)
				continue
			}
			if len(sealed) > maxSealedLen || inst.Oversized(c.ID) { // an oversized source is only stored unchanged
				logf("error: status: the secret of source %q could not be moved into instance.json; %s is kept for it", c.ID, legacySecretsFile)
				kept = append(kept, c.ID)
				continue
			}
			c.SecretSealed = sealed
			moved++
		}
		for id := range f.Sources {
			if !known[id] {
				logf("status: dropping the stored secret of unknown source %q", clip(id, 48))
			}
		}
		d.SecretsFolded = true
		d.LegacySecretsKept = kept
		return nil
	})
	if err != nil {
		return fmt.Errorf("moving %s into instance.json: %w", legacySecretsFile, err)
	}
	logf("status: moved %d source secret(s) from %s into instance.json; the old file is removed at a later start", moved, legacySecretsFile)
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
	if kept := inst.Get().LegacySecretsKept; len(kept) > 0 {
		logf("error: status: %s is kept because the secrets of source(s) %s could not be moved into instance.json; set them again in the admin panel, then delete the file", legacySecretsFile, strings.Join(kept, ", "))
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
	logf("status: removed the old %s (its secrets are in instance.json)", legacySecretsFile)
}
