// SPDX-License-Identifier: AGPL-3.0-only

package app

// Secrets of UI-managed status sources (API keys, auth values). Each one is sealed with AES-256-GCM (key
// derived from the session key, purpose "instance-secrets", bound to the source id) and stored in the source's
// own instance.json entry (secret_sealed), so one atomic write changes definition and secret together.
// Write-only through the API: nothing ever returns or logs a secret or its sealed form. Author: Capri
//
// Release 0.1.0 kept the sealed values in a separate instance-secrets.json; foldLegacySecrets moves them into
// instance.json once at startup.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
// instance.json with one write that also sets secrets_folded, then removes the old file. Every step is
// restartable: before the instance.json commit nothing changed; after it the old file is only removed (never
// read again), so a secret cleared later can never come back from it.
func foldLegacySecrets(inst *Instance, s *Sealer, logf func(string, ...any)) error {
	p := filepath.Join(inst.dir, legacySecretsFile)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", legacySecretsFile, err)
	}
	if !inst.Get().SecretsFolded {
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
		err := inst.Update(func(d *InstanceData) error {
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
				if _, err := openSecret(s, probe); err != nil || len(sealed) > maxSealedLen || !sealedRe.MatchString(sealed) {
					logf("status: secret of source %q unreadable (session key changed?), please set it again", c.ID)
					continue
				}
				if inst.Oversized(c.ID) { // such a source is only stored unchanged until an admin shrinks it
					logf("status: source %q is larger than %d KiB; its secret was not kept, please set it again when fixing the source", c.ID, maxSourceBytes>>10)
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
			return nil
		})
		if err != nil {
			return fmt.Errorf("moving %s into instance.json: %w", legacySecretsFile, err)
		}
		logf("status: moved %d source secret(s) from %s into instance.json", moved, legacySecretsFile)
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("status: removing %s failed (it is no longer read): %v", legacySecretsFile, err)
		return nil
	}
	if err := syncDir(inst.dir); err != nil {
		logf("status: syncing the data dir after removing %s failed: %v", legacySecretsFile, err)
	}
	return nil
}
