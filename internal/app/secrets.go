// SPDX-License-Identifier: AGPL-3.0-only

package app

// instance-secrets.json: secrets of UI-managed status sources (API keys, auth values), each sealed with
// AES-256-GCM (key derived from the session key, purpose "instance-secrets", bound to the source id).
// Write-only through the API: nothing ever returns or logs a secret value. Author: Capri

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

type secretFile struct {
	Version int               `json:"version"`
	Sources map[string]string `json:"sources"`
}

type SecretStore struct {
	path string
	seal *Sealer
	logf func(string, ...any)
	mu   sync.Mutex
	vals map[string]string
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

// LoadSecretStore reads instance-secrets.json; entries that cannot be opened (e.g. a new session key) are
// dropped with a log line, so the admin can enter them again.
func LoadSecretStore(dir string, s *Sealer, logf func(string, ...any)) (*SecretStore, error) {
	st := &SecretStore{path: filepath.Join(dir, "instance-secrets.json"), seal: s, logf: logf, vals: map[string]string{}}
	b, err := os.ReadFile(st.path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errors.New("instance-secrets.json too large")
	}
	var f secretFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("instance-secrets.json: %w", err)
	}
	for id, sealed := range f.Sources {
		var v string
		if !idRe.MatchString(id) || s.Open(sealed, secretAAD(id), &v) != nil {
			logf("status: secret of source %q unreadable (session key changed?), please set it again", clip(id, 48))
			continue
		}
		st.vals[id] = v
	}
	return st, nil
}

func (s *SecretStore) Get(id string) string { s.mu.Lock(); defer s.mu.Unlock(); return s.vals[id] }
func (s *SecretStore) Has(id string) bool   { return s.Get(id) != "" }

// Set stores (or with v == "" removes) the secret of one source and rewrites the file (0600). The in-memory
// value changes exactly when the file does (a committed-but-not-durable write counts as written).
func (s *SecretStore) Set(id, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]string, len(s.vals)+1)
	for k, x := range s.vals {
		next[k] = x
	}
	if v == "" {
		delete(next, id)
	} else {
		next[id] = v
	}
	return s.writeLocked(next)
}

// PruneExcept removes the secrets of sources that no longer exist (left behind by an interrupted create or
// delete) and returns their ids. Such secrets are never used: a new source with the same id starts without one.
func (s *SecretStore) PruneExcept(known map[string]bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]string, len(s.vals))
	var gone []string
	for k, x := range s.vals {
		if known[k] {
			next[k] = x
		} else {
			gone = append(gone, k)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	sort.Strings(gone)
	return gone, s.writeLocked(next)
}

func (s *SecretStore) writeLocked(next map[string]string) error {
	f := secretFile{Version: 1, Sources: map[string]string{}}
	for k, x := range next {
		sealed, err := s.seal.Seal(x, secretAAD(k))
		if err != nil {
			return err
		}
		f.Sources[k] = sealed
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := acceptCommitted(atomicWrite(s.path, append(b, '\n'), 0o600), s.logf); err != nil {
		return err
	}
	s.vals = next
	return nil
}
