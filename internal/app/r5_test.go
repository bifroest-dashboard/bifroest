// SPDX-License-Identifier: AGPL-3.0-only

package app

// Regression tests for the fifth review round of 0.1.1 (R5-*): the fold of the 0.1.0 instance-secrets.json is
// conservative and never destroys a secret. Author: Capri

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// write010Secrets writes instance-secrets.json exactly like the 0.1.0 writer (json.MarshalIndent, two spaces).
func write010Secrets(t *testing.T, dir string, m map[string]string) []byte {
	t.Helper()
	b, err := json.MarshalIndent(struct {
		Version int               `json:"version"`
		Sources map[string]string `json:"sources"`
	}{1, m}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join(dir, legacySecretsFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

// addSources stores http sources with bearer auth directly in instance.json (as an admin would create them).
func addSources(t *testing.T, a *App, ids ...string) {
	t.Helper()
	if err := a.inst.Update(func(d *InstanceData) error {
		for _, id := range ids {
			var c SourceConfig
			if err := json.Unmarshal([]byte(httpSourceJSON(id, 1, 30, `,"auth":"bearer"`)), &c); err != nil {
				return err
			}
			d.StatusSources = append(d.StatusSources, c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func keyPath(dir string) string { return filepath.Join(dir, "secrets", "session_key") }

// --- R5-01: the largest file 0.1.0 could write is read and folded ---

func TestLegacyFileWorstCaseFolds(t *testing.T) {
	worstFile := legacySecretsWorstCase(maxSources)
	if maxLegacySecretsFile < 4*worstFile {
		t.Fatalf("read cap %d below 4x the worst case %d", maxLegacySecretsFile, worstFile)
	}
	e := newEnv(t)
	worst := strings.Repeat("&", maxSecretLen)
	var ids []string
	m := map[string]string{}
	for i := 0; i < maxSources; i++ {
		id := fmt.Sprintf("s%02d", i) + strings.Repeat("a", 45) // 48 characters, the longest id
		ids = append(ids, id)
		m[id] = seal4(t, e, id, worst)
	}
	addSources(t, e.app, ids...)
	b := write010Secrets(t, e.dir, m)
	if len(b) <= 1<<20 || len(b) > worstFile {
		t.Fatalf("0.1.0 file of %d bytes: want > 1 MiB and <= the computed worst case %d", len(b), worstFile)
	}
	a, lb := restartAt(t, e, e.dir)
	for _, id := range ids {
		if c, _ := sourceByID(a, id); a.sourceSecret(c) != worst {
			t.Fatalf("secret of %s not folded (log:\n%s)", id, lb.String())
		}
	}
	if !a.inst.Get().SecretsFolded || !strings.Contains(lb.String(), fmt.Sprintf("%d secret(s) moved, 0 kept in the old file, 0 skipped", maxSources)) {
		t.Fatalf("not folded or counts not logged:\n%s", lb.String())
	}
}

// Even a file above the cap never blocks startup: it is kept unchanged and the fold is deferred.
func TestLegacyFileTooLargeDefers(t *testing.T) {
	e := newEnv(t)
	addSources(t, e.app, "s1")
	b := []byte(`{"version":1,"sources":{}}` + strings.Repeat(" ", maxLegacySecretsFile))
	p := filepath.Join(e.dir, legacySecretsFile)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, lb := restartAt(t, e, e.dir)
	d := a.inst.Get()
	if d.SecretsFolded || d.LegacySecretsDeferred == nil {
		t.Fatalf("folded %t deferred %v", d.SecretsFolded, d.LegacySecretsDeferred)
	}
	if got, _ := os.ReadFile(p); !bytes.Equal(got, b) {
		t.Fatal("oversized legacy file changed")
	}
	if !strings.Contains(lb.String(), "error: status: "+legacySecretsFile+" (from release 0.1.0) cannot be read (larger than 8 MiB)") {
		t.Fatalf("not logged:\n%s", lb.String())
	}
}

// --- R5-02: a missing or replaced session key never loses the stored secrets ---

func TestLegacyFoldMissingKeyThenRestored(t *testing.T) {
	e := newEnv(t)
	addSources(t, e.app, "s1", "s2", "s4")
	legacy := write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "one"), "s2": seal4(t, e, "s2", "two"),
		"s3": seal4(t, e, "s3", "three"), "s4": seal4(t, e, "s4", "four")})
	oldKey := mustRead(t, keyPath(e.dir))

	// restored before the first start: nothing special
	img := crashImage(t, e.dir)
	if a, _ := restartAt(t, e, img); !a.inst.Get().SecretsFolded {
		t.Fatal("fold with the right key failed")
	}

	// the key is lost: the start creates a new one, folds nothing, keeps the file and says so (every start)
	if err := os.Remove(keyPath(e.dir)); err != nil {
		t.Fatal(err)
	}
	a, lb := restartAt(t, e, e.dir)
	if bytes.Equal(mustRead(t, keyPath(e.dir)), oldKey) {
		t.Fatal("test broken: same key")
	}
	d := a.inst.Get()
	if d.SecretsFolded || d.LegacySecretsDeferred == nil || len(d.LegacySecretsDeferred.Sources) != 3 {
		t.Fatalf("folded %t deferred %+v", d.SecretsFolded, d.LegacySecretsDeferred)
	}
	if c, _ := sourceByID(a, "s1"); c.SecretSealed != "" {
		t.Fatal("unreadable secret stored")
	}
	for _, want := range []string{"secrets/session_key was missing and a new key was created", "stored secret(s) in " + legacySecretsFile} {
		if !strings.Contains(lb.String(), want) {
			t.Fatalf("missing %q:\n%s", want, lb.String())
		}
	}
	a, lb = restartAt(t, e, e.dir)
	if a.inst.Get().SecretsFolded || !strings.Contains(lb.String(), "cannot be opened with the current secrets/session_key") {
		t.Fatalf("second start folded or silent:\n%s", lb.String())
	}
	if got := mustRead(t, filepath.Join(e.dir, legacySecretsFile)); !bytes.Equal(got, legacy) {
		t.Fatal("legacy file changed while the fold was deferred")
	}
	// meanwhile the admin sets s1 again under the new key, creates s3 and points s4 elsewhere
	newSealed := seal4(t, &testEnv{app: a}, "s1", "set-with-new-key")
	if err := a.inst.Update(func(d *InstanceData) error {
		for i := range d.StatusSources {
			switch d.StatusSources[i].ID {
			case "s1":
				d.StatusSources[i].SecretSealed = newSealed
			case "s4":
				d.StatusSources[i].Targets[0].URL = "https://elsewhere.example.org/"
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	addSources(t, a, "s3")

	// the admin restores the old key: everything that was stored comes back, nothing reaches a new or
	// redirected source
	if err := os.WriteFile(keyPath(e.dir), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	a, lb = restartAt(t, e, e.dir)
	want := map[string]string{"s1": "one", "s2": "two", "s3": "", "s4": ""}
	for id, v := range want {
		if c, _ := sourceByID(a, id); a.sourceSecret(c) != v {
			t.Fatalf("%s: secret %q, want %q (log:\n%s)", id, a.sourceSecret(c), v, lb.String())
		}
	}
	d = a.inst.Get()
	if !d.SecretsFolded || d.LegacySecretsDeferred != nil || len(d.LegacySecretsKept) != 1 || d.LegacySecretsKept[0] != "s4" {
		t.Fatalf("folded %t deferred %v kept %v", d.SecretsFolded, d.LegacySecretsDeferred, d.LegacySecretsKept)
	}
	if !strings.Contains(lb.String(), "2 secret(s) moved, 1 kept in the old file, 1 skipped") {
		t.Fatalf("counts not logged:\n%s", lb.String())
	}
	_, lb = restartAt(t, e, e.dir)
	if _, err := os.Stat(filepath.Join(e.dir, legacySecretsFile)); err != nil {
		t.Fatal("legacy file with a kept secret removed")
	}
	if !strings.Contains(lb.String(), "secrets of source(s) s4 (1) could not be moved") {
		t.Fatalf("kept file not reported:\n%s", lb.String())
	}
}

// An entry that cannot be opened (here: sealed for another source) blocks the fold: the file stays byte for
// byte, the marker is not set, nothing is moved; once the file is fixed the fold completes and the removal
// reports its counts.
func TestLegacyUndecryptableEntryKeepsFile(t *testing.T) {
	e := newEnv(t)
	addSources(t, e.app, "s1", "s2")
	bad := write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "one"), "s2": seal4(t, e, "s1", "wrong-binding")})
	for i := 0; i < 2; i++ {
		a, lb := restartAt(t, e, e.dir)
		if a.inst.Get().SecretsFolded {
			t.Fatal("folded although an entry cannot be opened")
		}
		if c, _ := sourceByID(a, "s1"); c.SecretSealed != "" {
			t.Fatal("partial fold")
		}
		if got := mustRead(t, filepath.Join(e.dir, legacySecretsFile)); !bytes.Equal(got, bad) {
			t.Fatal("legacy file changed")
		}
		if !strings.Contains(lb.String(), "1 stored secret(s) in "+legacySecretsFile+" (from release 0.1.0), of source(s) s2, cannot be opened") {
			t.Fatalf("start %d: not logged:\n%s", i, lb.String())
		}
	}
	write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "one"), "s2": seal4(t, e, "s2", "two")})
	a, _ := restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s2"); a.sourceSecret(c) != "two" || !a.inst.Get().SecretsFolded {
		t.Fatal("not folded after the file was fixed")
	}
	_, lb := restartAt(t, e, e.dir)
	if !strings.Contains(lb.String(), "its fold moved 2 secret(s) into instance.json, kept 0, skipped 0") {
		t.Fatalf("removal counts not logged:\n%s", lb.String())
	}
}

// migrate-v1 never creates a session key next to a 0.1.0 secrets file and never runs beside a pending fold.
func TestMigrateV1RefusesWithoutKey(t *testing.T) {
	e := newEnv(t)
	addSources(t, e.app, "s1")
	legacy := write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "one")})
	oldKey := mustRead(t, keyPath(e.dir))
	if err := os.Remove(keyPath(e.dir)); err != nil {
		t.Fatal(err)
	}
	src, _ := writeV1Dir(t)
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	nop := log.New(&syncBuilder{}, "", 0).Printf
	res, err := MigrateV1(&set, src, nop)
	if err == nil || !strings.Contains(err.Error(), "secrets/session_key, the key that opens them, is missing") {
		t.Fatalf("migrate without key: %v", err)
	}
	if _, serr := os.Stat(keyPath(e.dir)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("migrate-v1 created a session key")
	}
	if got := mustRead(t, filepath.Join(e.dir, legacySecretsFile)); !bytes.Equal(got, legacy) {
		t.Fatal("legacy file changed")
	}
	if res != nil {
		t.Fatal("result without migration")
	}
	if _, serr := os.Stat(filepath.Join(e.dir, "users", UserID(set.Issuer, "sub-alice"))); serr == nil {
		t.Fatal("user migrated")
	}
	// a key that cannot open the stored secrets: refused as well, nothing folded
	if err := os.WriteFile(keyPath(e.dir), []byte(strings.Repeat("k", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateV1(&set, src, nop); err == nil || !strings.Contains(err.Error(), "could not be folded") {
		t.Fatalf("migrate with a wrong key: %v", err)
	}
	// with the right key it folds and migrates
	if err := os.WriteFile(keyPath(e.dir), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateV1(&set, src, nop); err != nil {
		t.Fatalf("migrate with the key: %v", err)
	}
	a, _ := restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) != "one" || !a.inst.Get().SecretsFolded {
		t.Fatal("secret lost")
	}
}

// The CSRF test's "wrong token" must always differ from the real one.
func TestFlipFirstAlwaysChanges(t *testing.T) {
	for _, tok := range []string{"xabc", "yabc", "Aabc", "-abc"} {
		if flipFirst(tok) == tok || flipFirst(tok)[1:] != tok[1:] {
			t.Fatalf("flipFirst(%q) = %q", tok, flipFirst(tok))
		}
	}
}
