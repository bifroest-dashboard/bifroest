// SPDX-License-Identifier: AGPL-3.0-only

package app

// Regression tests for the fourth review round of 0.1.1 (R4-*). Author: Capri

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// writeLegacySecrets writes a 0.1.0 instance-secrets.json with values sealed by the app's instance key.
func writeLegacySecrets(t *testing.T, e *testEnv, vals map[string][2]string) string {
	t.Helper()
	m := map[string]string{}
	for id, v := range vals { // id -> {sealed for, plain}
		m[id] = seal4(t, e, v[0], v[1])
	}
	b, _ := json.Marshal(map[string]any{"version": 1, "sources": m})
	p := filepath.Join(e.dir, legacySecretsFile)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// --- R4-01: the largest valid secret fits, whatever JSON escaping does to it ---

func TestMaxSecretWorstCaseEscaping(t *testing.T) {
	worst := strings.Repeat("&", maxSecretLen) // json.Marshal writes every '&' as \u0026
	if !validSecret(worst) {
		t.Fatal("test secret not valid")
	}
	e := newEnv(t)
	if s := seal4(t, e, "s1", worst); len(s) > maxSealedLen {
		t.Fatalf("sealed worst case %d > maxSealedLen %d", len(s), maxSealedLen)
	}
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	// through the API
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"`+worst+`"`)), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create with a maximal secret -> %d %s", w.Code, clip(w.Body.String(), 200))
	}
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s2", 1, 30, `,"auth":"bearer"`)), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d", w.Code)
	}
	// through the fold of a 0.1.0 file
	legacy := writeLegacySecrets(t, e, map[string][2]string{"s2": {"s2", worst}})
	a, lb := restartAt(t, e, e.dir)
	for _, id := range []string{"s1", "s2"} {
		if c, _ := sourceByID(a, id); a.sourceSecret(c) != worst {
			t.Fatalf("maximal secret of %s lost (log:\n%s)", id, lb.String())
		}
	}
	if kept := a.inst.Get().LegacySecretsKept; len(kept) != 0 {
		t.Fatalf("kept %v", kept)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy file removed in the run that folded it")
	}
}

// A readable legacy secret that cannot be moved (its source is oversized) is never discarded: the old file
// stays and the admin is told, at the fold and at every later start.
func TestLegacyFoldKeepsUnfoldableSecret(t *testing.T) {
	e := newEnv(t)
	instPath := filepath.Join(e.dir, "instance.json")
	var raw map[string]json.RawMessage
	json.Unmarshal(mustRead(t, instPath), &raw)
	raw["status_sources"] = json.RawMessage("[" + httpSourceJSON("big", 100, 2000, `,"auth":"bearer"`) + "]")
	b, _ := json.Marshal(raw)
	os.WriteFile(instPath, b, 0o600)
	legacy := writeLegacySecrets(t, e, map[string][2]string{"big": {"big", "keep-me"}})
	a, lb := restartAt(t, e, e.dir)
	if kept := a.inst.Get().LegacySecretsKept; len(kept) != 1 || kept[0] != "big" || !a.inst.Get().SecretsFolded {
		t.Fatalf("kept %v folded %t", kept, a.inst.Get().SecretsFolded)
	}
	if !strings.Contains(lb.String(), `secret of source "big" could not be moved`) {
		t.Fatalf("not logged:\n%s", lb.String())
	}
	_, lb = restartAt(t, e, e.dir)
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy file with an unmoved secret removed")
	}
	if !strings.Contains(lb.String(), "is kept because the secrets of source(s) big") {
		t.Fatalf("later start does not tell the admin:\n%s", lb.String())
	}
}

// --- R4-02: the legacy file goes only at a later start, after a durable data dir ---

func TestLegacySecretsRemovedOnlyLaterAndDurable(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s1", 1, 30, `,"auth":"bearer"`)), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d", w.Code)
	}
	legacy := writeLegacySecrets(t, e, map[string][2]string{"s1": {"s1", "s1-secret"}})
	// the fold's instance.json commit is visible but not durable
	var img string
	testHookPostRename = func(p string) error {
		if filepath.Base(p) == "instance.json" {
			img = crashImage(t, e.dir)
			return errInjected
		}
		return nil
	}
	t.Cleanup(func() { testHookPostRename, testHookSyncDir = nil, nil })
	a, _ := restartAt(t, e, e.dir)
	testHookPostRename = nil
	if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) != "s1-secret" || img == "" {
		t.Fatal("not folded")
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy file removed although the fold's commit was not durable")
	}
	// both the image taken right after the fold's rename (a crash there) and the live dir keep the old file
	// until a later start has synced the data dir
	for _, dir := range []string{img, e.dir} {
		// a later start whose data dir sync fails keeps the file and starts anyway
		testHookSyncDir = func(d string) error {
			if d == dir {
				return errInjected
			}
			return nil
		}
		a, lb := restartAt(t, e, dir)
		testHookSyncDir = nil
		if _, err := os.Stat(filepath.Join(dir, legacySecretsFile)); err != nil {
			t.Fatalf("%s: legacy file removed although the data dir could not be synced", dir)
		}
		if !strings.Contains(lb.String(), "not removing the old "+legacySecretsFile+" yet") {
			t.Fatalf("not logged:\n%s", lb.String())
		}
		if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) != "s1-secret" {
			t.Fatal("secret lost")
		}
		// the next start with a working sync removes it
		a, _ = restartAt(t, e, dir)
		if _, err := os.Stat(filepath.Join(dir, legacySecretsFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: legacy file not removed at a later start", dir)
		}
		if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) != "s1-secret" {
			t.Fatal("secret lost after removing the legacy file")
		}
	}
}

// --- R4-05: a folded remnant is never read and never blocks startup ---

func TestLegacyRemnantNeverBlocksStartup(t *testing.T) {
	e := newEnv(t)
	if err := e.app.inst.Update(func(d *InstanceData) error {
		d.SecretsFolded = true
		d.LegacySecretsResult = &LegacyFoldCounts{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.dir, legacySecretsFile)
	if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil { // unreadable as a file, not removable
		t.Fatal(err)
	}
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	var lb syncBuilder
	if _, err := New(&set, log.New(&lb, "", 0)); err != nil {
		t.Fatalf("start blocked by a folded remnant: %v", err)
	}
	if !strings.Contains(lb.String(), "removing the old "+legacySecretsFile+" failed") {
		t.Fatalf("not logged:\n%s", lb.String())
	}
}

// --- R4-03: migrate-v1 folds first; a source it creates never inherits a stored secret ---

func TestMigrateV1FoldsBeforeAddingSource(t *testing.T) {
	e := newEnv(t)
	writeLegacySecrets(t, e, map[string][2]string{legacySourceID: {legacySourceID, "orphan"}})
	src, _ := writeV1Dir(t)
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	var ml syncBuilder
	res, err := MigrateV1(&set, src, log.New(&ml, "", 0).Printf)
	if err != nil || !res.Kuma {
		t.Fatalf("migrate: %v", err)
	}
	if !strings.Contains(ml.String(), `unknown source "legacy"`) {
		t.Fatalf("fold before migrating not logged:\n%s", ml.String())
	}
	a, _ := restartAt(t, e, e.dir)
	c, ok := sourceByID(a, legacySourceID)
	if !ok || !a.inst.Get().SecretsFolded {
		t.Fatal("source missing or not folded")
	}
	if c.SecretSealed != "" {
		t.Fatal("the source created by migrate-v1 inherited a stored legacy secret")
	}
}

// --- R4-04: a repeated upload of an existing icon still needs a durable icon dir ---

func TestIconReuploadNeedsDurableDir(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	upload := func() int {
		body, ct := multipartIcon("Repeat", tinyPNG(9, 9))
		h := mutHdr(ta)
		h["Content-Type"] = ct
		return e.do("POST", "/api/icons", strings.NewReader(body), h, sa).Code
	}
	failPath(t, &testHookPostRename, "", 0)
	testHookIconDirSync = func(string) error { return errInjected }
	t.Cleanup(func() { testHookIconDirSync = nil })
	if c := upload(); c != 500 {
		t.Fatalf("upload into an unsyncable dir -> %d", c)
	}
	testHookPostRename = nil
	if c := upload(); c != 500 {
		t.Fatalf("repeated upload of the not durable icon -> %d, want 500", c)
	}
	testHookIconDirSync = nil
	if c := upload(); c != 200 {
		t.Fatalf("upload after the dir syncs again -> %d", c)
	}
}

// --- R4-07: the user dir is only committed on top of a durable instance.json ---

func TestMigrateV1StopsWhenInstanceNotDurable(t *testing.T) {
	src, _ := writeV1Dir(t)
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	var hit atomic.Bool
	testHookPostRename = func(p string) error {
		if filepath.Base(p) == "instance.json" {
			hit.Store(true)
			return errInjected
		}
		return nil
	}
	testHookSyncDir = func(d string) error {
		if hit.Load() && d == set.DataDir {
			return errInjected
		}
		return nil
	}
	t.Cleanup(func() { testHookPostRename, testHookSyncDir = nil, nil })
	nop := func(string, ...any) {}
	_, err := MigrateV1(&set, src, nop)
	if err == nil || !strings.Contains(err.Error(), "syncing the data dir failed") || !strings.Contains(err.Error(), "removed again") {
		t.Fatalf("migration on top of a not durable instance.json: %v", err)
	}
	testHookPostRename, testHookSyncDir = nil, nil
	uid := UserID(set.Issuer, "sub-alice")
	if _, err := os.Stat(filepath.Join(set.DataDir, "users", uid)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("user dir committed although instance.json was not durable")
	}
	if inst, err := LoadInstance(set.DataDir, nop); err != nil || len(inst.Get().StatusSources) != 0 {
		t.Fatalf("source not rolled back: %v", err)
	}
	// a re-run with a working disk completes it
	if _, err := MigrateV1(&set, src, nop); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(set.DataDir, "users", uid)); err != nil {
		t.Fatal(err)
	}
}
