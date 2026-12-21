// SPDX-License-Identifier: AGPL-3.0-only

package app

// Regression tests for the third review round of 0.1.1 (R3-*). Crash points are tested with "crash images":
// a copy of the data dir taken inside a pre/post-rename hook, i.e. exactly what a restart after a crash at
// that point would find. Author: Capri

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustHas(t *testing.T, d *IconDir, name string) bool {
	t.Helper()
	ok, err := d.Has(name)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// crashImage copies dir (the state a restart would see if the process died now).
func crashImage(t *testing.T, dir string) string {
	t.Helper()
	img := filepath.Join(t.TempDir(), "img")
	if err := os.CopyFS(img, os.DirFS(dir)); err != nil {
		t.Fatalf("crash image: %v", err)
	}
	return img
}

func restartAt(t *testing.T, e *testEnv, dir string) (*App, *syncBuilder) {
	t.Helper()
	lb := &syncBuilder{}
	set := testSettings(e.iss.srv.URL)
	set.DataDir = dir
	a, err := New(&set, log.New(lb, "", 0))
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	return a, lb
}

func sourceByID(a *App, id string) (SourceConfig, bool) {
	for _, c := range a.inst.Get().StatusSources {
		if c.ID == id {
			return c, true
		}
	}
	return SourceConfig{}, false
}

// --- R3-02: one write for definition and secret; 0.1.0 secrets are folded in once ---

func TestSourceUpdateCrashPoints(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"old-secret"`)), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d", w.Code)
	}
	images := map[string]string{}
	hook := func(stage string) func(string) error {
		return func(p string) error {
			if filepath.Base(p) == "instance.json" {
				images[stage] = crashImage(t, e.dir)
			}
			return nil
		}
	}
	testHookPreRename, testHookPostRename = hook("pre"), hook("post")
	t.Cleanup(func() { testHookPreRename, testHookPostRename = nil, nil })
	body := strings.Replace(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"new-secret"`), `"name":"s1"`, `"name":"New"`, 1)
	if w := e.do("PUT", "/api/admin/sources/s1", strings.NewReader(body), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("update -> %d", w.Code)
	}
	testHookPreRename, testHookPostRename = nil, nil
	for stage, want := range map[string][2]string{"pre": {"s1", "old-secret"}, "post": {"New", "new-secret"}} {
		a, _ := restartAt(t, e, images[stage])
		c, ok := sourceByID(a, "s1")
		if !ok || c.Name != want[0] || a.sourceSecret(c) != want[1] {
			t.Fatalf("crash %s rename: name %q secret ok %t, want %q with its own secret", stage, c.Name, a.sourceSecret(c) == want[1], want[0])
		}
	}
}

func TestLegacySecretsFolded(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	for _, id := range []string{"s1", "s2"} {
		if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON(id, 1, 30, `,"auth":"bearer"`)), mutHdr(ta), sa); w.Code != 201 {
			t.Fatalf("create -> %d", w.Code)
		}
	}
	// the 0.1.0 layout: sealed values in instance-secrets.json (incl. one of a source that no longer exists)
	seal := func(id, v string) string { s, _ := sealSecret(e.app.secS, id, v); return s }
	legacy := filepath.Join(e.dir, legacySecretsFile)
	writeLegacy := func(m map[string]string) {
		b, _ := json.Marshal(map[string]any{"version": 1, "sources": m})
		if err := os.WriteFile(legacy, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a secret sealed for another source cannot be opened: nothing is folded, the file stays, the start goes on
	writeLegacy(map[string]string{"s1": seal("s1", "s1-secret"), "s2": seal("s1", "bound-to-s1"), "ghost": seal("ghost", "x")})
	a, lb := restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s1"); c.SecretSealed != "" || a.inst.Get().SecretsFolded || a.inst.Get().LegacySecretsDeferred == nil {
		t.Fatal("a partly unreadable legacy file was folded")
	}
	if !strings.Contains(lb.String(), "of source(s) s2, cannot be opened") {
		t.Fatalf("not logged:\n%s", lb.String())
	}
	writeLegacy(map[string]string{"s1": seal("s1", "s1-secret"), "ghost": seal("ghost", "x")})
	// a failing fold leaves everything as it was and refuses to start; the next start folds
	failPath(t, &testHookPreRename, "instance.json", 0)
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	if _, err := New(&set, log.New(&syncBuilder{}, "", 0)); err == nil {
		t.Fatal("start with a failing fold succeeded")
	}
	testHookPreRename = nil
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy secrets removed although the fold failed")
	}
	a, lb = restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) != "s1-secret" {
		t.Fatal("secret not folded into instance.json")
	}
	if c, _ := sourceByID(a, "s2"); c.SecretSealed != "" {
		t.Fatal("a secret sealed for another source was accepted")
	}
	if !a.inst.Get().SecretsFolded {
		t.Fatal("secrets_folded not set")
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy secrets file removed in the run that folded it")
	}
	if l := lb.String(); !strings.Contains(l, `unknown source "ghost"`) || !strings.Contains(l, "1 secret(s) moved, 0 kept in the old file, 1 skipped") {
		t.Fatalf("fold not logged:\n%s", l)
	}
	a, _ = restartAt(t, e, e.dir) // a later start removes it
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy secrets file not removed at the next start")
	}
	// once folded, a leftover legacy file (its removal failed) is never read again: a secret cleared since
	// does not come back
	if err := a.inst.Update(func(d *InstanceData) error { d.StatusSources[0].SecretSealed = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	writeLegacy(map[string]string{"s1": seal("s1", "stale")})
	a, _ = restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s1"); c.SecretSealed != "" {
		t.Fatal("a folded legacy file was read again")
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("leftover legacy secrets file not removed")
	}
}

func TestSealedSecretNeverLeaves(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user", "bifroest_admin"})
	// a client cannot plant a sealed value
	planted := seal4(t, e, "s1", "planted")
	in := httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"the-secret","secret_sealed":"`+planted+`"`)
	w := e.do("POST", "/api/admin/sources", strings.NewReader(in), mutHdr(ta), sa)
	if w.Code != 201 {
		t.Fatalf("create -> %d %s", w.Code, w.Body.String())
	}
	c, _ := sourceByID(e.app, "s1")
	if c.SecretSealed == "" || c.SecretSealed == planted || e.app.sourceSecret(c) != "the-secret" {
		t.Fatal("request-supplied secret_sealed was used")
	}
	sealed := c.SecretSealed
	var bodies []string
	bodies = append(bodies, w.Body.String())
	for _, p := range []string{"/api/admin/sources", "/api/export", "/api/status", "/api/me", "/api/admin/users"} {
		bodies = append(bodies, e.do("GET", p, nil, nil, sa).Body.String())
	}
	upd := strings.Replace(httpSourceJSON("s1", 1, 30, `,"auth":"bearer"`), `"name":"s1"`, `"name":"Other"`, 1)
	bodies = append(bodies, e.do("PUT", "/api/admin/sources/s1", strings.NewReader(upd), mutHdr(ta), sa).Body.String())
	bodies = append(bodies, e.do("PUT", "/api/admin/source-order", strings.NewReader(`{"ids":["s1"]}`), mutHdr(ta), sa).Body.String())
	bodies = append(bodies, e.do("POST", "/api/admin/sources/s1/test", strings.NewReader("{}"), mutHdr(ta), sa).Body.String())
	bodies = append(bodies, e.log.String())
	for i, b := range bodies {
		if strings.Contains(b, sealed) || strings.Contains(b, "secret_sealed") || strings.Contains(b, "the-secret") {
			t.Fatalf("sealed secret leaked (output %d): %.300s", i, b)
		}
	}
	if !strings.Contains(bodies[1], `"secret_set":true`) {
		t.Fatal("secret_set missing")
	}
	if c, _ := sourceByID(e.app, "s1"); c.SecretSealed != sealed {
		t.Fatal("an update without a secret changed the stored one")
	}
}

func seal4(t *testing.T, e *testEnv, id, v string) string {
	t.Helper()
	s, err := sealSecret(e.app.secS, id, v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// --- R3-05: every crash point of migrate-v1 leaves a loadable state; a re-run completes it ---

func TestMigrateV1CrashPoints(t *testing.T) {
	nop := func(string, ...any) {}
	src, _ := writeV1Dir(t)
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	uid := UserID(set.Issuer, "sub-alice")
	images := map[string]string{}
	hook := func(stage string) func(string) error {
		return func(p string) error {
			switch filepath.Base(p) {
			case "instance.json":
				images[stage+" instance.json"] = crashImage(t, set.DataDir)
			case uid:
				images[stage+" user dir"] = crashImage(t, set.DataDir)
			}
			return nil
		}
	}
	testHookPreRename, testHookPostRename = hook("before"), hook("after")
	t.Cleanup(func() { testHookPreRename, testHookPostRename = nil, nil })
	if _, err := MigrateV1(&set, src, nop); err != nil {
		t.Fatal(err)
	}
	testHookPreRename, testHookPostRename = nil, nil
	want := map[string][2]int{ // users, sources
		"before instance.json": {0, 0}, "after instance.json": {0, 1},
		"before user dir": {0, 1}, "after user dir": {1, 1},
	}
	if len(images) != len(want) {
		t.Fatalf("crash points reached: %d", len(images))
	}
	for stage, w := range want {
		dir := images[stage]
		inst, err := LoadInstance(dir, nop)
		if err != nil {
			t.Fatalf("%s: instance.json does not load: %v", stage, err)
		}
		users := 0
		if _, err := NewUsers(dir, set.Limits, nop).Get(uid); err == nil {
			users = 1
		} else if !errors.Is(err, ErrNoUser) {
			t.Fatalf("%s: user does not load: %v", stage, err)
		}
		if users != w[0] || len(inst.Get().StatusSources) != w[1] {
			t.Fatalf("%s: users %d sources %d, want %v", stage, users, len(inst.Get().StatusSources), w)
		}
		// restart: a re-run completes the migration, or refuses because it is already complete
		s2 := set
		s2.DataDir = dir
		_, err = MigrateV1(&s2, src, nop)
		if users == 1 {
			if err == nil || !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("%s: re-run over a complete migration: %v", stage, err)
			}
		} else if err != nil {
			t.Fatalf("%s: re-run: %v", stage, err)
		}
		inst, _ = LoadInstance(dir, nop)
		if _, err := NewUsers(dir, set.Limits, nop).Get(uid); err != nil || len(inst.Get().StatusSources) != 1 {
			t.Fatalf("%s: re-run did not complete: %v", stage, err)
		}
	}
}

// --- R3-06: only "missing" means missing ---

func TestMigrateV1ReadErrorsAreReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	nop := func(string, ...any) {}
	for _, tc := range []struct{ name, file, want string }{
		{"ui.json", "ui.json", "source ui.json"},
		{"icon", "icons/" + IconName("cloud", "png", tinyPNG(10, 10)), "source icon"},
		{"backup", "backups/links-20261201-120000-v6.json", "source backup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, _ := writeV1Dir(t)
			p := filepath.Join(src, tc.file)
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			set := testSettings("https://idp.example.com")
			set.DataDir = t.TempDir()
			if _, err := MigrateV1(&set, src, nop); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unreadable %s: %v", tc.file, err)
			}
			if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 0 {
				t.Fatal("failed migration left a user")
			}
		})
	}
	// an unreadable users/ is an error, not "no target"
	src, _ := writeV1Dir(t)
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	users := filepath.Join(set.DataDir, "users")
	os.MkdirAll(users, 0o700)
	os.Chmod(users, 0o200) // no search permission: Lstat of users/<uid> fails with EACCES
	t.Cleanup(func() { os.Chmod(users, 0o700) })
	if _, err := MigrateV1(&set, src, nop); err == nil || !strings.Contains(err.Error(), "target users/") {
		t.Fatalf("unreadable target: %v", err)
	}
}

func TestIconDirHasReportsErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	d, err := OpenIconDir(filepath.Join(t.TempDir(), "icons"))
	if err != nil {
		t.Fatal(err)
	}
	name := IconName("a", "png", tinyPNG(3, 3))
	if ok, err := d.Has(name); ok || err != nil {
		t.Fatalf("missing icon: %t %v", ok, err)
	}
	if err := d.Write(name, tinyPNG(3, 3)); err != nil {
		t.Fatal(err)
	}
	if !mustHas(t, d, name) {
		t.Fatal("written icon not found")
	}
	os.Chmod(d.path, 0)
	t.Cleanup(func() { os.Chmod(d.path, 0o700) })
	if ok, err := d.Has(name); ok || err == nil {
		t.Fatalf("unreadable icon dir reported as %t, %v", ok, err)
	}
	if _, err := d.Read(name); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unreadable icon reported as missing: %v", err)
	}
	if missing, err := OpenIconDir(filepath.Join(t.TempDir(), "x")); err == nil {
		os.Remove(missing.path)
		if ok, err := missing.Has(name); ok || err != nil {
			t.Fatalf("missing dir: %t %v", ok, err)
		}
	}
}

func TestUserListLogsBrokenLinks(t *testing.T) {
	e := newEnv(t)
	sa, _ := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if err := os.WriteFile(filepath.Join(e.dir, "users", e.uid("sub-bob"), "links.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := e.do("GET", "/api/admin/users", nil, nil, sa); w.Code != 200 {
		t.Fatalf("list -> %d", w.Code)
	}
	if !strings.Contains(e.log.String(), "links of "+e.uid("sub-bob")+" invalid") {
		t.Fatalf("broken links.json not logged:\n%s", e.log.String())
	}
}

// --- R3-03: old template generations go only after a durable commit ---

func TestTemplateGenerationsPrunedOnlyWhenDurable(t *testing.T) {
	e := newEnv(t)
	sa, ta, icon := aliceSetup(t, e)
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("template -> %d", w.Code)
	}
	genA := e.app.inst.iconPath()
	// crash images at both commit points of the next template change
	images := map[string]string{}
	hook := func(stage string) func(string) error {
		return func(p string) error {
			if filepath.Base(p) == "instance.json" {
				images[stage] = crashImage(t, e.dir)
			}
			return nil
		}
	}
	testHookPreRename = hook("pre")
	t.Cleanup(func() { testHookPreRename, testHookPostRename = nil, nil })
	// not durable: B is active, A stays on disk
	n := new(int)
	testHookPostRename = func(p string) error {
		if filepath.Base(p) == "instance.json" {
			images["post"] = crashImage(t, e.dir)
			*n++
			return errInjected
		}
		return nil
	}
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 || *n == 0 {
		t.Fatalf("not durable template -> %d", w.Code)
	}
	testHookPreRename, testHookPostRename = nil, nil
	genB := e.app.inst.iconPath()
	if genB == genA {
		t.Fatal("template generation did not change")
	}
	if _, err := os.Stat(genA); err != nil {
		t.Fatalf("old generation removed although the commit was not durable: %v", err)
	}
	// every image (crash before / after the rename, and the live dir) starts with exactly the generation its
	// instance.json names, and new users get the icon
	for stage, dir := range map[string]string{"pre": images["pre"], "post": images["post"], "live": e.dir} {
		a, _ := restartAt(t, e, dir)
		keep := a.inst.iconPath()
		ents, _ := os.ReadDir(filepath.Join(dir, "template"))
		if len(ents) != 1 || filepath.Join(dir, "template", ents[0].Name()) != keep {
			t.Fatalf("%s: template dirs after restart %v, want only %s", stage, ents, keep)
		}
		if _, err := os.Stat(filepath.Join(keep, icon)); err != nil {
			t.Fatalf("%s: icon of the active generation missing: %v", stage, err)
		}
	}
	// ClearTemplate not durable: the icons stay until the next start
	failPath(t, &testHookPostRename, "instance.json", 0)
	if err := e.app.inst.ClearTemplate(); err != nil {
		t.Fatal(err)
	}
	testHookPostRename = nil
	if _, err := os.Stat(filepath.Join(e.dir, "template")); err != nil {
		t.Fatal("template icons removed although clearing was not durable")
	}
	restartAt(t, e, e.dir)
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "template")); len(ents) != 0 {
		t.Fatalf("template icons kept after restart: %v", ents)
	}
}

// --- R3-04: icons are durable before links.json references them ---

func TestImportFailsWhenIconDirCannotSync(t *testing.T) {
	e := newEnv(t)
	sa, _, _ := aliceSetup(t, e)
	exp := e.do("GET", "/api/export", nil, nil, sa).Body.String()
	e.app.inst.ClearTemplate()
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	bu, _ := e.app.users.Get(e.uid("sub-bob"))
	d := e.dashboard(sb)
	before := mustRead(t, filepath.Join(e.dir, "users", bu.UID, "links.json"))
	hits := 0
	testHookIconDirSync = func(p string) error { hits++; return errInjected }
	t.Cleanup(func() { testHookIconDirSync = nil })
	if w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", d.Etag), sb); w.Code != 500 || hits == 0 {
		t.Fatalf("import with unsyncable icon dir -> %d (hook hits %d)", w.Code, hits)
	}
	testHookIconDirSync = nil
	if string(before) != string(mustRead(t, filepath.Join(e.dir, "users", bu.UID, "links.json"))) {
		t.Fatal("links.json published although its icons are not durable")
	}
	if names, _ := bu.Icons.List(); len(names) != 0 {
		t.Fatalf("failed import left icons: %v", names)
	}
}

func TestProvisioningFailsWhenIconDirCannotSync(t *testing.T) {
	e := newEnv(t)
	sa, ta, _ := aliceSetup(t, e)
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("template -> %d", w.Code)
	}
	testHookIconDirSync = func(p string) error {
		if strings.Contains(p, string(filepath.Separator)+".new-") {
			return errInjected
		}
		return nil
	}
	t.Cleanup(func() { testHookIconDirSync = nil })
	if _, err := e.app.users.Login(e.uid("sub-carol"), "carol", "Carol", false); err == nil {
		t.Fatal("user published although the icon dir could not be synced")
	}
	testHookIconDirSync = nil
	if _, err := os.Stat(filepath.Join(e.dir, "users", e.uid("sub-carol"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("half-provisioned user visible")
	}
	ents, _ := os.ReadDir(filepath.Join(e.dir, "users"))
	for _, x := range ents {
		if strings.HasPrefix(x.Name(), ".new-") {
			t.Fatalf("staging dir left: %s", x.Name())
		}
	}
	if _, err := e.app.users.Login(e.uid("sub-carol"), "carol", "Carol", false); err != nil {
		t.Fatal(err)
	}
}

// --- favicon / public assets ---

func TestPublicAssets(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/assets/logo.svg", "/assets/inter.woff2"} {
		if w := e.do("GET", p, nil, nil); w.Code != 200 {
			t.Fatalf("%s without session -> %d", p, w.Code)
		}
	}
	for _, p := range []string{"/assets/app.js", "/assets/app.css", "/assets/admin.js", "/assets/circuit.svg", "/assets/nope.svg"} {
		if w := e.do("GET", p, nil, nil); w.Code != 401 {
			t.Fatalf("%s without session -> %d", p, w.Code)
		}
	}
	if w := e.do("GET", "/auth/logged-out", nil, nil); !strings.Contains(w.Body.String(), `href="/assets/logo.svg"`) {
		t.Fatal("public page has no favicon link")
	}
}
