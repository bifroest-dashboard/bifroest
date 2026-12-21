// SPDX-License-Identifier: AGPL-3.0-only

package app

// Regression tests for the follow-up review (R2-xx): the commit model (commit.go) with failures injected
// before and after the rename, tolerant loading, migrate-v1 checks and propagated file errors.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// failPath injects errInjected into a commit hook for every path whose base name is name (all paths if "").
// times limits the number of injected failures (0 = unlimited).
func failPath(t *testing.T, hook *func(string) error, name string, times int32) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	*hook = func(p string) error {
		if name != "" && filepath.Base(p) != name {
			return nil
		}
		if times > 0 && n.Load() >= times {
			return nil
		}
		n.Add(1)
		return errInjected
	}
	t.Cleanup(func() { *hook = nil })
	return &n
}

func TestAtomicWriteCommitStages(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.json")
	os.WriteFile(p, []byte("old"), 0o600)
	failPath(t, &testHookPreRename, "f.json", 0)
	err := atomicWrite(p, []byte("new"), 0o600)
	if !errors.Is(err, errNotCommitted) || errors.Is(err, errCommittedNotDurable) || !errors.Is(err, errInjected) {
		t.Fatalf("pre-rename failure: %v", err)
	}
	if string(mustRead(t, p)) != "old" {
		t.Fatal("pre-rename failure changed the file")
	}
	testHookPreRename = nil
	failPath(t, &testHookPostRename, "f.json", 0)
	err = atomicWrite(p, []byte("new"), 0o600)
	if !errors.Is(err, errCommittedNotDurable) || errors.Is(err, errNotCommitted) {
		t.Fatalf("post-rename failure: %v", err)
	}
	if string(mustRead(t, p)) != "new" {
		t.Fatal("post-rename failure: the new content must be visible")
	}
	var logged string
	if acceptCommitted(err, func(f string, a ...any) { logged = fmt.Sprintf(f, a...) }) != nil || !strings.Contains(logged, "f.json") {
		t.Fatalf("committed write not accepted with a log line: %q", logged)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp files left: %d entries", len(ents))
	}
}

// --- R2-01: an import whose links.json is visible keeps its icons ---

func TestImportPostRenameFailureKeepsIcons(t *testing.T) {
	for _, target := range []string{"links.json", "icon"} {
		t.Run(target, func(t *testing.T) {
			e := newEnv(t)
			sa, _, _ := aliceSetup(t, e)
			exp := e.do("GET", "/api/export", nil, nil, sa).Body.String()
			e.app.inst.ClearTemplate()
			sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
			bu, _ := e.app.users.Get(e.uid("sub-bob"))
			d := e.dashboard(sb)
			var n *atomic.Int32
			if target == "icon" {
				n = new(atomic.Int32)
				testHookPostRename = func(p string) error {
					if strings.Contains(p, string(filepath.Separator)+"icons"+string(filepath.Separator)) {
						n.Add(1)
						return errInjected
					}
					return nil
				}
				t.Cleanup(func() { testHookPostRename = nil })
			} else {
				n = failPath(t, &testHookPostRename, "links.json", 0)
			}
			w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", d.Etag), sb)
			testHookPostRename = nil
			if n.Load() == 0 {
				t.Fatal("hook not reached")
			}
			if w.Code != 200 {
				t.Fatalf("import with a visible but not durable write -> %d %s", w.Code, w.Body.String())
			}
			disk := mustRead(t, filepath.Join(e.dir, "users", bu.UID, "links.json"))
			c, etag := bu.Store.Get()
			if etagOf(disk) != etag {
				t.Fatal("memory differs from links.json on disk")
			}
			refs := referencedIcons(c)
			if len(refs) == 0 {
				t.Fatal("imported dashboard references no icon")
			}
			for ic := range refs {
				if _, err := os.Stat(filepath.Join(e.dir, "users", bu.UID, "icons", ic)); err != nil {
					t.Fatalf("icon %s referenced by links.json is gone: %v", ic, err)
				}
			}
		})
	}
}

// --- R2-02: SetTemplate keeps the generation instance.json points to ---

func TestSetTemplatePostRenameFailureKeepsGeneration(t *testing.T) {
	e := newEnv(t)
	sa, ta, icon := aliceSetup(t, e)
	// pre-rename failure: the old template stays, the staged generation is removed
	before := e.app.inst.iconPath()
	failPath(t, &testHookPreRename, "instance.json", 0)
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("pre-rename failure -> %d", w.Code)
	}
	testHookPreRename = nil
	if e.app.inst.iconPath() != before {
		t.Fatal("template changed although instance.json was not replaced")
	}
	// post-rename failure: instance.json names the new generation, which must stay
	n := failPath(t, &testHookPostRename, "instance.json", 0)
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("post-rename failure -> %d %s", w.Code, w.Body.String())
	}
	testHookPostRename = nil
	if n.Load() == 0 {
		t.Fatal("hook not reached")
	}
	disk, err := LoadInstance(e.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem := e.app.inst.Get().Template
	if disk.Get().Template == nil || mem == nil || disk.Get().Template.IconGen != mem.IconGen || mem.IconGen == "" {
		t.Fatal("memory and instance.json disagree about the template")
	}
	if _, err := os.Stat(filepath.Join(e.app.inst.iconPath(), icon)); err != nil {
		t.Fatalf("icon of the committed template generation removed: %v", err)
	}
	sc, _ := e.loginAs("sub-carol", "carol", []string{"bifroest_user"})
	if w := e.do("GET", "/icons/"+icon, nil, nil, sc); w.Code != 200 {
		t.Fatal("new user did not get the template icon")
	}
}

// --- R2-03: migrate-v1 never rolls back a visible step ---

func TestMigrateV1CommitModel(t *testing.T) {
	nop := func(string, ...any) {}
	src, _ := writeV1Dir(t)
	check := func(t *testing.T, dir string, wantUsers, wantSources int) {
		t.Helper()
		ents, _ := os.ReadDir(filepath.Join(dir, "users"))
		users := 0
		for _, e := range ents {
			if uidRe.MatchString(e.Name()) {
				users++
			}
		}
		inst, err := LoadInstance(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if users != wantUsers || len(inst.Get().StatusSources) != wantSources {
			t.Fatalf("users %d (want %d), sources %d (want %d)", users, wantUsers, len(inst.Get().StatusSources), wantSources)
		}
	}
	newSet := func(t *testing.T) Settings {
		set := testSettings("https://idp.example.com")
		set.DataDir = t.TempDir()
		return set
	}
	t.Run("instance.json visible, sync fails", func(t *testing.T) {
		set := newSet(t)
		n := failPath(t, &testHookPostRename, "instance.json", 0)
		res, err := MigrateV1(&set, src, nop)
		if err != nil || n.Load() == 0 {
			t.Fatalf("migration with a not durable instance.json: %v (hook hits %d)", err, n.Load())
		}
		if !res.Kuma {
			t.Fatal("source not reported")
		}
		check(t, set.DataDir, 1, 1)
	})
	t.Run("user dir visible, sync fails", func(t *testing.T) {
		set := newSet(t)
		n := new(atomic.Int32)
		testHookPostRename = func(p string) error {
			if uidRe.MatchString(filepath.Base(p)) {
				n.Add(1)
				return errInjected
			}
			return nil
		}
		t.Cleanup(func() { testHookPostRename = nil })
		if _, err := MigrateV1(&set, src, nop); err != nil || n.Load() == 0 {
			t.Fatalf("migration with a not durable user dir: %v (hook hits %d)", err, n.Load())
		}
		check(t, set.DataDir, 1, 1)
	})
	t.Run("user dir rename fails: instance.json rolled back", func(t *testing.T) {
		set := newSet(t)
		inst, _ := LoadInstance(set.DataDir, nil)
		prev := SourceConfig{ID: legacySourceID, Type: srcKumaPage, Name: "Admin renamed", URL: "https://other.example.com", Slug: "x", Enabled: true}
		if err := inst.Update(func(d *InstanceData) error { d.StatusSources = []SourceConfig{prev}; return nil }); err != nil {
			t.Fatal(err)
		}
		failPath(t, &testHookPreRename, UserID(set.Issuer, "sub-alice"), 0)
		if _, err := MigrateV1(&set, src, nop); err == nil {
			t.Fatal("rename failure not reported")
		}
		check(t, set.DataDir, 0, 1)
		after, _ := LoadInstance(set.DataDir, nil)
		if after.Get().StatusSources[0].Name != "Admin renamed" {
			t.Fatal("the previous source \"legacy\" was not restored")
		}
	})
}

// --- R2-03 / R3-02: a source definition and its secret are one instance.json write ---

func TestSourceChangeCommitModel(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	t.Cleanup(func() { testHookInstanceWrite = nil })
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"old-secret"`)), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d %s", w.Code, w.Body.String())
	}
	update := func(name, secret string) int {
		body := strings.Replace(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"`+secret+`"`), `"name":"s1"`, `"name":"`+name+`"`, 1)
		return e.do("PUT", "/api/admin/sources/s1", strings.NewReader(body), mutHdr(ta), sa).Code
	}
	// memory == disk, and the poller runs what is stored
	consistent := func(stage, name, secret string) {
		t.Helper()
		inst, err := LoadInstance(e.dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		var diskName, memName, pollName, diskSecret string
		for _, c := range inst.Get().StatusSources {
			diskName = c.Name
			diskSecret, _ = openSecret(e.app.secS, c)
		}
		for _, c := range e.app.inst.Get().StatusSources {
			memName = c.Name
		}
		var pollSig string
		for _, p := range e.app.sources.list() {
			c, _ := p.config()
			pollName, pollSig = c.Name, p.sig
			if c.SecretSealed != "" {
				t.Fatalf("%s: poller holds the sealed secret", stage)
			}
		}
		if diskName != name || memName != name || pollName != name {
			t.Fatalf("%s: name disk %q memory %q poller %q, want %q", stage, diskName, memName, pollName, name)
		}
		if diskSecret != secret || e.app.sourceSecret(e.app.inst.Get().StatusSources[0]) != secret {
			t.Fatalf("%s: secret on disk or in memory is not the expected one", stage)
		}
		c := e.app.inst.Get().StatusSources[0]
		c.SecretSealed = ""
		if pollSig != fetchSig(c, secret) {
			t.Fatalf("%s: poller does not run the stored secret", stage)
		}
	}
	consistent("created", "s1", "old-secret")
	// instance.json visible but not durable: success, the new definition and secret are kept
	n := failPath(t, &testHookPostRename, "instance.json", 0)
	if c := update("Two", "secret-2"); c != 200 || n.Load() == 0 {
		t.Fatalf("not durable instance.json -> %d", c)
	}
	testHookPostRename = nil
	consistent("instance post-rename", "Two", "secret-2")
	// not committed (before the rename): 500, definition and secret both unchanged
	n = failPath(t, &testHookPreRename, "instance.json", 0)
	if c := update("Three", "secret-3"); c != 500 || n.Load() == 0 {
		t.Fatalf("failed instance.json -> %d", c)
	}
	testHookPreRename = nil
	consistent("instance pre-rename", "Two", "secret-2")
	// an update without a secret keeps the stored one
	if c := update("Four", ""); c != 200 {
		t.Fatalf("update without secret -> %d", c)
	}
	consistent("keep secret", "Four", "secret-2")
}

// --- R2-04 / R2-07: migrate-v1 refuses what could never work, before writing anything ---

func TestMigrateV1RefusesUnusableInput(t *testing.T) {
	nop := func(string, ...any) {}
	src, _ := writeV1Dir(t)
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	os.WriteFile(filepath.Join(src, "owner.json"), []byte(`{"sub":"has space","username":"alice"}`), 0o600)
	if _, err := MigrateV1(&set, src, nop); err == nil || !strings.Contains(err.Error(), "not accepted at login") || !strings.Contains(err.Error(), `"has space"`) {
		t.Fatalf("invalid sub: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 0 {
		t.Fatal("refused migration created a user")
	}
	if _, err := os.Stat(filepath.Join(set.DataDir, "instance.json")); err == nil {
		t.Fatal("refused migration wrote instance.json")
	}
	os.WriteFile(filepath.Join(src, "owner.json"), []byte(`{"sub":"sub-alice","username":"alice"}`), 0o600)
	set.StatusSources = []SourceConfig{{ID: legacySourceID, Type: srcKumaPage, Name: "Mine", URL: "https://kuma.example.com", Slug: "x", Enabled: true}}
	if _, err := MigrateV1(&set, src, nop); err == nil || !strings.Contains(err.Error(), "bifroest.yaml already defines") {
		t.Fatalf("yaml legacy collision: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 0 {
		t.Fatal("refused migration created a user")
	}
	set.StatusSources = nil
	if _, err := MigrateV1(&set, src, nop); err != nil {
		t.Fatal(err)
	}
}

// --- R2-05: data stored before the 0.1.0 limits still loads ---

func TestOversizedStoredSourceLoadsDisabled(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	big := httpSourceJSON("big", 100, 2000, "")
	inst := mustRead(t, filepath.Join(e.dir, "instance.json"))
	var raw map[string]json.RawMessage
	json.Unmarshal(inst, &raw)
	raw["status_sources"] = json.RawMessage("[" + big + "]")
	b, _ := json.Marshal(raw)
	os.WriteFile(filepath.Join(e.dir, "instance.json"), b, 0o600)
	var lb syncBuilder
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	a, err := New(&set, log.New(&lb, "", 0))
	if err != nil {
		t.Fatalf("start refused over a stored oversized source: %v", err)
	}
	if !strings.Contains(lb.String(), `source "big"`) || !strings.Contains(lb.String(), "disabled") {
		t.Fatalf("no log line: %s", lb.String())
	}
	e.app = a
	e.h = a.Handler()
	var resp struct{ Sources []sourceView }
	w := e.do("GET", "/api/admin/sources", nil, nil, sa)
	json.Unmarshal(w.Body.Bytes(), &resp)
	if len(resp.Sources) != 1 || resp.Sources[0].Invalid == "" || resp.Sources[0].Enabled || resp.Sources[0].Health.State != "disabled" {
		t.Fatalf("admin view of the oversized source: %s", clip(w.Body.String(), 400))
	}
	// other writes keep it unchanged; writes that change it must make it fit
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("small", 1, 30, "")), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create next to an oversized source -> %d %s", w.Code, w.Body.String())
	}
	if !a.inst.Oversized("big") {
		t.Fatal("oversized flag lost")
	}
	if err := a.inst.Update(func(d *InstanceData) error { d.StatusSources[0].Name = "changed"; return nil }); err == nil {
		t.Fatal("changed oversized source written")
	}
	if w := e.do("PUT", "/api/admin/sources/big", strings.NewReader(httpSourceJSON("big", 3, 30, "")), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("shrink -> %d %s", w.Code, w.Body.String())
	}
	if a.inst.Oversized("big") {
		t.Fatal("shrunk source still flagged")
	}
	if _, err := LoadInstance(e.dir, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsIconsLimitClamped(t *testing.T) {
	set, err := LoadSettings(writeCfg(t, minimalYAML+"limits:\n  icons_mb: 100\n"), true, noEnv)
	if err != nil {
		t.Fatalf("icons_mb 100 refused: %v", err)
	}
	if set.Limits.IconsBytes != maxLimitIconsMB<<20 || len(set.Warnings) != 1 || !strings.Contains(set.Warnings[0], "icons_mb") {
		t.Fatalf("not clamped with a warning: %d MB, %q", set.Limits.IconsBytes>>20, set.Warnings)
	}
}

// --- BF-16: file errors other than "not found" are not swallowed ---

func TestUserFileErrorsPropagate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	e := newEnv(t)
	e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	uid := e.uid("sub-alice")
	users := filepath.Join(e.dir, "users")
	os.Chmod(users, 0o600) // entries can no longer be looked up
	t.Cleanup(func() { os.Chmod(users, 0o700) })
	if _, err := e.app.users.Delete(uid); err == nil || errors.Is(err, ErrNoUser) {
		t.Fatalf("delete with an unreadable users dir: %v", err)
	}
	if _, err := e.app.users.UpdateProfile(uid, func(*Profile) {}); err == nil || errors.Is(err, ErrNoUser) {
		t.Fatalf("profile update with an unreadable users dir: %v", err)
	}
	os.Chmod(users, 0o700)
	if _, err := os.Stat(filepath.Join(users, uid)); err != nil {
		t.Fatal("user touched")
	}
}
