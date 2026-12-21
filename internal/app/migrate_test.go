// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeV1Dir builds a synthetic v1 data dir (single owner, kuma ref in links.json).
func writeV1Dir(t *testing.T) (string, []byte) {
	t.Helper()
	src := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "owner.json"), []byte(`{"sub":"sub-alice","username":"alice","pinned_at":"2026-01-02T03:04:05Z"}`), 0o600))
	cfg := baseCfg()
	ic := IconName("cloud", "png", tinyPNG(10, 10))
	cfg.Links[0].Icon = &ic
	legacyMon := 34
	cfg.Links[0].Status, cfg.Links[0].LegacyMonitor = nil, &legacyMon // v1 form "monitor": 34
	cfg.Version = 7
	b, _ := encodeConfig(cfg)
	links := strings.Replace(string(b), `"version": 7,`, `"version": 7, "kuma": {"base": "https://status.example.com", "status_page": "main"},`, 1)
	must(os.WriteFile(filepath.Join(src, "links.json"), []byte(links), 0o600))
	must(os.MkdirAll(filepath.Join(src, "backups"), 0o700))
	old := *cfg
	old.Version = 6
	ob, _ := encodeConfig(&old)
	must(os.WriteFile(filepath.Join(src, "backups", "links-20261201-120000-v6.json"), ob, 0o600))
	must(os.WriteFile(filepath.Join(src, "backups", "notes.txt"), []byte("x"), 0o600))
	must(os.MkdirAll(filepath.Join(src, "icons"), 0o700))
	must(os.WriteFile(filepath.Join(src, "icons", ic), tinyPNG(10, 10), 0o600))
	must(os.WriteFile(filepath.Join(src, "icons", "evil.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), 0o600))
	outside := filepath.Join(t.TempDir(), "secret.png")
	must(os.WriteFile(outside, tinyPNG(4, 4), 0o600))
	must(os.Symlink(outside, filepath.Join(src, "icons", "escape.png")))
	must(os.WriteFile(filepath.Join(src, "ui.json"), []byte(`{"theme":"polar","circuit":false}`), 0o600))
	must(os.MkdirAll(filepath.Join(src, "secrets"), 0o700))
	must(os.WriteFile(filepath.Join(src, "secrets", "session_key"), []byte(strings.Repeat("s", 64)), 0o600))
	return src, []byte(links)
}

func snapshot(t *testing.T, dir string) map[string]string {
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		v := info.Mode().String() + info.ModTime().String()
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			v += string(b)
		}
		out[p] = v
		return nil
	})
	return out
}

func TestMigrateV1(t *testing.T) {
	src, _ := writeV1Dir(t)
	before := snapshot(t, src)
	data := t.TempDir()
	set := testSettings("https://idp.example.com/")
	set.Issuer = "https://idp.example.com"
	set.DataDir = data
	logs := &syncBuilder{}
	logf := func(f string, a ...any) { logs.Write([]byte(strings.TrimSpace(f) + "\n")) }
	res, err := MigrateV1(&set, src, false, logf)
	if err != nil {
		t.Fatal(err)
	}
	uid := UserID("https://idp.example.com", "sub-alice")
	if res.UID != uid || res.Links != 2 || res.Backups != 1 || res.Icons != 1 || !res.Kuma || res.Username != "alice" {
		t.Fatalf("result %+v", res)
	}
	udir := filepath.Join(data, "users", uid)
	c, err := ParseConfig(mustRead(t, filepath.Join(udir, "links.json")))
	if err != nil || c.Version != 7 || len(c.Links) != 2 {
		t.Fatalf("links: %v %+v", err, c)
	}
	if strings.Contains(string(mustRead(t, filepath.Join(udir, "links.json"))), "kuma") {
		t.Fatal("kuma copied into the user's links.json")
	}
	if st := c.Links[0].Status; st == nil || st.Source != "legacy" || st.Monitor != "34" || strings.Contains(string(mustRead(t, filepath.Join(udir, "links.json"))), `"monitor": 34`) {
		t.Fatalf("link monitor not migrated: %+v", c.Links[0])
	}
	var inst InstanceData
	json.Unmarshal(mustRead(t, filepath.Join(data, "instance.json")), &inst)
	if inst.LegacyKuma != nil || len(inst.StatusSources) != 1 {
		t.Fatalf("legacy kuma: %+v", inst)
	}
	if ls := inst.StatusSources[0]; ls.ID != "legacy" || ls.Type != srcKumaPage || ls.URL != "https://status.example.com" || ls.Slug != "main" ||
		ls.PublicURL != "https://status.example.com/status/main" || !ls.Enabled || len(ls.VisibleTo) != 1 || ls.VisibleTo[0] != set.AdminGroup {
		t.Fatalf("legacy source %+v", ls)
	}
	p, err := readProfile(udir)
	if err != nil || p.Username != "alice" || p.SessionGen != 1 || !p.Created.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("profile %+v %v", p, err)
	}
	for _, f := range []string{"evil.svg", "escape.png"} {
		if _, err := os.Lstat(filepath.Join(udir, "icons", f)); err == nil {
			t.Errorf("%s migrated", f)
		}
	}
	if _, err := os.Stat(filepath.Join(udir, "backups", "notes.txt")); err == nil {
		t.Error("foreign backup file migrated")
	}
	if _, err := os.Stat(filepath.Join(udir, "secrets")); err == nil {
		t.Error("v1 secrets copied")
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(udir, "ui.json"))), "polar") {
		t.Error("ui.json not migrated")
	}
	filepath.WalkDir(data, func(p string, d fs.DirEntry, err error) error {
		info, _ := d.Info()
		want := os.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if p != data && info.Mode().Perm() != want {
			t.Errorf("%s mode %v", p, info.Mode().Perm())
		}
		return nil
	})
	after := snapshot(t, src)
	if len(after) != len(before) {
		t.Fatal("source dir changed")
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("source file changed: %s", k)
		}
	}
	// second run refuses, -force replaces (old target to trash)
	if _, err := MigrateV1(&set, src, false, logf); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("second run: %v", err)
	}
	if _, err := MigrateV1(&set, src, true, logf); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(filepath.Join(data, "trash")); len(ents) != 1 {
		t.Fatal("forced migration did not keep the old target in the trash")
	}
	if ents, _ := os.ReadDir(filepath.Join(data, "users")); len(ents) != 1 {
		t.Fatalf("users dir has %d entries (leftover temp dir?)", len(ents))
	}
	// the migrated user logs in normally and sees the dashboard, icons, backups and the legacy status link
	e := newEnv(t)
	if _, err := MigrateV1(&Settings{Issuer: e.iss.srv.URL, DataDir: e.dir, Limits: set.Limits, DefaultTheme: "aurora"}, src, false, logf); err != nil {
		t.Fatal(err)
	}
	inst2, _ := LoadInstance(e.dir, nil) // the server reads instance.json at start
	e.app.inst = inst2
	sc, _ := sessionFor(t, e)
	var links struct {
		Links []Link
	}
	json.Unmarshal(e.do("GET", "/api/links", nil, nil, sc).Body.Bytes(), &links)
	if len(links.Links) != 2 {
		t.Fatalf("migrated user view: %+v", links)
	}
	if w := e.do("GET", "/icons/"+*links.Links[0].Icon, nil, nil, sc); w.Code != 200 {
		t.Fatal("migrated icon not served")
	}
	var bl []BackupInfo
	json.Unmarshal(e.do("GET", "/api/backups", nil, nil, sc).Body.Bytes(), &bl)
	if len(bl) != 1 || bl[0].Version != 6 {
		t.Fatalf("backups %+v", bl)
	}
}

func TestMigrateV1Rejects(t *testing.T) {
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	nop := func(string, ...any) {}
	if _, err := MigrateV1(&set, t.TempDir(), false, nop); err == nil {
		t.Fatal("dir without owner.json accepted")
	}
	src, _ := writeV1Dir(t)
	os.WriteFile(filepath.Join(src, "links.json"), []byte("{broken"), 0o600)
	if _, err := MigrateV1(&set, src, false, nop); err == nil {
		t.Fatal("broken links.json accepted")
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 0 {
		t.Fatal("failed migration left files")
	}
}

// -force is atomic: a failed run (bad source, or a failure right before the swap) leaves the existing user in
// place and nothing in the trash; only a complete new user replaces it.
func TestMigrateV1ForceFailureKeepsExistingUser(t *testing.T) {
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	nop := func(string, ...any) {}
	src, _ := writeV1Dir(t)
	res, err := MigrateV1(&set, src, false, nop)
	if err != nil {
		t.Fatal(err)
	}
	udir := filepath.Join(set.DataDir, "users", res.UID)
	marker := filepath.Join(udir, "links.json")
	if err := os.WriteFile(marker, []byte(`{"version":99,"categories":[{"id":"keep","name":"Keep"}],"links":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := string(mustRead(t, marker))
	check := func(stage string) {
		t.Helper()
		if got := string(mustRead(t, marker)); got != want {
			t.Fatalf("%s: existing user changed: %s", stage, got)
		}
		if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "trash")); len(ents) != 0 {
			t.Fatalf("%s: old user moved to trash although the migration failed", stage)
		}
		if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 1 {
			t.Fatalf("%s: users dir has %d entries (leftover temp dir?)", stage, len(ents))
		}
	}
	// 1) failure halfway through the build: links.json is already in the temp dir when an oversized backup
	//    aborts the run
	bad := t.TempDir()
	if err := os.CopyFS(bad, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(bad, "backups", "links-20261202-120000-v5.json")
	if err := os.WriteFile(huge, make([]byte, maxConfigSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateV1(&set, bad, true, nop); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized backup: %v", err)
	}
	check("build failure")
	// 2) failure after the new user is complete, right before the swap
	testHookMigrateSwap = func() error { return os.ErrPermission }
	t.Cleanup(func() { testHookMigrateSwap = nil })
	if _, err := MigrateV1(&set, src, true, nop); err == nil {
		t.Fatal("hook failure not reported")
	}
	check("swap failure")
	// 3) success replaces the user and keeps the old one in the trash
	testHookMigrateSwap = nil
	if _, err := MigrateV1(&set, src, true, nop); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, marker)); got == want {
		t.Fatal("forced migration did not replace the user")
	}
	ents, _ := os.ReadDir(filepath.Join(set.DataDir, "trash"))
	if len(ents) != 1 || string(mustRead(t, filepath.Join(set.DataDir, "trash", ents[0].Name(), "links.json"))) != want {
		t.Fatal("old user not in the trash after a successful forced migration")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
