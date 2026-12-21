// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSource struct {
	mu    sync.Mutex
	snap  Snapshot
	err   error
	calls int
}

func (f *fakeSource) Poll(ctx context.Context) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.snap, f.err
}

func (f *fakeSource) set(s Snapshot, err error) { f.mu.Lock(); f.snap, f.err = s, err; f.mu.Unlock() }

func logTo(w io.Writer) *log.Logger { return log.New(w, "", 0) }

func mon(key, name, group, status string) MonitorState {
	return MonitorState{Key: key, Name: name, Group: group, Status: status, Ping: i64p(12), History: []Beat{{Status: status, Time: 1766300000, Ping: i64p(12)}}, Msg: "upstream-msg-" + key}
}

func TestPollerStaleRecoveryAndLogging(t *testing.T) {
	logs := &syncBuilder{}
	m := NewSources(func(f string, a ...any) { logs.Write([]byte(strings.TrimSpace(f) + "\n")) })
	fake := &fakeSource{snap: Snapshot{Monitors: []MonitorState{mon("1", "A", "G", stUp)}}}
	m.build = func(SourceConfig, string) (StatusSource, error) { return fake, nil }
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	m.Apply([]ConfiguredSource{{Cfg: SourceConfig{ID: "s", Type: srcGatus, Name: "S", Enabled: true, VisibleTo: []string{"team"}}}})
	adm := viewer{admin: true}
	if st := m.Status(adm); len(st.Sources) != 1 || st.Sources[0].OK || st.Sources[0].Stale || len(st.Sources[0].Groups) != 0 {
		t.Fatalf("before first poll %+v", st)
	}
	p := m.get("s")
	if p.health(now).State != "pending" {
		t.Fatal("pending")
	}
	if n, err := m.pollOnce(context.Background(), p); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if st := m.Status(adm).Sources[0]; !st.OK || st.Stale || st.Groups[0].Monitors[0].Name != "A" {
		t.Fatalf("after poll %+v", st)
	}
	fake.set(Snapshot{}, context.DeadlineExceeded)
	for i := 0; i < 3; i++ {
		now = now.Add(3 * time.Minute)
		m.pollOnce(context.Background(), p)
	}
	if st := m.Status(adm).Sources[0]; !st.OK || st.Stale || p.health(now).State != "error" {
		t.Fatal("data must stay valid for 10 minutes")
	}
	now = now.Add(2 * time.Minute)
	if st := m.Status(adm).Sources[0]; st.OK || !st.Stale || len(st.Groups) != 1 || p.health(now).State != "stale" {
		t.Fatal("after 10 min the last data must be stale but still present")
	}
	fake.set(Snapshot{Monitors: []MonitorState{mon("1", "A", "G", stDown)}}, nil)
	m.pollOnce(context.Background(), p)
	if st := m.Status(adm).Sources[0]; !st.OK || st.Groups[0].Monitors[0].Status != stDown || p.health(now).State != "ok" {
		t.Fatal("no recovery")
	}
	l := logs.String()
	if strings.Count(l, "fetch failed") != 1 || strings.Count(l, "fetch recovered") != 1 {
		t.Fatalf("logging must be transition-only:\n%s", l)
	}
	// visibility-only change keeps the poller and its data; a fetch change restarts it without data
	m.Apply([]ConfiguredSource{{Cfg: SourceConfig{ID: "s", Type: srcGatus, Name: "S2", Enabled: true}}})
	if m.get("s") != p || m.Status(adm).Sources[0].Name != "S2" {
		t.Fatal("visibility/name edit restarted the poller")
	}
	m.Apply([]ConfiguredSource{{Cfg: SourceConfig{ID: "s", Type: srcGatus, Name: "S2", URL: "http://other.example", Enabled: true}}})
	if m.get("s") == p || len(m.Status(adm).Sources[0].Groups) != 0 {
		t.Fatal("URL change must restart the poller and drop old data")
	}
	m.Apply([]ConfiguredSource{{Cfg: SourceConfig{ID: "s", Type: srcGatus, Name: "S2", Enabled: true}, Secret: "x"}})
	if m.get("s").sig == p.sig {
		t.Fatal("secret change must restart the poller")
	}
	m.Apply(nil)
	if len(m.Status(adm).Sources) != 0 || m.get("s") != nil {
		t.Fatal("removed source still listed")
	}
}

// Run with -race: pollers run while the config is re-applied and read concurrently.
func TestPollerConcurrency(t *testing.T) {
	m := NewSources(func(string, ...any) {})
	fakes := map[string]*fakeSource{}
	var fmu sync.Mutex
	m.build = func(c SourceConfig, _ string) (StatusSource, error) {
		fmu.Lock()
		defer fmu.Unlock()
		f := &fakeSource{snap: Snapshot{Monitors: []MonitorState{mon("k-"+c.ID, "M "+c.ID, "G", stUp)}}}
		fakes[c.ID] = f
		return f, nil
	}
	cfg := func(n int) []ConfiguredSource {
		var out []ConfiguredSource
		for i := 0; i < 5; i++ {
			id := string(rune('a' + i))
			out = append(out, ConfiguredSource{Cfg: SourceConfig{ID: id, Type: srcGatus, Name: id, URL: "http://x" + string(rune('0'+n%3)), Interval: 10, Enabled: i%2 == 0 || n%2 == 0, VisibleTo: []string{"team"}}})
		}
		return out
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.Apply(cfg(0))
	m.Start(ctx)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := viewer{groups: map[string]bool{"team": true}}
			for i := 0; i < 200; i++ {
				m.Status(v)
				m.Monitors(v)
				m.PollNow(ctx, "a")
				for _, p := range m.list() {
					p.health(time.Now())
				}
			}
		}()
	}
	for n := 1; n < 50; n++ {
		m.Apply(cfg(n))
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	if st := m.Status(viewer{admin: true}); len(st.Sources) == 0 {
		t.Fatal("no sources")
	}
	cancel()
	m.Apply(nil)
}

// --- server-side visibility (HTTP level) ---

func visFixture(t *testing.T, e *testEnv) {
	t.Helper()
	snaps := map[string]Snapshot{
		"homelab": {Notices: []Notice{{Kind: "incident", Title: "Homelab-Incident-Note"}}, Monitors: []MonitorState{
			mon("mon-cloud", "Cloud-Visible", "Web-Group", stUp), mon("mon-wiki", "Wiki-Visible", "Web-Group", stDown),
			mon("mon-vault", "Hidden-Vault-Name", "Web-Group", stUp), mon("mon-pg", "Postgres-Primary", "Databases-Group", stUp)}},
		"secretsrc": {Notices: []Notice{{Kind: "incident", Title: "Secret-Incident-Note"}}, Monitors: []MonitorState{mon("mon-payroll", "Payroll-Name", "Finance-Group", stUp)}},
		"mixed": {Notices: []Notice{{Kind: "maintenance", Title: "Mixed-Notice"}}, Monitors: []MonitorState{
			mon("mon-public", "Public-Mon", "Ops-Public", stUp), mon("mon-internal", "Internal-Mon", "Ops-Internal", stUp)}},
	}
	e.app.sources.build = func(c SourceConfig, _ string) (StatusSource, error) { return &fakeSource{snap: snaps[c.ID]}, nil }
	err := e.app.inst.Update(func(d *InstanceData) error {
		d.StatusSources = []SourceConfig{
			{ID: "homelab", Type: srcKumaPage, Name: "Homelab", URL: "http://kuma.example.com:3001", Slug: "main", Enabled: true,
				PublicURL: "https://status.example.com/status/main", VisibleTo: []string{"team"},
				Rules: []Rule{{Match: RuleMatch{Group: "Databases-Group"}, VisibleTo: []string{"dba"}}, {Match: RuleMatch{Monitor: "mon-vault"}, VisibleTo: []string{}}}},
			{ID: "secretsrc", Type: srcGatus, Name: "Secret-Source-Name", URL: "http://gatus.example.com", Enabled: true},
			{ID: "mixed", Type: srcGatus, Name: "Mixed-Source", URL: "http://gatus2.example.com", Enabled: true, VisibleTo: []string{},
				Rules: []Rule{{Match: RuleMatch{Name: "Public-Mon"}, VisibleTo: []string{"team"}}}},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.app.applySources()
	for _, id := range []string{"homelab", "secretsrc", "mixed"} {
		if _, _, err := e.app.sources.PollNow(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStatusVisibilityMatrixAndNonLeakage(t *testing.T) {
	e := newEnv(t)
	visFixture(t, e)
	alice, _ := e.loginAs("sub-alice", "alice", []string{"bifroest_user", "bifroest_admin"})
	bob, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user", "team"})
	carol, _ := e.loginAs("sub-carol", "carol", []string{"bifroest_user"})
	dave, _ := e.loginAs("sub-dave", "dave", []string{"bifroest_user", "dba"})
	all := []string{"Cloud-Visible", "Wiki-Visible", "Hidden-Vault-Name", "mon-vault", "Postgres-Primary", "mon-pg", "Databases-Group",
		"Payroll-Name", "mon-payroll", "Finance-Group", "Secret-Source-Name", "secretsrc", "Secret-Incident-Note", "Public-Mon",
		"Internal-Mon", "mon-internal", "Ops-Internal", "Mixed-Notice", "Homelab-Incident-Note", "upstream-msg", "Web-Group", "Homelab", "Mixed-Source"}
	cases := []struct {
		name string
		c    *http.Cookie
		see  []string
	}{
		{"alice", alice, all},
		{"bob", bob, []string{"Homelab", "Cloud-Visible", "Wiki-Visible", "Web-Group", "Homelab-Incident-Note", "Mixed-Source", "Public-Mon", "Ops-Public"}},
		{"carol", carol, nil},
		{"dave", dave, []string{"Homelab", "Postgres-Primary", "mon-pg", "Databases-Group"}},
	}
	for _, tc := range cases {
		for _, path := range []string{"/api/status", "/api/monitors"} {
			w := e.do("GET", path, nil, nil, tc.c)
			if w.Code != 200 {
				t.Fatalf("%s %s -> %d", tc.name, path, w.Code)
			}
			body := w.Body.String()
			for _, s := range all {
				want, got := contains(tc.see, s), strings.Contains(body, s)
				if got && !want {
					t.Errorf("%s %s leaks %q", tc.name, path, s)
				}
				if path == "/api/status" && want && !got {
					t.Errorf("%s %s misses %q", tc.name, path, s)
				}
			}
		}
	}
	// counts: bob's homelab has exactly the 2 visible monitors, and no empty or hidden groups
	var st StatusResponse
	json.Unmarshal(e.do("GET", "/api/status", nil, nil, bob).Body.Bytes(), &st)
	if len(st.Sources) != 2 || st.Sources[0].ID != "homelab" || len(st.Sources[0].Groups) != 1 || len(st.Sources[0].Groups[0].Monitors) != 2 ||
		st.Sources[0].URL != "https://status.example.com/status/main" || len(st.Sources[1].Notices) != 0 {
		t.Fatalf("bob view %+v", st)
	}
	json.Unmarshal(e.do("GET", "/api/status", nil, nil, carol).Body.Bytes(), &st)
	if len(st.Sources) != 0 {
		t.Fatalf("carol sees %+v", st.Sources)
	}
	if w := e.do("GET", "/api/monitors", nil, nil, carol); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("carol monitors %s", w.Body.String())
	}
	json.Unmarshal(e.do("GET", "/api/status", nil, nil, alice).Body.Bytes(), &st)
	if len(st.Sources) != 3 || st.Sources[0].Groups[0].Monitors[0].Msg == "" {
		t.Fatal("admin sees everything incl. upstream messages")
	}
	// a disabled source disappears for everyone
	e.app.inst.Update(func(d *InstanceData) error { d.StatusSources[0].Enabled = false; return nil })
	e.app.applySources()
	if strings.Contains(e.do("GET", "/api/status", nil, nil, bob).Body.String(), "Cloud-Visible") {
		t.Fatal("disabled source still served")
	}
}

func TestSessionGroupsBounded(t *testing.T) {
	e := newEnv(t)
	visFixture(t, e)
	open := func(c *http.Cookie) Session {
		var s Session
		if err := e.app.sess.Open(c.Value, sessionCookie, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	c, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user", "team", "team", "", strings.Repeat("x", 300), "other"})
	if s := open(c); strings.Join(s.Groups, ",") != "bifroest_user,team,other" {
		t.Fatalf("groups %v", s.Groups)
	}
	var many []string
	for i := 0; i < 90; i++ { // ~8 KB of groups: fits into the ID token (16 KB cap), not into the cookie
		many = append(many, strings.Repeat(string(rune('a'+i%26)), 90)+"-"+string(rune('A'+i%26))+string(rune('0'+i/26)))
	}
	many = append(many, "team", "bifroest_user")
	c, _ = e.loginAs("sub-eve", "eve", many)
	s := open(c)
	if len(c.Value) > maxSessionCookie || strings.Join(s.Groups, ",") != "bifroest_user,team" {
		t.Fatalf("cookie %d bytes, groups %v", len(c.Value), s.Groups)
	}
	if !strings.Contains(e.log.String(), "do not fit into the session") {
		t.Fatal("shrink not logged")
	}
	if w := e.do("GET", "/api/status", nil, nil, c); !strings.Contains(w.Body.String(), "Cloud-Visible") {
		t.Fatal("relevant group lost")
	}
}

// --- admin API ---

func TestAdminSourcesAPI(t *testing.T) {
	e := newEnv(t)
	gatus := readTD(t, "gatus-statuses.json")
	const secret = "s3cr3t-Token-Example-9f2"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(401)
			return
		}
		w.Write(gatus)
	}))
	defer up.Close()
	alice, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	bob, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user", "team"})
	body := `{"id":"gat","type":"gatus","name":"Gatus","url":"` + up.URL + `/","auth":"bearer","enabled":true,"visible_to":["team"],"secret":"` + secret + `"}`
	// non-admins: 403 everywhere, nothing changes
	for _, rq := range [][3]string{{"GET", "/api/admin/sources", ""}, {"POST", "/api/admin/sources", body}, {"PUT", "/api/admin/sources/gat", body},
		{"DELETE", "/api/admin/sources/gat", "{}"}, {"POST", "/api/admin/sources/gat/test", "{}"}, {"PUT", "/api/admin/source-order", `{"ids":[]}`}} {
		if w := e.do(rq[0], rq[1], strings.NewReader(rq[2]), mutHdr(tb), bob); w.Code != 403 {
			t.Errorf("bob %s %s -> %d", rq[0], rq[1], w.Code)
		}
	}
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), map[string]string{"Content-Type": "application/json"}, alice); w.Code != 403 {
		t.Fatalf("no csrf -> %d", w.Code)
	}
	w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), alice)
	if w.Code != 201 || strings.Contains(w.Body.String(), secret) || !strings.Contains(w.Body.String(), `"secret_set":true`) {
		t.Fatalf("create %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), alice); w.Code != 409 {
		t.Fatalf("duplicate -> %d", w.Code)
	}
	for _, bad := range []string{`{"id":"x","type":"gatus","name":"n","url":"ftp://a"}`, `{"id":"X Y","type":"gatus","name":"n","url":"http://a"}`,
		`{"id":"x","type":"nope","name":"n","url":"http://a"}`, `{"id":"x","type":"gatus","name":"n","url":"http://u:p@a"}`,
		`{"id":"x","type":"http","name":"n","targets":[]}`, `{"id":"x","type":"gatus","name":"n","url":"http://a","interval":5}`,
		`{"id":"x","type":"gatus","name":"n","url":"http://a","rules":[{"match":{},"visible_to":[]}]}`,
		`{"id":"x","type":"gatus","name":"n","url":"http://a","auth":"header","auth_header":"Host"}`,
		`{"id":"x","type":"gatus","name":"n","url":"http://a","secret":"a\nb"}`, `{"id":"x","type":"gatus","name":"n","url":"http://a","unknown":1}`} {
		if w := e.do("POST", "/api/admin/sources", strings.NewReader(bad), mutHdr(ta), alice); w.Code != 422 && w.Code != 400 {
			t.Errorf("bad %s -> %d", bad, w.Code)
		}
	}
	// test now: one poll through the saved config (with the stored secret)
	w = e.do("POST", "/api/admin/sources/gat/test", strings.NewReader("{}"), mutHdr(ta), alice)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"monitors":4`) {
		t.Fatalf("test %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(e.do("GET", "/api/status", nil, nil, bob).Body.String(), "frontend") {
		t.Fatal("bob does not see the new source after the test poll")
	}
	// list: health, no secret
	w = e.do("GET", "/api/admin/sources", nil, nil, alice)
	var list struct {
		Sources []sourceView
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Sources) != 1 || !list.Sources[0].SecretSet || list.Sources[0].Health.State != "ok" || list.Sources[0].Health.Monitors != 4 ||
		list.Sources[0].URL != up.URL || strings.Contains(w.Body.String(), secret) {
		t.Fatalf("list %s", w.Body.String())
	}
	p1 := e.app.sources.get("gat")
	// update without secret keeps it; visibility-only edit keeps the poller (hot apply)
	upd := strings.Replace(body, `,"secret":"`+secret+`"`, "", 1)
	upd = strings.Replace(upd, `["team"]`, `["team","ops"]`, 1)
	if w := e.do("PUT", "/api/admin/sources/gat", strings.NewReader(upd), mutHdr(ta), alice); w.Code != 200 || !strings.Contains(w.Body.String(), `"secret_set":true`) {
		t.Fatalf("update %d %s", w.Code, w.Body.String())
	}
	if e.app.sources.get("gat") != p1 {
		t.Fatal("visibility edit restarted the poller")
	}
	if w := e.do("PUT", "/api/admin/sources/other", strings.NewReader(upd), mutHdr(ta), alice); w.Code != 422 {
		t.Fatalf("id mismatch -> %d", w.Code)
	}
	clear := strings.Replace(upd, `"enabled":true`, `"enabled":true,"clear_secret":true`, 1)
	if w := e.do("PUT", "/api/admin/sources/gat", strings.NewReader(clear), mutHdr(ta), alice); !strings.Contains(w.Body.String(), `"secret_set":false`) {
		t.Fatalf("clear %s", w.Body.String())
	}
	if e.app.sources.get("gat") == p1 {
		t.Fatal("secret change must restart the poller")
	}
	w = e.do("POST", "/api/admin/sources/gat/test", strings.NewReader("{}"), mutHdr(ta), alice)
	if !strings.Contains(w.Body.String(), `"ok":false`) || !strings.Contains(w.Body.String(), "no auth secret") {
		t.Fatalf("test without secret %s", w.Body.String())
	}
	// non-admins never see upstream error text: status only has ok/stale
	if b := e.do("GET", "/api/status", nil, nil, bob).Body.String(); strings.Contains(b, "secret set") || strings.Contains(b, "error") {
		t.Fatalf("error text leaked to user: %s", b)
	}
	// secrets on disk: sealed inside the source's instance.json entry (0600), never in plain text
	e.do("PUT", "/api/admin/sources/gat", strings.NewReader(body), mutHdr(ta), alice)
	sp := filepath.Join(e.dir, "instance.json")
	st, err := os.Stat(sp)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("instance.json %v %v", st, err)
	}
	if b := string(mustRead(t, sp)); strings.Contains(b, secret) || !strings.Contains(b, `"secret_sealed"`) {
		t.Fatal("secret not sealed in instance.json")
	}
	if _, err := os.Stat(filepath.Join(e.dir, legacySecretsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy secrets file written")
	}
	reloaded, err := LoadInstance(e.dir, nil)
	if err != nil || e.app.sourceSecret(reloaded.Get().StatusSources[0]) != secret {
		t.Fatal("secret does not survive a restart")
	}
	// second source + order
	body2 := `{"id":"web","type":"http","name":"Checks","enabled":false,"targets":[{"name":"Site","url":"` + up.URL + `/x","expect":"200-499"}]}`
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body2), mutHdr(ta), alice); w.Code != 201 {
		t.Fatalf("create http %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/api/admin/sources/web/test", strings.NewReader("{}"), mutHdr(ta), alice); !strings.Contains(w.Body.String(), `"monitors":1`) {
		t.Fatalf("test disabled http source %s", w.Body.String())
	}
	if w := e.do("PUT", "/api/admin/source-order", strings.NewReader(`{"ids":["web"]}`), mutHdr(ta), alice); w.Code != 422 {
		t.Fatalf("incomplete order -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/admin/source-order", strings.NewReader(`{"ids":["web","gat"]}`), mutHdr(ta), alice); w.Code != 200 || e.app.sources.list()[0].cfg.ID != "web" {
		t.Fatalf("order -> %d", w.Code)
	}
	// delete removes config + secret
	if w := e.do("DELETE", "/api/admin/sources/gat", strings.NewReader("{}"), mutHdr(ta), alice); w.Code != 200 {
		t.Fatalf("delete -> %d", w.Code)
	}
	if w := e.do("DELETE", "/api/admin/sources/gat", strings.NewReader("{}"), mutHdr(ta), alice); w.Code != 404 {
		t.Fatalf("delete again -> %d", w.Code)
	}
	if strings.Contains(string(mustRead(t, sp)), `"gat"`) || e.app.sources.get("gat") != nil {
		t.Fatal("deleted source left secret or poller")
	}
	if l := e.log.String(); strings.Contains(l, secret) || !strings.Contains(l, "admin: source-create target=gat") || !strings.Contains(l, "admin: source-delete target=gat") {
		t.Fatalf("audit log / secret in log:\n%s", l)
	}
}

func TestLockedYAMLSource(t *testing.T) {
	e := newEnv(t)
	e.app.set.StatusSources = []SourceConfig{{ID: "iac", Type: srcKumaMetrics, Name: "IaC", URL: "http://kuma.example.com", Enabled: true}}
	e.app.set.SourceSecrets = map[string]string{"iac": "uk1_from_file"}
	e.app.applySources()
	alice, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	w := e.do("GET", "/api/admin/sources", nil, nil, alice)
	if !strings.Contains(w.Body.String(), `"locked":true`) || !strings.Contains(w.Body.String(), `"secret_set":true`) || strings.Contains(w.Body.String(), "uk1_from_file") {
		t.Fatalf("locked list %s", w.Body.String())
	}
	body := `{"id":"iac","type":"gatus","name":"x","url":"http://a"}`
	for _, rq := range [][2]string{{"PUT", "/api/admin/sources/iac"}, {"DELETE", "/api/admin/sources/iac"}} {
		if w := e.do(rq[0], rq[1], strings.NewReader(body), mutHdr(ta), alice); w.Code != 403 {
			t.Errorf("%s locked -> %d", rq[0], w.Code)
		}
	}
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), alice); w.Code != 409 {
		t.Fatalf("create over locked id -> %d", w.Code)
	}
}

func TestSettingsStatusSources(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "key")
	os.WriteFile(sf, []byte("uk1_example\n"), 0o600)
	p := writeCfg(t, minimalYAML+`
status_sources:
  - id: metrics
    type: kuma-metrics
    name: Kuma
    url: http://kuma.example.com:3001/
    secret_file: `+sf+`
    visible_to: [team]
  - id: checks
    type: http
    name: Checks
    enabled: false
    secret_env: BIFROEST_CHECK_TOKEN
    auth: bearer
    targets:
      - {name: Site, url: "https://www.example.com", expect: "200-299", timeout: 3}
`)
	s, err := LoadSettings(p, true, func(k string) string {
		if k == "BIFROEST_CHECK_TOKEN" {
			return "tok"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.StatusSources) != 2 || s.StatusSources[0].URL != "http://kuma.example.com:3001" || !s.StatusSources[0].Enabled || s.StatusSources[1].Enabled ||
		s.SourceSecrets["metrics"] != "uk1_example" || s.SourceSecrets["checks"] != "tok" || s.StatusSources[1].Targets[0].Method != "GET" {
		t.Fatalf("%+v %v", s.StatusSources, len(s.SourceSecrets))
	}
	for _, bad := range []string{"\n    unknown: 1", "\n    interval: 1", "\n    secret_env: HOME"} {
		p := writeCfg(t, minimalYAML+"\nstatus_sources:\n  - id: x\n    type: gatus\n    name: X\n    url: http://a"+bad+"\n")
		if _, err := LoadSettings(p, true, noEnv); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLegacyKumaMigratesToSource(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "instance.json"), []byte(`{"legacy_kuma":{"base":"https://status.example.com","status_page":"main"}}`), 0o600)
	set := testSettings("https://idp.example.com")
	set.DataDir = dir
	lb := &syncBuilder{}
	a, err := New(&set, logTo(lb))
	if err != nil {
		t.Fatal(err)
	}
	ss := a.inst.Get().StatusSources
	if len(ss) != 1 || ss[0].ID != "legacy" || ss[0].Slug != "main" || strings.Join(ss[0].VisibleTo, ",") != "bifroest_admin" || a.inst.Get().LegacyKuma != nil {
		t.Fatalf("%+v", a.inst.Get())
	}
	if b := mustRead(t, filepath.Join(dir, "instance.json")); strings.Contains(string(b), "legacy_kuma") {
		t.Fatal("legacy_kuma still on disk")
	}
	if a.sources.get("legacy") == nil || !strings.Contains(lb.String(), "migrated legacy_kuma") {
		t.Fatal("legacy source not applied")
	}
	// a second start does not migrate again
	lb2 := &syncBuilder{}
	if _, err := New(&set, logTo(lb2)); err != nil || strings.Contains(lb2.String(), "migrated") {
		t.Fatal("migrated twice")
	}
}

func TestLinkStatusFormat(t *testing.T) {
	c, err := ParseConfig([]byte(`{"version":3,"categories":[{"id":"a","name":"A"}],"links":[
	  {"id":"x","title":"X","url":"https://x.example.com","category":"a","icon":null,"monitor":34},
	  {"id":"y","title":"Y","url":"https://y.example.com","category":"a","icon":null,"status":{"source":"homelab","monitor":"core_api"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Links[0].Status; s == nil || s.Source != "legacy" || s.Monitor != "34" || c.Links[0].LegacyMonitor != nil {
		t.Fatalf("old form %+v", c.Links[0])
	}
	b, _ := encodeConfig(c)
	if strings.Contains(string(b), `"monitor": 34`) || !strings.Contains(string(b), `"source": "legacy"`) {
		t.Fatalf("saved form %s", b)
	}
	// the dashboard API accepts the old form from old clients and stores the new one
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	d := e.dashboard(sc)
	raw := `{"version":1,"categories":[{"id":"alltag","name":"Alltag"}],"links":[{"id":"x","title":"X","url":"https://x.example.com","category":"alltag","icon":null,"monitor":7}]}`
	w := e.do("PUT", "/api/dashboard", strings.NewReader(raw), mutHdr(tok, "If-Match", d.Etag), sc)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":{"source":"legacy","monitor":"7"}`) {
		t.Fatalf("put %d %s", w.Code, w.Body.String())
	}
}
