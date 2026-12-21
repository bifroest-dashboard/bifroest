// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readTD(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func monByKey(s Snapshot, key string) *MonitorState {
	for i := range s.Monitors {
		if s.Monitors[i].Key == key {
			return &s.Monitors[i]
		}
	}
	return nil
}

func TestParseKumaFixture(t *testing.T) {
	s, err := ParseKuma(readTD(t, "statuspage.json"), readTD(t, "heartbeat.json"), historyCap)
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]bool{}
	for _, m := range s.Monitors {
		groups[m.Group] = true
		if strings.TrimSpace(m.Group) != m.Group {
			t.Errorf("group name not trimmed: %q", m.Group)
		}
		if len(m.History) == 0 || len(m.History) > historyCap || m.Status == stUnknown || m.Uptime24h == nil || *m.Uptime24h <= 0 {
			t.Errorf("monitor %s: beats=%d status=%s", m.Key, len(m.History), m.Status)
		}
	}
	if len(groups) != 3 || len(s.Monitors) != 10 || !groups["Communication"] {
		t.Fatalf("groups=%v monitors=%d", groups, len(s.Monitors))
	}
	b, _ := json.Marshal(s.Monitors[0].History[0])
	if !strings.HasPrefix(string(b), `["`) {
		t.Fatalf("beat json %s", b)
	}
}

func TestParseKumaTolerant(t *testing.T) {
	page := `{"config":{"title":"S"},"incident":{"title":"Incident","content":"x","style":"danger"},
	 "publicGroupList":[{"name":"G\n","monitorList":[{"id":1,"name":"A"},{"id":0,"name":"bad"},{"id":2,"name":"B"},{"id":1,"name":"A again"}]}],
	 "maintenanceList":[{"title":"W","description":"d"}, 5]}`
	hb := `{"heartbeatList":{"1":[{"status":1,"time":"2026-12-19 01:00:00.000","msg":"","ping":12.4},
	  {"status":0,"time":"2026-12-19 01:01:00","msg":"timeout","ping":null},{"status":9,"time":"x"}]},
	 "uptimeList":{"1_24":0.5,"2_24":7}}`
	s, err := ParseKuma([]byte(page), []byte(hb), 50)
	if err != nil {
		t.Fatal(err)
	}
	m := s.Monitors
	if len(m) != 2 || m[0].Status != stDown || len(m[0].History) != 2 || *m[0].Uptime24h != 50 || m[1].Status != stUnknown || m[1].Uptime24h != nil {
		t.Fatalf("%+v", m)
	}
	if m[0].Group != "G" || m[0].Msg != "timeout" || *m[0].Ping != 12 || m[0].History[1].Ping != nil {
		t.Fatalf("details %+v", m[0])
	}
	if len(s.Notices) != 2 || s.Notices[0].Kind != "incident" || s.Notices[1].Kind != "maintenance" || s.Notices[1].Text != "d" {
		t.Fatalf("notices %+v", s.Notices)
	}
	if _, err := ParseKuma([]byte(`{"publicGroupList":[]}`), []byte(`{}`), 50); err == nil {
		t.Fatal("empty page accepted")
	}
}

func TestParseKumaHostile(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"publicGroupList":[{"name":"` + strings.Repeat(`g\u0000\u202e`, 5000) + `","monitorList":[`)
	for i := 1; i <= 5000; i++ {
		if i > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"name":"%s"}`, i, strings.Repeat("n", 300))
	}
	b.WriteString(`]}]}`)
	hb := `{"heartbeatList":{"1":[` + strings.Repeat(`{"status":1,"time":"2026-12-19 01:00:00","ping":1e300},`, 2000) + `{"status":1,"time":"2026-12-19 01:00:00","ping":"x"}]},"uptimeList":{"1_24":"x"}}`
	if _, err := ParseKuma([]byte(b.String()), []byte(hb), 50); err == nil {
		t.Fatal("string uptime must fail json decoding")
	}
	hb = strings.Replace(hb, `"uptimeList":{"1_24":"x"}`, `"uptimeList":{"1_24":-3}`, 1)
	s, err := ParseKuma([]byte(b.String()), []byte(hb), 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Monitors) != maxSnapshotMons {
		t.Fatalf("monitors not bounded: %d", len(s.Monitors))
	}
	m := s.Monitors[0]
	if len(m.History) != 50 || m.Ping != nil || m.Uptime24h != nil || len([]rune(m.Name)) > 101 || len([]rune(m.Group)) > 81 || strings.ContainsRune(m.Group, 0) {
		t.Fatalf("not bounded/cleaned: hist=%d name=%d", len(m.History), len(m.Name))
	}
	for _, junk := range []string{"", "null", "[]", `{"publicGroupList":null}`, strings.Repeat("[", 100000)} {
		if _, err := ParseKuma([]byte(junk), []byte(`{}`), 50); err == nil {
			t.Errorf("junk %q accepted", clip(junk, 20))
		}
	}
}

func TestParseKumaMetrics(t *testing.T) {
	s, err := ParseKumaMetrics(readTD(t, "kuma-metrics.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Monitors) != 5 {
		t.Fatalf("monitors %d", len(s.Monitors))
	}
	web, db, mail, push, router := monByKey(s, "1"), monByKey(s, "2"), monByKey(s, "3"), monByKey(s, "4"), monByKey(s, "5")
	if web.Name != "Website" || web.Status != stUp || *web.Ping != 118 || *web.Uptime24h < 99.9 || *web.Uptime24h > 99.94 {
		t.Fatalf("web %+v", web)
	}
	if db.Name != `Database "primary"` || *db.Uptime24h != 100 {
		t.Fatalf("db %+v", db)
	}
	if mail.Status != stDown || mail.Ping != nil || push.Status != stPending || router.Status != stMaintenance || router.Ping != nil {
		t.Fatal("states")
	}
	if web.Group != "" || len(web.History) != 0 {
		t.Fatal("metrics have no group/history")
	}
	// Kuma 1.x: no monitor_id label, key = monitor_name
	s, err = ParseKumaMetrics(readTD(t, "kuma-metrics-v1.txt"))
	if err != nil || len(s.Monitors) != 2 || monByKey(s, "Website") == nil || *monByKey(s, "Website").Ping != 42 || monByKey(s, "Mail").Status != stDown {
		t.Fatalf("v1 %v %+v", err, s.Monitors)
	}
	if _, err := ParseKumaMetrics([]byte("process_cpu_user_seconds_total 1\n")); err == nil {
		t.Fatal("no monitors accepted")
	}
}

func TestParsePromHostile(t *testing.T) {
	var b strings.Builder
	b.WriteString(`monitor_status{monitor_name="unterminated} 1` + "\n")
	b.WriteString(`monitor_status{monitor_name="x",} NaN` + "\n")
	b.WriteString(`monitor_status{=""} 1` + "\n")
	b.WriteString(`monitor_status{monitor_name="esc\\\"q"} 7` + "\n")
	b.WriteString(`monitor_status{monitor_name="` + strings.Repeat("a", 70<<10) + `"} 1` + "\n") // too long line: skipped
	b.WriteString(`monitor_status{` + strings.Repeat(`a="b",`, 100) + `monitor_name="many"} 1` + "\n")
	b.WriteString("monitor_status 1 2 3\n\x00\xff garbage\n")
	for i := 0; i < 30000; i++ {
		fmt.Fprintf(&b, "monitor_status{monitor_id=\"%d\",monitor_name=\"m%d\"} 1\n", i, i)
	}
	s, err := ParseKumaMetrics([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Monitors) > maxSnapshotMons {
		t.Fatalf("unbounded: %d", len(s.Monitors))
	}
	if m := monByKey(s, `esc\"q`); m == nil || m.Status != stUnknown {
		t.Fatalf("escape handling / unknown value: %+v", s.Monitors[:3])
	}
	if monByKey(s, "x") == nil || monByKey(s, "many") != nil {
		t.Fatal("label limits")
	}
}

func TestParseGatus(t *testing.T) {
	s, err := ParseGatus(readTD(t, "gatus-statuses.json"), historyCap)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Monitors) != 4 {
		t.Fatalf("monitors %d", len(s.Monitors))
	}
	fe, api, blog, dns := monByKey(s, "core_frontend"), monByKey(s, "core_api"), monByKey(s, "_blog"), monByKey(s, "infra_dns")
	if fe.Group != "core" || fe.Status != stUp || *fe.Ping != 48 || len(fe.History) != 2 || *fe.History[0].Ping != 51 {
		t.Fatalf("frontend %+v", fe)
	}
	if api.Status != stDown || *api.Ping != 5000 || !strings.Contains(api.Msg, "[RESPONSE_TIME] < 300") {
		t.Fatalf("api %+v", api)
	}
	if blog.Status != stUnknown || blog.Group != "" {
		t.Fatalf("blog %+v", blog)
	}
	if dns.Status != stDown || !strings.Contains(dns.Msg, "no such host") || dns.History[0].Time != time.Date(2026, 12, 20, 9, 1, 0, 0, time.UTC).Unix() {
		t.Fatalf("dns %+v", dns)
	}
	for _, junk := range []string{`{}`, `[1,2]`, `[{"key":"","name":"x"}]`, strings.Repeat("[", 50000)} {
		if _, err := ParseGatus([]byte(junk), 50); err == nil {
			t.Errorf("junk %q accepted", clip(junk, 20))
		}
	}
	// many results per endpoint: only the newest 50 are kept
	var res []string
	for i := 0; i < 120; i++ {
		res = append(res, fmt.Sprintf(`{"success":%t,"timestamp":"2026-12-20T10:%02d:%02dZ","duration":1000000}`, i%2 == 0, i/60, i%60))
	}
	s, err = ParseGatus([]byte(`[{"key":"k","name":"n","results":[`+strings.Join(res, ",")+`]}]`), 50)
	if err != nil || len(s.Monitors[0].History) != 50 || s.Monitors[0].Status != stDown {
		t.Fatalf("cap %v %d", err, len(s.Monitors[0].History))
	}
}

func TestParseExpect(t *testing.T) {
	for in, ok := range map[string]bool{"": true, "200": true, "200-399": true, "200,204, 301-302": true, "99": false,
		"600": false, "300-200": false, "abc": false, "200-": false, strings.Repeat("200,", 60): false} {
		if _, err := parseExpect(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestHTTPSourceChecks(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer other.Close()
	var gotAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			gotAuth.Store(r.Header.Get("X-Check-Token"))
		}
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte("fine"))
		case "/fail":
			w.WriteHeader(503)
		case "/slow":
			time.Sleep(1500 * time.Millisecond)
		case "/away":
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/head":
			if r.Method != http.MethodHead {
				w.WriteHeader(405)
			}
		}
	}))
	defer srv.Close()
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake is expected
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	targets := []HTTPTarget{
		{Name: "ok", Group: "web", URL: srv.URL + "/ok"},
		{Name: "fail", URL: srv.URL + "/fail"},
		{Name: "fail-expected", URL: srv.URL + "/fail", Expect: "503"},
		{Name: "slow", URL: srv.URL + "/slow", Timeout: 1},
		{Name: "away", URL: srv.URL + "/away"},
		{Name: "here", URL: srv.URL + "/here"},
		{Name: "loop", URL: srv.URL + "/loop"},
		{Name: "head", URL: srv.URL + "/head", Method: "HEAD"},
		{Name: "selfsigned", URL: tlsSrv.URL},
		{Name: "selfsigned-ok", URL: tlsSrv.URL, InsecureTLS: true},
	}
	s, err := newHTTPSource(targets, authFor("header", "", "X-Check-Token", "tok-123"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	snap, err := s.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("checks not parallel/bounded: %v", time.Since(start))
	}
	want := map[string]string{"ok": stUp, "fail": stDown, "fail-expected": stUp, "slow": stDown, "away": stDown, "here": stUp,
		"loop": stDown, "head": stUp, "selfsigned": stDown, "selfsigned-ok": stUp}
	for k, st := range want {
		m := monByKey(snap, k)
		if m == nil || m.Status != st {
			t.Errorf("%s: %+v", k, m)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("redirect to another host was followed")
	}
	if m := monByKey(snap, "away"); !strings.Contains(m.Msg, "another host") {
		t.Fatalf("away msg %q", m.Msg)
	}
	if m := monByKey(snap, "fail"); m.Msg != "unexpected status 503" || m.Ping == nil {
		t.Fatalf("fail %+v", m)
	}
	if gotAuth.Load() != "tok-123" || monByKey(snap, "ok").Group != "web" {
		t.Fatal("auth header / group")
	}
	s.checks = s.checks[:1]
	for i := 0; i < 60; i++ {
		snap, _ = s.Poll(context.Background())
	}
	if len(snap.Monitors[0].History) != historyCap {
		t.Fatalf("history %d", len(snap.Monitors[0].History))
	}
}

func TestFetchLimits(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Write([]byte(strings.Repeat(" ", sourceMaxBody+10)))
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/err":
			http.Error(w, "upstream secret detail", 500)
		case "/slow":
			time.Sleep(sourceReqTimeout + time.Second)
		}
	}))
	defer srv.Close()
	c := newSourceClient(false)
	for path, want := range map[string]string{"/big": "too large", "/away": "another host", "/err": "http 500", "/slow": "deadline"} {
		_, err := fetchBody(context.Background(), c, srv.URL+path, "application/json", nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret detail") {
			t.Error("upstream body leaked into the error")
		}
	}
	if _, err := fetchBody(context.Background(), c, "file:///etc/passwd", "", nil); err == nil {
		t.Fatal("file:// fetched")
	}
}

func TestKumaMetricsAndGatusAuth(t *testing.T) {
	metrics, gatus := readTD(t, "kuma-metrics.txt"), readTD(t, "gatus-statuses.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metrics":
			if u, p, ok := r.BasicAuth(); !ok || u != "" || p != "uk1_example" {
				w.WriteHeader(401)
				return
			}
			w.Write(metrics)
		case "/api/v1/endpoints/statuses":
			if r.Header.Get("Authorization") != "Bearer gt-example" || r.URL.Query().Get("pageSize") != "50" {
				w.WriteHeader(401)
				return
			}
			w.Write(gatus)
		}
	}))
	defer srv.Close()
	km, _ := buildSource(SourceConfig{Type: srcKumaMetrics, URL: srv.URL}, "uk1_example")
	if s, err := km.Poll(context.Background()); err != nil || len(s.Monitors) != 5 {
		t.Fatalf("metrics %v", err)
	}
	km, _ = buildSource(SourceConfig{Type: srcKumaMetrics, URL: srv.URL}, "wrong")
	if _, err := km.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := buildSource(SourceConfig{Type: srcKumaMetrics, URL: srv.URL}, ""); err == nil {
		t.Fatal("metrics without key built")
	}
	gs, _ := buildSource(SourceConfig{Type: srcGatus, URL: srv.URL, Auth: "bearer"}, "gt-example")
	if s, err := gs.Poll(context.Background()); err != nil || len(s.Monitors) != 4 {
		t.Fatalf("gatus %v", err)
	}
}
