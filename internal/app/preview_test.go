// SPDX-License-Identifier: AGPL-3.0-only

package app

// Manual visual check (Capri): BIFROEST_PREVIEW=1 go test -run TestPreviewServer -timeout 30m
// serves the real UI on 127.0.0.1:18443 (TLS) with a fresh (or BIFROEST_PREVIEW_DATA) data dir and a pre-made admin session,
// and prints the session cookie for a browser. Skipped in normal test runs and image builds.

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreviewServer(t *testing.T) {
	if os.Getenv("BIFROEST_PREVIEW") != "1" {
		t.Skip("manual preview only")
	}
	dir := t.TempDir()
	if src := os.Getenv("BIFROEST_PREVIEW_DATA"); src != "" { // optional: a copy of a real (v2) data dir
		if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
			t.Fatal(err)
		}
	}
	set := testSettings("https://idp.example.com")
	set.Hosts = []string{"localhost:18443"}
	set.DataDir = dir
	a, err := New(&set, log.New(os.Stdout, "", log.LstdFlags))
	if err != nil {
		t.Fatal(err)
	}
	a.authRL, a.editRL, a.adminRL = newLimiter(100, time.Minute), newLimiter(1000, time.Minute), newLimiter(1000, time.Minute)
	if os.Getenv("BIFROEST_PREVIEW_DATA") == "" {
		previewSources(t, a)
	}
	if os.Getenv("BIFROEST_PREVIEW_LIBRARY") != "real" { // offline by default: a local library with the demo icons
		previewLibrary(t, a)
	}
	a.sources.Start(t.Context())
	// a pre-made admin session for alice (plus a second user bob, so the admin panel has something to list)
	sub := os.Getenv("BIFROEST_PREVIEW_SUB")
	if sub == "" {
		sub = "preview-alice"
	}
	uid := UserID(set.Issuer, sub)
	u, err := a.users.Login(uid, "alice", "Alice", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.users.Login(UserID(set.Issuer, "preview-bob"), "bob", "Bob", false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s := &Session{UID: uid, Gen: u.Profile().SessionGen, Sub: sub, User: "alice", Name: "Alice", Admin: true, Login: now.Unix(),
		Exp: now.Add(2 * time.Hour).Unix(), Renewed: now.Unix(), CSRF: randToken(32), Inc: u.Profile().Incarnation, IdP: a.idp}
	v, _ := a.sess.Seal(s, sessionCookie)
	fmt.Printf("PREVIEW_COOKIE %s=%s\n", sessionCookie, v)
	if os.Getenv("BIFROEST_PREVIEW_DATA") == "" {
		previewDashboard(t, u)
	}
	bu, _ := a.users.Get(UserID(set.Issuer, "preview-bob"))
	bs := &Session{UID: bu.UID, Gen: bu.Profile().SessionGen, Sub: "preview-bob", User: "bob", Name: "Bob", Login: now.Unix(),
		Exp: now.Add(2 * time.Hour).Unix(), Renewed: now.Unix(), CSRF: randToken(32), Groups: []string{"bifroest_user", "team"}, Inc: bu.Profile().Incarnation, IdP: a.idp}
	bv, _ := a.sess.Seal(bs, sessionCookie)
	fmt.Printf("PREVIEW_COOKIE_BOB %s=%s\n", sessionCookie, bv)
	l, err := net.Listen("tcp", "127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.Listener = l
	srv.StartTLS()
	time.Sleep(25 * time.Minute)
	srv.Close()
}

// previewSources: two local demo sources (no outside traffic) – a Kuma status page served from testdata and an
// http source checking a local server – visible to the group "team" (bob), with one rule hiding a group.
func previewSources(t *testing.T, a *App) {
	page, hb := readTD(t, "statuspage.json"), readTD(t, "heartbeat.json")
	kuma := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status-page/main":
			w.Write(page)
		case "/api/status-page/heartbeat/main":
			w.Write(hb)
		case "/broken":
			w.WriteHeader(503)
		default:
			w.Write([]byte("ok"))
		}
	}))
	t.Cleanup(kuma.Close)
	err := a.inst.Update(func(d *InstanceData) error {
		d.StatusSources = []SourceConfig{
			{ID: "checks", Type: srcHTTP, Name: "Own checks", Enabled: true, Interval: 10, VisibleTo: []string{"team"}, Targets: []HTTPTarget{
				{Name: "Website", Group: "Web", URL: kuma.URL + "/"}, {Name: "API", Group: "Web", URL: kuma.URL + "/broken"}}},
			{ID: "homelab", Type: srcKumaPage, Name: "Homelab", URL: kuma.URL, Slug: "main", Enabled: true,
				PublicURL: "https://status.example.com/status/main", VisibleTo: []string{"team"},
				Rules: []Rule{{Match: RuleMatch{Group: "Databases"}, VisibleTo: []string{}}}},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	a.applySources()
}

// demoIcons: the original, generic demo icons in testdata/demo-icons (no third-party logos).
func demoIcons(t *testing.T) map[string][]byte {
	out := map[string][]byte{}
	files, _ := filepath.Glob(filepath.Join("testdata", "demo-icons", "*.svg"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(f), ".svg")] = b
	}
	if len(out) == 0 {
		t.Fatal("no demo icons")
	}
	return out
}

// previewLibrary: a local dashboard-icons style library (tree.json + svg/) with the demo icons, so the icon
// search in the link editor works without outside traffic.
func previewLibrary(t *testing.T, a *App) {
	icons := demoIcons(t)
	var names []string
	for slug := range icons {
		names = append(names, slug+".svg")
	}
	tree, _ := json.Marshal(map[string][]string{"svg": names})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tree.json" {
			w.Write(tree)
			return
		}
		if b, ok := icons[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/svg/"), ".svg")]; ok && strings.HasPrefix(r.URL.Path, "/svg/") {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	a.lib = NewIconLibrary(&Settings{DataDir: a.set.DataDir, IconLibraryURL: srv.URL}, a.logf)
}

// previewDashboard: demo links with the demo icons, some linked to the demo status monitors.
func previewDashboard(t *testing.T, u *User) {
	icons := demoIcons(t)
	icon := func(slug string) *string {
		b := icons[slug]
		name := IconName(slug, "svg", b)
		if err := u.StoreIcon(name, b, 20<<20); err != nil {
			t.Fatal(err)
		}
		return &name
	}
	kuma := func(id string) *StatusRef { return &StatusRef{Source: "homelab", Monitor: id} }
	cfg := &Config{Categories: []Category{{ID: "everyday", Name: "Everyday"}, {ID: "home", Name: "Home"},
		{ID: "infra", Name: "Infrastructure"}, {ID: "work", Name: "Work"}}}
	add := func(cat, id, title, url, ic string, st *StatusRef, color string) {
		l := Link{ID: id, Title: title, URL: url, Category: cat, Status: st, Color: color}
		if ic != "" {
			l.Icon = icon(ic)
		}
		cfg.Links = append(cfg.Links, l)
	}
	add("everyday", "cloud", "Cloud", "https://cloud.example.com", "demo-cloud", kuma("34"), "")
	add("everyday", "mail", "Mail", "https://mail.example.com", "demo-mail", kuma("52"), "")
	add("everyday", "calendar", "Calendar", "https://calendar.example.com", "demo-calendar", nil, "")
	add("everyday", "notes", "Notes", "https://notes.example.com", "demo-notes", nil, "")
	add("home", "photos", "Photos", "https://photos.example.com", "demo-photos", nil, "")
	add("home", "media", "Media server", "https://media.example.com", "demo-media", nil, "")
	add("home", "home", "Home automation", "https://home.example.com", "demo-home", nil, "")
	add("home", "printer", "Printer", "https://printer.example.com", "demo-printer", nil, "")
	add("infra", "monitoring", "Monitoring", "https://status.example.com", "demo-chart", &StatusRef{Source: "checks", Monitor: "Website"}, "")
	add("infra", "firewall", "Firewall", "https://firewall.example.com", "demo-shield", nil, "")
	add("infra", "database", "Database admin", "https://db.example.com", "demo-database", kuma("50"), "")
	add("infra", "api", "API", "https://api.example.com", "", &StatusRef{Source: "checks", Monitor: "API"}, "#0ea5e9")
	add("work", "code", "Code", "https://code.example.com", "demo-code", nil, "")
	add("work", "wiki", "Wiki", "https://wiki.example.com", "", kuma("58"), "#8b5cf6")
	_, etag := u.Store.Get()
	if _, err := u.Store.Save(cfg, etag); err != nil {
		t.Fatal(err)
	}
}
