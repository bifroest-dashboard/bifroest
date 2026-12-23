// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"encoding/json"
	"github.com/bifroest-dashboard/bifroest/web"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIndexKeepsBodyMarker(t *testing.T) {
	b, err := fs.ReadFile(web.FS, "index.html")
	if err != nil || strings.Count(string(b), indexBodyMarker) != 1 {
		t.Fatal("index.html must contain the body marker exactly once")
	}
}

func TestUIDefaultsAndBodyClass(t *testing.T) {
	e := newEnv(t)
	sc, _ := sessionFor(t, e)
	w := e.do("GET", "/", nil, nil, sc)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `<body class="bg-circuit">`) {
		t.Fatalf("default index: %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self';") {
		t.Fatal("CSP missing on index")
	}
	off, on := false, true
	cases := map[UIPrefs]string{{Theme: "aurora", Circuit: true}: "bg-circuit", {Theme: "aurora"}: "", {Theme: "polar", Circuit: true}: "bg-circuit",
		{Theme: "glut"}: "", {Theme: "aurora", ShowStatus: &off}: "no-status", {Theme: "glut", Circuit: true, ShowStatus: &on}: "bg-circuit"}
	for p, want := range cases {
		if got := p.BodyClass(); got != want {
			t.Errorf("%v -> %q, want %q", p, got, want)
		}
	}
	// broken file = defaults, never a 500
	os.WriteFile(filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json"), []byte(`{"theme":"<x>"}`), 0o600)
	if w := e.do("GET", "/", nil, nil, sc); !strings.Contains(w.Body.String(), `<body class="bg-circuit">`) {
		t.Fatal("invalid ui.json not ignored")
	}
}

func TestUISaveRequiresCSRFAndValidates(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	good := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost, "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": tok}
	put := func(body string, h map[string]string) int {
		return e.do("PUT", "/api/ui", strings.NewReader(body), h, sc).Code
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"polar","circuit":false}`), good).Code; c != 401 {
		t.Fatalf("anonymous save -> %d", c)
	}
	noTok := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost, "Sec-Fetch-Site": "same-origin"}
	if c := put(`{"theme":"polar","circuit":false}`, noTok); c != 403 {
		t.Fatalf("no csrf -> %d", c)
	}
	for _, bad := range []string{`{"theme":"neon","circuit":true}`, `{"theme":"polar","circuit":true,"x":1}`, `{"theme":"polar"` + strings.Repeat(" ", 2000) + `}`, `[]`} {
		if c := put(bad, good); c != 400 {
			t.Errorf("bad body -> %d", c)
		}
	}
	uiPath := filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json")
	if _, err := os.Stat(uiPath); err == nil {
		t.Fatal("rejected saves must not write")
	}
	if c := put(`{"theme":"polar","circuit":false}`, good); c != 200 {
		t.Fatalf("save -> %d", c)
	}
	st, err := os.Stat(uiPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ui.json mode: %v %v", st, err)
	}
	if w := e.do("GET", "/", nil, nil, sc); !strings.Contains(w.Body.String(), `<body class="">`) {
		t.Fatal("saved circuit switch not rendered into index")
	}
	if css := e.do("GET", "/theme.css", nil, nil, sc).Body.String(); !strings.Contains(css, "--bg:#03060b;") {
		t.Fatalf("saved theme not served in /theme.css: %s", css)
	}
	var me struct {
		UI struct {
			Theme   string
			Circuit bool
		}
	}
	json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
	if me.UI.Theme != "polar" || me.UI.Circuit {
		t.Fatalf("/api/me ui: %+v", me.UI)
	}
}

// The per-user "show status" switch: default on, stored in ui.json, rendered as body class (no flash), and kept
// when an older client saves only theme + circuit.
func TestUIShowStatusToggle(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	showStatus := func() bool {
		var me struct {
			UI struct {
				ShowStatus *bool `json:"show_status"`
			}
		}
		json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
		if me.UI.ShowStatus == nil {
			t.Fatal("show_status missing in /api/me")
		}
		return *me.UI.ShowStatus
	}
	if !showStatus() {
		t.Fatal("status must default to on")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"aurora","circuit":true,"show_status":false}`), mutHdr(tok), sc).Code; c != 200 {
		t.Fatalf("save -> %d", c)
	}
	if showStatus() || !strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="bg-circuit no-status">`) {
		t.Fatal("status off not applied")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"polar","circuit":true}`), mutHdr(tok), sc).Code; c != 200 || showStatus() {
		t.Fatal("old client save must keep status off")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"polar","circuit":true,"show_status":true}`), mutHdr(tok), sc).Code; c != 200 || !showStatus() {
		t.Fatal("status on again")
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json"))
	if strings.Contains(string(b), "show_status") {
		t.Fatalf("default on must be stored as absent: %s", b)
	}
}

func TestUIIsPerUser(t *testing.T) {
	e := newEnv(t)
	sa, ta := sessionFor(t, e)
	sb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	h := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost, "X-CSRF-Token": ta}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"glut","circuit":false}`), h, sa).Code; c != 200 {
		t.Fatalf("save -> %d", c)
	}
	if w := e.do("GET", "/theme.css", nil, nil, sa); !strings.Contains(w.Body.String(), "--bg:#0a0507;") {
		t.Fatal("alice's theme not rendered")
	}
	if w := e.do("GET", "/theme.css", nil, nil, sb); !strings.Contains(w.Body.String(), "--bg:#04050a;") {
		t.Fatal("alice's theme leaked to bob")
	}
}

// Saving any appearance setting must not pin the instance default theme into ui.json: users who never picked a
// theme follow later changes of the default; an explicit choice sticks, "" goes back to following the default.
func TestUIThemeFollowsInstanceDefault(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	uiPath := filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json")
	stored := func() UIPrefs {
		var p UIPrefs
		b, _ := os.ReadFile(uiPath)
		json.Unmarshal(b, &p)
		return p
	}
	setDefault := func(id string) {
		if err := e.app.inst.Update(func(d *InstanceData) error { d.DefaultTheme = id; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	css := func() string { return e.do("GET", "/theme.css", nil, nil, sc).Body.String() }
	put := func(body string) {
		t.Helper()
		if c := e.do("PUT", "/api/ui", strings.NewReader(body), mutHdr(tok), sc).Code; c != 200 {
			t.Fatalf("save %s -> %d", body, c)
		}
	}
	put(`{"circuit":false,"show_status":true,"lang":"auto"}`)
	if p := stored(); p.Theme != "" || p.Circuit {
		t.Fatalf("switch save pinned a theme: %+v", p)
	}
	setDefault("glut")
	if !strings.Contains(css(), "--bg:#0a0507;") {
		t.Fatal("new instance default not applied to a user without a choice")
	}
	put(`{"theme":"polar","circuit":false}`)
	put(`{"circuit":true}`) // later switch saves keep the explicit choice
	if p := stored(); p.Theme != "polar" || !p.Circuit {
		t.Fatalf("explicit choice lost: %+v", p)
	}
	setDefault("aurora")
	if !strings.Contains(css(), "--bg:#03060b;") {
		t.Fatal("explicit choice must win over the default")
	}
	put(`{"theme":"","circuit":true}`)
	setDefault("glut")
	if p := stored(); p.Theme != "" || !strings.Contains(css(), "--bg:#0a0507;") {
		t.Fatalf("empty theme must follow the default again: %+v", p)
	}
	// a stored theme that disappeared meanwhile must not block saving the other switches
	os.WriteFile(uiPath, []byte(`{"theme":"u-0123456789ab","circuit":true}`), 0o600)
	put(`{"circuit":false}`)
	var me struct {
		UI struct {
			Theme       string `json:"theme"`
			ThemeChoice string `json:"theme_choice"`
		}
	}
	json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
	if me.UI.Theme != "glut" || me.UI.ThemeChoice != "u-0123456789ab" {
		t.Fatalf("/api/me ui: %+v", me.UI)
	}
}

// The clock/greeting/date header can be switched off per user (more room for many links); default on,
// stored as absent, kept by clients that do not send the field, rendered server-side as a body class.
func TestUIClockSwitch(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	clock := func() bool {
		var me struct {
			UI struct {
				ShowClock *bool `json:"show_clock"`
			}
		}
		json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
		if me.UI.ShowClock == nil {
			t.Fatal("show_clock missing in /api/me")
		}
		return *me.UI.ShowClock
	}
	if !clock() || strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), "no-clock") {
		t.Fatal("clock must default to on")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"circuit":true,"show_clock":false}`), mutHdr(tok), sc).Code; c != 200 {
		t.Fatalf("save -> %d", c)
	}
	if clock() || !strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="bg-circuit no-clock">`) {
		t.Fatal("clock off not applied")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"circuit":true,"show_status":false}`), mutHdr(tok), sc).Code; c != 200 || clock() {
		t.Fatal("a save without show_clock must keep the clock off")
	}
	if !strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="bg-circuit no-status no-clock">`) {
		t.Fatal("both switches off not rendered")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"circuit":true,"show_clock":true}`), mutHdr(tok), sc).Code; c != 200 || !clock() {
		t.Fatal("clock on again")
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json"))
	if strings.Contains(string(b), "show_clock") {
		t.Fatalf("default on must be stored as absent: %s", b)
	}
}

// Search bar mode: full (default, stored as absent), compact or off; unknown values are refused; a save without
// the field keeps the choice; the mode is rendered server-side as a body class.
func TestUISearchMode(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	mode := func() string {
		var me struct {
			UI struct {
				Search string `json:"search"`
			}
		}
		json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
		return me.UI.Search
	}
	put := func(body string) int { return e.do("PUT", "/api/ui", strings.NewReader(body), mutHdr(tok), sc).Code }
	if mode() != "full" {
		t.Fatalf("default must be full, got %q", mode())
	}
	if c := put(`{"circuit":true,"search":"compact"}`); c != 200 || mode() != "compact" ||
		!strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="bg-circuit search-compact">`) {
		t.Fatalf("compact not applied (%d)", c)
	}
	if c := put(`{"circuit":true,"search":"header"}`); c != 200 || mode() != "header" ||
		!strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="bg-circuit search-header">`) {
		t.Fatalf("header not applied (%d)", c)
	}
	if c := put(`{"circuit":true,"search":"off"}`); c != 200 || mode() != "off" {
		t.Fatal("off not applied")
	}
	for _, bad := range []string{`"x"`, `"compact\" onload=\"x"`, `"Compact"`, `1`} {
		if c := put(`{"circuit":true,"search":` + bad + `}`); c != 400 || mode() != "off" {
			t.Fatalf("invalid search %s -> %d, mode %q", bad, c, mode())
		}
	}
	if c := put(`{"circuit":false}`); c != 200 || mode() != "off" ||
		!strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<body class="search-off">`) {
		t.Fatal("a save without search must keep the mode")
	}
	if c := put(`{"circuit":false,"search":"full"}`); c != 200 || mode() != "full" {
		t.Fatal("back to full")
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json"))
	if strings.Contains(string(b), "search") {
		t.Fatalf("default must be stored as absent: %s", b)
	}
}
