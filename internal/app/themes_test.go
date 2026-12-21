// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func goodThemeInput() map[string]any {
	return map[string]any{"name": "Ocean", "bg": "#012", "text": "#F4F5FB", "muted": "#eceeff8f", "faint": "#eceeff57",
		"accent": "#22d3ee", "panel": "#ffffff14", "aurora": []string{"#112233", "#223344", "#334455", "#445566", "#556677"},
		"circuit": []string{"#aabbcc", "#bbccdd", "#ccddee", "#ddeeff"}, "circuit_opacity": 0.125, "motion": "on"}
}

func themeJSON(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }

func TestThemeValidation(t *testing.T) {
	th, err := decodeTheme(strings.NewReader(themeJSON(goodThemeInput())))
	if err != nil {
		t.Fatal(err)
	}
	if th.Bg != "#001122" || th.Text != "#f4f5fb" || th.CircuitOpacity != 0.13 || !th.valid() {
		t.Fatalf("normalization: %+v", th)
	}
	hostile := []string{"red;}body{", "#fff;}body{background:red", "url(https://evil.example/x)", "expression(alert(1))",
		"</style><script>", "#ｆｆｆ", "#fff\u202e", "#ff", "#fffff", "#ffffffff0", "#gggggg", " #ffffff", "#ffffff ", "", "#fff/**/",
		"var(--x)", "rgb(1,2,3)", "#fff\n", "\\23 fff", strings.Repeat("#ffffff", 500)}
	for _, field := range []string{"bg", "text", "muted", "faint", "accent", "panel"} {
		for _, v := range hostile {
			m := goodThemeInput()
			m[field] = v
			if _, err := decodeTheme(strings.NewReader(themeJSON(m))); err == nil {
				t.Errorf("%s=%q accepted", field, v)
			}
		}
	}
	for _, v := range hostile {
		for _, field := range []string{"aurora", "circuit"} {
			m := goodThemeInput()
			l := append([]string(nil), m[field].([]string)...)
			l[1] = v
			m[field] = l
			if _, err := decodeTheme(strings.NewReader(themeJSON(m))); err == nil {
				t.Errorf("%s[1]=%q accepted", field, v)
			}
		}
	}
	bad := []func(m map[string]any){
		func(m map[string]any) { m["bg"] = "#00112233" },             // alpha where opaque is required
		func(m map[string]any) { m["aurora"] = []string{"#111111"} }, // wrong length
		func(m map[string]any) { m["circuit"] = append(m["circuit"].([]string), "#000000") },
		func(m map[string]any) { m["aurora"] = []string{"#111", "#222", "#333", "#444", "#55555580"} },
		func(m map[string]any) { m["circuit_opacity"] = 1.5 },
		func(m map[string]any) { m["circuit_opacity"] = -0.1 },
		func(m map[string]any) { m["circuit_opacity"] = "0.5" },
		func(m map[string]any) { delete(m, "circuit_opacity") },
		func(m map[string]any) { m["motion"] = "fast" },
		func(m map[string]any) { m["name"] = "" },
		func(m map[string]any) { m["name"] = strings.Repeat("x", 41) },
		func(m map[string]any) { m["name"] = "a\u0000b" },
		func(m map[string]any) { m["name"] = " padded" },
		func(m map[string]any) { m["css"] = "body{}" }, // unknown field
		func(m map[string]any) { m["id"] = "u-000000000000" },
		func(m map[string]any) { m["format"] = "other" },
		func(m map[string]any) { m["name"] = strings.Repeat("ä", 3000) }, // huge input
	}
	for i, f := range bad {
		m := goodThemeInput()
		f(m)
		if _, err := decodeTheme(strings.NewReader(themeJSON(m))); err == nil {
			t.Errorf("bad case %d accepted", i)
		}
	}
	m := goodThemeInput()
	m["name"] = "Nordlicht 🌌 – Ünïcödé"
	m["format"] = themeFormat
	if _, err := decodeTheme(strings.NewReader(themeJSON(m))); err != nil {
		t.Fatalf("unicode name rejected: %v", err)
	}
	if _, err := decodeTheme(strings.NewReader(themeJSON(goodThemeInput()) + `{}`)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

var themeCSSRe = regexp.MustCompile(`^:root\{(--[a-z0-9-]+:[a-z0-9#%(),. -]+;)+\}\n$`)

func TestThemeCSSRendering(t *testing.T) {
	for _, b := range builtinThemes {
		if !b.valid() {
			t.Fatalf("built-in %s invalid", b.ID)
		}
		css := string(themeCSS(b))
		if !themeCSSRe.MatchString(css) || !strings.Contains(css, "--bg:"+b.Bg+";") {
			t.Fatalf("css for %s: %s", b.ID, css)
		}
	}
	th, _ := decodeTheme(strings.NewReader(themeJSON(goodThemeInput())))
	css := string(themeCSS(th))
	for _, want := range []string{"--bg:#001122;", "--bgc:0 17 34;", "--a1:17 34 51;", "--panel:#ffffff14;", "--panel-2:#ffffff0a;",
		"--accent-rgb:34 211 238;", "--circ-o:0.13;", "--motion:running;", "--circ:linear-gradient(100deg,#aabbcc 0%,"} {
		if !strings.Contains(css, want) {
			t.Errorf("missing %q in %s", want, css)
		}
	}
	if strings.Contains(css, "Ocean") || !themeCSSRe.MatchString(css) {
		t.Fatalf("name or unexpected text in css: %s", css)
	}
	// a tampered stored theme never reaches the style sheet
	evil := th
	evil.Bg = "#000;}body{background:url(//evil.example)"
	if css := string(themeCSS(evil)); strings.Contains(css, "evil") || !strings.Contains(css, "--bg:#04050a;") {
		t.Fatalf("tampered theme rendered: %s", css)
	}
	evil = th
	evil.Aurora = []string{"#111111"}
	if css := string(themeCSS(evil)); !strings.Contains(css, "--bg:#04050a;") {
		t.Fatal("short aurora list not rejected")
	}
}

type themesResp struct {
	Themes []struct {
		ID, Name, Kind string
		Published      bool
		Vars           map[string]string
	}
	Selected, Default string
}

func (e *testEnv) themes(c *http.Cookie) themesResp {
	e.t.Helper()
	var r themesResp
	w := e.do("GET", "/api/themes", nil, nil, c)
	if w.Code != 200 {
		e.t.Fatalf("GET /api/themes -> %d", w.Code)
	}
	json.Unmarshal(w.Body.Bytes(), &r)
	return r
}

func (r themesResp) has(id string) bool {
	for _, t := range r.Themes {
		if t.ID == id {
			return true
		}
	}
	return false
}

func createTheme(t *testing.T, e *testEnv, c *http.Cookie, tok string, name string) string {
	t.Helper()
	m := goodThemeInput()
	m["name"] = name
	w := e.do("POST", "/api/themes", strings.NewReader(themeJSON(m)), mutHdr(tok), c)
	if w.Code != 201 {
		t.Fatalf("create -> %d %s", w.Code, w.Body.String())
	}
	var r struct{ ID string }
	json.Unmarshal(w.Body.Bytes(), &r)
	if !ownThemeRe.MatchString(r.ID) {
		t.Fatalf("id %q", r.ID)
	}
	return r.ID
}

func TestThemeCRUDIsolationAndLimits(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	// anonymous and CSRF
	if w := e.do("GET", "/api/themes", nil, nil); w.Code != 401 {
		t.Fatalf("anon themes -> %d", w.Code)
	}
	noTok := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost}
	if w := e.do("POST", "/api/themes", strings.NewReader(themeJSON(goodThemeInput())), noTok, sa); w.Code != 403 {
		t.Fatalf("no csrf -> %d", w.Code)
	}
	if w := e.do("POST", "/api/themes", strings.NewReader(`{"name":"x","bg":"red;}body{"}`), mutHdr(ta), sa); w.Code != 400 {
		t.Fatalf("hostile create -> %d", w.Code)
	}
	if w := e.do("POST", "/api/themes", strings.NewReader(strings.Repeat(" ", 5000)+themeJSON(goodThemeInput())), mutHdr(ta), sa); w.Code != 400 {
		t.Fatalf("huge body -> %d", w.Code)
	}
	id := createTheme(t, e, sa, ta, "Alice's")
	path := filepath.Join(e.dir, "users", e.uid("sub-alice"), "themes.json")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("themes.json: %v %v", st, err)
	}
	if !e.themes(sa).has(id) || e.themes(sb).has(id) {
		t.Fatal("own theme not listed for alice or leaked to bob")
	}
	// bob can neither change, delete, select nor render alice's theme
	if w := e.do("PUT", "/api/themes/"+id, strings.NewReader(themeJSON(goodThemeInput())), mutHdr(tb), sb); w.Code != 404 {
		t.Fatalf("foreign update -> %d", w.Code)
	}
	if w := e.do("DELETE", "/api/themes/"+id, strings.NewReader("{}"), mutHdr(tb), sb); w.Code != 404 {
		t.Fatalf("foreign delete -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"`+id+`","circuit":true}`), mutHdr(tb), sb); w.Code != 400 {
		t.Fatalf("foreign select -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sb).Body.String(); strings.Contains(css, "#001122") {
		t.Fatal("bob got alice's colours")
	}
	// alice selects and edits her theme
	if w := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"`+id+`","circuit":true}`), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("select own -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sa).Body.String(); !strings.Contains(css, "--bg:#001122;") {
		t.Fatalf("own theme css: %s", css)
	}
	m := goodThemeInput()
	m["bg"] = "#102030"
	if w := e.do("PUT", "/api/themes/"+id, strings.NewReader(themeJSON(m)), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("update -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sa).Body.String(); !strings.Contains(css, "--bg:#102030;") {
		t.Fatal("update not served")
	}
	if w := e.do("PUT", "/api/themes/../x", strings.NewReader(themeJSON(m)), mutHdr(ta), sa); w.Code == 200 {
		t.Fatal("path id accepted")
	}
	// delete -> selection falls back to the default theme
	if w := e.do("DELETE", "/api/themes/"+id, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("delete -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sa).Body.String(); !strings.Contains(css, "--bg:#04050a;") {
		t.Fatal("deleted theme not replaced by default")
	}
	if r := e.themes(sa); r.Selected != "aurora" {
		t.Fatalf("selected after delete: %q", r.Selected)
	}
	// limit
	for i := 0; i < maxUserThemes; i++ {
		createTheme(t, e, sa, ta, fmt.Sprintf("T%d", i))
	}
	if w := e.do("POST", "/api/themes", strings.NewReader(themeJSON(goodThemeInput())), mutHdr(ta), sa); w.Code != 409 {
		t.Fatalf("over limit -> %d", w.Code)
	}
	if n := len(e.themes(sb).Themes); n != len(builtinThemes) {
		t.Fatalf("bob sees %d themes", n)
	}
}

func TestThemeCSSEndpoint(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/theme.css", nil, nil); w.Code != 401 {
		t.Fatalf("anon /theme.css -> %d", w.Code)
	}
	sc, _ := sessionFor(t, e)
	w := e.do("GET", "/theme.css", nil, nil, sc)
	h := w.Header()
	if w.Code != 200 || h.Get("Content-Type") != "text/css; charset=utf-8" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Cache-Control") != "private, no-cache" || h.Get("ETag") == "" || !themeCSSRe.MatchString(w.Body.String()) {
		t.Fatalf("theme.css: %d %v %q", w.Code, h, w.Body.String())
	}
	if w2 := e.do("GET", "/theme.css", nil, map[string]string{"If-None-Match": h.Get("ETag")}, sc); w2.Code != 304 {
		t.Fatalf("etag revalidation -> %d", w2.Code)
	}
	if !strings.Contains(e.do("GET", "/", nil, nil, sc).Body.String(), `<link rel="stylesheet" href="/theme.css">`) {
		t.Fatal("index does not link /theme.css")
	}
}

func TestThemePublishAndDefault(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user", "bifroest_admin"})
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	id := createTheme(t, e, sa, ta, "Team")
	bobsID := createTheme(t, e, sb, tb, "Bob")
	iid := "i-" + id[2:]
	// non-admins, foreign ids, missing CSRF
	if w := e.do("PUT", "/api/admin/themes/"+bobsID+"/publish", strings.NewReader("{}"), mutHdr(tb), sb); w.Code != 403 {
		t.Fatalf("non-admin publish -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/admin/themes/"+bobsID+"/publish", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 404 {
		t.Fatalf("publish foreign theme -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/admin/themes/"+id+"/publish", strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"}, sa); w.Code != 403 {
		t.Fatalf("publish without csrf -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/admin/themes/"+id+"/publish", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("publish -> %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(e.log.String(), "admin: publish-theme target="+iid+" by="+e.uid("sub-alice")) {
		t.Fatal("no audit line")
	}
	rb := e.themes(sb)
	if !rb.has(iid) || rb.has(id) {
		t.Fatal("published copy not visible to bob (or own id leaked)")
	}
	for _, th := range e.themes(sa).Themes {
		if th.ID == id && !th.Published {
			t.Fatal("own theme not marked published")
		}
	}
	// default theme: only built-in or published
	for _, bad := range []string{`{"theme":"` + bobsID + `"}`, `{"theme":"neon"}`, `{"theme":"</style>"}`, `{"theme":1}`} {
		if w := e.do("PUT", "/api/admin/default-theme", strings.NewReader(bad), mutHdr(ta), sa); w.Code < 400 {
			t.Fatalf("default %s -> %d", bad, w.Code)
		}
	}
	if w := e.do("PUT", "/api/admin/default-theme", strings.NewReader(`{"theme":"`+iid+`"}`), mutHdr(tb), sb); w.Code != 403 {
		t.Fatalf("non-admin default -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/admin/default-theme", strings.NewReader(`{"theme":"`+iid+`"}`), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("default -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sb).Body.String(); !strings.Contains(css, "--bg:#001122;") {
		t.Fatalf("instance default not applied for bob: %s", css)
	}
	// bob may select the published theme explicitly
	if w := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"`+iid+`","circuit":true}`), mutHdr(tb), sb); w.Code != 200 {
		t.Fatalf("select published -> %d", w.Code)
	}
	// unpublish (by published id): bob falls back, default is cleared
	if w := e.do("DELETE", "/api/admin/themes/"+iid+"/publish", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("unpublish -> %d", w.Code)
	}
	if w := e.do("DELETE", "/api/admin/themes/"+iid+"/publish", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 404 {
		t.Fatalf("second unpublish -> %d", w.Code)
	}
	if css := e.do("GET", "/theme.css", nil, nil, sb).Body.String(); !strings.Contains(css, "--bg:#04050a;") {
		t.Fatal("unpublished theme still served")
	}
	if r := e.themes(sb); r.has(iid) || r.Default != "aurora" {
		t.Fatalf("after unpublish: default=%q", r.Default)
	}
	// built-in default
	if w := e.do("PUT", "/api/admin/default-theme", strings.NewReader(`{"theme":"glut"}`), mutHdr(ta), sa); w.Code != 200 {
		t.Fatal("built-in default refused")
	}
	if r := e.themes(sb); r.Default != "glut" {
		t.Fatalf("default=%q", r.Default)
	}
	// instance.json is validated on load
	b, _ := os.ReadFile(filepath.Join(e.dir, "instance.json"))
	var raw map[string]any
	json.Unmarshal(b, &raw)
	raw["themes"] = []map[string]any{{"id": "i-000000000000", "name": "x", "bg": "red;}body{"}}
	b, _ = json.Marshal(raw)
	os.WriteFile(filepath.Join(e.dir, "instance.json"), b, 0o600)
	if _, err := LoadInstance(e.dir, nil); err == nil {
		t.Fatal("invalid instance theme accepted")
	}
}

// hand-edited themes.json: invalid entries are skipped, never rendered
func TestThemeStoreSkipsInvalid(t *testing.T) {
	dir := t.TempDir()
	good := builtinThemes[1]
	good.ID = "u-0123456789ab"
	bad := good
	bad.ID, bad.Bg = "u-ba0123456789", "#000;}x{"
	b, _ := json.Marshal(themeFile{Themes: []Theme{good, bad, {ID: "../../x"}}})
	os.WriteFile(filepath.Join(dir, "themes.json"), b, 0o600)
	s := NewThemeStore(dir, func(string, ...any) {})
	if l := s.List(); len(l) != 1 || l[0].ID != good.ID {
		t.Fatalf("list: %+v", l)
	}
}
