// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bifroest-dashboard/bifroest/web"
)

func testCatalogs(t *testing.T) *catalogs {
	t.Helper()
	c, err := loadCatalogs(web.FS)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Every key exists in both languages, no value is empty, and both use the same placeholders.
func TestCatalogCompleteness(t *testing.T) {
	c := testCatalogs(t)
	en, de := c.msgs["en"], c.msgs["de"]
	if len(en) < 100 {
		t.Fatalf("suspiciously small catalog: %d keys", len(en))
	}
	for _, pair := range [][2]map[string]string{{en, de}, {de, en}} {
		for k := range pair[0] {
			if _, ok := pair[1][k]; !ok {
				t.Errorf("key %q missing in one language", k)
			}
		}
	}
	keyRe := regexp.MustCompile(`^[a-z0-9_.]+$`)
	for k, v := range en {
		if !keyRe.MatchString(k) {
			t.Errorf("bad key %q", k)
		}
		if strings.TrimSpace(v) == "" || strings.TrimSpace(de[k]) == "" {
			t.Errorf("empty value for %q", k)
		}
		if pe, pd := placeholders(v), placeholders(de[k]); !slices.Equal(pe, pd) {
			t.Errorf("%q: placeholders differ en=%v de=%v", k, pe, pd)
		}
		if strings.ContainsAny(v+de[k], "<>") {
			t.Errorf("%q: markup in a message", k)
		}
	}
}

var (
	jsKeyRe  = regexp.MustCompile(`\b(t|tn)\('([^']*)'`)
	goKeyRe  = regexp.MustCompile(`"(srv\.[a-z0-9_.]+)"`)
	hasKeyRe = regexp.MustCompile(`^[a-z0-9_.]+$`)
)

// Every key the frontend, the HTML pages and the server use exists in the catalogs.
func TestCatalogKeysUsed(t *testing.T) {
	c := testCatalogs(t)
	en := c.msgs["en"]
	need := func(where, k string) {
		if !hasKeyRe.MatchString(k) {
			t.Errorf("%s: non-literal or malformed key %q", where, k)
		} else if _, ok := en[k]; !ok {
			t.Errorf("%s: unknown key %q", where, k)
		}
	}
	used := 0
	js, _ := fs.Glob(web.FS, "assets/*.js")
	for _, f := range js {
		b, _ := fs.ReadFile(web.FS, f)
		for _, m := range jsKeyRe.FindAllStringSubmatch(string(b), -1) {
			used++
			if m[1] == "tn" {
				need(f, m[2]+".one")
				need(f, m[2]+".other")
			} else {
				need(f, m[2])
			}
		}
	}
	// no German UI text left in the scripts (comments and the slug transliteration table excepted)
	for _, f := range js {
		b, _ := fs.ReadFile(web.FS, f)
		for i, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "/*") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, "*") || strings.Contains(l, "'ä': 'ae'") || strings.Contains(l, "[äöüß]") {
				continue
			}
			if strings.ContainsAny(l, "äöüÄÖÜß„“") {
				t.Errorf("%s:%d: German text outside the catalogs: %s", f, i+1, l)
			}
		}
	}
	if used < 150 {
		t.Fatalf("only %d t() calls found – scanner broken?", used)
	}
	for _, f := range []string{"index.html", "public/denied.html", "public/logged-out.html"} {
		b, _ := fs.ReadFile(web.FS, f)
		if !strings.Contains(string(b), `<html lang="{{lang}}">`) {
			t.Errorf("%s: no {{lang}} marker", f)
		}
		for _, m := range tokenRe.FindAllStringSubmatch(string(b), -1) {
			need(f, m[1])
		}
		if n := strings.Count(string(b), "{{"); n != len(tokenRe.FindAllString(string(b), -1))+strings.Count(string(b), "{{lang}}") {
			t.Errorf("%s: malformed {{…}} token", f)
		}
	}
	gos, _ := filepath.Glob("*.go")
	for _, f := range gos {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range goKeyRe.FindAllStringSubmatch(string(b), -1) {
			need(f, m[1])
		}
	}
}

// Rendered pages: no tokens left, English pages carry no German UI text, texts are HTML-escaped.
func TestCatalogRender(t *testing.T) {
	c := testCatalogs(t)
	for _, f := range []string{"index.html", "public/denied.html", "public/logged-out.html"} {
		b, _ := fs.ReadFile(web.FS, f)
		for _, l := range languages {
			out := string(c.render(b, l))
			if strings.Contains(out, "{{") || !strings.Contains(out, `<html lang="`+l+`">`) {
				t.Errorf("%s/%s: unrendered tokens", f, l)
			}
			if l == "en" {
				rest := strings.NewReplacer("Bifröst", "", ">Deutsch<", "", "’", "").Replace(out)
				if i := strings.IndexAny(rest, "äöüÄÖÜß„“"); i >= 0 {
					t.Errorf("%s/en: German text left near %q", f, rest[max(0, i-40):min(len(rest), i+20)])
				}
			}
		}
	}
	x := &catalogs{msgs: map[string]map[string]string{"en": {"k": `a<b>&"{name}"`}}}
	if got := string(x.render([]byte("{{t:k}}"), "en")); got != "a&lt;b&gt;&amp;&#34;{name}&#34;" {
		t.Fatalf("render not escaped: %s", got)
	}
	if got := x.t("en", "k", "name", "<x>"); got != `a<b>&"<x>"` || x.t("de", "missing") != "missing" {
		t.Fatalf("t: %q", got)
	}
}

func TestAcceptLanguage(t *testing.T) {
	cases := map[string]string{
		"":                                    "",
		"de":                                  "de",
		"de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7": "de",
		"en-GB,en;q=0.9,de;q=0.8":             "en",
		"fr-FR,fr;q=0.9,de;q=0.5,en;q=0.4":    "de",
		"fr,it":                               "",
		"en;q=0.2, de;q=0.9":                  "de",
		"de;q=0, en":                          "en",
		"de;q=0":                              "",
		"*":                                   "",
		"DE-at":                               "de",
		"en;q=abc, de;q=0.1":                  "de",
		"en;q=2":                              "",
		"deutsch, english":                    "",
		strings.Repeat("x,", 2000) + "de":     "",
	}
	for h, want := range cases {
		if got := parseAcceptLanguage(h); got != want {
			t.Errorf("%.40q -> %q, want %q", h, got, want)
		}
	}
}

func TestLanguageSelection(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	de := map[string]string{"Accept-Language": "de-DE,de;q=0.9,en;q=0.5"}
	index := func(h map[string]string) string { return e.do("GET", "/", nil, h, sc).Body.String() }
	if b := index(nil); !strings.Contains(b, `<html lang="en">`) || !strings.Contains(b, ">Versions</button>") {
		t.Fatal("default language (settings) not English")
	}
	if b := index(de); !strings.Contains(b, `<html lang="de">`) || !strings.Contains(b, ">Versionen</button>") ||
		!strings.Contains(b, `href="/i18n/de.json"`) {
		t.Fatal("Accept-Language de not applied")
	}
	// explicit choice wins over Accept-Language; absent lang keeps it; auto clears it
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"aurora","circuit":true,"lang":"en"}`), mutHdr(tok), sc).Code; c != 200 {
		t.Fatalf("lang en -> %d", c)
	}
	if !strings.Contains(index(de), `<html lang="en">`) {
		t.Fatal("explicit en not applied")
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"aurora","circuit":true}`), mutHdr(tok), sc).Code; c != 200 || !strings.Contains(index(de), `<html lang="en">`) {
		t.Fatal("save without lang dropped the choice")
	}
	for _, bad := range []string{`"fr"`, `""`, `"de-DE"`, `1`, `"<x>"`} {
		if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"aurora","circuit":true,"lang":`+bad+`}`), mutHdr(tok), sc).Code; c != 400 {
			t.Errorf("lang %s -> %d", bad, c)
		}
	}
	var me struct {
		Lang string
		UI   struct {
			Lang string
		}
	}
	json.Unmarshal(e.do("GET", "/api/me", nil, de, sc).Body.Bytes(), &me)
	if me.Lang != "en" || me.UI.Lang != "en" {
		t.Fatalf("/api/me: %+v", me)
	}
	if c := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"aurora","circuit":true,"lang":"auto"}`), mutHdr(tok), sc).Code; c != 200 || !strings.Contains(index(de), `<html lang="de">`) {
		t.Fatal("auto not restored")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "users", e.uid("sub-alice"), "ui.json")); strings.Contains(string(b), "lang") {
		t.Fatalf("auto must be stored as absent: %s", b)
	}
	// server messages follow the language
	h := mutHdr(tok, "Accept-Language", "de", "If-Match", `"stale"`)
	if b := e.do("PUT", "/api/dashboard", strings.NewReader(`{"version":1,"categories":[],"links":[]}`), h, sc).Body.String(); !strings.Contains(b, "inzwischen geändert") {
		t.Fatalf("German conflict message: %s", b)
	}
	h["Accept-Language"] = "en"
	if b := e.do("PUT", "/api/dashboard", strings.NewReader(`{"version":1,"categories":[],"links":[]}`), h, sc).Body.String(); !strings.Contains(b, "changed in the meantime") {
		t.Fatalf("English conflict message: %s", b)
	}
	// public pages (no session)
	if b := e.do("GET", "/auth/logged-out", nil, de).Body.String(); !strings.Contains(b, "<h1>Abgemeldet</h1>") || !strings.Contains(b, `lang="de"`) {
		t.Fatal("logged-out page not German")
	}
	if b := e.do("GET", "/auth/logged-out", nil, nil).Body.String(); !strings.Contains(b, "<h1>Signed out</h1>") {
		t.Fatal("logged-out page not English by default")
	}
}

func TestCatalogEndpoint(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/i18n/en.json", nil, nil); w.Code != 401 {
		t.Fatalf("anon catalog -> %d", w.Code)
	}
	sc, _ := sessionFor(t, e)
	w := e.do("GET", "/i18n/de.json", nil, nil, sc)
	var m map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil || m["top.versions"] != "Versionen" ||
		w.Header().Get("ETag") == "" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("catalog: %d %v", w.Code, w.Header())
	}
	if w2 := e.do("GET", "/i18n/de.json", nil, map[string]string{"If-None-Match": w.Header().Get("ETag")}, sc); w2.Code != 304 {
		t.Fatalf("etag -> %d", w2.Code)
	}
	for _, p := range []string{"/i18n/fr.json", "/i18n/de", "/i18n/..%2fde.json", "/i18n/en.json.bak", "/assets/i18n.js"} {
		if c := e.do("GET", p, nil, nil, sc).Code; (c == 200) != (p == "/assets/i18n.js") {
			t.Errorf("%s -> %d", p, c)
		}
	}
}
