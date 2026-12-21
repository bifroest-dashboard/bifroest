// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const libSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" fill="#4ade80"/></svg>`

// tinyWebP: a minimal valid lossless WebP container (header only; checkWebP reads the canvas size).
func tinyWebP(w, h int) []byte {
	b := make([]byte, 30)
	copy(b, "RIFF")
	binary.LittleEndian.PutUint32(b[4:], 22)
	copy(b[8:], "WEBPVP8L")
	binary.LittleEndian.PutUint32(b[16:], 10)
	b[20] = 0x2f
	binary.LittleEndian.PutUint32(b[21:], uint32(w-1)|uint32(h-1)<<14)
	return b
}

// fakeLibrary serves a dashboard-icons layout from a map and records every requested path.
type fakeLibrary struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  []string
	fail  bool
}

func (f *fakeLibrary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hits = append(f.hits, r.URL.Path)
	b, ok := f.files[r.URL.Path]
	fail := f.fail
	f.mu.Unlock()
	if fail {
		w.WriteHeader(500)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

func (f *fakeLibrary) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.hits...)
}

func treeJSON(svg, png, webp []string) []byte {
	b, _ := json.Marshal(map[string][]string{"svg": svg, "png": png, "webp": webp})
	return b
}

// newFakeLib starts a plain-http library under /mirror (a custom library_url: its own origin is trusted).
func newFakeLib(t *testing.T, files map[string][]byte) (*fakeLibrary, *IconLibrary) {
	t.Helper()
	fl := &fakeLibrary{files: map[string][]byte{}}
	for k, v := range files {
		fl.files["/mirror/"+k] = v
	}
	srv := httptest.NewServer(fl)
	t.Cleanup(srv.Close)
	base, err := validLibraryURL(srv.URL + "/mirror/")
	if err != nil {
		t.Fatal(err)
	}
	return fl, NewIconLibrary(&Settings{DataDir: t.TempDir(), IconLibraryURL: base}, t.Logf)
}

func TestIconLibrarySettings(t *testing.T) {
	s, err := LoadSettings(writeCfg(t, minimalYAML), true, noEnv)
	if err != nil || s.IconLibraryOff || s.IconLibraryURL != "" {
		t.Fatalf("defaults: %v %+v", err, s)
	}
	if l := NewIconLibrary(s, t.Logf); l.base != DefaultIconLibraryURL || l.custom || l.off {
		t.Fatalf("default library: %+v", l)
	}
	body := minimalYAML + "icons:\n  library: off\n  library_url: \"https://icons.example.com/mirror/\"\n"
	if s, err = LoadSettings(writeCfg(t, body), true, noEnv); err != nil || !s.IconLibraryOff || s.IconLibraryURL != "https://icons.example.com/mirror" {
		t.Fatalf("yaml: %v %+v", err, s)
	}
	env := map[string]string{"BIFROEST_ICONS_LIBRARY": "on", "BIFROEST_ICONS_LIBRARY_URL": DefaultIconLibraryURL + "/"}
	if s, err = LoadSettings(writeCfg(t, body), true, func(k string) string { return env[k] }); err != nil || s.IconLibraryOff || s.IconLibraryURL != "" {
		t.Fatalf("env override: %v %+v", err, s)
	}
	env = map[string]string{"BIFROEST_ICONS_LIBRARY_URL": "http://icons.lan:8080"}
	if s, err = LoadSettings(writeCfg(t, minimalYAML), true, func(k string) string { return env[k] }); err != nil || s.IconLibraryURL != "http://icons.lan:8080" {
		t.Fatalf("env url: %v %+v", err, s)
	} else if l := NewIconLibrary(s, t.Logf); !l.custom {
		t.Fatal("custom library_url not marked custom")
	}
	for _, bad := range []string{"icons:\n  library: maybe\n", "icons:\n  library_url: \"ftp://x.example.com\"\n",
		"icons:\n  library_url: \"https://x.example.com/?a=1\"\n", "icons:\n  library_url: \"https://u:p@x.example.com\"\n",
		"icons:\n  library_url: \"https://x.example.com/#f\"\n", "icons:\n  library_url: \"/relative\"\n", "icons:\n  libary: off\n"} {
		if _, err := LoadSettings(writeCfg(t, minimalYAML+bad), true, noEnv); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

// The commented icons: block in the example config is valid once uncommented.
func TestExampleIconsBlock(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "bifroest.yaml"))
	if err != nil {
		t.Skip("no example config")
	}
	body := strings.NewReplacer("# icons:", "icons:", "#   library:", "  library:", "#   library_url:", "  library_url:").Replace(string(b))
	if !strings.Contains(body, "\nicons:\n") {
		t.Fatal("example has no icons block")
	}
	s, err := LoadSettings(writeCfg(t, body), true, func(k string) string {
		return map[string]string{"BIFROEST_OIDC_CLIENT_SECRET": "x"}[k]
	})
	if err != nil || s.IconLibraryOff || s.IconLibraryURL != "" {
		t.Fatalf("uncommented icons block: %v %+v", err, s)
	}
}

func TestIconLibraryOff(t *testing.T) {
	e := newEnv(t)
	e.app.lib = NewIconLibrary(&Settings{DataDir: e.dir, IconLibraryOff: true}, t.Logf)
	sc, tok := sessionFor(t, e)
	if w := e.do("GET", "/api/icons/library?q=cloud", nil, nil, sc); w.Code != 404 || !strings.Contains(w.Body.String(), "disabled") {
		t.Fatalf("search -> %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/api/icons/library/preview/cloud", nil, nil, sc); w.Code != 404 {
		t.Fatalf("preview -> %d", w.Code)
	}
	if w := e.do("POST", "/api/icons", strings.NewReader(`{"slug":"cloud"}`), mutHdr(tok), sc); w.Code != 404 {
		t.Fatalf("slug fetch -> %d", w.Code)
	}
	var me struct {
		IconLibrary *bool `json:"icon_library"`
	}
	json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
	if me.IconLibrary == nil || *me.IconLibrary {
		t.Fatal("/api/me must report the library as off")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "cache")); err == nil {
		t.Fatal("off mode created a cache dir")
	}
	// anonymous access is refused before anything else
	if w := e.do("GET", "/api/icons/library?q=cloud", nil, nil); w.Code != 401 {
		t.Fatalf("anonymous search -> %d", w.Code)
	}
}

func TestIconLibraryIndexHostile(t *testing.T) {
	many := make([]string, 0, libIndexMaxSlugs+50)
	for i := range libIndexMaxSlugs + 50 {
		many = append(many, fmt.Sprintf("s%d.svg", i))
	}
	bad := map[string][]byte{
		"not json":     []byte("<html>"),
		"array":        []byte(`["a.svg"]`),
		"wrong types":  []byte(`{"svg": "a.svg", "png": {"a": 1}}`),
		"only invalid": []byte(`{"svg": ["../etc/passwd.svg", "UPPER.svg", "a.png", "", ".svg", "a b.svg", 5, null, {"x": "y"}]}`),
		"too large":    append([]byte(`{"svg":["a.svg"],"x":"`), append(bytes.Repeat([]byte("x"), libIndexMax), '"', '}')...),
	}
	for name, b := range bad {
		if _, err := parseLibIndex(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e, err := parseLibIndex([]byte(`{"svg": ["ok.svg", "../x.svg", 7, "dup.svg"], "png": ["ok.png", "png-only.png", "dup.png", "a.svg"],
		"webp": ["ok.webp"], "meta": ["evil.svg"]}`))
	if err != nil || len(e) != 3 {
		t.Fatalf("mixed index: %v %+v", err, e)
	}
	if e[0].slug != "dup" || !e[0].fmts["svg"] || !e[0].fmts["png"] || e[2].slug != "png-only" || e[2].fmts["svg"] {
		t.Fatalf("entries: %+v", e)
	}
	b, _ := json.Marshal(map[string][]string{"svg": many})
	if e, err := parseLibIndex(b); err != nil || len(e) != libIndexMaxSlugs {
		t.Fatalf("cap: %v %d", err, len(e))
	}
	// over the network: an oversized index is refused, not truncated
	_, l := newFakeLib(t, map[string][]byte{"tree.json": bad["too large"]})
	if _, err := l.Search(context.Background(), "a"); err == nil {
		t.Fatal("oversized remote index accepted")
	}
}

func TestIconLibrarySearchBounded(t *testing.T) {
	names := []string{"myapp.svg", "app.svg", "app-dark.svg", "zz-app.svg"}
	for i := range 300 {
		names = append(names, fmt.Sprintf("app%03d.svg", i))
	}
	fl, l := newFakeLib(t, map[string][]byte{"tree.json": treeJSON(names, []string{"app.png"}, nil)})
	e := newEnv(t)
	e.app.lib = l
	sc, _ := sessionFor(t, e)
	var r struct{ Results []LibHit }
	w := e.do("GET", "/api/icons/library?q="+"%20ApP%20", nil, nil, sc)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil {
		t.Fatalf("search -> %d %s", w.Code, w.Body.String())
	}
	if len(r.Results) != libSearchMax || r.Results[0] != (LibHit{Slug: "app", Name: "app"}) || r.Results[1].Slug != "app000" {
		t.Fatalf("results (%d): %+v", len(r.Results), r.Results[:3])
	}
	for _, q := range []string{"%3Cscript%3E", "", "-", strings.Repeat("a", 150)} {
		w := e.do("GET", "/api/icons/library?q="+q, nil, nil, sc)
		json.Unmarshal(w.Body.Bytes(), &r)
		if w.Code != 200 || len(r.Results) != 0 {
			t.Errorf("q=%q -> %d %d results", q, w.Code, len(r.Results))
		}
	}
	if w := e.do("GET", "/api/icons/library?q="+strings.Repeat("a", 201), nil, nil, sc); w.Code != 400 {
		t.Errorf("huge query -> %d", w.Code)
	}
	if n := strings.Count(strings.Join(fl.requests(), " "), "tree.json"); n != 1 {
		t.Fatalf("index fetched %d times (want once, then cached)", n)
	}
	if _, err := os.Stat(filepath.Join(l.dir, "tree.json")); err != nil {
		t.Fatal("index not cached on disk")
	}
	// a new process uses the fresh disk copy; when it expired and the library is down, the stale copy still works
	l2 := NewIconLibrary(&Settings{DataDir: filepath.Dir(filepath.Dir(filepath.Dir(l.dir))), IconLibraryURL: l.base}, t.Logf)
	if hits, err := l2.Search(context.Background(), "myapp"); err != nil || len(hits) != 1 {
		t.Fatalf("disk cache: %v %+v", err, hits)
	}
	if n := strings.Count(strings.Join(fl.requests(), " "), "tree.json"); n != 1 {
		t.Fatal("fresh disk cache ignored")
	}
	l3 := NewIconLibrary(&Settings{DataDir: filepath.Dir(filepath.Dir(filepath.Dir(l.dir))), IconLibraryURL: l.base}, t.Logf)
	l3.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	fl.mu.Lock()
	fl.fail = true
	fl.mu.Unlock()
	if hits, err := l3.Search(context.Background(), "myapp"); err != nil || len(hits) != 1 {
		t.Fatalf("stale fallback: %v %+v", err, hits)
	}
}

func TestIconLibrarySVGFirstFallback(t *testing.T) {
	evil := `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`
	fl, l := newFakeLib(t, map[string][]byte{
		"svg/good.svg": []byte(libSVG), "png/good.png": tinyPNG(8, 8),
		"png/nosvg.png": tinyPNG(9, 9),
		"svg/evil.svg":  []byte(evil), "png/evil.png": tinyPNG(10, 10),
		"webp/only.webp": tinyWebP(16, 16),
		"svg/huge.svg":   bytes.Repeat([]byte("<"), maxIconBytes+10), "png/huge.png": tinyPNG(11, 11),
	})
	e := newEnv(t)
	e.app.lib = l
	sc, tok := sessionFor(t, e)
	for slug, want := range map[string]string{"good": ".svg", "nosvg": ".png", "evil": ".png", "only": ".webp", "huge": ".png"} {
		w := e.do("POST", "/api/icons", strings.NewReader(`{"slug":"`+slug+`"}`), mutHdr(tok), sc)
		var r struct{ Icon string }
		json.Unmarshal(w.Body.Bytes(), &r)
		if w.Code != 200 || !strings.HasPrefix(r.Icon, slug+"-") || !strings.HasSuffix(r.Icon, want) {
			t.Errorf("%s -> %d %s (want %s)", slug, w.Code, w.Body.String(), want)
		}
	}
	reqs := strings.Join(fl.requests(), " ")
	for _, order := range []string{"/mirror/svg/good.svg", "/mirror/svg/nosvg.svg /mirror/png/nosvg.png",
		"/mirror/svg/only.svg /mirror/png/only.png /mirror/webp/only.webp"} {
		if !strings.Contains(reqs, order) {
			t.Errorf("request order %q not in %s", order, reqs)
		}
	}
	if strings.Contains(reqs, "/mirror/png/good.png") {
		t.Error("png fetched although the svg was fine")
	}
	if w := e.do("POST", "/api/icons", strings.NewReader(`{"slug":"missing"}`), mutHdr(tok), sc); w.Code != 422 {
		t.Errorf("missing slug -> %d", w.Code)
	}
	if w := e.do("POST", "/api/icons", strings.NewReader(`{"slug":"../x"}`), mutHdr(tok), sc); w.Code != 400 {
		t.Errorf("bad slug -> %d", w.Code)
	}
	// preview: served from the shared cache (no second upstream request), svg sandboxed
	n := len(fl.requests())
	w := e.do("GET", "/api/icons/library/preview/good", nil, nil, sc)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("preview -> %d %v", w.Code, w.Header())
	}
	if len(fl.requests()) != n {
		t.Fatal("cached icon fetched again")
	}
	if w := e.do("GET", "/api/icons/library/preview/missing", nil, nil, sc); w.Code != 404 {
		t.Fatalf("missing preview -> %d", w.Code)
	}
}

func TestIconLibraryCacheLRU(t *testing.T) {
	files := map[string][]byte{}
	for i := range 6 {
		files[fmt.Sprintf("png/i%d.png", i)] = tinyPNG(20+i, 20)
	}
	_, l := newFakeLib(t, files)
	one := int64(len(tinyPNG(25, 20)))
	l.cacheMax = 3 * one
	clock := time.Now()
	l.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	ctx := context.Background()
	for i := range 3 {
		if _, _, err := l.Icon(ctx, fmt.Sprintf("i%d", i)); err != nil {
			t.Fatal(err)
		}
		// mtime is the LRU clock; give every file a distinct one
		p := filepath.Join(l.iconDir(), fmt.Sprintf("i%d.png", i))
		mt := time.Now().Add(time.Duration(i-10) * time.Minute)
		os.Chtimes(p, mt, mt)
	}
	if _, _, ok := l.cached("i0"); !ok { // use i0: it becomes the most recent
		t.Fatal("i0 not cached")
	}
	for i := 3; i < 6; i++ {
		l.Icon(ctx, fmt.Sprintf("i%d", i))
	}
	var total int64
	ents, _ := os.ReadDir(l.iconDir())
	for _, e := range ents {
		info, _ := e.Info()
		total += info.Size()
	}
	if total > l.cacheMax {
		t.Fatalf("cache %d bytes > cap %d", total, l.cacheMax)
	}
	if _, err := os.Stat(filepath.Join(l.iconDir(), "i1.png")); err == nil {
		t.Fatal("least recently used entry kept")
	}
}

// The default library origin gets the full SSRF rules: no loopback/private targets, https:443 only. A custom
// library_url trusts exactly its own origin; a redirect away from it is checked again.
func TestIconLibrarySSRF(t *testing.T) {
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(libSVG)) }))
	defer tls.Close()
	l := NewIconLibrary(&Settings{DataDir: t.TempDir()}, t.Logf)
	for _, base := range []string{tls.URL, "https://127.0.0.1", "https://localhost", "https://[::1]"} {
		l.base = base // pretend the default origin pointed/resolved to loopback: still blocked
		if _, _, err := l.Icon(context.Background(), "x"); err == nil ||
			!(strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "only https")) {
			t.Errorf("default origin reached %s: %v", base, err)
		}
	}
	l.base = tls.URL
	if _, err := l.Search(context.Background(), "x"); err == nil {
		t.Fatal("default origin index fetched from loopback")
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(libSVG)) }))
	defer other.Close()
	var mirror *httptest.Server
	mirror = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/svg/away.svg":
			http.Redirect(w, r, other.URL+"/svg/away.svg", http.StatusFound)
		case "/svg/meta.svg":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		case "/svg/here.svg":
			http.Redirect(w, r, mirror.URL+"/files/here.svg", http.StatusFound)
		case "/files/here.svg":
			w.Write([]byte(libSVG))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()
	l = NewIconLibrary(&Settings{DataDir: t.TempDir(), IconLibraryURL: mirror.URL}, t.Logf)
	if _, ext, err := l.Icon(context.Background(), "here"); err != nil || ext != "svg" {
		t.Fatalf("same-origin redirect on the trusted mirror: %v", err)
	}
	for _, slug := range []string{"away", "meta"} {
		if _, _, err := l.Icon(context.Background(), slug); err == nil {
			t.Errorf("redirect %s left the trusted origin", slug)
		}
	}
}

// The preview/screenshot demo icons must pass the same SVG filter as uploads.
func TestDemoIconsValid(t *testing.T) {
	for name, b := range demoIcons(t) {
		if ext, err := SniffIcon(b); err != nil || ext != "svg" {
			t.Errorf("%s: %s %v", name, ext, err)
		}
	}
}
