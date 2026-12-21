// SPDX-License-Identifier: AGPL-3.0-only

package app

// Colour themes as validated data. Author: Capri
//
// A theme is a fixed set of fields (colours, one opacity, one enum) – never free CSS. Every colour must match a
// strict hex pattern and is stored normalized; /theme.css is rendered from the parsed numbers only, so no user
// text ever reaches a style sheet (CSP stays style-src 'self'). Built-in themes are the same data type and go
// through the same renderer as custom ones.
//
// Storage: users/<uid>/themes.json (own themes, max maxUserThemes), instance.json "themes" (published by admins,
// visible to every user) and instance.json "default_theme" (admin choice; falls back to ui.default_theme).
// IDs are server-chosen: built-ins use their name, own themes "u-<12 hex>", published copies "i-<same 12 hex>".

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxUserThemes     = 20
	maxInstanceThemes = 50
	maxThemeName      = 40
	maxThemeBody      = 4096
	themeFormat       = "bifroest-theme-v1"
)

var (
	themeColorRe = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	themeIDRe    = regexp.MustCompile(`^(?:[a-z]{1,20}|[ui]-[0-9a-f]{12})$`)
	ownThemeRe   = regexp.MustCompile(`^u-[0-9a-f]{12}$`)
	instThemeRe  = regexp.MustCompile(`^i-[0-9a-f]{12}$`)
	errThemeLim  = errors.New("theme limit reached")
	errNoTheme   = errors.New("unknown theme")
	themeMotions = map[string]string{"on": "running", "off": "paused"}
)

// Theme is one colour theme. Colours are normalized lowercase #rrggbb (or #rrggbbaa where alpha is allowed).
type Theme struct {
	ID             string    `json:"id,omitempty"`
	Name           string    `json:"name"`
	Bg             string    `json:"bg"`      // page background (opaque)
	Text           string    `json:"text"`    // main text (opaque)
	Muted          string    `json:"muted"`   // secondary text (alpha allowed)
	Faint          string    `json:"faint"`   // tertiary text (alpha allowed)
	Accent         string    `json:"accent"`  // focus rings, switches (opaque)
	Panel          string    `json:"panel"`   // glass tint of the panels (alpha = opacity)
	Aurora         []string  `json:"aurora"`  // 5 blob colours (opaque)
	Circuit        []string  `json:"circuit"` // 4 gradient stops of the circuit traces (opaque)
	CircuitOpacity float64   `json:"circuit_opacity"`
	Motion         string    `json:"motion"` // on | off (aurora animation)
	Updated        time.Time `json:"updated,omitzero"`
}

// themeInput is what clients send (create, update, import). Unknown fields are rejected.
type themeInput struct {
	Format         string   `json:"format,omitempty"`
	Name           string   `json:"name"`
	Bg             string   `json:"bg"`
	Text           string   `json:"text"`
	Muted          string   `json:"muted"`
	Faint          string   `json:"faint"`
	Accent         string   `json:"accent"`
	Panel          string   `json:"panel"`
	Aurora         []string `json:"aurora"`
	Circuit        []string `json:"circuit"`
	CircuitOpacity *float64 `json:"circuit_opacity"`
	Motion         string   `json:"motion"`
}

// builtinThemes in display order; the first is the fallback when nothing else is valid.
var builtinThemes = []Theme{
	{ID: "aurora", Name: "Aurora", Bg: "#04050a", Text: "#f4f5fb", Muted: "#eceeff8f", Faint: "#eceeff57", Accent: "#7c5cff", Panel: "#ffffff11",
		Aurora: []string{"#5b3cff", "#00c8de", "#10ce92", "#8e58ff", "#f5a5ff"}, Circuit: []string{"#7c5cff", "#22d3ee", "#34d399", "#f0abfc"}, CircuitOpacity: 0.1, Motion: "on"},
	{ID: "polar", Name: "Polar", Bg: "#03060b", Text: "#f4f5fb", Muted: "#eceeff8f", Faint: "#eceeff57", Accent: "#3b82f6", Panel: "#ffffff11",
		Aurora: []string{"#2563eb", "#06b6d4", "#2dd4bf", "#3b82f6", "#a5f3fc"}, Circuit: []string{"#3b82f6", "#22d3ee", "#5eead4", "#a5f3fc"}, CircuitOpacity: 0.1, Motion: "on"},
	{ID: "glut", Name: "Glut", Bg: "#0a0507", Text: "#f4f5fb", Muted: "#eceeff8f", Faint: "#eceeff57", Accent: "#f97316", Panel: "#ffffff11",
		Aurora: []string{"#ea580c", "#e11d48", "#f59e0b", "#9333ea", "#fb923c"}, Circuit: []string{"#f97316", "#f43f5e", "#fbbf24", "#c084fc"}, CircuitOpacity: 0.1, Motion: "on"},
	{ID: "daemmerung", Name: "Dämmerung", Bg: "#161b2e", Text: "#f4f5fb", Muted: "#eceeff9e", Faint: "#eceeff6b", Accent: "#818cf8", Panel: "#ffffff11",
		Aurora: []string{"#818cf8", "#38bdf8", "#34d399", "#c084fc", "#f9a8d4"}, Circuit: []string{"#7c5cff", "#22d3ee", "#34d399", "#f0abfc"}, CircuitOpacity: 0.14, Motion: "on"},
}

func builtinTheme(id string) (Theme, bool) {
	for _, t := range builtinThemes {
		if t.ID == id {
			return t, true
		}
	}
	return Theme{}, false
}

func validTheme(id string) bool { _, ok := builtinTheme(id); return ok }

// normColor validates and normalizes a colour (#rgb, #rrggbb, #rrggbbaa; alpha only where allowed).
func normColor(s string, alpha bool) (string, bool) {
	if len(s) > 9 || !themeColorRe.MatchString(s) {
		return "", false
	}
	s = strings.ToLower(s)
	if len(s) == 4 {
		s = "#" + s[1:2] + s[1:2] + s[2:3] + s[2:3] + s[3:4] + s[3:4]
	}
	if len(s) == 9 && !alpha {
		return "", false
	}
	return s, true
}

// toTheme validates every field; the result only contains normalized values.
func (in *themeInput) toTheme() (Theme, error) {
	if in.Format != "" && in.Format != themeFormat {
		return Theme{}, errors.New("unknown theme format")
	}
	if !validText(in.Name, maxThemeName) {
		return Theme{}, fmt.Errorf("name: 1 to %d characters", maxThemeName)
	}
	t := Theme{Name: in.Name}
	for _, f := range []struct {
		name  string
		in    string
		out   *string
		alpha bool
	}{{"bg", in.Bg, &t.Bg, false}, {"text", in.Text, &t.Text, false}, {"muted", in.Muted, &t.Muted, true},
		{"faint", in.Faint, &t.Faint, true}, {"accent", in.Accent, &t.Accent, false}, {"panel", in.Panel, &t.Panel, true}} {
		c, ok := normColor(f.in, f.alpha)
		if !ok {
			return Theme{}, fmt.Errorf("%s: invalid colour", f.name)
		}
		*f.out = c
	}
	list := func(name string, src []string, n int) ([]string, error) {
		if len(src) != n {
			return nil, fmt.Errorf("%s: exactly %d colours", name, n)
		}
		out := make([]string, n)
		for i, s := range src {
			c, ok := normColor(s, false)
			if !ok {
				return nil, fmt.Errorf("%s: invalid colour", name)
			}
			out[i] = c
		}
		return out, nil
	}
	var err error
	if t.Aurora, err = list("aurora", in.Aurora, 5); err != nil {
		return Theme{}, err
	}
	if t.Circuit, err = list("circuit", in.Circuit, 4); err != nil {
		return Theme{}, err
	}
	if in.CircuitOpacity == nil || !(*in.CircuitOpacity >= 0 && *in.CircuitOpacity <= 1) {
		return Theme{}, errors.New("circuit_opacity: number between 0 and 1")
	}
	t.CircuitOpacity = float64(int(*in.CircuitOpacity*100+0.5)) / 100
	if _, ok := themeMotions[in.Motion]; !ok {
		return Theme{}, errors.New("motion: on or off")
	}
	t.Motion = in.Motion
	return t, nil
}

// input converts a stored theme back into an input (re-validation of stored data, export).
func (t Theme) input() themeInput {
	op := t.CircuitOpacity
	return themeInput{Name: t.Name, Bg: t.Bg, Text: t.Text, Muted: t.Muted, Faint: t.Faint, Accent: t.Accent, Panel: t.Panel,
		Aurora: t.Aurora, Circuit: t.Circuit, CircuitOpacity: &op, Motion: t.Motion}
}

// valid re-checks a stored theme (files can be edited by hand).
func (t Theme) valid() bool {
	in := t.input()
	n, err := in.toTheme()
	return err == nil && n.Bg == t.Bg && n.Text == t.Text && n.Muted == t.Muted && n.Faint == t.Faint && n.Accent == t.Accent &&
		n.Panel == t.Panel && strings.Join(n.Aurora, ",") == strings.Join(t.Aurora, ",") && strings.Join(n.Circuit, ",") == strings.Join(t.Circuit, ",")
}

// decodeTheme parses a client body strictly (size cap, unknown fields, single JSON value).
func decodeTheme(r io.Reader) (Theme, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxThemeBody+1))
	if err != nil || len(b) > maxThemeBody {
		return Theme{}, errors.New("theme too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var in themeInput
	if err := dec.Decode(&in); err != nil {
		return Theme{}, errors.New("invalid theme json")
	}
	if dec.More() {
		return Theme{}, errors.New("invalid theme json")
	}
	return in.toTheme()
}

// rgbTriplet turns a normalized #rrggbb[aa] into "r g b" (digits and spaces only).
func rgbTriplet(c string) string {
	v := func(i int) string { n, _ := strconv.ParseUint(c[i:i+2], 16, 8); return strconv.FormatUint(n, 10) }
	return v(1) + " " + v(3) + " " + v(5)
}

// halfAlpha: the lower stop of the panel gradient (#rrggbb -> alpha 50%, #rrggbbaa -> alpha / 2).
func halfAlpha(c string) string {
	a := uint64(255)
	if len(c) == 9 {
		a, _ = strconv.ParseUint(c[7:9], 16, 8)
	}
	return c[:7] + fmt.Sprintf("%02x", a/2)
}

// Vars are the CSS custom properties of a theme, in a fixed order. Values are built from normalized colours and
// numbers only. The frontend sets the same pairs via CSSOM for the live preview.
func (t Theme) Vars() [][2]string {
	v := [][2]string{{"--bg", t.Bg}, {"--bgc", rgbTriplet(t.Bg)}, {"--ink", t.Text}, {"--mute", t.Muted}, {"--faint", t.Faint},
		{"--accent", t.Accent}, {"--accent-rgb", rgbTriplet(t.Accent)}, {"--panel", t.Panel}, {"--panel-2", halfAlpha(t.Panel)}}
	for i, c := range t.Aurora {
		v = append(v, [2]string{"--a" + strconv.Itoa(i+1), rgbTriplet(c)})
	}
	v = append(v, [2]string{"--circ", "linear-gradient(100deg," + t.Circuit[0] + " 0%," + t.Circuit[1] + " 38%," + t.Circuit[2] + " 64%," + t.Circuit[3] + " 100%)"},
		[2]string{"--circ-o", strconv.FormatFloat(t.CircuitOpacity, 'f', 2, 64)}, [2]string{"--motion", themeMotions[t.Motion]})
	return v
}

func (t Theme) varMap() map[string]string {
	m := map[string]string{}
	for _, kv := range t.Vars() {
		m[kv[0]] = kv[1]
	}
	return m
}

// cssValueOK is defence in depth for the renderer: only characters the generator itself produces.
var cssValueRe = regexp.MustCompile(`^[a-z0-9#%(),. -]+$`)

// themeCSS renders the theme as one :root block. An invalid theme falls back to the first built-in.
func themeCSS(t Theme) []byte {
	if !t.valid() {
		t = builtinThemes[0]
	}
	var b strings.Builder
	b.WriteString(":root{")
	for _, kv := range t.Vars() {
		if !cssValueRe.MatchString(kv[1]) || strings.Contains(kv[1], "url") {
			return themeCSS(builtinThemes[0])
		}
		b.WriteString(kv[0] + ":" + kv[1] + ";")
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

// ---------- per-user store ----------

type ThemeStore struct {
	mu   sync.Mutex
	path string
	logf func(string, ...any)
}

type themeFile struct {
	Themes []Theme `json:"themes"`
}

func NewThemeStore(dir string, logf func(string, ...any)) *ThemeStore {
	return &ThemeStore{path: filepath.Join(dir, "themes.json"), logf: logf}
}

func (s *ThemeStore) readLocked() []Theme {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return []Theme{}
	}
	var f themeFile
	if err == nil && len(b) > 256<<10 {
		err = errors.New("too large")
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		s.logf("themes: themes.json unreadable: %v", err)
		return []Theme{}
	}
	out := make([]Theme, 0, len(f.Themes))
	for _, t := range f.Themes {
		if !ownThemeRe.MatchString(t.ID) || !t.valid() {
			s.logf("themes: skipping invalid theme %q", clip(t.ID, 20))
			continue
		}
		out = append(out, t)
	}
	return out
}

func (s *ThemeStore) writeLocked(list []Theme) error {
	b, err := json.MarshalIndent(themeFile{Themes: list}, "", "  ")
	if err != nil {
		return err
	}
	return acceptCommitted(atomicWrite(s.path, append(b, '\n'), 0o600), s.logf)
}

func (s *ThemeStore) List() []Theme {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked()
}

func (s *ThemeStore) Get(id string) (Theme, bool) {
	for _, t := range s.List() {
		if t.ID == id {
			return t, true
		}
	}
	return Theme{}, false
}

func newThemeID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "u-" + hex.EncodeToString(b)
}

func (s *ThemeStore) Create(t Theme, now time.Time) (Theme, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.readLocked()
	if len(list) >= maxUserThemes {
		return Theme{}, errThemeLim
	}
	for {
		t.ID = newThemeID()
		if _, ok := findIn(list, t.ID); !ok {
			break
		}
	}
	t.Updated = now.UTC().Truncate(time.Second)
	return t, s.writeLocked(append(list, t))
}

func (s *ThemeStore) Update(id string, t Theme, now time.Time) (Theme, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.readLocked()
	i, ok := findIn(list, id)
	if !ok {
		return Theme{}, errNoTheme
	}
	t.ID, t.Updated = id, now.UTC().Truncate(time.Second)
	list[i] = t
	return t, s.writeLocked(list)
}

func (s *ThemeStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.readLocked()
	i, ok := findIn(list, id)
	if !ok {
		return errNoTheme
	}
	return s.writeLocked(append(list[:i], list[i+1:]...))
}

func findIn(list []Theme, id string) (int, bool) {
	for i, t := range list {
		if t.ID == id {
			return i, true
		}
	}
	return -1, false
}

func validInstanceThemes(list []Theme, def string) error {
	if len(list) > maxInstanceThemes {
		return fmt.Errorf("too many themes (max %d)", maxInstanceThemes)
	}
	seen := map[string]bool{}
	for _, t := range list {
		if !instThemeRe.MatchString(t.ID) || !t.valid() || seen[t.ID] {
			return fmt.Errorf("invalid theme %q", clip(t.ID, 20))
		}
		seen[t.ID] = true
	}
	if def != "" && !validTheme(def) && !seen[def] {
		return fmt.Errorf("unknown default_theme %q", clip(def, 20))
	}
	return nil
}

// ---------- resolution ----------

// defaultThemeID: the admin's instance default if it still exists, else ui.default_theme, else the first built-in.
func (a *App) defaultThemeID() string {
	d := a.inst.Get()
	if d.DefaultTheme != "" {
		if validTheme(d.DefaultTheme) {
			return d.DefaultTheme
		}
		if _, ok := findIn(d.Themes, d.DefaultTheme); ok {
			return d.DefaultTheme
		}
	}
	if validTheme(a.set.DefaultTheme) {
		return a.set.DefaultTheme
	}
	return builtinThemes[0].ID
}

// findTheme looks a theme up among those the user may use (built-in, published, own).
func (a *App) findTheme(u *User, id string) (Theme, bool) {
	if t, ok := builtinTheme(id); ok {
		return t, true
	}
	if instThemeRe.MatchString(id) {
		list := a.inst.Get().Themes
		if i, ok := findIn(list, id); ok {
			return list[i], true
		}
	}
	if ownThemeRe.MatchString(id) && u != nil {
		return u.Themes.Get(id)
	}
	return Theme{}, false
}

// effectiveTheme: the user's choice if still available, else the instance default.
func (a *App) effectiveTheme(u *User) Theme {
	if id := u.UI.Get().Theme; id != "" {
		if t, ok := a.findTheme(u, id); ok {
			return t
		}
	}
	if t, ok := a.findTheme(u, a.defaultThemeID()); ok {
		return t
	}
	return builtinThemes[0]
}

// ---------- HTTP ----------

func (a *App) handleThemeCSS(w http.ResponseWriter, r *http.Request) {
	css := themeCSS(a.effectiveTheme(user(r)))
	sum := sha256.Sum256(css)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(css)
}

type themeView struct {
	Theme
	Kind      string            `json:"kind"` // builtin | instance | own
	Published bool              `json:"published,omitempty"`
	Vars      map[string]string `json:"vars"`
}

func (a *App) themesPayload(u *User) map[string]any {
	d := a.inst.Get()
	pub := map[string]bool{}
	var list []themeView
	for _, t := range builtinThemes {
		list = append(list, themeView{Theme: t, Kind: "builtin", Vars: t.varMap()})
	}
	for _, t := range d.Themes {
		pub[t.ID] = true
		list = append(list, themeView{Theme: t, Kind: "instance", Vars: t.varMap()})
	}
	for _, t := range u.Themes.List() {
		list = append(list, themeView{Theme: t, Kind: "own", Published: pub["i-"+t.ID[2:]], Vars: t.varMap()})
	}
	return map[string]any{"themes": list, "selected": a.effectiveTheme(u).ID, "default": a.defaultThemeID(), "limit": maxUserThemes}
}

func (a *App) handleThemes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.themesPayload(user(r)))
}

func (a *App) themeErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errThemeLim):
		jsonErr(w, http.StatusConflict, a.msg(r, msgThemeLimit, "max", strconv.Itoa(maxUserThemes)))
	case errors.Is(err, errNoTheme):
		jsonErr(w, 404, "unknown theme")
	case errors.Is(err, errInstanceTooLarge):
		a.instErr(w, r, "themes", err)
	default:
		a.logf("themes: write failed: %v", err)
		jsonErr(w, 500, "could not save")
	}
}

func (a *App) handleThemeCreate(w http.ResponseWriter, r *http.Request) {
	t, err := decodeTheme(r.Body)
	if err != nil {
		jsonErr(w, 400, a.msg(r, msgThemeInvalid, "msg", err.Error()))
		return
	}
	t, err = user(r).Themes.Create(t, a.now())
	if err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.logf("themes: created %s by %s", t.ID, sess(r).User)
	writeJSON(w, 201, themeView{Theme: t, Kind: "own", Vars: t.varMap()})
}

func (a *App) handleThemeUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !ownThemeRe.MatchString(id) {
		jsonErr(w, 404, "unknown theme")
		return
	}
	t, err := decodeTheme(r.Body)
	if err != nil {
		jsonErr(w, 400, a.msg(r, msgThemeInvalid, "msg", err.Error()))
		return
	}
	if t, err = user(r).Themes.Update(id, t, a.now()); err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.logf("themes: updated %s by %s", id, sess(r).User)
	writeJSON(w, 200, themeView{Theme: t, Kind: "own", Vars: t.varMap()})
}

func (a *App) handleThemeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !ownThemeRe.MatchString(id) {
		jsonErr(w, 404, "unknown theme")
		return
	}
	if err := user(r).Themes.Delete(id); err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.logf("themes: deleted %s by %s", id, sess(r).User)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// instID maps an own theme id (or a published id) to the id of its published copy.
func instID(id string) (string, bool) {
	switch {
	case ownThemeRe.MatchString(id):
		return "i-" + id[2:], true
	case instThemeRe.MatchString(id):
		return id, true
	}
	return "", false
}

// handleThemePublish copies one of the admin's own themes into instance.json (replacing an earlier copy).
func (a *App) handleThemePublish(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := Theme{}, ownThemeRe.MatchString(id)
	if ok {
		t, ok = user(r).Themes.Get(id)
	}
	if !ok {
		jsonErr(w, 404, "unknown theme")
		return
	}
	iid, _ := instID(id)
	t.ID, t.Updated = iid, a.now().UTC().Truncate(time.Second)
	err := a.inst.Update(func(d *InstanceData) error {
		if i, ok := findIn(d.Themes, iid); ok {
			d.Themes[i] = t
			return nil
		}
		if len(d.Themes) >= maxInstanceThemes {
			return errThemeLim
		}
		d.Themes = append(d.Themes, t)
		return nil
	})
	if errors.Is(err, errThemeLim) {
		jsonErr(w, http.StatusConflict, a.msg(r, msgThemeLimit, "max", strconv.Itoa(maxInstanceThemes)))
		return
	} else if err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.audit(r, "publish-theme", iid)
	writeJSON(w, 200, themeView{Theme: t, Kind: "instance", Vars: t.varMap()})
}

func (a *App) handleThemeUnpublish(w http.ResponseWriter, r *http.Request) {
	iid, ok := instID(r.PathValue("id"))
	if !ok {
		jsonErr(w, 404, "unknown theme")
		return
	}
	err := a.inst.Update(func(d *InstanceData) error {
		i, ok := findIn(d.Themes, iid)
		if !ok {
			return errNoTheme
		}
		d.Themes = append(d.Themes[:i:i], d.Themes[i+1:]...)
		if d.DefaultTheme == iid {
			d.DefaultTheme = ""
		}
		return nil
	})
	if err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.audit(r, "unpublish-theme", iid)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleDefaultTheme sets the instance default ("" = back to ui.default_theme). Only built-in or published themes.
func (a *App) handleDefaultTheme(w http.ResponseWriter, r *http.Request) {
	dec := json.NewDecoder(io.LimitReader(r.Body, 256))
	dec.DisallowUnknownFields()
	var in struct {
		Theme string `json:"theme"`
	}
	if err := dec.Decode(&in); err != nil || (in.Theme != "" && !themeIDRe.MatchString(in.Theme)) {
		jsonErr(w, 400, "invalid theme")
		return
	}
	err := a.inst.Update(func(d *InstanceData) error {
		if in.Theme != "" && !validTheme(in.Theme) {
			if _, ok := findIn(d.Themes, in.Theme); !ok {
				return errNoTheme
			}
		}
		d.DefaultTheme = in.Theme
		return nil
	})
	if err != nil {
		a.themeErr(w, r, err)
		return
	}
	a.audit(r, "default-theme", def(in.Theme, "-"))
	writeJSON(w, 200, map[string]string{"default": a.defaultThemeID()})
}
