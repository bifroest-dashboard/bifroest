// SPDX-License-Identifier: AGPL-3.0-only

package app

// Per-user display settings (theme choice, circuit background, status column) in users/<uid>/ui.json. Author: Capri
//
// Server-side on purpose: the whole UI sits behind the login, so there is no anonymous view that would need a
// per-browser fallback. The server writes the body classes straight into index.html, so the chosen look is there on
// the first paint (no flash of the default theme, no inline script, CSP unchanged) and is the same on every device.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type UIPrefs struct {
	Theme   string `json:"theme"`
	Circuit bool   `json:"circuit"`
	// ShowStatus: status column, status pill and tile dots (default on; nil = on). When off the frontend
	// does not poll /api/status at all.
	ShowStatus *bool `json:"show_status,omitempty"`
	// ShowClock: the clock, greeting and date above the search (default on; nil = on). Off saves vertical space.
	ShowClock *bool `json:"show_clock,omitempty"`
	// Search: "" = full search bar, "compact" = small bar right above the services,
	// "header" = slim field in the header row that grows while in use, "off" = hidden until typing.
	Search string `json:"search,omitempty"`
	// Lang: en | de; empty = automatic (Accept-Language, then ui.default_language).
	Lang string `json:"lang,omitempty"`
}

func (p UIPrefs) StatusOn() bool { return p.ShowStatus == nil || *p.ShowStatus }

func (p UIPrefs) ClockOn() bool { return p.ShowClock == nil || *p.ShowClock }

// defaultUI: no theme chosen ("" = the instance default theme, resolved per request).
func (u *UIStore) defaultUI() UIPrefs { return UIPrefs{Circuit: true} }

// valid only checks the shape of the theme id; whether the theme exists is resolved at use (see effectiveTheme).
func (p UIPrefs) valid() bool {
	return (p.Theme == "" || themeIDRe.MatchString(p.Theme)) && (p.Lang == "" || validLang(p.Lang)) &&
		(p.Search == "" || p.Search == "compact" || p.Search == "header" || p.Search == "off")
}

// BodyClass is the class attribute value for <body>. Theme colours come from /theme.css, not from classes.
func (p UIPrefs) BodyClass() string {
	var c []string
	if p.Circuit {
		c = append(c, "bg-circuit")
	}
	if !p.StatusOn() {
		c = append(c, "no-status")
	}
	if !p.ClockOn() {
		c = append(c, "no-clock")
	}
	if p.Search != "" {
		c = append(c, "search-"+p.Search) // only the validated values reach this
	}
	return strings.Join(c, " ")
}

type UIStore struct {
	mu   sync.Mutex
	path string
	logf func(string, ...any)
}

func NewUIStore(dir string, logf func(string, ...any)) *UIStore {
	return &UIStore{path: filepath.Join(dir, "ui.json"), logf: logf}
}

// Get never fails: a missing or broken file means the defaults (logged once per read).
func (u *UIStore) Get() UIPrefs {
	u.mu.Lock()
	defer u.mu.Unlock()
	b, err := os.ReadFile(u.path)
	if errors.Is(err, os.ErrNotExist) {
		return u.defaultUI()
	}
	var p UIPrefs
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil || !p.valid() {
		u.logf("ui: ui.json unreadable or invalid, using defaults")
		return u.defaultUI()
	}
	return p
}

func (u *UIStore) Set(p UIPrefs) error {
	if !p.valid() {
		return fmt.Errorf("unknown theme")
	}
	b, _ := json.MarshalIndent(p, "", "  ")
	u.mu.Lock()
	defer u.mu.Unlock()
	return acceptCommitted(atomicWrite(u.path, append(b, '\n'), 0o600), u.logf)
}

const indexBodyMarker = `<body class="bg-circuit">`

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(a.web, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p := user(r).UI.Get()
	b = bytes.Replace(b, []byte(indexBodyMarker), []byte(`<body class="`+p.BodyClass()+`">`), 1)
	b = a.i18n.render(b, a.langFor(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write(b)
}

// uiPayload: theme is the effective theme id (the choice, or the instance default when none/unavailable);
// theme_choice is the stored choice ("" = follow the instance default).
func (a *App) uiPayload(r *http.Request, p UIPrefs) map[string]any {
	return map[string]any{"theme": a.effectiveTheme(user(r)).ID, "theme_choice": p.Theme, "circuit": p.Circuit,
		"show_status": p.StatusOn(), "show_clock": p.ClockOn(), "search": def(p.Search, "full"), "lang": def(p.Lang, "auto"), "lang_effective": a.langFor(r)}
}

func (a *App) handlePutUI(w http.ResponseWriter, r *http.Request) {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1024))
	dec.DisallowUnknownFields()
	var in struct {
		UIPrefs
		// Theme: absent = keep the stored choice, "" = follow the instance default. Only an explicit choice is
		// stored, so a later change of the instance default reaches every user who never picked a theme.
		Theme *string `json:"theme"`
		Lang  *string `json:"lang"` // absent = keep, "auto" = automatic
		// Search: absent = keep, "full" = default bar
		Search *string `json:"search"`
	}
	if err := dec.Decode(&in); err != nil {
		jsonErr(w, 400, "invalid settings")
		return
	}
	p := in.UIPrefs
	cur := user(r).UI.Get()
	p.Theme = cur.Theme
	if in.Theme != nil {
		p.Theme = *in.Theme
	}
	switch {
	case in.Lang == nil:
		p.Lang = cur.Lang
	case *in.Lang == "auto":
		p.Lang = ""
	case validLang(*in.Lang):
		p.Lang = *in.Lang
	default:
		jsonErr(w, 400, "invalid settings")
		return
	}
	switch {
	case in.Search == nil:
		p.Search = cur.Search
	case *in.Search == "full":
		p.Search = ""
	default:
		p.Search = *in.Search
	}
	if !p.valid() {
		jsonErr(w, 400, "invalid settings")
		return
	}
	if _, ok := a.findTheme(user(r), p.Theme); in.Theme != nil && p.Theme != "" && !ok {
		jsonErr(w, 400, "invalid settings")
		return
	}
	if p.ShowStatus == nil { // older clients send only theme + circuit: keep the current choice
		p.ShowStatus = cur.ShowStatus
	}
	if p.ShowStatus != nil && *p.ShowStatus {
		p.ShowStatus = nil // default on is stored as absent
	}
	if p.ShowClock == nil { // absent = keep the current choice (older clients do not know the switch)
		p.ShowClock = cur.ShowClock
	}
	if p.ShowClock != nil && *p.ShowClock {
		p.ShowClock = nil
	}
	if err := user(r).UI.Set(p); err != nil {
		a.logf("ui: write failed: %v", err)
		jsonErr(w, 500, "could not save")
		return
	}
	a.logf("ui: saved theme=%s circuit=%t status=%t clock=%t search=%s lang=%s by %s", p.Theme, p.Circuit, p.StatusOn(), p.ClockOn(), def(p.Search, "full"), def(p.Lang, "auto"), sess(r).User)
	writeJSON(w, 200, a.uiPayload(r, p))
}
