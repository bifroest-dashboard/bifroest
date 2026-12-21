// SPDX-License-Identifier: AGPL-3.0-only

package app

// i18n (EN/DE). Author: Capri
//
// Message catalogs are web/i18n/<lang>.json (flat keys, English is the source). The server
//   - picks the language per request: ui.json "lang" (en|de) > Accept-Language best match > ui.default_language,
//   - renders it into index.html and the public pages: <html lang="{{lang}}"> and {{t:key}} tokens are replaced
//     by HTML-escaped catalog texts, so the first paint is already in the right language (no inline script),
//   - serves the catalog as /i18n/<lang>.json for the frontend's t() helper (textContent only),
//   - translates the user-facing JSON error messages (srv.* keys).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var languages = []string{"en", "de"}

func validLang(l string) bool { return l == "en" || l == "de" }

type catalogs struct {
	msgs map[string]map[string]string // lang -> key -> text
	raw  map[string][]byte            // lang -> JSON as served
	etag map[string]string
}

var (
	tokenRe       = regexp.MustCompile(`\{\{t:([a-z0-9_.]+)\}\}`)
	placeholderRe = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
)

func loadCatalogs(fsys fs.FS) (*catalogs, error) {
	c := &catalogs{msgs: map[string]map[string]string{}, raw: map[string][]byte{}, etag: map[string]string{}}
	for _, l := range languages {
		b, err := fs.ReadFile(fsys, "i18n/"+l+".json")
		if err != nil {
			return nil, fmt.Errorf("i18n %s: %w", l, err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("i18n %s: %w", l, err)
		}
		sum := sha256.Sum256(b)
		c.msgs[l], c.raw[l], c.etag[l] = m, b, `"`+hex.EncodeToString(sum[:8])+`"`
	}
	return c, nil
}

// t returns the text for key in lang (falling back to English, then the key) with {name} placeholders filled from
// kv pairs ("name", value, ...).
func (c *catalogs) t(lang, key string, kv ...string) string {
	s, ok := c.msgs[lang][key]
	if !ok {
		if s, ok = c.msgs["en"][key]; !ok {
			s = key
		}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		s = strings.ReplaceAll(s, "{"+kv[i]+"}", kv[i+1])
	}
	return s
}

// render replaces {{lang}} and {{t:key}} tokens in an embedded HTML page; texts are HTML-escaped.
func (c *catalogs) render(page []byte, lang string) []byte {
	page = bytes.ReplaceAll(page, []byte("{{lang}}"), []byte(lang))
	return tokenRe.ReplaceAllFunc(page, func(m []byte) []byte {
		return []byte(html.EscapeString(c.t(lang, string(m[4:len(m)-2]))))
	})
}

// parseAcceptLanguage returns the supported language with the highest q (ties: first listed), or "".
func parseAcceptLanguage(h string) string {
	if len(h) > 1024 {
		h = h[:1024]
	}
	best, bestQ := "", 0.0
	for i, part := range strings.Split(h, ",") {
		if i >= 32 {
			break
		}
		f := strings.Split(strings.TrimSpace(part), ";")
		tag := strings.ToLower(strings.TrimSpace(f[0]))
		q := 1.0
		for _, p := range f[1:] {
			p = strings.TrimSpace(p)
			if v, ok := strings.CutPrefix(p, "q="); ok {
				x, err := strconv.ParseFloat(v, 64)
				if err != nil || x < 0 || x > 1 {
					x = 0
				}
				q = x
			}
		}
		primary, _, _ := strings.Cut(tag, "-")
		if !validLang(primary) || q <= 0 {
			continue
		}
		if q > bestQ {
			best, bestQ = primary, q
		}
	}
	return best
}

// langFor: the user's choice (ui.json lang) > Accept-Language > ui.default_language.
func (a *App) langFor(r *http.Request) string {
	if u := user(r); u != nil {
		if l := u.UI.Get().Lang; validLang(l) {
			return l
		}
	}
	if l := parseAcceptLanguage(r.Header.Get("Accept-Language")); l != "" {
		return l
	}
	if validLang(a.set.DefaultLanguage) {
		return a.set.DefaultLanguage
	}
	return "en"
}

// msg translates a server message key for the request's language.
func (a *App) msg(r *http.Request, key string, kv ...string) string {
	return a.i18n.t(a.langFor(r), key, kv...)
}

// userError carries a translatable message out of code that has no request (e.g. import parsing).
type userError struct {
	key string
	kv  []string
}

func (e *userError) Error() string { return e.key + " " + strings.Join(e.kv, " ") }

func uerr(key string, kv ...string) error { return &userError{key: key, kv: kv} }

// errText translates a userError, other errors are returned as is (technical validation details).
func (a *App) errText(r *http.Request, err error) string {
	var ue *userError
	if errors.As(err, &ue) {
		return a.msg(r, ue.key, ue.kv...)
	}
	return err.Error()
}

func (a *App) handleCatalog(w http.ResponseWriter, r *http.Request) {
	l := strings.TrimSuffix(r.PathValue("file"), ".json")
	if !validLang(l) || r.PathValue("file") != l+".json" {
		jsonErr(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", a.i18n.etag[l])
	if r.Header.Get("If-None-Match") == a.i18n.etag[l] {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(a.i18n.raw[l])
}

// placeholders lists the {name} placeholders of a text (sorted, unique) – used by the catalog tests.
func placeholders(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}
