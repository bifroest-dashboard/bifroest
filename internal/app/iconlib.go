// SPDX-License-Identifier: AGPL-3.0-only

package app

// Icon library: a dashboard-icons compatible mirror (default: homarr-labs/dashboard-icons via jsDelivr) with the
// layout <base>/svg/<slug>.svg, <base>/png/<slug>.png, <base>/webp/<slug>.webp and an index <base>/tree.json
// ({"svg": ["a.svg", …], "png": […], "webp": […]}). Author: Capri
//
// The browser never talks to the library: search runs on a cached index and previews are proxied (validated,
// size-capped, cached on disk), so the CSP stays img-src 'self'. Requests to the default origin keep every SSRF
// rule of the URL fetch (https:443, public addresses only, redirects re-checked). An admin-configured
// library_url is trusted for exactly its own origin (it may be a LAN mirror); everything else stays blocked.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultIconLibraryURL = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons"
	libIndexFile          = "tree.json"
	libIndexMax           = 5 << 20
	libIndexTTL           = 24 * time.Hour
	libIndexRetry         = time.Minute // after a failed index download (no usable cache)
	libIndexMaxSlugs      = 20000
	libSearchMax          = 40
	libCacheMax           = 50 << 20 // previews + fetched icons on disk (LRU by mtime)
	libUpstreamParallel   = 4
)

// libFormats in preference order: SVG scales and is usually smallest; it is validated by CheckSVG like uploads.
var libFormats = []string{"svg", "png", "webp"}

var errLibraryOff = errors.New("icon library disabled")

type libEntry struct {
	slug string
	fmts map[string]bool
}

type LibHit struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type IconLibrary struct {
	base     string // no trailing slash
	custom   bool   // admin-set library_url: its origin is trusted even if private
	off      bool
	client   *http.Client
	dir      string // <data_dir>/cache/icons-library
	cacheMax int64
	now      func() time.Time
	logf     func(string, ...any)
	sem      chan struct{}

	mu      sync.Mutex // index state
	idx     []libEntry // sorted by slug
	idxBy   map[string]int
	idxAt   time.Time // when the index data was fetched (file mtime for the disk cache)
	failAt  time.Time
	loadMu  sync.Mutex // one index load at a time
	cacheMu sync.Mutex // icon cache directory
}

// NewIconLibrary wires the library from settings (no network access).
func NewIconLibrary(set *Settings, logf func(string, ...any)) *IconLibrary {
	base := strings.TrimRight(def(set.IconLibraryURL, DefaultIconLibraryURL), "/")
	sum := sha256.Sum256([]byte(base)) // one cache per library URL: switching mirrors never serves old files
	l := &IconLibrary{base: base, custom: base != DefaultIconLibraryURL, off: set.IconLibraryOff,
		dir:      filepath.Join(set.DataDir, "cache", "icons-library", hex.EncodeToString(sum[:6])),
		cacheMax: libCacheMax, now: time.Now, logf: logf,
		sem: make(chan struct{}, libUpstreamParallel)}
	if l.custom {
		l.client = trustedOriginClient(base)
	} else {
		l.client = NewSafeClient()
	}
	return l
}

func originOf(u *url.URL) string { return strings.ToLower(u.Scheme + "://" + u.Host) }

// trustedOriginClient: like NewSafeClient, but connections to the configured library host:port skip the
// public-address check (the admin chose it). Redirects may stay on that origin; anywhere else the full SSRF
// rules apply again (https:443, public addresses, checked at dial time).
func trustedOriginClient(base string) *http.Client {
	bu, _ := url.Parse(base)
	port := bu.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[bu.Scheme]
	}
	trusted := strings.ToLower(net.JoinHostPort(bu.Hostname(), port))
	origin := originOf(bu)
	plain := &net.Dialer{Timeout: 5 * time.Second}
	safe := &net.Dialer{Timeout: 5 * time.Second, Control: ssrfControl}
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns: 0, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.EqualFold(addr, trusted) {
				return plain.DialContext(ctx, network, addr)
			}
			return safe.DialContext(ctx, network, addr)
		}}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			if originOf(req.URL) == origin {
				return nil
			}
			return checkFetchURL(req.URL)
		}}
}

// get fetches <base>/<rel> with the library client; at most max bytes.
func (l *IconLibrary) get(ctx context.Context, rel string, max int64) ([]byte, error) {
	select {
	case l.sem <- struct{}{}:
		defer func() { <-l.sem }()
	case <-ctx.Done():
		return nil, errors.New("busy")
	}
	u, err := url.Parse(l.base + "/" + rel)
	if err != nil {
		return nil, errors.New("invalid url")
	}
	if !l.custom {
		if err := checkFetchURL(u); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bifroest-icon-library")
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, errors.New("fetch failed: " + safeErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("fetch failed: http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, errors.New("fetch failed while reading")
	}
	if int64(len(b)) > max {
		return nil, errors.New("response too large")
	}
	return b, nil
}

// ---------- index ----------

// parseLibIndex reads tree.json defensively: unknown keys, non-string entries, foreign extensions and invalid
// slugs are skipped; the result is capped at libIndexMaxSlugs. An index without any usable slug is an error.
func parseLibIndex(b []byte) ([]libEntry, error) {
	if len(b) > libIndexMax {
		return nil, errors.New("index too large")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, errors.New("index: not a json object")
	}
	by := map[string]map[string]bool{}
	for _, f := range libFormats {
		var list []json.RawMessage
		if json.Unmarshal(raw[f], &list) != nil {
			continue
		}
		for _, item := range list {
			var name string
			if json.Unmarshal(item, &name) != nil {
				continue
			}
			slug, ok := strings.CutSuffix(name, "."+f)
			if !ok || !slugRe.MatchString(slug) {
				continue
			}
			if by[slug] == nil {
				if len(by) >= libIndexMaxSlugs {
					continue
				}
				by[slug] = map[string]bool{}
			}
			by[slug][f] = true
		}
	}
	if len(by) == 0 {
		return nil, errors.New("index: no icons")
	}
	out := make([]libEntry, 0, len(by))
	for s, f := range by {
		out = append(out, libEntry{slug: s, fmts: f})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].slug < out[j].slug })
	return out, nil
}

func (l *IconLibrary) setIndex(e []libEntry, at time.Time) {
	by := make(map[string]int, len(e))
	for i, x := range e {
		by[x.slug] = i
	}
	l.mu.Lock()
	l.idx, l.idxBy, l.idxAt = e, by, at
	l.mu.Unlock()
}

// index returns the slug index: memory (fresh), else the disk cache (fresh), else a download; a failed download
// falls back to any stale copy so search keeps working while the library is unreachable.
func (l *IconLibrary) index(ctx context.Context) ([]libEntry, error) {
	if l.off {
		return nil, errLibraryOff
	}
	fresh := func() ([]libEntry, bool) {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.idx, l.idx != nil && l.now().Sub(l.idxAt) < libIndexTTL
	}
	if e, ok := fresh(); ok {
		return e, nil
	}
	l.loadMu.Lock()
	defer l.loadMu.Unlock()
	if e, ok := fresh(); ok {
		return e, nil
	}
	path := filepath.Join(l.dir, libIndexFile)
	if st, err := os.Stat(path); err == nil && l.now().Sub(st.ModTime()) < libIndexTTL && st.Size() <= libIndexMax {
		if b, err := os.ReadFile(path); err == nil {
			if e, err := parseLibIndex(b); err == nil {
				l.setIndex(e, st.ModTime())
				return e, nil
			}
		}
	}
	l.mu.Lock()
	stale, failAt := l.idx, l.failAt
	l.mu.Unlock()
	if !failAt.IsZero() && l.now().Sub(failAt) < libIndexRetry {
		if stale != nil {
			return stale, nil
		}
		return nil, errors.New("icon library index unavailable")
	}
	b, err := l.get(ctx, libIndexFile, libIndexMax)
	var e []libEntry
	if err == nil {
		e, err = parseLibIndex(b)
	}
	if err != nil {
		l.logf("icons: library index failed: %v", err)
		l.mu.Lock()
		l.failAt = l.now()
		l.mu.Unlock()
		if stale == nil { // last resort: an expired disk copy
			if b, rerr := os.ReadFile(path); rerr == nil && len(b) <= libIndexMax {
				if old, perr := parseLibIndex(b); perr == nil {
					l.setIndex(old, time.Time{}) // retried after libIndexRetry
					return old, nil
				}
			}
			return nil, errors.New("icon library index unavailable")
		}
		return stale, nil
	}
	if err := os.MkdirAll(l.dir, 0o700); err == nil {
		if werr := acceptCommitted(atomicWrite(path, b, 0o600), l.logf); werr != nil {
			l.logf("icons: library index cache not written: %v", werr)
		}
	}
	l.dropOtherCaches()
	l.mu.Lock()
	l.failAt = time.Time{}
	l.mu.Unlock()
	l.setIndex(e, l.now())
	l.logf("icons: library index loaded (%d icons)", len(e))
	return e, nil
}

// dropOtherCaches removes caches of previously configured library URLs (siblings of l.dir).
func (l *IconLibrary) dropOtherCaches() {
	parent := filepath.Dir(l.dir)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() && e.Name() != filepath.Base(l.dir) && len(e.Name()) == 12 {
			os.RemoveAll(filepath.Join(parent, e.Name()))
		}
	}
}

// normQuery: lowercase, spaces/underscores to '-', only slug characters; "" if nothing usable is left.
func normQuery(q string) string {
	q = strings.ToLower(strings.TrimSpace(q))
	if len(q) > 64 {
		q = q[:64]
	}
	var b strings.Builder
	for _, r := range q {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '_' || r == '.':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// Search returns at most libSearchMax matches: exact, prefix, word prefix, then substring; shorter first.
func (l *IconLibrary) Search(ctx context.Context, q string) ([]LibHit, error) {
	idx, err := l.index(ctx)
	if err != nil {
		return nil, err
	}
	q = normQuery(q)
	if q == "" {
		return []LibHit{}, nil
	}
	type cand struct {
		e     libEntry
		score int
	}
	var cs []cand
	for _, e := range idx {
		s := e.slug
		switch {
		case s == q:
			cs = append(cs, cand{e, 0})
		case strings.HasPrefix(s, q):
			cs = append(cs, cand{e, 1})
		case strings.Contains(s, "-"+q):
			cs = append(cs, cand{e, 2})
		case strings.Contains(s, q):
			cs = append(cs, cand{e, 3})
		}
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].score != cs[j].score {
			return cs[i].score < cs[j].score
		}
		if len(cs[i].e.slug) != len(cs[j].e.slug) {
			return len(cs[i].e.slug) < len(cs[j].e.slug)
		}
		return cs[i].e.slug < cs[j].e.slug
	})
	if len(cs) > libSearchMax {
		cs = cs[:libSearchMax]
	}
	out := make([]LibHit, len(cs))
	for i, c := range cs {
		out[i] = LibHit{Slug: c.e.slug, Name: strings.ReplaceAll(c.e.slug, "-", " ")}
	}
	return out, nil
}

// ---------- icons ----------

// formatsFor: the formats to try for slug. Without a usable index all of them (the index is a hint only).
func (l *IconLibrary) formatsFor(slug string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	i, ok := l.idxBy[slug]
	if l.idx == nil || !ok {
		return libFormats
	}
	var out []string
	for _, f := range libFormats {
		if l.idx[i].fmts[f] {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return libFormats
	}
	return out
}

// Icon returns a validated icon for slug (SVG first, then PNG, then WebP) and its extension. Results are cached
// on disk, shared by previews and by "use this icon".
func (l *IconLibrary) Icon(ctx context.Context, slug string) ([]byte, string, error) {
	if l.off {
		return nil, "", errLibraryOff
	}
	if !slugRe.MatchString(slug) {
		return nil, "", errors.New("invalid slug")
	}
	if b, ext, ok := l.cached(slug); ok {
		return b, ext, nil
	}
	var last error = errors.New("not found")
	for _, f := range l.formatsFor(slug) {
		b, err := l.get(ctx, f+"/"+slug+"."+f, maxIconBytes)
		if err != nil {
			last = err
			continue
		}
		ext, err := SniffIcon(b)
		if err != nil {
			last = err
			continue
		}
		l.store(slug, ext, b)
		return b, ext, nil
	}
	return nil, "", last
}

func (l *IconLibrary) iconDir() string { return filepath.Join(l.dir, "icons") }

func (l *IconLibrary) cached(slug string) ([]byte, string, bool) {
	l.cacheMu.Lock()
	defer l.cacheMu.Unlock()
	for _, ext := range []string{"svg", "png", "webp", "jpg", "gif"} {
		p := filepath.Join(l.iconDir(), slug+"."+ext)
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxIconBytes {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if _, err := SniffIcon(b); err != nil { // never serve a damaged cache entry
			os.Remove(p)
			continue
		}
		now := l.now()
		os.Chtimes(p, now, now) // LRU: mtime = last use
		return b, ext, true
	}
	return nil, "", false
}

func (l *IconLibrary) store(slug, ext string, b []byte) {
	l.cacheMu.Lock()
	defer l.cacheMu.Unlock()
	if err := os.MkdirAll(l.iconDir(), 0o700); err != nil {
		return
	}
	if err := acceptCommitted(atomicWrite(filepath.Join(l.iconDir(), slug+"."+ext), b, 0o600), l.logf); err != nil {
		l.logf("icons: library cache write failed: %v", err)
		return
	}
	l.evictLocked()
}

// evictLocked trims the cache to 80 % of cacheMax, least recently used first.
func (l *IconLibrary) evictLocked() {
	ents, err := os.ReadDir(l.iconDir())
	if err != nil {
		return
	}
	type f struct {
		name string
		size int64
		mt   time.Time
	}
	var fs []f
	var total int64
	for _, e := range ents {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			fs = append(fs, f{e.Name(), info.Size(), info.ModTime()})
			total += info.Size()
		}
	}
	if total <= l.cacheMax {
		return
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].mt.Before(fs[j].mt) })
	for _, x := range fs {
		if total <= l.cacheMax*8/10 {
			break
		}
		if os.Remove(filepath.Join(l.iconDir(), x.name)) == nil {
			total -= x.size
		}
	}
}

// ---------- HTTP ----------

func (a *App) handleLibrarySearch(w http.ResponseWriter, r *http.Request) {
	if a.lib.off {
		jsonErr(w, http.StatusNotFound, a.msg(r, msgLibraryOff))
		return
	}
	q := r.URL.Query().Get("q")
	if len(q) > 200 {
		jsonErr(w, 400, "invalid query")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	hits, err := a.lib.Search(ctx, q)
	if err != nil {
		jsonErr(w, http.StatusBadGateway, a.msg(r, msgLibraryDown))
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=300")
	writeJSON(w, 200, map[string]any{"results": hits})
}

func (a *App) handleLibraryPreview(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if a.lib.off || !slugRe.MatchString(slug) {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	b, ext, err := a.lib.Icon(ctx, slug)
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", iconContentType("x."+ext))
	w.Header().Set("Cache-Control", "private, max-age=86400")
	if ext == "svg" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	w.Write(b)
}
