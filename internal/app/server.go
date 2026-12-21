// SPDX-License-Identifier: AGPL-3.0-only

package app

// HTTP routes, security headers, auth gate, CSRF and rate limits. Author: Capri

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// buildCSP: form-action must allow the IdP origin, because the login form's redirect chain ends there.
func buildCSP(issuerOrigin string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; " +
		"connect-src 'self'; form-action 'self' " + issuerOrigin + "; frame-ancestors 'none'; base-uri 'none'"
}

type App struct {
	set     Settings
	csp     string
	idp     string // idpBinding of the configured issuer + client id; sessions must carry the same
	users   *Users
	inst    *Instance
	sources *Sources
	secS    *Sealer    // instance-secrets: sealed source secrets in instance.json
	srcMu   sync.Mutex // serializes status source changes (instance.json + secrets + pollers)
	prov    *Provider
	sess    *Sealer
	flow    *Sealer
	fetch   *http.Client
	now     func() time.Time
	logger  *log.Logger
	authRL  *limiter
	editRL  *limiter
	adminRL *limiter
	bulk    chan struct{} // bounds concurrent exports/imports (memory)
	web     fs.FS
	i18n    *catalogs
	lib     *IconLibrary
	libRL   *limiter // icon library search + previews (a search shows up to 40 previews)
}

// logf writes one log line. Values in it can come from users or the identity provider (names, link titles,
// hosts), so control characters are replaced: nobody can forge extra log lines or terminal escapes.
func (a *App) logf(f string, args ...any) { a.logger.Print(logSafe(fmt.Sprintf(f, args...))) }

func logSafe(s string) string {
	// explicit newline replacement first (the form static analysers recognise), then every other control char
	s = strings.NewReplacer("\n", "_", "\r", "_").Replace(s)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return '_'
		}
		return r
	}, s)
}

// ---------- rate limiting (fixed window per client) ----------

type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	start  time.Time
	counts map[string]int
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, counts: map[string]int{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window {
		l.start, l.counts = now, map[string]int{}
	}
	l.counts[key]++
	return l.counts[key] <= l.max
}

// trustedProxies: peers whose X-Real-IP header is believed (server.trusted_proxies; only used for logs and rate limits).
// Default: loopback only (a proxy elsewhere must be configured explicitly).
var trustedProxies = mustPrefixes("127.0.0.0/8", "::1/128")

func mustPrefixes(ps ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

func trustedPeer(ap netip.Addr) bool {
	for _, p := range trustedProxies {
		if p.Contains(ap) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ap, err := netip.ParseAddr(host); err == nil && trustedPeer(ap.Unmap()) {
		if xr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
			return xr.String()
		}
	}
	return host
}

// ---------- helpers ----------

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.ResponseWriter.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (a *App) allowedHost(h string) bool {
	h = strings.ToLower(h)
	for _, x := range a.set.Hosts {
		if h == x {
			return true
		}
	}
	return false
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", a.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store")
		sw := &statusWriter{ResponseWriter: w}
		start := time.Now()
		next.ServeHTTP(sw, r)
		quiet := r.URL.Path == "/healthz" || r.URL.Path == "/api/status" || strings.HasPrefix(r.URL.Path, "/assets/") || strings.HasPrefix(r.URL.Path, "/icons/")
		if sw.code >= 400 || !quiet {
			// path only: never query strings (OAuth codes/state), cookies or tokens
			a.logf("http %s %s %d %dms", r.Method, r.URL.Path, sw.code, time.Since(start).Milliseconds())
		}
	})
}

// ---------- session ----------

// session opens the cookie and resolves the user strictly from its sealed UID. A session whose generation
// differs from the user's current one (admin ended all sessions) or whose user was deleted is invalid.
func (a *App) session(r *http.Request) (*Session, *User) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, nil
	}
	var s Session
	if a.sess.Open(c.Value, sessionCookie, &s) != nil {
		return nil, nil
	}
	now := a.now().Unix()
	if s.Exp <= now || now-s.Login > int64(a.set.SessionMaxAge.Seconds()) || s.Sub == "" || s.CSRF == "" || !uidRe.MatchString(s.UID) ||
		s.Inc == "" || !secureEq(s.IdP, a.idp) {
		return nil, nil
	}
	u, err := a.users.Get(s.UID)
	if err != nil {
		if !errors.Is(err, ErrNoUser) {
			a.logf("users: load %s failed: %v", s.UID, err)
		}
		return nil, nil
	}
	if p := u.Profile(); p.SessionGen != s.Gen || p.Incarnation != s.Inc {
		return nil, nil
	}
	return &s, u
}

// maxSetCookie bounds the complete Set-Cookie header value; browsers drop cookies above ~4096 bytes.
const maxSetCookie = 4000

func (a *App) setSession(w http.ResponseWriter, s *Session) error {
	v, err := a.sess.Seal(s, sessionCookie)
	if err != nil {
		return err
	}
	c := &http.Cookie{Name: sessionCookie, Value: v, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(time.Until(time.Unix(s.Exp, 0)).Seconds())}
	if n := len(c.String()); n > maxSetCookie {
		return fmt.Errorf("session cookie too large (%d bytes)", n)
	}
	http.SetCookie(w, c)
	return nil
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

type ctxKey struct{}

type reqAuth struct {
	s *Session
	u *User
}

func (a *App) requireAuth(api bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, u := a.session(r)
		if s == nil {
			if api {
				jsonErr(w, http.StatusUnauthorized, "login required")
			} else {
				http.Redirect(w, r, "/auth/login", http.StatusFound)
			}
			return
		}
		now := a.now()
		if now.Unix()-s.Renewed > 600 { // sliding idle window, capped at session.max_age since login
			exp := now.Add(sessionIdle).Unix()
			if max := s.Login + int64(a.set.SessionMaxAge.Seconds()); exp > max {
				exp = max
			}
			s.Exp, s.Renewed = exp, now.Unix()
			_ = a.setSession(w, s)
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, reqAuth{s, u})))
	}
}

func sess(r *http.Request) *Session { v, _ := r.Context().Value(ctxKey{}).(reqAuth); return v.s }

// user is the session's own user; handlers never take a user id from the request (except admin endpoints).
func user(r *http.Request) *User { v, _ := r.Context().Value(ctxKey{}).(reqAuth); return v.u }

// requireAdmin: the admin flag is evaluated at login and lives in the sealed session.
func (a *App) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := sess(r)
		if s == nil || !s.Admin {
			uid := ""
			if s != nil {
				uid = s.UID
			}
			a.logf("admin: denied %s %s by=%s ip=%s", r.Method, r.URL.Path, uid, clientIP(r))
			jsonErr(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

// requireCSRF: token header + exact Origin + same-origin fetch metadata + content type.
func (a *App) requireCSRF(next http.HandlerFunc, multipart bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := sess(r)
		deny := func(reason string) {
			a.logf("csrf: denied %s %s reason=%s ip=%s", r.Method, r.URL.Path, reason, clientIP(r))
			jsonErr(w, http.StatusForbidden, "forbidden")
		}
		if !a.allowedHost(r.Host) {
			deny("host")
			return
		}
		if r.Header.Get("Origin") != "https://"+strings.ToLower(r.Host) {
			deny("origin")
			return
		}
		if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" {
			deny("fetch-site")
			return
		}
		if !CheckCSRF(s, r.Header.Get("X-CSRF-Token")) {
			deny("token")
			return
		}
		if r.Method != http.MethodGet {
			mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if !(mt == "application/json" || (multipart && mt == "multipart/form-data")) {
				deny("content-type")
				return
			}
		}
		next(w, r)
	}
}

func (a *App) limit(l *limiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(clientIP(r), a.now()) {
			a.logf("ratelimit: %s %s ip=%s", r.Method, r.URL.Path, clientIP(r))
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// ---------- routes ----------

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("GET /auth/login", a.limit(a.authRL, a.handleLogin))
	mux.HandleFunc("GET /auth/callback", a.limit(a.authRL, a.handleCallback))
	mux.HandleFunc("POST /auth/logout", a.limit(a.authRL, a.requireAuth(true, a.requireCSRF(a.handleLogout, false))))
	mux.HandleFunc("GET /auth/logged-out", a.staticPage("public/logged-out.html"))
	mux.HandleFunc("GET /auth/pub.css", a.asset("public/pub.css"))
	mux.HandleFunc("GET /{$}", a.requireAuth(false, a.handleIndex))
	// logo (favicon) and font are public: browsers fetch the favicon on the public pages too; app code and
	// styles stay behind the session
	authAsset := a.requireAuth(true, a.handleAsset)
	mux.HandleFunc("GET /assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		if publicAssets[r.PathValue("name")] {
			a.handleAsset(w, r)
			return
		}
		authAsset(w, r)
	})
	mux.HandleFunc("GET /i18n/{file}", a.requireAuth(true, a.handleCatalog))
	mux.HandleFunc("GET /icons/{name}", a.requireAuth(true, a.handleIcon))
	mux.HandleFunc("GET /api/me", a.requireAuth(true, a.handleMe))
	mux.HandleFunc("GET /api/links", a.requireAuth(true, a.handleLinks))
	// status: filtered per session (admin flag + groups) on the server; see StatusResponse
	mux.HandleFunc("GET /api/status", a.requireAuth(true, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.sources.Status(newViewer(sess(r))))
	}))
	mux.HandleFunc("GET /api/monitors", a.requireAuth(true, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.sources.Monitors(newViewer(sess(r))))
	}))
	// own dashboard (every user edits their own data; resolved from the session only)
	get := func(h http.HandlerFunc) http.HandlerFunc { return a.limit(a.editRL, a.requireAuth(true, h)) }
	mut := func(h http.HandlerFunc, mp bool) http.HandlerFunc {
		return a.limit(a.editRL, a.requireAuth(true, a.requireCSRF(h, mp)))
	}
	mux.HandleFunc("GET /api/dashboard", get(a.handleGetDashboard))
	mux.HandleFunc("PUT /api/dashboard", mut(a.handlePutDashboard, false))
	mux.HandleFunc("POST /api/icons", mut(a.handleIconUpload, true))
	mux.HandleFunc("GET /api/icons/library", a.limit(a.libRL, a.requireAuth(true, a.handleLibrarySearch)))
	mux.HandleFunc("GET /api/icons/library/preview/{slug}", a.limit(a.libRL, a.requireAuth(true, a.handleLibraryPreview)))
	mux.HandleFunc("GET /api/backups", get(a.handleBackups))
	mux.HandleFunc("POST /api/backups/{name}/restore", mut(a.handleRestore, false))
	mux.HandleFunc("PUT /api/ui", mut(a.handlePutUI, false))
	mux.HandleFunc("GET /theme.css", a.requireAuth(true, a.handleThemeCSS))
	mux.HandleFunc("GET /api/themes", get(a.handleThemes))
	mux.HandleFunc("POST /api/themes", mut(a.handleThemeCreate, false))
	mux.HandleFunc("PUT /api/themes/{id}", mut(a.handleThemeUpdate, false))
	mux.HandleFunc("DELETE /api/themes/{id}", mut(a.handleThemeDelete, false))
	mux.HandleFunc("GET /api/export", get(a.handleExport))
	mux.HandleFunc("POST /api/import", mut(a.handleImport, false))
	// instance administration
	aget := func(h http.HandlerFunc) http.HandlerFunc {
		return a.limit(a.adminRL, a.requireAuth(true, a.requireAdmin(h)))
	}
	amut := func(h http.HandlerFunc) http.HandlerFunc {
		return a.limit(a.adminRL, a.requireAuth(true, a.requireAdmin(a.requireCSRF(h, false))))
	}
	mux.HandleFunc("GET /api/admin/users", aget(a.handleAdminUsers))
	mux.HandleFunc("POST /api/admin/users/{uid}/logout", amut(a.handleAdminLogout))
	mux.HandleFunc("DELETE /api/admin/users/{uid}", amut(a.handleAdminDelete))
	mux.HandleFunc("GET /api/admin/users/{uid}/export", aget(a.handleAdminExport))
	mux.HandleFunc("PUT /api/admin/template", amut(a.handleSetTemplate))
	mux.HandleFunc("DELETE /api/admin/template", amut(a.handleClearTemplate))
	mux.HandleFunc("GET /api/admin/sources", aget(a.handleAdminSources))
	mux.HandleFunc("POST /api/admin/sources", amut(a.handleAdminSourceCreate))
	mux.HandleFunc("PUT /api/admin/sources/{id}", amut(a.handleAdminSourceUpdate))
	mux.HandleFunc("DELETE /api/admin/sources/{id}", amut(a.handleAdminSourceDelete))
	mux.HandleFunc("POST /api/admin/sources/{id}/test", amut(a.handleAdminSourceTest))
	mux.HandleFunc("PUT /api/admin/source-order", amut(a.handleAdminSourceOrder))
	mux.HandleFunc("PUT /api/admin/themes/{id}/publish", amut(a.handleThemePublish))
	mux.HandleFunc("DELETE /api/admin/themes/{id}/publish", amut(a.handleThemeUnpublish))
	mux.HandleFunc("PUT /api/admin/default-theme", amut(a.handleDefaultTheme))
	mux.HandleFunc("/api/admin/", aget(func(w http.ResponseWriter, r *http.Request) { jsonErr(w, http.StatusNotFound, "not found") }))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			jsonErr(w, http.StatusNotFound, "not found")
			return
		}
		http.NotFound(w, r)
	})
	return a.securityHeaders(mux)
}

func (a *App) staticPage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(a.web, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(a.i18n.render(b, a.langFor(r)))
	}
}

var assetTypes = map[string]string{".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".woff2": "font/woff2", ".svg": "image/svg+xml", ".png": "image/png"}

func (a *App) asset(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(a.web, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		ext := name[strings.LastIndex(name, "."):]
		sum := sha256.Sum256(b)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		w.Header().Set("Content-Type", assetTypes[ext])
		w.Header().Set("Cache-Control", "private, no-cache") // revalidate: new image = new assets at once
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write(b)
	}
}

// publicAssets are served without a session (non-sensitive, needed by the public pages and as favicon).
var publicAssets = map[string]bool{"logo.svg": true, "inter.woff2": true}

func (a *App) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	allowed := map[string]bool{"app.css": true, "app.js": true, "edit.js": true, "admin.js": true, "sources.js": true, "themes.js": true, "i18n.js": true, "inter.woff2": true, "logo.svg": true, "circuit.svg": true}
	if !allowed[name] {
		jsonErr(w, 404, "not found")
		return
	}
	a.asset("assets/"+name)(w, r)
}

// ---------- OIDC handlers ----------

func (a *App) redirectURI(r *http.Request) (string, bool) {
	if !a.allowedHost(r.Host) {
		return "", false
	}
	return "https://" + strings.ToLower(r.Host) + "/auth/callback", true
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	ru, ok := a.redirectURI(r)
	if !ok {
		a.logf("auth: login on unknown host refused")
		http.Error(w, "unknown host", http.StatusMisdirectedRequest)
		return
	}
	d, err := a.prov.Discovery(r.Context())
	if err != nil {
		a.logf("auth: discovery failed: %v", err)
		http.Error(w, a.msg(r, "srv.idp_unreachable"), http.StatusBadGateway)
		return
	}
	f := authFlow{State: randToken(32), Nonce: randToken(32), Verifier: randToken(48), Redirect: ru,
		Exp: a.now().Add(authFlowTTL).Unix()}
	v, err := a.flow.Seal(f, authCookie)
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: authCookie, Value: v, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(authFlowTTL.Seconds())})
	au, err := url.Parse(d.AuthURL)
	if err != nil {
		a.logf("auth: invalid authorization_endpoint: %v", err)
		http.Error(w, a.msg(r, "srv.idp_unreachable"), http.StatusBadGateway)
		return
	}
	// the endpoint may already carry query parameters (RFC 6749 §3.1): merge, ours win
	q := au.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": a.prov.ClientID, "redirect_uri": ru,
		"scope": strings.Join(a.set.Scopes, " "), "state": f.State, "nonce": f.Nonce,
		"code_challenge": pkceChallenge(f.Verifier), "code_challenge_method": "S256"} {
		q.Set(k, v)
	}
	au.RawQuery, au.Fragment = q.Encode(), ""
	http.Redirect(w, r, au.String(), http.StatusFound)
}

func (a *App) deny(w http.ResponseWriter, r *http.Request, reason, user string) {
	clearCookie(w, authCookie)
	a.logf("auth: denied reason=%s user=%q ip=%s", reason, user, clientIP(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	b, _ := fs.ReadFile(a.web, "public/denied.html")
	w.Write(a.i18n.render(b, a.langFor(r)))
}

func (a *App) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := r.Cookie(authCookie)
	if err != nil {
		a.deny(w, r, "no-flow-cookie", "")
		return
	}
	var f authFlow
	if a.flow.Open(c.Value, authCookie, &f) != nil || f.Exp < a.now().Unix() {
		a.deny(w, r, "flow-expired", "")
		return
	}
	if e := q.Get("error"); e != "" {
		a.deny(w, r, "provider-error", "")
		return
	}
	if iss := q.Get("iss"); iss != "" && iss != a.prov.Issuer { // RFC 9207: exact match
		a.deny(w, r, "iss-param", "")
		return
	}
	if !secureEq(q.Get("state"), f.State) {
		a.deny(w, r, "state", "")
		return
	}
	ru, ok := a.redirectURI(r)
	if !ok || ru != f.Redirect {
		a.deny(w, r, "redirect-host", "")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		a.deny(w, r, "code", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	idt, access, err := a.prov.Exchange(ctx, code, f.Redirect, f.Verifier)
	if err != nil {
		a.logf("auth: token exchange failed: %v", err)
		a.deny(w, r, "exchange", "")
		return
	}
	cl, err := a.prov.VerifyIDToken(ctx, idt, f.Nonce)
	if err != nil {
		a.deny(w, r, "id-token:"+strings.ReplaceAll(err.Error(), " ", "-"), "")
		return
	}
	groups, hasGroups := groupList(cl.Raw[a.set.GroupsClaim])
	user := claimString(cl.Raw[a.set.UsernameClaim])
	name := claimString(cl.Raw[a.set.NameClaim])
	if !hasGroups || user == "" || name == "" {
		if ui, err := a.prov.Userinfo(ctx, access); err == nil {
			// userinfo only counts when it describes the same subject as the verified ID token
			if rawClaimString(ui["sub"]) == cl.Sub { // exact, no trimming
				if !hasGroups {
					groups, hasGroups = groupList(ui[a.set.GroupsClaim])
				}
				if user == "" {
					user = claimString(ui[a.set.UsernameClaim])
				}
				if name == "" {
					name = claimString(ui[a.set.NameClaim])
				}
			}
		}
	}
	if len(groups) > maxTokenGroups {
		a.deny(w, r, "too-many-groups", user)
		return
	}
	user, name = clip(user, 100), clip(name, 100)
	admin := a.set.AdminGroup != "" && contains(groups, a.set.AdminGroup)
	if !a.set.AllowAllUsers && !admin && !(a.set.UserGroup != "" && contains(groups, a.set.UserGroup)) {
		a.deny(w, r, "group", user)
		return
	}
	uid := UserID(a.set.Issuer, cl.Sub)
	u, err := a.users.Login(uid, user, name, admin)
	if err != nil {
		a.logf("auth: user setup failed uid=%s: %v", uid, err)
		http.Error(w, "internal error", 500)
		return
	}
	now := a.now()
	p := u.Profile()
	s := &Session{UID: uid, Gen: p.SessionGen, Inc: p.Incarnation, IdP: a.idp, Sub: cl.Sub, User: user, Name: name, Admin: admin,
		Login: now.Unix(), Exp: now.Add(sessionIdle).Unix(), Renewed: now.Unix(), CSRF: randToken(32)}
	a.fitSessionGroups(s, groups)
	if err := a.setSession(w, s); err != nil {
		a.logf("auth: session cookie not set uid=%s: %v", uid, err)
		a.deny(w, r, "session-cookie", user)
		return
	}
	clearCookie(w, authCookie)
	a.logf("auth: login ok user=%q uid=%s admin=%t ip=%s", user, uid, admin, clientIP(r))
	http.Redirect(w, r, "/", http.StatusFound)
}

const (
	maxSessionGroups = 100
	maxSessionCookie = 3500 // bytes of the sealed cookie value; browsers cap a cookie at ~4 KB
	maxTokenGroups   = 2000 // more groups from the IdP than this: the login is refused
)

// fitSessionGroups stores the user's groups (max 100, each max 200 chars; longer names are skipped, no source
// can refer to them) in the session. If there are more than 100 or the sealed cookie would grow beyond
// ~3.5 KB, only the access groups and groups some status source refers to are kept, chosen from the full
// list and in that order of priority, so visibility still works; new sources then need a fresh login.
func (a *App) fitSessionGroups(s *Session, groups []string) {
	seen := map[string]bool{}
	var all []string
	for _, g := range groups {
		if g == "" || len(g) > maxGroupName || seen[g] || !validText(g, maxGroupName) {
			continue
		}
		seen[g] = true
		all = append(all, g)
	}
	s.Groups = all
	if len(all) <= maxSessionGroups && a.cookieLen(s) <= maxSessionCookie {
		return
	}
	rel := relevantGroups(a.sourceConfigs())
	var keep []string
	for _, g := range all { // own access groups first
		if g == a.set.AdminGroup || g == a.set.UserGroup {
			keep = append(keep, g)
		}
	}
	for _, g := range all {
		if rel[g] && g != a.set.AdminGroup && g != a.set.UserGroup {
			keep = append(keep, g)
		}
	}
	if len(keep) > maxSessionGroups {
		keep = keep[:maxSessionGroups]
	}
	s.Groups = keep
	for len(s.Groups) > 0 && a.cookieLen(s) > maxSessionCookie {
		s.Groups = s.Groups[:len(s.Groups)-1]
	}
	a.logf("auth: %d groups do not fit into the session, kept %d relevant uid=%s", len(all), len(s.Groups), s.UID)
}

func (a *App) cookieLen(s *Session) int {
	v, err := a.sess.Seal(s, sessionCookie)
	if err != nil {
		return 1 << 30
	}
	return len(v)
}

func secureEq(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, sessionCookie)
	a.logf("auth: logout user=%q", sess(r).User)
	writeJSON(w, 200, map[string]string{"redirect": "/auth/logged-out"})
}
