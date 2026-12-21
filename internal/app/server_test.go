// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testHost = "dash.example.com"

type fakeIssuer struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	ec       *ecdsa.PrivateKey
	kid      string         // header kid override
	claims   map[string]any // overrides for the next token
	alg      string
	codes    map[string]string // code -> expected verifier challenge
	lastAuth url.Values
	userinfo map[string]any
	// discIssuer overrides the discovery document's issuer, authPath the authorization endpoint path
	// (may carry a query); jwksFail makes the JWKS endpoint fail.
	discIssuer string
	authPath   string
	jwksFail   bool
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeIssuer{key: k, ec: ec, alg: "RS256", codes: map[string]string{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss, ap := f.srv.URL, "/authorize"
		if f.discIssuer != "" {
			iss = f.discIssuer
		}
		if f.authPath != "" {
			ap = f.authPath
		}
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": f.srv.URL + ap,
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks", "userinfo_endpoint": f.srv.URL + "/userinfo"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		if f.jwksFail {
			http.Error(w, "down", 503)
			return
		}
		ecb, _ := f.ec.PublicKey.Bytes() // 0x04 || X || Y
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
				"n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())},
			{"kty": "EC", "kid": "e1", "use": "sig", "alg": "ES256", "crv": "P-256",
				"x": b64.EncodeToString(ecb[1:33]), "y": b64.EncodeToString(ecb[33:])}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, sec, ok := r.BasicAuth()
		if !ok || id != "bifroest-client" || sec != "s3cret" {
			http.Error(w, "bad client", 401)
			return
		}
		ch, known := f.codes[r.Form.Get("code")]
		if !known || pkceChallenge(r.Form.Get("code_verifier")) != ch || r.Form.Get("redirect_uri") != "https://"+testHost+"/auth/callback" {
			http.Error(w, "bad grant", 400)
			return
		}
		delete(f.codes, r.Form.Get("code"))
		json.NewEncoder(w).Encode(map[string]string{"id_token": f.token(f.lastAuth.Get("nonce")), "access_token": "at", "token_type": "Bearer"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at" || f.userinfo == nil {
			http.Error(w, "no", 401)
			return
		}
		json.NewEncoder(w).Encode(f.userinfo)
	})
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) token(nonce string) string {
	c := map[string]any{"iss": f.srv.URL, "sub": "sub-alice", "aud": "bifroest-client", "exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(), "nonce": nonce, "preferred_username": "alice", "name": "Alice Example", "groups": []string{"staff", "bifroest_user"}}
	for k, v := range f.claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	kid := "k1"
	if f.alg == "ES256" {
		kid = "e1"
	}
	if f.kid != "" {
		kid = f.kid
	}
	hdr, _ := json.Marshal(map[string]string{"alg": f.alg, "kid": kid, "typ": "JWT"})
	pl, _ := json.Marshal(c)
	in := b64.EncodeToString(hdr) + "." + b64.EncodeToString(pl)
	var sig []byte
	switch f.alg {
	case "RS256":
		sum := sha256.Sum256([]byte(in))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	case "ES256":
		sum := sha256.Sum256([]byte(in))
		r, ss, _ := ecdsa.Sign(rand.Reader, f.ec, sum[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
	case "HS256": // key confusion attempt: HMAC with the public modulus
		m := hmac.New(sha256.New, f.key.N.Bytes())
		m.Write([]byte(in))
		sig = m.Sum(nil)
	case "none":
	}
	return in + "." + b64.EncodeToString(sig)
}

type testEnv struct {
	t   *testing.T
	app *App
	h   http.Handler
	iss *fakeIssuer
	log *syncBuilder
	dir string
}

func testSettings(issuer string) Settings {
	return Settings{Hosts: []string{testHost}, PublicURL: "https://" + testHost, Issuer: issuer, ClientID: "bifroest-client",
		ClientSecret: "s3cret", Scopes: []string{"openid", "profile", "email", "groups"}, GroupsClaim: "groups",
		UsernameClaim: "preferred_username", NameClaim: "name", UserGroup: "bifroest_user", AdminGroup: "bifroest_admin",
		SessionMaxAge: 12 * time.Hour, DefaultLanguage: "en", DefaultTheme: "aurora",
		Limits: Limits{Links: 500, Categories: 50, IconsBytes: 20 << 20}}
}

// newEnv builds the real App (New) on a temp data dir; new users start from baseCfg as template.
func newEnv(t *testing.T) *testEnv {
	iss := newFakeIssuer(t)
	dir := t.TempDir()
	lb := &syncBuilder{}
	set := testSettings(iss.srv.URL)
	set.DataDir = dir
	a, err := New(&set, log.New(lb, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	a.authRL, a.editRL, a.adminRL = newLimiter(1000, time.Minute), newLimiter(1000, time.Minute), newLimiter(1000, time.Minute)
	a.prov = NewProvider(iss.srv.URL, "bifroest-client", "s3cret", iss.srv.Client())
	tpl := baseCfg()
	if err := a.inst.Update(func(d *InstanceData) error {
		d.Template = &Template{Categories: tpl.Categories, Links: tpl.Links}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return &testEnv{t: t, app: a, h: a.Handler(), iss: iss, log: lb, dir: dir}
}

// syncBuilder is a strings.Builder safe for concurrent log writes.
type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuilder) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func (e *testEnv) uid(sub string) string { return UserID(e.iss.srv.URL, sub) }

func (e *testEnv) do(method, path string, body io.Reader, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+testHost+path, body)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

// login runs the full code flow; mutate can tamper with the callback query. Returns callback response.
func (e *testEnv) login(mutate func(q url.Values)) *httptest.ResponseRecorder {
	w := e.do("GET", "/auth/login", nil, nil)
	if w.Code != 302 {
		e.t.Fatalf("login status %d", w.Code)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	e.iss.lastAuth = q
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("scope") != "openid profile email groups" {
		e.t.Fatalf("authorize query incomplete: %v", q)
	}
	e.iss.codes["code-1"] = q.Get("code_challenge")
	cb := url.Values{"code": {"code-1"}, "state": {q.Get("state")}, "iss": {e.iss.srv.URL}}
	if mutate != nil {
		mutate(cb)
	}
	return e.do("GET", "/auth/callback?"+cb.Encode(), nil, nil, cookie(w, authCookie))
}

func TestLoginRedirectsToIssuerWithPKCE(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/", nil, nil)
	if w.Code != 302 || w.Header().Get("Location") != "/auth/login" {
		t.Fatalf("anonymous / -> %d %s", w.Code, w.Header().Get("Location"))
	}
	w = e.do("GET", "/auth/login", nil, nil)
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, e.iss.srv.URL+"/authorize?") {
		t.Fatalf("location %s", loc)
	}
	c := cookie(w, authCookie)
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("auth cookie flags %+v", c)
	}
	// unknown Host header must not become a redirect_uri
	r := httptest.NewRequest("GET", "https://evil.example/auth/login", nil)
	rw := httptest.NewRecorder()
	e.h.ServeHTTP(rw, r)
	if rw.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign host login -> %d", rw.Code)
	}
}

func TestLoginSuccessAndSession(t *testing.T) {
	e := newEnv(t)
	w := e.login(nil)
	if w.Code != 302 || w.Header().Get("Location") != "/" {
		t.Fatalf("callback %d %s; log=%s", w.Code, w.Header().Get("Location"), e.log.String())
	}
	sc := cookie(w, sessionCookie)
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie %+v", sc)
	}
	if strings.Contains(sc.Value, "alice") {
		t.Fatal("session cookie not encrypted")
	}
	for _, p := range []string{"/", "/api/links", "/api/me", "/api/status", "/assets/app.js", "/assets/circuit.svg", "/assets/themes.js", "/theme.css"} {
		if r := e.do("GET", p, nil, nil, sc); r.Code != 200 {
			t.Errorf("%s -> %d", p, r.Code)
		}
	}
	udir := filepath.Join(e.dir, "users", e.uid("sub-alice"))
	if st, err := os.Stat(udir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("user dir: %v %v", st, err)
	}
	for _, f := range []string{"profile.json", "links.json"} {
		if st, err := os.Stat(filepath.Join(udir, f)); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(udir, "profile.json")); !strings.Contains(string(b), `"username": "alice"`) || strings.Contains(string(b), "sub-alice") {
		t.Fatalf("profile: %s", b)
	}
	// tampered cookie
	bad := *sc
	bad.Value = sc.Value[:len(sc.Value)-3] + "AAA"
	if r := e.do("GET", "/api/links", nil, nil, &bad); r.Code != 401 {
		t.Fatalf("tampered cookie -> %d", r.Code)
	}
}

func TestLoginRejections(t *testing.T) {
	cases := map[string]struct {
		claims map[string]any
		alg    string
		kid    string
		mut    func(q url.Values)
		pre    func(e *testEnv)
	}{
		"wrong nonce":            {claims: map[string]any{"nonce": "other"}},
		"wrong audience":         {claims: map[string]any{"aud": "someone-else"}},
		"multi aud no azp":       {claims: map[string]any{"aud": []string{"bifroest-client", "x"}}},
		"expired":                {claims: map[string]any{"exp": time.Now().Add(-10 * time.Minute).Unix()}},
		"future iat":             {claims: map[string]any{"iat": time.Now().Add(time.Hour).Unix()}},
		"wrong issuer":           {claims: map[string]any{"iss": "https://evil.example"}},
		"not in group":           {claims: map[string]any{"groups": []string{"staff"}}},
		"no groups at all":       {claims: map[string]any{"groups": nil}},
		"HS256 confusion":        {alg: "HS256"},
		"alg none":               {alg: "none"},
		"ES256 sig with RSA kid": {alg: "ES256", kid: "k1"},
		"RS256 sig with EC kid":  {alg: "RS256", kid: "e1"},
		"state mismatch":         {mut: func(q url.Values) { q.Set("state", "forged") }},
		"iss param mismatch":     {mut: func(q url.Values) { q.Set("iss", "https://evil.example") }},
		"provider error":         {mut: func(q url.Values) { q.Set("error", "access_denied") }},
		"missing sub":            {claims: map[string]any{"sub": nil}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.iss.claims = c.claims
			if c.alg != "" {
				e.iss.alg = c.alg
			}
			e.iss.kid = c.kid
			if c.pre != nil {
				c.pre(e)
			}
			w := e.login(c.mut)
			if w.Code != 403 || cookie(w, sessionCookie) != nil {
				t.Fatalf("expected 403 without session, got %d; log=%s", w.Code, e.log.String())
			}
			if ents, _ := os.ReadDir(filepath.Join(e.dir, "users")); len(ents) != 0 {
				t.Fatal("denied login created a user directory")
			}
			t.Logf("log: %s", strings.TrimSpace(e.log.String()))
			if !strings.Contains(e.log.String(), "auth: denied reason=") {
				t.Fatal("no denial log line")
			}
			body := w.Body.String()
			if strings.Contains(body, "cloud.example.com\"") || strings.Contains(body, "http://nas") {
				t.Fatal("denied page leaks links")
			}
		})
	}
}

func TestGroupsFromUserinfoFallback(t *testing.T) {
	e := newEnv(t)
	e.iss.claims = map[string]any{"groups": nil}
	e.iss.userinfo = map[string]any{"sub": "sub-alice", "groups": []string{"bifroest_user"}}
	if w := e.login(nil); w.Code != 302 {
		t.Fatalf("userinfo fallback: %d %s", w.Code, e.log.String())
	}
	e2 := newEnv(t)
	e2.iss.claims = map[string]any{"groups": nil}
	e2.iss.userinfo = map[string]any{"sub": "someone-else", "groups": []string{"bifroest_user"}}
	if w := e2.login(nil); w.Code != 403 {
		t.Fatal("userinfo with different sub accepted")
	}
}

func TestReplayedFlowCookieAndCode(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/auth/login", nil, nil)
	loc, _ := url.Parse(w.Header().Get("Location"))
	e.iss.lastAuth = loc.Query()
	e.iss.codes["c"] = loc.Query().Get("code_challenge")
	cb := "/auth/callback?" + url.Values{"code": {"c"}, "state": {loc.Query().Get("state")}}.Encode()
	if r := e.do("GET", cb, nil, nil, cookie(w, authCookie)); r.Code != 302 {
		t.Fatal("first callback failed")
	}
	if r := e.do("GET", cb, nil, nil, cookie(w, authCookie)); r.Code != 403 {
		t.Fatal("code replay accepted")
	}
	if r := e.do("GET", cb, nil, nil); r.Code != 403 {
		t.Fatal("callback without flow cookie accepted")
	}
}

func sessionFor(t *testing.T, e *testEnv) (*http.Cookie, string) {
	w := e.login(nil)
	sc := cookie(w, sessionCookie)
	if sc == nil {
		t.Fatalf("no session: %s", e.log.String())
	}
	var me struct{ CSRF string }
	json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
	return sc, me.CSRF
}

func TestAnonymousAccess(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/api/links", "/api/status", "/api/monitors", "/api/me", "/api/dashboard", "/api/backups", "/api/export",
		"/api/admin/users", "/api/admin/users/" + e.uid("sub-alice") + "/export", "/icons/cloud.webp", "/assets/app.js", "/assets/admin.js", "/assets/circuit.svg", "/assets/themes.js", "/theme.css", "/api/themes"} {
		if w := e.do("GET", p, nil, nil); w.Code != 401 {
			t.Errorf("%s -> %d", p, w.Code)
		}
	}
	for _, m := range [][2]string{{"PUT", "/api/dashboard"}, {"POST", "/api/import"}, {"PUT", "/api/ui"}, {"POST", "/api/icons"},
		{"PUT", "/api/admin/template"}, {"DELETE", "/api/admin/users/" + e.uid("sub-alice")}} {
		if w := e.do(m[0], m[1], strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"}); w.Code != 401 {
			t.Errorf("anon %s %s -> %d", m[0], m[1], w.Code)
		}
	}
	for _, p := range []string{"/healthz", "/auth/logged-out", "/auth/pub.css"} {
		if w := e.do("GET", p, nil, nil); w.Code != 200 {
			t.Errorf("%s -> %d", p, w.Code)
		}
	}
	w := e.do("GET", "/healthz", nil, nil)
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Frame-Options") != "DENY" ||
		w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("security headers missing: %v", w.Header())
	}
}

func TestDashboardCSRF(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	g := e.do("GET", "/api/dashboard", nil, nil, sc)
	var cfg struct {
		Config Config
		Etag   string
		CSRF   string
	}
	json.Unmarshal(g.Body.Bytes(), &cfg)
	if cfg.CSRF != tok || cfg.Etag == "" {
		t.Fatal("config GET lacks etag/csrf")
	}
	cfg.Config.Links[0].Title = "Cloud!"
	body, _ := json.Marshal(cfg.Config)
	good := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost, "Sec-Fetch-Site": "same-origin",
		"X-CSRF-Token": tok, "If-Match": cfg.Etag}
	variants := map[string]func(h map[string]string){
		"no token":       func(h map[string]string) { delete(h, "X-CSRF-Token") },
		"wrong token":    func(h map[string]string) { h["X-CSRF-Token"] = flipFirst(tok) },
		"no origin":      func(h map[string]string) { delete(h, "Origin") },
		"foreign origin": func(h map[string]string) { h["Origin"] = "https://evil.example" },
		"http origin":    func(h map[string]string) { h["Origin"] = "http://" + testHost },
		"cross-site":     func(h map[string]string) { h["Sec-Fetch-Site"] = "cross-site" },
		"form post type": func(h map[string]string) { h["Content-Type"] = "text/plain" },
	}
	for name, mut := range variants {
		h := map[string]string{}
		for k, v := range good {
			h[k] = v
		}
		mut(h)
		if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), h, sc); w.Code != 403 {
			t.Errorf("%s -> %d", name, w.Code)
		}
	}
	if !strings.Contains(e.log.String(), "csrf: denied") {
		t.Error("no csrf log line")
	}
	// token of another session must not work
	e2 := newEnv(t)
	_, tok2 := sessionFor(t, e2)
	h := map[string]string{}
	for k, v := range good {
		h[k] = v
	}
	h["X-CSRF-Token"] = tok2
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), h, sc); w.Code != 403 {
		t.Errorf("foreign session token -> %d", w.Code)
	}
	noIfMatch := map[string]string{}
	for k, v := range good {
		noIfMatch[k] = v
	}
	delete(noIfMatch, "If-Match")
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), noIfMatch, sc); w.Code != 428 {
		t.Errorf("missing If-Match -> %d", w.Code)
	}
	w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), good, sc)
	if w.Code != 200 {
		t.Fatalf("good PUT -> %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), good, sc); w.Code != 409 {
		t.Errorf("second PUT with stale ETag -> %d", w.Code)
	}
	u, _ := e.app.users.Get(e.uid("sub-alice"))
	if c, _ := u.Store.Get(); c.Version != 2 || c.Links[0].Title != "Cloud!" {
		t.Fatal("save not applied")
	}
	if !strings.Contains(e.log.String(), "config: saved v2 by alice: +0 -0 ~1 links") {
		t.Errorf("audit line missing: %s", e.log.String())
	}
	// invalid content is rejected with 422 and keeps state
	cfg.Config.Links[0].URL = "javascript:alert(1)"
	body, _ = json.Marshal(cfg.Config)
	good["If-Match"] = w.Header().Get("ETag")
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(body)), good, sc); w.Code != 422 {
		t.Errorf("javascript url -> %d", w.Code)
	}
	// backups + restore
	bl := e.do("GET", "/api/backups", nil, nil, sc)
	var backups []BackupInfo
	json.Unmarshal(bl.Body.Bytes(), &backups)
	if len(backups) != 1 {
		t.Fatalf("backups %s", bl.Body.String())
	}
	rh := map[string]string{}
	for k, v := range good {
		rh[k] = v
	}
	if w := e.do("POST", "/api/backups/"+backups[0].Name+"/restore", strings.NewReader("{}"), rh, sc); w.Code != 200 {
		t.Errorf("restore -> %d %s", w.Code, w.Body.String())
	}
	delete(rh, "X-CSRF-Token")
	if w := e.do("POST", "/api/backups/"+backups[0].Name+"/restore", strings.NewReader("{}"), rh, sc); w.Code != 403 {
		t.Errorf("restore without csrf -> %d", w.Code)
	}
}

func TestIconUploadAndServe(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	hdr := map[string]string{"Origin": "https://" + testHost, "X-CSRF-Token": tok}
	var buf strings.Builder
	boundary := "XbOuNdArY"
	buf.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nVaultwarden\r\n")
	buf.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.html\"\r\nContent-Type: text/html\r\n\r\n")
	buf.Write(tinyPNG(16, 16))
	buf.WriteString("\r\n--" + boundary + "--\r\n")
	hdr["Content-Type"] = "multipart/form-data; boundary=" + boundary
	w := e.do("POST", "/api/icons", strings.NewReader(buf.String()), hdr, sc)
	if w.Code != 200 {
		t.Fatalf("upload -> %d %s", w.Code, w.Body.String())
	}
	var res struct{ Icon string }
	json.Unmarshal(w.Body.Bytes(), &res)
	if !strings.HasPrefix(res.Icon, "vaultwarden-") || !strings.HasSuffix(res.Icon, ".png") {
		t.Fatalf("icon name %q (server must name by content, not by client filename)", res.Icon)
	}
	g := e.do("GET", "/icons/"+res.Icon, nil, nil, sc)
	if g.Code != 200 || g.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("serve %d %s", g.Code, g.Header().Get("Content-Type"))
	}
	svgBody := `{"url":"https://127.0.0.1/evil.svg"}`
	hdr["Content-Type"] = "application/json"
	if w := e.do("POST", "/api/icons", strings.NewReader(svgBody), hdr, sc); w.Code != 422 {
		t.Errorf("ssrf url -> %d", w.Code)
	}
	if w := e.do("POST", "/api/icons", strings.NewReader(`{"slug":"../../x"}`), hdr, sc); w.Code != 400 {
		t.Errorf("bad slug -> %d", w.Code)
	}
	for _, p := range []string{"/icons/..%2fprofile.json", "/icons/..%2f..%2f..%2fsecrets%2fsession_key", "/icons/%2e%2e%2flinks.json"} {
		if w := e.do("GET", p, nil, nil, sc); w.Code == 200 {
			t.Errorf("traversal served: %s", p)
		}
	}
}

func TestLogoutRequiresCSRF(t *testing.T) {
	e := newEnv(t)
	sc, tok := sessionFor(t, e)
	if w := e.do("POST", "/auth/logout", strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"}, sc); w.Code != 403 {
		t.Errorf("logout without csrf -> %d", w.Code)
	}
	w := e.do("POST", "/auth/logout", strings.NewReader("{}"), map[string]string{"Content-Type": "application/json",
		"Origin": "https://" + testHost, "X-CSRF-Token": tok}, sc)
	if w.Code != 200 {
		t.Fatalf("logout -> %d", w.Code)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("session cookie not cleared")
	}
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t)
	sc, _ := sessionFor(t, e)
	e.app.now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	if w := e.do("GET", "/api/links", nil, nil, sc); w.Code != 401 {
		t.Fatalf("idle-expired session -> %d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t)
	e.app.authRL = newLimiter(3, time.Minute)
	e.h = e.app.Handler()
	codes := []int{}
	for i := 0; i < 5; i++ {
		codes = append(codes, e.do("GET", "/auth/login", nil, nil).Code)
	}
	if codes[2] != 302 || codes[3] != 429 {
		t.Fatalf("codes %v", codes)
	}
}

func TestLoginES256(t *testing.T) {
	e := newEnv(t)
	e.iss.alg = "ES256"
	if w := e.login(nil); w.Code != 302 || cookie(w, sessionCookie) == nil {
		t.Fatalf("ES256 login: %d %s", w.Code, e.log.String())
	}
}

func TestAccessMatrix(t *testing.T) {
	cases := []struct {
		name     string
		groups   any
		allowAll bool
		ok       bool
		admin    bool
	}{
		{"user group", []string{"bifroest_user"}, false, true, false},
		{"admin group alone", []string{"bifroest_admin"}, false, true, true},
		{"both", []string{"bifroest_user", "bifroest_admin"}, false, true, true},
		{"other groups", []string{"staff"}, false, false, false},
		{"no groups claim", nil, false, false, false},
		{"allow all, no groups", nil, true, true, false},
		{"group as space string", "staff bifroest_user", false, true, false},
		{"case differs", []string{"Bifroest_User"}, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.app.set.AllowAllUsers = c.allowAll
			e.iss.claims = map[string]any{"groups": c.groups}
			w := e.login(nil)
			sc := cookie(w, sessionCookie)
			if (w.Code == 302 && sc != nil) != c.ok {
				t.Fatalf("got %d (session %v), want ok=%v; log=%s", w.Code, sc != nil, c.ok, e.log.String())
			}
			if !c.ok {
				return
			}
			var s Session
			if e.app.sess.Open(sc.Value, sessionCookie, &s) != nil || s.Admin != c.admin || s.Name != "Alice Example" {
				t.Fatalf("session %+v", s)
			}
		})
	}
}

func TestCustomClaimNames(t *testing.T) {
	e := newEnv(t)
	e.app.set.GroupsClaim, e.app.set.UsernameClaim, e.app.set.NameClaim = "roles", "email", "given_name"
	e.iss.claims = map[string]any{"groups": nil, "roles": []string{"bifroest_user"}, "email": "alice@example.com", "given_name": "Alice"}
	w := e.login(nil)
	sc := cookie(w, sessionCookie)
	if sc == nil {
		t.Fatalf("custom claims: %d %s", w.Code, e.log.String())
	}
	var me struct{ User, Name string }
	json.Unmarshal(e.do("GET", "/api/me", nil, nil, sc).Body.Bytes(), &me)
	if me.User != "alice@example.com" || me.Name != "Alice" {
		t.Fatalf("me = %+v", me)
	}
}

func TestCSPFormActionIsIssuerOrigin(t *testing.T) {
	e := newEnv(t)
	csp := e.do("GET", "/healthz", nil, nil).Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' "+e.iss.srv.URL+";") || strings.Contains(csp, "example.net") {
		t.Fatalf("csp = %s", csp)
	}
}

func TestSessionMaxAge(t *testing.T) {
	e := newEnv(t)
	sc, _ := sessionFor(t, e)
	e.app.now = func() time.Time { return time.Now().Add(11 * time.Hour) }
	if r := e.do("GET", "/api/links", nil, nil, sc); r.Code != 200 {
		t.Fatalf("within max age -> %d", r.Code)
	}
	e.app.now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	if r := e.do("GET", "/api/links", nil, nil, sc); r.Code != 401 {
		t.Fatalf("after max age -> %d", r.Code)
	}
}

// flipFirst returns tok with its first character replaced by a different one (always a changed token).
func flipFirst(tok string) string {
	c := byte('x')
	if tok[0] == c {
		c = 'y'
	}
	return string(c) + tok[1:]
}
