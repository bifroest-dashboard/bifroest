// SPDX-License-Identifier: AGPL-3.0-only

package app

// Regression tests for the pre-release review findings (BF-xx in the commit message).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var errInjected = errors.New("injected failure")

// --- BF-01: a re-created user never revives an old cookie ---

func TestRevokedSessionNotRevivedByRecreatedUser(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	old, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_admin"}) // bob was an admin back then
	bob := e.uid("sub-bob")
	if w := e.do("GET", "/api/admin/users", nil, nil, old); w.Code != 200 {
		t.Fatalf("old admin session -> %d", w.Code)
	}
	if w := e.do("POST", "/api/admin/users/"+bob+"/logout", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("end sessions -> %d", w.Code)
	}
	if w := e.do("DELETE", "/api/admin/users/"+bob, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("delete -> %d", w.Code)
	}
	// bob comes back as a plain user: a new profile whose generation starts at 1 again
	nb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if w := e.do("GET", "/api/links", nil, nil, nb); w.Code != 200 {
		t.Fatalf("new session -> %d", w.Code)
	}
	for _, p := range []string{"/api/links", "/api/admin/users"} {
		if w := e.do("GET", p, nil, nil, old); w.Code != 401 {
			t.Fatalf("revoked cookie of the deleted user is valid again: %s -> %d", p, w.Code)
		}
	}
	// delete without ending sessions first: the incarnation alone ends them
	if w := e.do("DELETE", "/api/admin/users/"+bob, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("delete 2 -> %d", w.Code)
	}
	e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if w := e.do("GET", "/api/links", nil, nil, nb); w.Code != 401 {
		t.Fatalf("cookie of the previous incarnation -> %d", w.Code)
	}
}

// --- BF-04: sessions are bound to issuer + client id ---

func TestSessionBoundToIdPConfig(t *testing.T) {
	e := newEnv(t)
	sc, _ := sessionFor(t, e)
	get := func(mut func(*Settings)) int {
		set := testSettings(e.iss.srv.URL)
		set.DataDir = e.dir
		mut(&set)
		a, err := New(&set, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "https://"+testHost+"/api/links", nil)
		r.AddCookie(sc)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if c := get(func(*Settings) {}); c != 200 {
		t.Fatalf("same configuration -> %d", c)
	}
	if c := get(func(s *Settings) { s.ClientID = "another-client" }); c != 401 {
		t.Fatalf("session survived a client id change: %d", c)
	}
	if c := get(func(s *Settings) { s.Issuer = e.iss.srv.URL + "/other" }); c != 401 {
		t.Fatalf("session survived an issuer change: %d", c)
	}
}

// --- BF-05: exact issuer, exact userinfo sub, iat required ---

func TestIssuerExactUserinfoSubExactIatRequired(t *testing.T) {
	cases := map[string]struct {
		claims   map[string]any
		userinfo map[string]any
		mut      func(q url.Values)
	}{
		"iss with trailing slash":   {claims: map[string]any{"iss": "SELF/"}},
		"missing iat":               {claims: map[string]any{"iat": nil}},
		"iss param trailing slash":  {mut: func(q url.Values) { q.Set("iss", q.Get("iss")+"/") }},
		"userinfo sub padded":       {claims: map[string]any{"groups": nil}, userinfo: map[string]any{"sub": "sub-alice ", "groups": []string{"bifroest_user"}}},
		"userinfo sub other casing": {claims: map[string]any{"groups": nil}, userinfo: map[string]any{"sub": "Sub-alice", "groups": []string{"bifroest_user"}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.iss.claims = map[string]any{}
			for k, v := range c.claims {
				if s, ok := v.(string); ok && strings.HasPrefix(s, "SELF") {
					v = e.iss.srv.URL + strings.TrimPrefix(s, "SELF")
				}
				e.iss.claims[k] = v
			}
			e.iss.userinfo = c.userinfo
			if w := e.login(c.mut); w.Code != 403 || cookie(w, sessionCookie) != nil {
				t.Fatalf("expected denial, got %d; log=%s", w.Code, e.log.String())
			}
		})
	}
	// configured issuer differs from the discovery document only by a trailing slash: refused
	e := newEnv(t)
	e.app.prov = NewProvider(e.iss.srv.URL+"/", "bifroest-client", "s3cret", e.iss.srv.Client())
	if w := e.do("GET", "/auth/login", nil, nil); w.Code != http.StatusBadGateway {
		t.Fatalf("discovery issuer mismatch -> %d", w.Code)
	}
	// an IdP whose issuer really ends in a slash works when configured exactly; the uid is unchanged
	e2 := newEnv(t)
	slash := e2.iss.srv.URL + "/"
	e2.iss.discIssuer = slash
	e2.iss.claims = map[string]any{"iss": slash}
	e2.app.prov = NewProvider(slash, "bifroest-client", "s3cret", e2.iss.srv.Client())
	if w := e2.login(func(q url.Values) { q.Set("iss", slash) }); w.Code != 302 {
		t.Fatalf("exact issuer with slash -> %d %s", w.Code, e2.log.String())
	}
	if UserID(slash, "sub-alice") != e2.uid("sub-alice") {
		t.Fatal("uid depends on the trailing slash")
	}
	if _, err := os.Stat(filepath.Join(e2.dir, "users", e2.uid("sub-alice"))); err != nil {
		t.Fatal("user not stored under the stable uid")
	}
}

// --- BF-06: an expired JWKS is never used, not even during the refetch backoff ---

func TestJWKSMaxAgeEnforcedDuringBackoff(t *testing.T) {
	iss := newFakeIssuer(t)
	p := NewProvider(iss.srv.URL, "bifroest-client", "s3cret", iss.srv.Client())
	now := time.Now()
	p.now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := p.key(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	iss.jwksFail = true
	now = now.Add(jwksMaxAge + time.Second)
	if _, err := p.key(ctx, "k1"); err == nil {
		t.Fatal("expired JWKS used after a failed refetch")
	}
	now = now.Add(5 * time.Second) // inside the 30 s backoff
	if _, err := p.key(ctx, "k1"); err == nil {
		t.Fatal("expired JWKS used during the refetch backoff")
	}
	iss.jwksFail = false
	now = now.Add(jwksRetry)
	if _, err := p.key(ctx, "k1"); err != nil {
		t.Fatalf("no recovery after the backoff: %v", err)
	}
}

// --- BF-02: the writer never produces an instance.json the reader refuses ---

func httpSourceJSON(id string, targets, urlLen int, extra string) string {
	var ts []string
	for i := 0; i < targets; i++ {
		u := fmt.Sprintf("https://svc%d.example.com/", i)
		u += strings.Repeat("p", max(0, urlLen-len(u)))
		ts = append(ts, fmt.Sprintf(`{"name":"t%03d","url":%q}`, i, u))
	}
	return fmt.Sprintf(`{"id":%q,"type":"http","name":%q,"enabled":true,"targets":[%s]%s}`, id, id, strings.Join(ts, ","), extra)
}

func TestInstanceWriterMatchesReader44x100(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	for i := 0; i < 44; i++ {
		body := httpSourceJSON(fmt.Sprintf("src-%02d", i), 100, 1000, "")
		if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), sa); w.Code != 201 {
			t.Fatalf("source %d -> %d %s", i, w.Code, w.Body.String())
		}
	}
	// a source above the per-source cap is refused with a translated message, nothing is written
	before := mustRead(t, filepath.Join(e.dir, "instance.json"))
	w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("too-big", 100, 2000, "")), mutHdr(ta), sa)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "source too large") {
		t.Fatalf("oversized source -> %d %s", w.Code, w.Body.String())
	}
	if !bytes.Equal(before, mustRead(t, filepath.Join(e.dir, "instance.json"))) {
		t.Fatal("rejected source changed instance.json")
	}
	if len(before) <= 4<<20 {
		t.Fatalf("fixture too small to matter: %d bytes", len(before))
	}
	// the app still starts with what it wrote
	set := testSettings(e.iss.srv.URL)
	set.DataDir = e.dir
	a, err := New(&set, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("restart after accepted writes failed: %v", err)
	}
	if n := len(a.inst.Get().StatusSources); n != 44 {
		t.Fatalf("restart sees %d sources", n)
	}
}

func TestInstanceTooLargeRejectedBeforeWrite(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	old := maxInstanceSize
	maxInstanceSize = 300 << 10
	t.Cleanup(func() { maxInstanceSize = old })
	got413 := false
	for i := 0; i < 10 && !got413; i++ {
		before := mustRead(t, filepath.Join(e.dir, "instance.json"))
		w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON(fmt.Sprintf("s%d", i), 100, 900, "")), mutHdr(ta), sa)
		switch w.Code {
		case 201:
		case 413:
			got413 = true
			if !strings.Contains(w.Body.String(), "too large") {
				t.Fatalf("413 message: %s", w.Body.String())
			}
			if !bytes.Equal(before, mustRead(t, filepath.Join(e.dir, "instance.json"))) {
				t.Fatal("refused write changed instance.json")
			}
		default:
			t.Fatalf("create %d -> %d %s", i, w.Code, w.Body.String())
		}
		if _, err := LoadInstance(e.dir, nil); err != nil {
			t.Fatalf("instance.json unreadable after step %d: %v", i, err)
		}
	}
	if !got413 {
		t.Fatal("size limit never reached")
	}
}

// The caps keep every valid instance below maxInstanceSize (50 maximal sources, a maximal template, all themes).
func TestInstanceCapsFitReader(t *testing.T) {
	worst := maxSources*maxSourceBytes + maxConfigSize*5/4 + maxInstanceThemes*4<<10 + 64<<10
	if worst > maxInstanceSize {
		t.Fatalf("worst case %d > maxInstanceSize %d", worst, maxInstanceSize)
	}
}

// --- BF-03: source definition and secret change together or not at all ---

func TestSourceSecretTransactional(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	t.Cleanup(func() { testHookSecretWrite, testHookInstanceWrite = nil, nil })
	create := httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"old-secret"`)
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(create), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d %s", w.Code, w.Body.String())
	}
	state := func() (string, string, string) {
		name := ""
		for _, c := range e.app.inst.Get().StatusSources {
			if c.ID == "s1" {
				name = c.Name
			}
		}
		poller := ""
		for _, p := range e.app.sources.list() {
			if c, _ := p.config(); c.ID == "s1" {
				poller = c.Name
			}
		}
		return name, e.app.secrets.Get("s1"), poller
	}
	unchanged := func(stage string) {
		t.Helper()
		if n, s, p := state(); n != "s1" || s != "old-secret" || p != "s1" {
			t.Fatalf("%s: name=%q secret changed=%t poller=%q", stage, n, s != "old-secret", p)
		}
	}
	update := strings.Replace(httpSourceJSON("s1", 1, 30, `,"auth":"bearer","secret":"new-secret"`), `"name":"s1"`, `"name":"Renamed"`, 1)
	// secret write fails: nothing changes, 500
	testHookSecretWrite = func() error { return errInjected }
	if w := e.do("PUT", "/api/admin/sources/s1", strings.NewReader(update), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("update with failing secret write -> %d", w.Code)
	}
	unchanged("secret failure")
	// instance.json write fails after the secret was written: the old secret is restored
	testHookSecretWrite, testHookInstanceWrite = nil, func() error { return errInjected }
	if w := e.do("PUT", "/api/admin/sources/s1", strings.NewReader(update), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("update with failing instance write -> %d", w.Code)
	}
	unchanged("instance failure")
	// delete: a failing secret removal reports failure and keeps the source
	testHookInstanceWrite, testHookSecretWrite = nil, func() error { return errInjected }
	if w := e.do("DELETE", "/api/admin/sources/s1", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("delete with failing secret removal -> %d", w.Code)
	}
	unchanged("delete secret failure")
	testHookSecretWrite, testHookInstanceWrite = nil, func() error { return errInjected }
	if w := e.do("DELETE", "/api/admin/sources/s1", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("delete with failing instance write -> %d", w.Code)
	}
	unchanged("delete instance failure")
	// create: a failing instance write leaves no secret behind
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(httpSourceJSON("s2", 1, 30, `,"auth":"bearer","secret":"s2-secret"`)), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("create with failing instance write -> %d", w.Code)
	}
	if e.app.secrets.Get("s2") != "" {
		t.Fatal("secret of a source that was never created stays stored")
	}
	// all good: both change
	testHookInstanceWrite = nil
	if w := e.do("PUT", "/api/admin/sources/s1", strings.NewReader(update), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("update -> %d %s", w.Code, w.Body.String())
	}
	if n, s, p := state(); n != "Renamed" || s != "new-secret" || p != "Renamed" {
		t.Fatalf("after update: %q %t %q", n, s == "new-secret", p)
	}
	if w := e.do("DELETE", "/api/admin/sources/s1", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("delete -> %d", w.Code)
	}
	if n, s, _ := state(); n != "" || s != "" {
		t.Fatal("delete left definition or secret")
	}
}

// --- BF-07: a rejected import leaves no icons behind ---

func TestImportFailureLeavesNoIcons(t *testing.T) {
	e := newEnv(t)
	sa, _, _ := aliceSetup(t, e)
	exp := e.do("GET", "/api/export", nil, nil, sa).Body.String()
	e.app.inst.ClearTemplate()
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	bu, _ := e.app.users.Get(e.uid("sub-bob"))
	noIcons := func(stage string) {
		t.Helper()
		if names, _ := bu.Icons.List(); len(names) != 0 {
			t.Fatalf("%s left icons: %v", stage, names)
		}
		if used, _ := bu.Icons.Usage(); used != 0 {
			t.Fatalf("%s: %d bytes count against the quota", stage, used)
		}
	}
	if w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", `"stale"`), sb); w.Code != 409 {
		t.Fatalf("stale import -> %d", w.Code)
	}
	noIcons("409")
	d := e.dashboard(sb)
	testHookPreRename = func(string) error { return errInjected } // links.json (backup) write fails after the icons
	t.Cleanup(func() { testHookPreRename = nil })
	if w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", d.Etag), sb); w.Code != 500 {
		t.Fatalf("failing save -> %d", w.Code)
	}
	testHookPreRename = nil
	noIcons("failed save")
	if w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", d.Etag), sb); w.Code != 200 {
		t.Fatalf("import -> %d %s", w.Code, w.Body.String())
	}
	if names, _ := bu.Icons.List(); len(names) != 1 {
		t.Fatalf("icons after import: %v", names)
	}
}

// --- BF-08: streamed export, and a full export always fits the import limit ---

func noisePNG(seed uint64, w, h int) []byte {
	r := rand.New(rand.NewPCG(seed, 7))
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.NRGBA{uint8(r.Uint32()), uint8(r.Uint32()), uint8(r.Uint32()), 255})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func TestIconsQuotaAlwaysImportable(t *testing.T) {
	for _, mb := range []int64{1, defaultLimitIconsMB, maxLimitIconsMB} {
		l := Limits{IconsBytes: mb << 20}
		if got, want := maxImportBytes(l), maxConfigSize+l.IconsBytes*4/3+maxLinks*importIconOverhead+64<<10; got != want || got >= maxImportCap {
			t.Fatalf("icons_mb %d: import limit %d clipped by the cap (formula %d)", mb, got, want)
		}
	}
	// above the cap: clamped with a warning (R2-05), never used as is
	for _, v := range []string{"46", "1024"} {
		set, err := LoadSettings(writeCfg(t, minimalYAML), true, func(k string) string {
			if k == "BIFROEST_LIMITS_ICONS_MB" {
				return v
			}
			return ""
		})
		if err != nil || set.Limits.IconsBytes != maxLimitIconsMB<<20 || len(set.Warnings) != 1 {
			t.Fatalf("icons_mb %s: err %v, limit %d, warnings %q", v, err, set.Limits.IconsBytes>>20, set.Warnings)
		}
	}
}

func TestExportImportNearQuota(t *testing.T) {
	e := newEnv(t)
	const quota = 400 << 10
	e.app.set.Limits.IconsBytes = quota
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	au, _ := e.app.users.Get(e.uid("sub-alice"))
	var names []string
	for i := 0; ; i++ {
		data := noisePNG(uint64(i), 90, 90)
		used, _ := au.Icons.Usage()
		if used+int64(len(data)) > quota {
			break
		}
		body, ct := multipartIcon(fmt.Sprintf("noise-%d", i), data)
		h := mutHdr(ta)
		h["Content-Type"] = ct
		w := e.do("POST", "/api/icons", strings.NewReader(body), h, sa)
		if w.Code != 200 {
			t.Fatalf("upload %d -> %d %s", i, w.Code, w.Body.String())
		}
		var ic struct{ Icon string }
		json.Unmarshal(w.Body.Bytes(), &ic)
		names = append(names, ic.Icon)
	}
	if used, _ := au.Icons.Usage(); used < quota*9/10 {
		t.Fatalf("quota only filled to %d of %d", used, quota)
	}
	d := e.dashboard(sa)
	for i, n := range names {
		n := n
		d.Config.Links = append(d.Config.Links, Link{ID: fmt.Sprintf("n%d", i), Title: fmt.Sprintf("N%d", i), URL: "https://example.com/" + n, Category: "alltag", Icon: &n})
	}
	b, _ := json.Marshal(d.Config)
	if w := e.do("PUT", "/api/dashboard", bytes.NewReader(b), mutHdr(ta, "If-Match", d.Etag), sa); w.Code != 200 {
		t.Fatalf("save -> %d %s", w.Code, w.Body.String())
	}
	w := e.do("GET", "/api/export", nil, nil, sa)
	var ex DashboardExport
	if err := json.Unmarshal(w.Body.Bytes(), &ex); err != nil || len(ex.Icons) != len(names) {
		t.Fatalf("streamed export: %v, %d icons", err, len(ex.Icons))
	}
	if int64(w.Body.Len()) > maxImportBytes(e.app.set.Limits) {
		t.Fatalf("export %d bytes > import limit %d", w.Body.Len(), maxImportBytes(e.app.set.Limits))
	}
	e.app.inst.ClearTemplate()
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	db := e.dashboard(sb)
	if r := e.do("POST", "/api/import", bytes.NewReader(w.Body.Bytes()), mutHdr(tb, "If-Match", db.Etag), sb); r.Code != 200 {
		t.Fatalf("re-import of a full export -> %d %s", r.Code, r.Body.String())
	}
	bu, _ := e.app.users.Get(e.uid("sub-bob"))
	if got, _ := bu.Icons.List(); len(got) != len(names) {
		t.Fatalf("bob has %d of %d icons", len(got), len(names))
	}
}

// --- BF-09: migrate-v1 changes instance.json only after the user swap, within the source cap ---

func TestMigrateV1InstanceAfterSwap(t *testing.T) {
	nop := func(string, ...any) {}
	t.Cleanup(func() { testHookMigrateSwap, testHookInstanceWrite = nil, nil })
	// 1) failure right before the swap (instance.json already has the source): instance.json is rolled back
	set := testSettings("https://idp.example.com")
	set.DataDir = t.TempDir()
	src, _ := writeV1Dir(t)
	testHookMigrateSwap = func() error { return errInjected }
	if _, err := MigrateV1(&set, src, false, nop); err == nil {
		t.Fatal("swap failure not reported")
	}
	testHookMigrateSwap = nil
	if inst, err := LoadInstance(set.DataDir, nil); err != nil || len(inst.Get().StatusSources) != 0 {
		t.Fatalf("instance.json keeps the source although the user swap failed: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 0 {
		t.Fatalf("users dir has %d entries after a failed swap", len(ents))
	}
	// 2) instance.json write fails after the swap: the swap is rolled back (old user back, no new one)
	res, err := MigrateV1(&set, src, false, nop)
	if err != nil {
		t.Fatal(err)
	}
	instBefore := mustRead(t, filepath.Join(set.DataDir, "instance.json"))
	marker := filepath.Join(set.DataDir, "users", res.UID, "links.json")
	os.WriteFile(marker, []byte(`{"version":99,"categories":[{"id":"keep","name":"Keep"}],"links":[]}`), 0o600)
	want := string(mustRead(t, marker))
	testHookInstanceWrite = func() error { return errInjected }
	if _, err := MigrateV1(&set, src, true, nop); err == nil {
		t.Fatal("instance failure not reported")
	}
	testHookInstanceWrite = nil
	if string(mustRead(t, marker)) != want {
		t.Fatal("old user not restored after the instance.json failure")
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "trash")); len(ents) != 0 {
		t.Fatalf("trash not empty after rollback: %d", len(ents))
	}
	if ents, _ := os.ReadDir(filepath.Join(set.DataDir, "users")); len(ents) != 1 {
		t.Fatalf("users dir has %d entries after rollback", len(ents))
	}
	if !bytes.Equal(instBefore, mustRead(t, filepath.Join(set.DataDir, "instance.json"))) {
		t.Fatal("instance.json changed")
	}
	// 3) no room for the source "legacy": refused before anything is written
	set2 := testSettings("https://idp.example.com")
	set2.DataDir = t.TempDir()
	inst, _ := LoadInstance(set2.DataDir, nil)
	if err := inst.Update(func(d *InstanceData) error {
		for i := 0; i < maxSources; i++ {
			d.StatusSources = append(d.StatusSources, SourceConfig{ID: fmt.Sprintf("k%d", i), Type: srcKumaPage, Name: "K",
				URL: "https://status.example.com", Slug: "main", Enabled: true})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	full := mustRead(t, filepath.Join(set2.DataDir, "instance.json"))
	if _, err := MigrateV1(&set2, src, false, nop); err == nil || !strings.Contains(err.Error(), "too many status sources") {
		t.Fatalf("migration past the source cap: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(set2.DataDir, "users")); len(ents) != 0 {
		t.Fatal("refused migration created a user")
	}
	if !bytes.Equal(full, mustRead(t, filepath.Join(set2.DataDir, "instance.json"))) {
		t.Fatal("refused migration changed instance.json")
	}
	if _, err := LoadInstance(set2.DataDir, nil); err != nil {
		t.Fatal(err)
	}
}

// --- BF-10: a failed template update keeps the old template and its icons ---

func TestSetTemplateFailureKeepsOldTemplate(t *testing.T) {
	e := newEnv(t)
	sa, ta, oldIcon := aliceSetup(t, e)
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("set template -> %d", w.Code)
	}
	oldDir := e.app.inst.iconPath()
	// alice replaces her icon link with one using a different icon
	body, ct := multipartIcon("Other", tinyPNG(14, 14))
	h := mutHdr(ta)
	h["Content-Type"] = ct
	var ic struct{ Icon string }
	json.Unmarshal(e.do("POST", "/api/icons", strings.NewReader(body), h, sa).Body.Bytes(), &ic)
	d := e.dashboard(sa)
	for i := range d.Config.Links {
		if d.Config.Links[i].ID == "alice-secret" {
			d.Config.Links[i].Icon = &ic.Icon
		}
	}
	b, _ := json.Marshal(d.Config)
	if w := e.do("PUT", "/api/dashboard", bytes.NewReader(b), mutHdr(ta, "If-Match", d.Etag), sa); w.Code != 200 {
		t.Fatalf("save -> %d", w.Code)
	}
	instBefore := mustRead(t, filepath.Join(e.dir, "instance.json"))
	testHookInstanceWrite = func() error { return errInjected }
	t.Cleanup(func() { testHookInstanceWrite = nil })
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 500 {
		t.Fatalf("failing template update -> %d", w.Code)
	}
	testHookInstanceWrite = nil
	if !bytes.Equal(instBefore, mustRead(t, filepath.Join(e.dir, "instance.json"))) || e.app.inst.iconPath() != oldDir {
		t.Fatal("instance changed")
	}
	if _, err := os.Stat(filepath.Join(oldDir, oldIcon)); err != nil {
		t.Fatalf("old template icon gone after a failed update: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "template")); len(ents) != 1 {
		t.Fatalf("staging leftovers in template/: %d entries", len(ents))
	}
	sc, _ := e.loginAs("sub-carol", "carol", []string{"bifroest_user"})
	if w := e.do("GET", "/icons/"+oldIcon, nil, nil, sc); w.Code != 200 {
		t.Fatal("new user did not get the old template's icon")
	}
	// success: new generation active, old one removed after the commit
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("template update -> %d", w.Code)
	}
	if e.app.inst.iconPath() == oldDir {
		t.Fatal("no new icon generation")
	}
	if _, err := os.Stat(oldDir); err == nil {
		t.Fatal("old generation kept after the commit")
	}
	if _, err := os.Stat(filepath.Join(e.app.inst.iconPath(), ic.Icon)); err != nil {
		t.Fatal("new template icon missing")
	}
	if _, err := LoadInstance(e.dir, nil); err != nil {
		t.Fatal(err)
	}
}

// --- BF-13: group relevance is decided over the full list ---

func TestSessionGroupsRelevantBeyond100(t *testing.T) {
	e := newEnv(t)
	visFixture(t, e)
	var groups []string
	for i := 0; i < 150; i++ {
		groups = append(groups, fmt.Sprintf("g%03d", i))
	}
	groups = append(groups, "team", "bifroest_user") // relevant ones at the very end
	c, _ := e.loginAs("sub-bob", "bob", groups)
	var s Session
	if err := e.app.sess.Open(c.Value, sessionCookie, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Groups) > maxSessionGroups || !contains(s.Groups, "team") || !contains(s.Groups, "bifroest_user") {
		t.Fatalf("groups %v", s.Groups)
	}
	if w := e.do("GET", "/api/status", nil, nil, c); !strings.Contains(w.Body.String(), "Cloud-Visible") {
		t.Fatal("relevant group beyond position 100 lost")
	}
}

func TestTooManyGroupsDenied(t *testing.T) {
	e := newEnv(t)
	var many []string
	for i := 0; i <= maxTokenGroups; i++ {
		many = append(many, fmt.Sprintf("g%d", i))
	}
	many = append(many, "bifroest_user")
	e.iss.claims = map[string]any{"groups": nil}
	e.iss.userinfo = map[string]any{"sub": "sub-alice", "groups": many}
	if w := e.login(nil); w.Code != 403 || !strings.Contains(e.log.String(), "reason=too-many-groups") {
		t.Fatalf("%d groups -> %d; log=%s", len(many), w.Code, e.log.String())
	}
}

// --- BF-14: sub and the final cookie size are bounded ---

func TestLongOrNonASCIISubRejected(t *testing.T) {
	for _, sub := range []string{strings.Repeat("s", 256), "sub-\u00e4lice", "sub alice"} {
		e := newEnv(t)
		e.iss.claims = map[string]any{"sub": sub}
		if w := e.login(nil); w.Code != 403 || cookie(w, sessionCookie) != nil {
			t.Fatalf("sub %q -> %d", sub, w.Code)
		}
	}
	e := newEnv(t)
	e.iss.claims = map[string]any{"sub": strings.Repeat("s", 255)}
	if w := e.login(nil); w.Code != 302 {
		t.Fatalf("255-char sub -> %d", w.Code)
	}
}

func TestSetSessionRefusesOversizedCookie(t *testing.T) {
	e := newEnv(t)
	s := &Session{UID: e.uid("x"), Gen: 1, Inc: newIncarnation(), Sub: "x", User: "u", Name: strings.Repeat("n", 4000),
		Login: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), CSRF: "c"}
	w := httptest.NewRecorder()
	if err := e.app.setSession(w, s); err == nil {
		t.Fatal("oversized session cookie accepted")
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("oversized cookie was sent")
	}
}

// --- BF-15: authorization endpoint with its own query ---

func TestAuthURLKeepsEndpointQuery(t *testing.T) {
	e := newEnv(t)
	e.iss.authPath = "/authorize?tenant=t1"
	w := e.do("GET", "/auth/login", nil, nil)
	loc, err := url.Parse(w.Header().Get("Location"))
	if w.Code != 302 || err != nil {
		t.Fatalf("login -> %d %v", w.Code, err)
	}
	q := loc.Query()
	if loc.Path != "/authorize" || q.Get("tenant") != "t1" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		strings.Count(w.Header().Get("Location"), "?") != 1 {
		t.Fatalf("authorization URL %s", loc)
	}
}

// --- BF-16: stat errors end the name search instead of looping forever ---

func withTimeout(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s does not return (endless loop)", what)
		return nil
	}
}

func TestNameSearchStatErrorsPropagate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	s := newTestStore(t)
	if err := os.MkdirAll(s.backupDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(s.backupDir(), 0o600) // no search permission: Lstat inside fails with EACCES
	t.Cleanup(func() { os.Chmod(s.backupDir(), 0o700) })
	c, etag := s.Get()
	if err := withTimeout(t, "Store.Save", func() error { _, err := s.Save(c, etag); return err }); err == nil {
		t.Fatal("save with unreadable backup dir succeeded")
	}

	dir := t.TempDir()
	m := NewUsers(dir, Limits{Links: 10, Categories: 10, IconsBytes: 1 << 20}, func(string, ...any) {})
	uid := UserID("https://idp.example.com", "sub-x")
	if _, err := m.Login(uid, "x", "X", false); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(m.trashDir(), 0o700)
	os.Chmod(m.trashDir(), 0o600)
	t.Cleanup(func() { os.Chmod(m.trashDir(), 0o700) })
	if err := withTimeout(t, "Users.Delete", func() error { _, err := m.Delete(uid); return err }); err == nil {
		t.Fatal("delete into an unreadable trash succeeded")
	}
	if _, err := os.Stat(m.userDir(uid)); err != nil {
		t.Fatal("user dir gone after a failed delete")
	}
}

// --- BF-17: a failed icon write leaves no temp file ---

func TestIconWriteFailureLeavesNoTemp(t *testing.T) {
	d, err := OpenIconDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testHookIconRename = func() error { return errInjected }
	t.Cleanup(func() { testHookIconRename = nil })
	if err := d.Write("a-12345678.png", tinyPNG(3, 3)); err == nil {
		t.Fatal("injected failure not reported")
	}
	testHookIconRename = nil
	if ents, _ := os.ReadDir(d.path); len(ents) != 0 {
		t.Fatalf("leftover files: %v", ents)
	}
	if err := d.Write("a-12345678.png", tinyPNG(3, 3)); err != nil || !d.Has("a-12345678.png") {
		t.Fatalf("write: %v", err)
	}
}

// --- BF-19: exactly one YAML document ---

func TestSettingsSingleYAMLDocument(t *testing.T) {
	for _, extra := range []string{"---\nserver:\n  listen: \":9000\"\n", "---\nfoo: bar\n"} {
		if _, err := LoadSettings(writeCfg(t, minimalYAML+extra), true, noEnv); err == nil || !strings.Contains(err.Error(), "one YAML document") {
			t.Fatalf("second document accepted: %v", err)
		}
	}
	if _, err := LoadSettings(writeCfg(t, "---\n"+minimalYAML), true, noEnv); err != nil {
		t.Fatalf("leading document marker: %v", err)
	}
}
