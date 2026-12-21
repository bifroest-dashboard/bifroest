// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// loginAs logs in as another subject (claims reset afterwards) and returns cookie + CSRF token.
func (e *testEnv) loginAs(sub, username string, groups []string) (*http.Cookie, string) {
	e.t.Helper()
	e.iss.claims = map[string]any{"sub": sub, "preferred_username": username, "name": strings.ToUpper(username[:1]) + username[1:], "groups": groups}
	defer func() { e.iss.claims = nil }()
	return sessionFor(e.t, e)
}

func mutHdr(tok string, extra ...string) map[string]string {
	h := map[string]string{"Content-Type": "application/json", "Origin": "https://" + testHost, "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": tok}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = extra[i+1]
	}
	return h
}

func multipartIcon(name string, data []byte) (string, string) {
	boundary := "XbOuNdArY"
	var buf strings.Builder
	buf.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n" + name + "\r\n")
	buf.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.png\"\r\nContent-Type: image/png\r\n\r\n")
	buf.Write(data)
	buf.WriteString("\r\n--" + boundary + "--\r\n")
	return buf.String(), "multipart/form-data; boundary=" + boundary
}

type dashResp struct {
	Config Config
	Etag   string
}

func (e *testEnv) dashboard(c *http.Cookie) dashResp {
	e.t.Helper()
	w := e.do("GET", "/api/dashboard", nil, nil, c)
	if w.Code != 200 {
		e.t.Fatalf("GET /api/dashboard -> %d", w.Code)
	}
	var d dashResp
	json.Unmarshal(w.Body.Bytes(), &d)
	return d
}

// aliceSetup: alice saves her own dashboard with a private link and an uploaded icon.
func aliceSetup(t *testing.T, e *testEnv) (*http.Cookie, string, string) {
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user", "bifroest_admin"})
	body, ct := multipartIcon("Secret", tinyPNG(12, 12))
	h := mutHdr(ta)
	h["Content-Type"] = ct
	w := e.do("POST", "/api/icons", strings.NewReader(body), h, sa)
	if w.Code != 200 {
		t.Fatalf("upload %d %s", w.Code, w.Body.String())
	}
	var ic struct{ Icon string }
	json.Unmarshal(w.Body.Bytes(), &ic)
	d := e.dashboard(sa)
	d.Config.Links = append(d.Config.Links, Link{ID: "alice-secret", Title: "Alice Secret", URL: "https://alice.example.com/private", Category: "alltag", Icon: &ic.Icon})
	b, _ := json.Marshal(d.Config)
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(ta, "If-Match", d.Etag), sa); w.Code != 200 {
		t.Fatalf("alice save %d %s", w.Code, w.Body.String())
	}
	return sa, ta, ic.Icon
}

func TestCrossUserIsolation(t *testing.T) {
	e := newEnv(t)
	sa, _, icon := aliceSetup(t, e)
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	alice, bob := e.uid("sub-alice"), e.uid("sub-bob")
	if alice == bob {
		t.Fatal("uids collide")
	}
	// reads: nothing of alice's reaches bob
	for _, p := range []string{"/api/links", "/api/dashboard", "/api/export", "/api/backups", "/api/me", "/"} {
		w := e.do("GET", p, nil, nil, sb)
		if w.Code != 200 {
			t.Fatalf("bob %s -> %d", p, w.Code)
		}
		if strings.Contains(w.Body.String(), "alice.example.com") || strings.Contains(w.Body.String(), icon) || strings.Contains(w.Body.String(), alice) {
			t.Errorf("bob %s leaks alice's data", p)
		}
	}
	var bl []BackupInfo
	json.Unmarshal(e.do("GET", "/api/backups", nil, nil, sb).Body.Bytes(), &bl)
	if len(bl) != 0 {
		t.Fatalf("bob sees backups: %v", bl)
	}
	if w := e.do("GET", "/icons/"+icon, nil, nil, sa); w.Code != 200 {
		t.Fatalf("alice own icon -> %d", w.Code)
	}
	traversals := []string{"/icons/" + icon, "/icons/..%2f" + alice + "%2ficons%2f" + icon, "/icons/..%2f..%2fusers%2f" + alice + "%2ficons%2f" + icon,
		"/icons/%2e%2e%2f%2e%2e%2f" + alice + "%2fprofile.json", "/icons/" + alice + "%2ficons%2f" + icon}
	for _, p := range traversals {
		if w := e.do("GET", p, nil, nil, sb); w.Code == 200 {
			t.Errorf("bob got alice's icon via %s", p)
		}
	}
	// writes: bob's mutations only ever touch bob's files
	ab, _ := e.app.users.Get(alice)
	before, aliceEtag := ab.Store.Get()
	bd := e.dashboard(sb)
	bd.Config.Links = bd.Config.Links[:1]
	b, _ := json.Marshal(bd.Config)
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(tb, "If-Match", aliceEtag), sb); w.Code != 409 {
		t.Errorf("bob PUT with alice's etag -> %d", w.Code)
	}
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(tb, "If-Match", bd.Etag), sb); w.Code != 200 {
		t.Fatalf("bob own PUT -> %d", w.Code)
	}
	var abl []BackupInfo
	json.Unmarshal(e.do("GET", "/api/backups", nil, nil, sa).Body.Bytes(), &abl)
	for _, name := range []string{abl[0].Name, "..%2f..%2f" + alice + "%2fbackups%2f" + abl[0].Name} {
		if w := e.do("POST", "/api/backups/"+name+"/restore", strings.NewReader("{}"), mutHdr(tb, "If-Match", bd.Etag), sb); w.Code == 200 {
			t.Errorf("bob restored alice's backup %s", name)
		}
	}
	if w := e.do("PUT", "/api/ui", strings.NewReader(`{"theme":"polar","circuit":false}`), mutHdr(tb), sb); w.Code != 200 {
		t.Fatalf("bob ui -> %d", w.Code)
	}
	after, etag2 := ab.Store.Get()
	if etag2 != aliceEtag || after.Version != before.Version || len(after.Links) != len(before.Links) {
		t.Fatal("bob's writes changed alice's dashboard")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "users", alice, "ui.json")); err == nil {
		t.Fatal("bob's ui write landed in alice's dir")
	}
	// bob cannot reach alice through admin endpoints either
	for _, m := range [][2]string{{"GET", "/api/admin/users/" + alice + "/export"}, {"GET", "/api/admin/users"}} {
		if w := e.do(m[0], m[1], nil, nil, sb); w.Code != 403 {
			t.Errorf("bob %s -> %d", m[1], w.Code)
		}
	}
	// a session cookie cannot be re-targeted: the UID is sealed
	var s Session
	e.app.sess.Open(sb.Value, sessionCookie, &s)
	s.UID = alice
	other, _ := NewSealer([]byte(strings.Repeat("k", 48)), "session")
	forged, _ := other.Seal(s, sessionCookie)
	if w := e.do("GET", "/api/links", nil, nil, &http.Cookie{Name: sessionCookie, Value: forged}); w.Code != 401 {
		t.Fatalf("cookie sealed with a foreign key -> %d", w.Code)
	}
	tampered := *sb
	tampered.Value = strings.Replace(sb.Value, sb.Value[10:20], "AAAAAAAAAA", 1)
	if w := e.do("GET", "/api/links", nil, nil, &tampered); w.Code != 401 {
		t.Fatalf("tampered cookie -> %d", w.Code)
	}
}

func TestFirstLoginProvisioning(t *testing.T) {
	e := newEnv(t)
	sa, ta, icon := aliceSetup(t, e)
	// alice (admin) makes her dashboard the template, incl. the uploaded icon
	if w := e.do("PUT", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("set template -> %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(e.log.String(), "admin: set-template target=template by="+e.uid("sub-alice")) {
		t.Errorf("audit line missing: %s", e.log.String())
	}
	if st, err := os.Stat(filepath.Join(e.app.inst.iconPath(), icon)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("template icon: %v %v", st, err)
	}
	if st, err := os.Stat(filepath.Join(e.dir, "instance.json")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("instance.json: %v %v", st, err)
	}
	sb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	var links struct{ Links []Link }
	json.Unmarshal(e.do("GET", "/api/links", nil, nil, sb).Body.Bytes(), &links)
	found := false
	for _, l := range links.Links {
		if l.ID == "alice-secret" && l.Icon != nil && *l.Icon == icon {
			found = true
		}
	}
	if !found {
		t.Fatalf("bob did not get the template: %+v", links.Links)
	}
	if w := e.do("GET", "/icons/"+icon, nil, nil, sb); w.Code != 200 {
		t.Fatal("template icon not copied to bob")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "users", e.uid("sub-bob"), "icons", icon)); err != nil {
		t.Fatal("template icon not in bob's dir")
	}
	// second login does not re-provision
	bu, _ := e.app.users.Get(e.uid("sub-bob"))
	c, _ := bu.Store.Get()
	before := len(c.Links)
	e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if c, _ := bu.Store.Get(); len(c.Links) != before {
		t.Fatal("re-provisioned")
	}
	// reset template -> new users get the default dashboard
	if w := e.do("DELETE", "/api/admin/template", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("clear template -> %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "template")); err == nil {
		t.Fatal("template dir kept")
	}
	sc, _ := e.loginAs("sub-carol", "carol", []string{"bifroest_user"})
	var cl struct {
		Links      []Link
		Categories []Category
	}
	json.Unmarshal(e.do("GET", "/api/links", nil, nil, sc).Body.Bytes(), &cl)
	if len(cl.Links) != 0 || len(cl.Categories) != 1 {
		t.Fatalf("carol default dashboard: %+v", cl)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "users", e.uid("sub-carol"), "links.json"))
	if strings.Contains(string(b), "kuma") {
		t.Fatal("new user's links.json carries kuma")
	}
}

func TestAdminEndpointsForbiddenForUsers(t *testing.T) {
	e := newEnv(t)
	e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	alice := e.uid("sub-alice")
	reqs := [][2]string{{"GET", "/api/admin/users"}, {"POST", "/api/admin/users/" + alice + "/logout"}, {"DELETE", "/api/admin/users/" + alice},
		{"GET", "/api/admin/users/" + alice + "/export"}, {"PUT", "/api/admin/template"}, {"DELETE", "/api/admin/template"},
		{"GET", "/api/admin/config"}, {"GET", "/api/admin/nonexistent"}, {"POST", "/api/admin/users/" + e.uid("sub-bob") + "/logout"}}
	for _, m := range reqs {
		if w := e.do(m[0], m[1], strings.NewReader("{}"), mutHdr(tb), sb); w.Code != 403 {
			t.Errorf("bob %s %s -> %d", m[0], m[1], w.Code)
		}
	}
	if !strings.Contains(e.log.String(), "admin: denied") {
		t.Error("no admin denial log")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "users", alice)); err != nil {
		t.Fatal("alice deleted by non-admin")
	}
}

func TestAdminUserListAndLogoutAll(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	sb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	sb2, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"}) // second device
	bob := e.uid("sub-bob")
	w := e.do("GET", "/api/admin/users", nil, nil, sa)
	var res struct {
		Users    []UserInfo
		Template map[string]any
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || len(res.Users) != 2 || res.Users[0].Username != "alice" || !res.Users[0].Admin || !res.Users[0].Self ||
		res.Users[1].UID != bob || res.Users[1].Admin || res.Users[1].Links != 2 || res.Users[1].Name != "Bob" || res.Template["set"] != true {
		t.Fatalf("user list %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "sub-bob") {
		t.Fatal("user list leaks the IdP subject")
	}
	// admin GETs need no CSRF header but mutations do
	if w := e.do("POST", "/api/admin/users/"+bob+"/logout", strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"}, sa); w.Code != 403 {
		t.Fatalf("logout without csrf -> %d", w.Code)
	}
	if w := e.do("POST", "/api/admin/users/"+strings.Repeat("0", 32)+"/logout", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 404 {
		t.Fatalf("unknown user -> %d", w.Code)
	}
	if w := e.do("POST", "/api/admin/users/..%2f..%2fsecrets/logout", strings.NewReader("{}"), mutHdr(ta), sa); w.Code == 200 {
		t.Fatal("bad uid accepted")
	}
	if w := e.do("GET", "/api/links", nil, nil, sb); w.Code != 200 {
		t.Fatal("bob not logged in")
	}
	if w := e.do("POST", "/api/admin/users/"+bob+"/logout", strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("logout -> %d", w.Code)
	}
	for _, c := range []*http.Cookie{sb, sb2} {
		if w := e.do("GET", "/api/links", nil, nil, c); w.Code != 401 {
			t.Fatalf("bob's old session still valid: %d", w.Code)
		}
	}
	if w := e.do("GET", "/api/links", nil, nil, sa); w.Code != 200 {
		t.Fatal("alice's session ended too")
	}
	if !strings.Contains(e.log.String(), "admin: end-sessions target="+bob+" by="+e.uid("sub-alice")) {
		t.Errorf("audit line: %s", e.log.String())
	}
	// survives eviction from the cache: generation is persisted
	e.app.users.evict(bob)
	if w := e.do("GET", "/api/links", nil, nil, sb); w.Code != 401 {
		t.Fatal("old session valid after reload")
	}
	nb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if w := e.do("GET", "/api/links", nil, nil, nb); w.Code != 200 {
		t.Fatal("bob cannot log in again")
	}
	// admin export of another user
	w = e.do("GET", "/api/admin/users/"+bob+"/export", nil, nil, sa)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(w.Body.String(), exportFormat) {
		t.Fatalf("admin export %d", w.Code)
	}
}

func TestDeleteUserTrashAndPurge(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	sb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	alice, bob := e.uid("sub-alice"), e.uid("sub-bob")
	if w := e.do("DELETE", "/api/admin/users/"+alice, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 409 {
		t.Fatalf("self delete -> %d", w.Code)
	}
	fixed := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	e.app.users.now = func() time.Time { return fixed }
	if w := e.do("DELETE", "/api/admin/users/"+bob, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 200 {
		t.Fatalf("delete -> %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(e.dir, "users", bob)); err == nil {
		t.Fatal("user dir still there")
	}
	trash := filepath.Join(e.dir, "trash", fmt.Sprintf("%s-%d", bob, fixed.Unix()))
	if _, err := os.Stat(filepath.Join(trash, "links.json")); err != nil {
		t.Fatalf("not in trash: %v", err)
	}
	if w := e.do("GET", "/api/links", nil, nil, sb); w.Code != 401 {
		t.Fatal("deleted user's session still valid")
	}
	if w := e.do("DELETE", "/api/admin/users/"+bob, strings.NewReader("{}"), mutHdr(ta), sa); w.Code != 404 {
		t.Fatalf("second delete -> %d", w.Code)
	}
	if !strings.Contains(e.log.String(), "admin: delete target="+bob+" by="+alice) {
		t.Error("audit line missing")
	}
	// purge: 29 days later kept, 31 days later gone; foreign entries untouched
	os.MkdirAll(filepath.Join(e.dir, "trash", "not-a-user"), 0o700)
	e.app.users.now = func() time.Time { return fixed.Add(29 * 24 * time.Hour) }
	if n, _ := e.app.users.PurgeTrash(); n != 0 {
		t.Fatal("purged too early")
	}
	e.app.users.now = func() time.Time { return fixed.Add(31 * 24 * time.Hour) }
	if n, err := e.app.users.PurgeTrash(); n != 1 || err != nil {
		t.Fatalf("purge n=%d err=%v", n, err)
	}
	if _, err := os.Stat(trash); err == nil {
		t.Fatal("trash entry not purged")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "trash", "not-a-user")); err != nil {
		t.Fatal("foreign trash entry removed")
	}
	// bob can come back: a fresh dashboard
	nb, _ := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	if w := e.do("GET", "/api/links", nil, nil, nb); w.Code != 200 {
		t.Fatal("re-login after delete failed")
	}
}

func TestLimitsEnforced(t *testing.T) {
	e := newEnv(t)
	e.app.set.Limits = Limits{Links: 2, Categories: 2, IconsBytes: 600}
	e.app.users.lim = e.app.set.Limits
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	d := e.dashboard(sa)
	d.Config.Links = append(d.Config.Links, Link{ID: "third", Title: "Third", URL: "https://third.example.com", Category: "alltag"})
	b, _ := json.Marshal(d.Config)
	w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(ta, "If-Match", d.Etag), sa)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "max. 2") {
		t.Fatalf("link limit -> %d %s", w.Code, w.Body.String())
	}
	d.Config.Links = d.Config.Links[:2]
	d.Config.Categories = append(d.Config.Categories, Category{ID: "x", Name: "X"})
	b, _ = json.Marshal(d.Config)
	if w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(ta, "If-Match", d.Etag), sa); w.Code != 422 {
		t.Fatalf("category limit -> %d", w.Code)
	}
	// icon quota: the first small icon fits, the second does not
	up := func(n int) int {
		body, ct := multipartIcon(fmt.Sprintf("i%d", n), tinyPNG(8+n, 8))
		h := mutHdr(ta)
		h["Content-Type"] = ct
		return e.do("POST", "/api/icons", strings.NewReader(body), h, sa).Code
	}
	if c := up(1); c != 200 {
		t.Fatalf("first icon -> %d", c)
	}
	codes := []int{}
	for i := 2; i < 12; i++ {
		codes = append(codes, up(i))
	}
	if codes[len(codes)-1] != 413 {
		t.Fatalf("quota not enforced: %v", codes)
	}
	u, _ := e.app.users.Get(e.uid("sub-alice"))
	if used, _ := u.Icons.Usage(); used > 600 {
		t.Fatalf("usage %d over quota", used)
	}
}

func TestExportImportRoundtrip(t *testing.T) {
	e := newEnv(t)
	sa, _, icon := aliceSetup(t, e)
	w := e.do("GET", "/api/export", nil, nil, sa)
	if w.Code != 200 {
		t.Fatalf("export %d", w.Code)
	}
	exp := w.Body.String()
	var ex DashboardExport
	if err := json.Unmarshal([]byte(exp), &ex); err != nil || ex.Format != exportFormat || ex.Icons[icon] == "" {
		t.Fatalf("export doc: %v %+v", err, ex.Icons)
	}
	e.app.inst.ClearTemplate()
	sb, tb := e.loginAs("sub-bob", "bob", []string{"bifroest_user"})
	d := e.dashboard(sb)
	if w := e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb), sb); w.Code != 428 {
		t.Fatalf("import without If-Match -> %d", w.Code)
	}
	// invalid documents are rejected and change nothing
	bad := map[string]string{
		"not export":   `{"version":1}`,
		"bad link":     strings.Replace(exp, "https://alice.example.com/private", "javascript:alert(1)", 1),
		"html as icon": strings.Replace(exp, ex.Icons[icon], base64.StdEncoding.EncodeToString([]byte("<html><script>x</script></html>")), 1),
		"bad name":     strings.Replace(exp, `"`+icon+`":`, `"../../x.png":`, 1),
		"trailing":     exp + "{}",
	}
	for name, body := range bad {
		if w := e.do("POST", "/api/import", strings.NewReader(body), mutHdr(tb, "If-Match", d.Etag), sb); w.Code != 422 {
			t.Errorf("%s -> %d %s", name, w.Code, w.Body.String())
		}
	}
	bu, _ := e.app.users.Get(e.uid("sub-bob"))
	if names, _ := bu.Icons.List(); len(names) != 0 {
		t.Fatalf("rejected import left icons: %v", names)
	}
	w = e.do("POST", "/api/import", strings.NewReader(exp), mutHdr(tb, "If-Match", d.Etag), sb)
	if w.Code != 200 {
		t.Fatalf("import -> %d %s", w.Code, w.Body.String())
	}
	c, _ := bu.Store.Get()
	if c.Version != d.Config.Version+1 || len(c.Links) != 3 {
		t.Fatalf("import result v%d links %d", c.Version, len(c.Links))
	}
	var got *Link
	for i := range c.Links {
		if c.Links[i].ID == "alice-secret" {
			got = &c.Links[i]
		}
	}
	if got == nil || got.Icon == nil || !mustHas(t, bu.Icons, *got.Icon) {
		t.Fatalf("imported icon missing: %+v", got)
	}
	if bl, _ := bu.Store.Backups(); len(bl) != 1 {
		t.Fatal("import did not keep the previous version")
	}
	if w := e.do("GET", "/icons/"+*got.Icon, nil, nil, sb); w.Code != 200 {
		t.Fatal("imported icon not served")
	}
}

// Concurrent first logins of the same user must produce exactly one consistent user directory.
func TestConcurrentFirstLogin(t *testing.T) {
	dir := t.TempDir()
	m := NewUsers(dir, Limits{Links: 500, Categories: 50, IconsBytes: 1 << 20}, func(string, ...any) {})
	uid := UserID("https://idp.example.com", "sub-alice")
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	users := make(chan *User, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u, err := m.Login(uid, "alice", "Alice", i%2 == 0)
			if err != nil {
				errs <- err
				return
			}
			users <- u
			if _, err := m.Get(uid); err != nil {
				errs <- err
			}
			m.ReloadLoaded()
		}(i)
	}
	wg.Wait()
	close(errs)
	close(users)
	for err := range errs {
		t.Fatal(err)
	}
	var first *User
	for u := range users {
		if first == nil {
			first = u
		} else if u != first {
			t.Fatal("two User objects for the same uid")
		}
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "users"))
	if len(ents) != 1 || ents[0].Name() != uid {
		names := []string{}
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("users dir: %v", names)
	}
	p, err := readProfile(filepath.Join(dir, "users", uid))
	if err != nil || p.SessionGen != 1 || p.Username != "alice" {
		t.Fatalf("profile %+v %v", p, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "users", uid, "links.json"))
	if _, err := ParseConfig(b); err != nil {
		t.Fatalf("links.json corrupt: %v", err)
	}
}

func TestUserCacheBounded(t *testing.T) {
	dir := t.TempDir()
	m := NewUsers(dir, Limits{}, func(string, ...any) {})
	m.max = 3
	for i := 0; i < 6; i++ {
		if _, err := m.Login(UserID("https://idp.example.com", fmt.Sprint("sub-", i)), fmt.Sprint("u", i), "U", false); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(m.Loaded()); n != 3 {
		t.Fatalf("cache holds %d users", n)
	}
	if _, err := m.Get(UserID("https://idp.example.com", "sub-0")); err != nil {
		t.Fatal("evicted user not reloadable")
	}
	for _, bad := range []string{"", "../x", strings.Repeat("A", 32), strings.Repeat("0", 31), UserID("https://idp.example.com", "never")} {
		if _, err := m.Get(bad); err == nil {
			t.Errorf("Get(%q) succeeded", bad)
		}
	}
}

func TestUserIDStable(t *testing.T) {
	a := UserID("https://idp.example.com", "sub-1")
	if len(a) != 32 || !uidRe.MatchString(a) || a != UserID("https://idp.example.com/", "sub-1") {
		t.Fatal("uid format")
	}
	if a == UserID("https://other.example.com", "sub-1") || a == UserID("https://idp.example.com", "sub-2") {
		t.Fatal("uid not bound to issuer and sub")
	}
	if UserID("https://idp.example.com", "a\x00b") == UserID("https://idp.example.com\x00a", "b") {
		t.Log("separator collision is only possible with NUL in the issuer, which settings reject (https URL)")
	}
}

// Limit and validation errors of the dashboard store are translated (srv.* keys), never hard-coded text.
func TestStoreErrorsTranslated(t *testing.T) {
	e := newEnv(t)
	e.app.set.Limits = Limits{Links: 2, Categories: 2, IconsBytes: 600}
	e.app.users.lim = e.app.set.Limits
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_user"})
	put := func(c Config, etag, lang string) (int, string) {
		b, _ := json.Marshal(c)
		w := e.do("PUT", "/api/dashboard", strings.NewReader(string(b)), mutHdr(ta, "If-Match", etag, "Accept-Language", lang), sa)
		var r struct{ Error string }
		json.Unmarshal(w.Body.Bytes(), &r)
		return w.Code, r.Error
	}
	d := e.dashboard(sa)
	many := d.Config
	many.Links = append(append([]Link{}, many.Links...), Link{ID: "third", Title: "Third", URL: "https://third.example.com", Category: "alltag"})
	for lang, want := range map[string]string{"en": "Too many links (max. 2).", "de": "Zu viele Links (max. 2)."} {
		if c, msg := put(many, d.Etag, lang); c != 422 || msg != want {
			t.Errorf("%s link limit -> %d %q", lang, c, msg)
		}
	}
	cats := d.Config
	cats.Categories = append(append([]Category{}, cats.Categories...), Category{ID: "x", Name: "X"})
	if c, msg := put(cats, d.Etag, "de"); c != 422 || msg != "Zu viele Kategorien (max. 2)." {
		t.Errorf("category limit -> %d %q", c, msg)
	}
	bad := d.Config
	bad.Links = append([]Link{}, bad.Links...)
	bad.Links[0].URL = "javascript:alert(1)"
	if c, msg := put(bad, d.Etag, "de"); c != 422 || !strings.HasPrefix(msg, "Ungültiges Dashboard: invalid url for") {
		t.Errorf("invalid dashboard (de) -> %d %q", c, msg)
	}
	if c, msg := put(bad, d.Etag, "en"); c != 422 || !strings.HasPrefix(msg, "Invalid dashboard: invalid url for") {
		t.Errorf("invalid dashboard (en) -> %d %q", c, msg)
	}
}
