// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimalYAML = `
server:
  public_url: "https://dash.example.com"
oidc:
  issuer: "https://idp.example.com/application/o/bifroest/"
  client_id: "bifroest"
  client_secret: "s3cret"
`

func writeCfg(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "bifroest.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func noEnv(string) string { return "" }

func TestSettingsDefaults(t *testing.T) {
	s, err := LoadSettings(writeCfg(t, minimalYAML), true, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != ":8080" || s.DataDir != "/config" || s.UserGroup != "bifroest_user" || s.AdminGroup != "bifroest_admin" ||
		s.AllowAllUsers || s.GroupsClaim != "groups" || s.SessionMaxAge != 12*time.Hour || s.DefaultLanguage != "en" ||
		s.Issuer != "https://idp.example.com/application/o/bifroest/" || s.IssuerOrigin() != "https://idp.example.com" ||
		len(s.Hosts) != 1 || s.Hosts[0] != "dash.example.com" || strings.Join(s.Scopes, " ") != "openid profile email groups" ||
		s.Limits != (Limits{Links: 500, Categories: 50, IconsBytes: 20 << 20}) {
		t.Fatalf("defaults: %+v", s)
	}
}

func TestSettingsEnvOverridesAndSecretFile(t *testing.T) {
	sec := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(sec, []byte("from-file\n"), 0o600)
	env := map[string]string{
		"BIFROEST_OIDC_CLIENT_SECRET_FILE": sec, "BIFROEST_ACCESS_ALLOW_ALL_USERS": "true",
		"BIFROEST_EXTRA_HOSTS": "Dash.LAN, other.example.com", "BIFROEST_SESSION_MAX_AGE": "24h",
		"BIFROEST_ACCESS_ADMIN_GROUP": "admins", "BIFROEST_LIMITS_LINKS": "42", "BIFROEST_LIMITS_ICONS_MB": "5",
	}
	body := strings.Replace(minimalYAML, `  client_secret: "s3cret"`+"\n", "", 1) + "limits:\n  links: 7\n  categories: 9\n"
	s, err := LoadSettings(writeCfg(t, body), true, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if s.ClientSecret != "from-file" || !s.AllowAllUsers || s.AdminGroup != "admins" || s.SessionMaxAge != 24*time.Hour ||
		strings.Join(s.Hosts, ",") != "dash.example.com,dash.lan,other.example.com" ||
		s.Limits != (Limits{Links: 42, Categories: 9, IconsBytes: 5 << 20}) {
		t.Fatalf("overrides: %+v", s)
	}
}

func TestSettingsEnvOnly(t *testing.T) {
	env := map[string]string{"BIFROEST_PUBLIC_URL": "https://dash.example.com", "BIFROEST_OIDC_ISSUER": "https://idp.example.com",
		"BIFROEST_OIDC_CLIENT_ID": "x", "BIFROEST_OIDC_CLIENT_SECRET": "y"}
	if _, err := LoadSettings(filepath.Join(t.TempDir(), "missing.yaml"), false, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(filepath.Join(t.TempDir(), "missing.yaml"), true, func(k string) string { return env[k] }); err == nil {
		t.Fatal("explicit missing config file accepted")
	}
}

func TestSettingsRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":         minimalYAML + "acess:\n  user_group: x\n",
		"unknown nested key":  minimalYAML + "access:\n  usergroup: x\n",
		"http public url":     strings.Replace(minimalYAML, "https://dash.example.com", "http://dash.example.com", 1),
		"public url path":     strings.Replace(minimalYAML, "https://dash.example.com", "https://dash.example.com/x", 1),
		"no public url":       strings.Replace(minimalYAML, `  public_url: "https://dash.example.com"`, "", 1),
		"http issuer":         strings.Replace(minimalYAML, "https://idp.example.com", "http://idp.example.com", 1),
		"no client id":        strings.Replace(minimalYAML, `  client_id: "bifroest"`, "", 1),
		"no secret":           strings.Replace(minimalYAML, `  client_secret: "s3cret"`, "", 1),
		"two secrets":         minimalYAML + "  client_secret_file: /x\n",
		"scopes w/o openid":   minimalYAML + "  scopes: [profile, groups]\n",
		"bad claim":           minimalYAML + "  groups_claim: \"a b\"\n",
		"bad max age":         minimalYAML + "session:\n  max_age: 1s\n",
		"bad language":        minimalYAML + "ui:\n  default_language: fr\n",
		"bad theme":           minimalYAML + "ui:\n  default_theme: neon\n",
		"bad listen":          strings.Replace(minimalYAML, "server:\n", "server:\n  listen: \"8080\"\n", 1),
		"bad proxy prefix":    strings.Replace(minimalYAML, "server:\n", "server:\n  trusted_proxies: [\"10.0.0.0/33\"]\n", 1),
		"bad extra host":      strings.Replace(minimalYAML, "server:\n", "server:\n  extra_hosts: [\"a/b\"]\n", 1),
		"not yaml":            "server: [\n",
		"string allow_all":    minimalYAML + "access:\n  allow_all_users: \"maybe\"\n",
		"duplicate top block": minimalYAML + "server:\n  listen: \":1\"\n",
		"zero links limit":    minimalYAML + "limits:\n  links: 0\n",
		"huge links limit":    minimalYAML + "limits:\n  links: 100000\n",
		"huge icons limit":    minimalYAML + "limits:\n  icons_mb: 4096\n",
		"unknown limit":       minimalYAML + "limits:\n  themes: 3\n",
		"string limit":        minimalYAML + "limits:\n  categories: many\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadSettings(writeCfg(t, body), true, noEnv)
			if err == nil {
				t.Fatal("accepted")
			}
			t.Log(err)
		})
	}
	if _, err := LoadSettings(writeCfg(t, minimalYAML), true, func(k string) string {
		if k == "BIFROEST_ACCESS_ALLOW_ALL_USERS" {
			return "yes please"
		}
		return ""
	}); err == nil {
		t.Fatal("non-boolean env accepted")
	}
	if _, err := LoadSettings(writeCfg(t, minimalYAML), true, func(k string) string {
		if k == "BIFROEST_LIMITS_CATEGORIES" {
			return "lots"
		}
		return ""
	}); err == nil {
		t.Fatal("non-numeric limit env accepted")
	}
}

func TestSettingsErrorsNeverContainSecret(t *testing.T) {
	_, err := LoadSettings(writeCfg(t, minimalYAML+"ui:\n  default_theme: neon\n"), true, noEnv)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v", err)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	p := filepath.Join("..", "..", "examples", "bifroest.yaml")
	if _, err := os.Stat(p); err != nil {
		t.Skip("no example config")
	}
	env := map[string]string{"BIFROEST_OIDC_CLIENT_SECRET": "x"}
	if _, err := LoadSettings(p, true, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	// the commented limits block is valid once uncommented
	b, _ := os.ReadFile(p)
	body := strings.NewReplacer("# limits:", "limits:", "#   links:", "  links:", "#   categories:", "  categories:", "#   icons_mb:", "  icons_mb:").Replace(string(b))
	if !strings.Contains(body, "\nlimits:\n") {
		t.Fatal("example has no limits block")
	}
	s, err := LoadSettings(writeCfg(t, body), true, func(k string) string { return env[k] })
	if err != nil || s.Limits != (Limits{Links: 500, Categories: 50, IconsBytes: 20 << 20}) {
		t.Fatalf("uncommented limits: %v %+v", err, s)
	}
}

// The default trusts only loopback proxies: a LAN client must not be able to pick its logged/rate-limited IP.
func TestTrustedProxiesDefaultLoopbackOnly(t *testing.T) {
	s, err := LoadSettings(writeCfg(t, minimalYAML), true, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	if len(s.TrustedProxies) != 2 || s.TrustedProxies[0] != want[0] || s.TrustedProxies[1] != want[1] {
		t.Fatalf("default trusted_proxies: %v", s.TrustedProxies)
	}
	old := trustedProxies
	t.Cleanup(func() { trustedProxies = old })
	trustedProxies = s.TrustedProxies
	ip := func(peer string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Real-IP", "203.0.113.9")
		return clientIP(r)
	}
	if got := ip("127.0.0.1:5555"); got != "203.0.113.9" {
		t.Errorf("loopback proxy not trusted: %s", got)
	}
	for _, peer := range []string{"192.168.1.20:5555", "10.1.2.3:5555", "172.18.0.4:5555", "[fd00::5]:5555"} {
		if got := ip(peer); got == "203.0.113.9" {
			t.Errorf("LAN peer %s could spoof its IP", peer)
		}
	}
	s, err = LoadSettings(writeCfg(t, minimalYAML), true, func(k string) string {
		if k == "BIFROEST_TRUSTED_PROXIES" {
			return "172.16.0.0/12"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies = s.TrustedProxies
	if got := ip("172.18.0.4:5555"); got != "203.0.113.9" {
		t.Errorf("configured docker range not trusted: %s", got)
	}
}

// -health must probe the port from server.listen (file + env), even if secrets are not readable.
func TestListenAddressForHealth(t *testing.T) {
	withListen := "server:\n  listen: \"127.0.0.1:9123\"\noidc:\n  client_secret_file: /nonexistent/secret\n"
	cases := []struct {
		name, body string
		env        map[string]string
		want       string
	}{
		{"default", minimalYAML, nil, "127.0.0.1:8080"},
		{"yaml listen", withListen, nil, "127.0.0.1:9123"},
		{"yaml wildcard", "server:\n  listen: \"0.0.0.0:7000\"\n", nil, "127.0.0.1:7000"},
		{"yaml v6 wildcard", "server:\n  listen: \"[::]:7001\"\n", nil, "127.0.0.1:7001"},
		{"env wins", withListen, map[string]string{"BIFROEST_LISTEN": ":9999"}, "127.0.0.1:9999"},
		{"unknown keys ignored", "server:\n  listen: \":7002\"\nfuture:\n  x: 1\n", nil, "127.0.0.1:7002"},
	}
	for _, c := range cases {
		l, err := ListenAddress(writeCfg(t, c.body), true, func(k string) string { return c.env[k] })
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, err := HealthTarget(l); err != nil || got != c.want {
			t.Errorf("%s: %q -> %q %v, want %q", c.name, l, got, err, c.want)
		}
	}
	if l, err := ListenAddress(filepath.Join(t.TempDir(), "missing.yaml"), false, noEnv); err != nil || l != ":8080" {
		t.Errorf("missing optional config: %q %v", l, err)
	}
	if _, err := ListenAddress(filepath.Join(t.TempDir(), "missing.yaml"), true, noEnv); err == nil {
		t.Error("missing required config accepted")
	}
	if _, err := HealthTarget("8080"); err == nil {
		t.Error("port without colon accepted")
	}
}
