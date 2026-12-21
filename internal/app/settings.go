// SPDX-License-Identifier: AGPL-3.0-only

package app

// Instance settings: one YAML file (strict: unknown keys are errors), every value
// can be overridden by an environment variable, secrets also via *_FILE.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Settings is the validated runtime configuration of one instance.
type Settings struct {
	Listen         string
	PublicURL      string // https origin, e.g. https://dash.example.com
	Hosts          []string
	DataDir        string
	TrustedProxies []netip.Prefix

	Issuer        string
	ClientID      string
	ClientSecret  string
	Scopes        []string
	GroupsClaim   string
	UsernameClaim string
	NameClaim     string

	UserGroup     string
	AdminGroup    string
	AllowAllUsers bool

	SessionMaxAge time.Duration

	DefaultLanguage string
	DefaultTheme    string

	Limits Limits

	// Warnings are adjustments made while loading (e.g. a clamped limit); the caller logs them.
	Warnings []string

	// Icon library (icons: section): IconLibraryOff disables slug fetch + search; IconLibraryURL "" = default.
	IconLibraryOff bool
	IconLibraryURL string

	// StatusSources from bifroest.yaml are read-only ("locked") in the admin UI; their secrets come from
	// secret_file/secret_env and are kept in memory only.
	StatusSources []SourceConfig
	SourceSecrets map[string]string
}

// yamlSource is one status_sources entry in bifroest.yaml.
type yamlSource struct {
	SourceConfig `yaml:",inline"`
	Enabled      *bool  `yaml:"enabled"` // default true
	SecretFile   string `yaml:"secret_file"`
	SecretEnv    string `yaml:"secret_env"`
}

// Limits are per-user quotas (limits: section).
type Limits struct {
	Links      int
	Categories int
	IconsBytes int64
}

const (
	defaultLimitLinks      = 500
	defaultLimitCategories = 50
	defaultLimitIconsMB    = 20
	// maxLimitIconsMB keeps a full export (icons base64-encoded) below the import body cap (maxImportCap).
	maxLimitIconsMB = 45
)

type fileConfig struct {
	Server struct {
		Listen         string   `yaml:"listen"`
		PublicURL      string   `yaml:"public_url"`
		ExtraHosts     []string `yaml:"extra_hosts"`
		DataDir        string   `yaml:"data_dir"`
		TrustedProxies []string `yaml:"trusted_proxies"`
	} `yaml:"server"`
	OIDC struct {
		Issuer           string   `yaml:"issuer"`
		ClientID         string   `yaml:"client_id"`
		ClientSecret     string   `yaml:"client_secret"`
		ClientSecretFile string   `yaml:"client_secret_file"`
		Scopes           []string `yaml:"scopes"`
		GroupsClaim      string   `yaml:"groups_claim"`
		UsernameClaim    string   `yaml:"username_claim"`
		NameClaim        string   `yaml:"name_claim"`
	} `yaml:"oidc"`
	Access struct {
		UserGroup     string `yaml:"user_group"`
		AdminGroup    string `yaml:"admin_group"`
		AllowAllUsers *bool  `yaml:"allow_all_users"`
	} `yaml:"access"`
	Session struct {
		MaxAge string `yaml:"max_age"`
	} `yaml:"session"`
	UI struct {
		DefaultLanguage string `yaml:"default_language"`
		DefaultTheme    string `yaml:"default_theme"`
	} `yaml:"ui"`
	Limits struct {
		Links      *int `yaml:"links"`
		Categories *int `yaml:"categories"`
		IconsMB    *int `yaml:"icons_mb"`
	} `yaml:"limits"`
	Icons struct {
		Library    string `yaml:"library"`     // on | off
		LibraryURL string `yaml:"library_url"` // dashboard-icons compatible mirror
	} `yaml:"icons"`
	StatusSources []yamlSource `yaml:"status_sources"`
}

const DefaultConfigPath = "/config/bifroest.yaml"

// ListenAddress resolves only server.listen (file, then BIFROEST_LISTEN, default :8080) for the -health probe.
// It deliberately skips everything else, so the healthcheck works even when secrets are only readable by the
// server process or another key is invalid; the server itself still validates the full configuration.
func ListenAddress(path string, required bool, getenv func(string) string) (string, error) {
	listen := ""
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(b) > 1<<20 {
			return "", errors.New("config file too large")
		}
		var fc struct {
			Server struct {
				Listen string `yaml:"listen"`
			} `yaml:"server"`
		}
		if err := yaml.Unmarshal(b, &fc); err != nil {
			return "", fmt.Errorf("config %s: %w", path, err)
		}
		listen = strings.TrimSpace(fc.Server.Listen)
	case errors.Is(err, os.ErrNotExist) && !required:
	default:
		return "", fmt.Errorf("config %s: %w", path, err)
	}
	if v := strings.TrimSpace(getenv("BIFROEST_LISTEN")); v != "" {
		listen = v
	}
	return def(listen, ":8080"), nil
}

// HealthTarget turns a listen address into the address the local probe connects to: wildcard and empty hosts
// become loopback (":8080" -> "127.0.0.1:8080", "[::]:9000" -> "127.0.0.1:9000").
func HealthTarget(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "", fmt.Errorf("server.listen: invalid address %q", listen)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// LoadSettings reads the YAML file at path (optional unless required) and applies
// environment overrides from getenv. Errors name the offending key, never secret values.
func LoadSettings(path string, required bool, getenv func(string) string) (*Settings, error) {
	var fc fileConfig
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(b) > 1<<20 {
			return nil, errors.New("config file too large")
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&fc); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config %s: %w", path, err)
		} else if err == nil {
			var extra yaml.Node
			if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("config %s: only one YAML document is allowed", path)
			}
		}
	case errors.Is(err, os.ErrNotExist) && !required:
	default:
		return nil, fmt.Errorf("config %s: %w", path, err)
	}

	str := func(dst *string, env string) {
		if v := strings.TrimSpace(getenv(env)); v != "" {
			*dst = v
		}
	}
	list := func(dst *[]string, env string) {
		if v := strings.TrimSpace(getenv(env)); v != "" {
			*dst = nil
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					*dst = append(*dst, x)
				}
			}
		}
	}
	str(&fc.Server.Listen, "BIFROEST_LISTEN")
	str(&fc.Server.PublicURL, "BIFROEST_PUBLIC_URL")
	list(&fc.Server.ExtraHosts, "BIFROEST_EXTRA_HOSTS")
	str(&fc.Server.DataDir, "BIFROEST_DATA_DIR")
	list(&fc.Server.TrustedProxies, "BIFROEST_TRUSTED_PROXIES")
	str(&fc.OIDC.Issuer, "BIFROEST_OIDC_ISSUER")
	str(&fc.OIDC.ClientID, "BIFROEST_OIDC_CLIENT_ID")
	str(&fc.OIDC.ClientSecret, "BIFROEST_OIDC_CLIENT_SECRET")
	str(&fc.OIDC.ClientSecretFile, "BIFROEST_OIDC_CLIENT_SECRET_FILE")
	list(&fc.OIDC.Scopes, "BIFROEST_OIDC_SCOPES")
	str(&fc.OIDC.GroupsClaim, "BIFROEST_OIDC_GROUPS_CLAIM")
	str(&fc.OIDC.UsernameClaim, "BIFROEST_OIDC_USERNAME_CLAIM")
	str(&fc.OIDC.NameClaim, "BIFROEST_OIDC_NAME_CLAIM")
	str(&fc.Access.UserGroup, "BIFROEST_ACCESS_USER_GROUP")
	str(&fc.Access.AdminGroup, "BIFROEST_ACCESS_ADMIN_GROUP")
	if v := strings.TrimSpace(getenv("BIFROEST_ACCESS_ALLOW_ALL_USERS")); v != "" {
		bv, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("BIFROEST_ACCESS_ALLOW_ALL_USERS: not a boolean")
		}
		fc.Access.AllowAllUsers = &bv
	}
	str(&fc.Session.MaxAge, "BIFROEST_SESSION_MAX_AGE")
	str(&fc.UI.DefaultLanguage, "BIFROEST_UI_DEFAULT_LANGUAGE")
	str(&fc.UI.DefaultTheme, "BIFROEST_UI_DEFAULT_THEME")
	str(&fc.Icons.Library, "BIFROEST_ICONS_LIBRARY")
	str(&fc.Icons.LibraryURL, "BIFROEST_ICONS_LIBRARY_URL")
	for env, dst := range map[string]**int{"BIFROEST_LIMITS_LINKS": &fc.Limits.Links,
		"BIFROEST_LIMITS_CATEGORIES": &fc.Limits.Categories, "BIFROEST_LIMITS_ICONS_MB": &fc.Limits.IconsMB} {
		if v := strings.TrimSpace(getenv(env)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("%s: not a number", env)
			}
			*dst = &n
		}
	}
	s, err := fc.validate()
	if err != nil {
		return nil, err
	}
	if err := fc.loadSources(s, getenv); err != nil {
		return nil, err
	}
	return s, nil
}

func (fc *fileConfig) loadSources(s *Settings, getenv func(string) string) error {
	s.SourceSecrets = map[string]string{}
	for _, ys := range fc.StatusSources {
		c := ys.SourceConfig
		c.Enabled = ys.Enabled == nil || *ys.Enabled
		s.StatusSources = append(s.StatusSources, c)
		secret := ""
		switch {
		case ys.SecretFile != "" && ys.SecretEnv != "":
			return fmt.Errorf("status_sources %q: set only one of secret_file and secret_env", clip(c.ID, 48))
		case ys.SecretFile != "":
			b, err := os.ReadFile(ys.SecretFile)
			if err != nil {
				return fmt.Errorf("status_sources %q: secret_file unreadable", clip(c.ID, 48))
			}
			secret = strings.TrimSpace(string(b))
		case ys.SecretEnv != "":
			if !strings.HasPrefix(ys.SecretEnv, "BIFROEST_") {
				return fmt.Errorf("status_sources %q: secret_env must start with BIFROEST_", clip(c.ID, 48))
			}
			secret = strings.TrimSpace(getenv(ys.SecretEnv))
		}
		if !validSecret(secret) {
			return fmt.Errorf("status_sources %q: invalid secret", clip(c.ID, 48))
		}
		if secret != "" {
			s.SourceSecrets[c.ID] = secret
		}
	}
	if err := validSourceList(s.StatusSources, nil); err != nil {
		return fmt.Errorf("status_sources: %w", err)
	}
	return nil
}

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func (fc *fileConfig) validate() (*Settings, error) {
	s := &Settings{
		Listen:          def(strings.TrimSpace(fc.Server.Listen), ":8080"),
		DataDir:         def(fc.Server.DataDir, "/config"),
		Issuer:          strings.TrimSpace(fc.OIDC.Issuer), // exact: must equal the discovery document's issuer
		ClientID:        fc.OIDC.ClientID,
		GroupsClaim:     def(fc.OIDC.GroupsClaim, "groups"),
		UsernameClaim:   def(fc.OIDC.UsernameClaim, "preferred_username"),
		NameClaim:       def(fc.OIDC.NameClaim, "name"),
		UserGroup:       def(fc.Access.UserGroup, "bifroest_user"),
		AdminGroup:      def(fc.Access.AdminGroup, "bifroest_admin"),
		DefaultLanguage: def(fc.UI.DefaultLanguage, "en"),
		DefaultTheme:    def(fc.UI.DefaultTheme, "aurora"),
	}
	if fc.Access.AllowAllUsers != nil {
		s.AllowAllUsers = *fc.Access.AllowAllUsers
	}

	if _, err := HealthTarget(s.Listen); err != nil {
		return nil, err
	}
	// public URL: bare https origin (the __Host- cookies require Secure)
	pu, err := url.Parse(strings.TrimRight(fc.Server.PublicURL, "/"))
	if fc.Server.PublicURL == "" || err != nil || pu.Scheme != "https" || pu.Host == "" || pu.Path != "" ||
		pu.RawQuery != "" || pu.Fragment != "" || pu.User != nil {
		return nil, errors.New("server.public_url must be an https origin like https://dash.example.com")
	}
	s.PublicURL = "https://" + strings.ToLower(pu.Host)
	s.Hosts = []string{strings.ToLower(pu.Host)}
	for _, h := range fc.Server.ExtraHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "/@?# ") {
			return nil, fmt.Errorf("server.extra_hosts: invalid host %q", h)
		}
		if !contains(s.Hosts, h) {
			s.Hosts = append(s.Hosts, h)
		}
	}

	tp := fc.Server.TrustedProxies
	if len(tp) == 0 {
		// loopback only: trusting whole private ranges would let any LAN client spoof X-Forwarded-For / X-Real-IP
		// (log lines, rate-limit keys). A proxy in another container/host must be listed explicitly.
		tp = []string{"127.0.0.0/8", "::1/128"}
	}
	for _, p := range tp {
		if strings.EqualFold(p, "none") {
			s.TrustedProxies = nil
			break
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("server.trusted_proxies: invalid prefix %q", p)
		}
		s.TrustedProxies = append(s.TrustedProxies, pf.Masked())
	}

	iu, err := url.Parse(s.Issuer)
	if s.Issuer == "" || err != nil || iu.Scheme != "https" || iu.Host == "" || iu.User != nil || iu.RawQuery != "" || iu.Fragment != "" {
		return nil, errors.New("oidc.issuer must be an https URL")
	}
	if s.ClientID == "" {
		return nil, errors.New("oidc.client_id is required")
	}
	switch {
	case fc.OIDC.ClientSecret != "" && fc.OIDC.ClientSecretFile != "":
		return nil, errors.New("set only one of oidc.client_secret and oidc.client_secret_file")
	case fc.OIDC.ClientSecret != "":
		s.ClientSecret = fc.OIDC.ClientSecret
	case fc.OIDC.ClientSecretFile != "":
		b, err := os.ReadFile(fc.OIDC.ClientSecretFile)
		if err != nil {
			return nil, errors.New("oidc.client_secret_file unreadable")
		}
		s.ClientSecret = strings.TrimSpace(string(b))
	}
	if s.ClientSecret == "" {
		return nil, errors.New("oidc.client_secret (or client_secret_file) is required")
	}
	s.Scopes = fc.OIDC.Scopes
	if len(s.Scopes) == 0 {
		s.Scopes = []string{"openid", "profile", "email", "groups"}
	}
	if !contains(s.Scopes, "openid") {
		return nil, errors.New("oidc.scopes must contain openid")
	}
	for _, sc := range s.Scopes {
		if sc == "" || strings.ContainsAny(sc, " \t\"\\") || len(sc) > 100 {
			return nil, fmt.Errorf("oidc.scopes: invalid scope %q", sc)
		}
	}
	for name, v := range map[string]string{"oidc.groups_claim": s.GroupsClaim, "oidc.username_claim": s.UsernameClaim, "oidc.name_claim": s.NameClaim} {
		if !validClaim(v) {
			return nil, fmt.Errorf("%s: invalid claim name %q", name, v)
		}
	}
	for name, v := range map[string]string{"access.user_group": s.UserGroup, "access.admin_group": s.AdminGroup} {
		if strings.TrimSpace(v) != v || len(v) > 200 {
			return nil, fmt.Errorf("%s: invalid group %q", name, v)
		}
	}

	s.SessionMaxAge = 12 * time.Hour
	if fc.Session.MaxAge != "" {
		d, err := time.ParseDuration(fc.Session.MaxAge)
		if err != nil || d < 5*time.Minute || d > 30*24*time.Hour {
			return nil, errors.New("session.max_age must be a duration between 5m and 720h")
		}
		s.SessionMaxAge = d
	}
	if s.DefaultLanguage != "en" && s.DefaultLanguage != "de" {
		return nil, errors.New("ui.default_language must be en or de")
	}
	if !validTheme(s.DefaultTheme) {
		return nil, fmt.Errorf("ui.default_theme: unknown theme %q", s.DefaultTheme)
	}
	lim := func(name string, v *int, def, max int) (int, error) {
		if v == nil {
			return def, nil
		}
		if *v < 1 || *v > max {
			return 0, fmt.Errorf("limits.%s must be between 1 and %d", name, max)
		}
		return *v, nil
	}
	var mb int
	if s.Limits.Links, err = lim("links", fc.Limits.Links, defaultLimitLinks, maxLinks); err != nil {
		return nil, err
	}
	if s.Limits.Categories, err = lim("categories", fc.Limits.Categories, defaultLimitCategories, maxCategories); err != nil {
		return nil, err
	}
	// icons_mb above maxLimitIconsMB was accepted before 0.1.0 capped it: clamp with a warning instead of
	// refusing to start (exports above the cap could not be imported again).
	iconsMB := fc.Limits.IconsMB
	if iconsMB != nil && *iconsMB > maxLimitIconsMB {
		s.Warnings = append(s.Warnings, fmt.Sprintf("limits.icons_mb %d is above the maximum %d; using %d", *iconsMB, maxLimitIconsMB, maxLimitIconsMB))
		v := maxLimitIconsMB
		iconsMB = &v
	}
	if mb, err = lim("icons_mb", iconsMB, defaultLimitIconsMB, maxLimitIconsMB); err != nil {
		return nil, err
	}
	s.Limits.IconsBytes = int64(mb) << 20
	switch strings.ToLower(strings.TrimSpace(fc.Icons.Library)) {
	case "", "on", "true":
	case "off", "false":
		s.IconLibraryOff = true
	default:
		return nil, errors.New("icons.library must be on or off")
	}
	if fc.Icons.LibraryURL != "" {
		if s.IconLibraryURL, err = validLibraryURL(fc.Icons.LibraryURL); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// validLibraryURL: http(s) base URL without credentials, query or fragment; trailing slashes removed. The
// default (jsDelivr) is normalized to "" so only a really custom mirror gets the trusted-origin treatment.
func validLibraryURL(raw string) (string, error) {
	v := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || strings.Contains(v, "?") || strings.Contains(v, "#") || len(v) > 300 {
		return "", errors.New("icons.library_url must be an http(s) URL without credentials, query or fragment")
	}
	if v == DefaultIconLibraryURL {
		return "", nil
	}
	return v, nil
}

func validClaim(c string) bool {
	if c == "" || len(c) > 100 {
		return false
	}
	for _, r := range c {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' || r == ':' || r == '/') {
			return false
		}
	}
	return true
}

// IssuerOrigin is the scheme://host of the issuer; discovery already enforces that the
// authorization endpoint lives on this origin, so it is the only external form target.
func (s *Settings) IssuerOrigin() string {
	u, _ := url.Parse(s.Issuer)
	return "https://" + strings.ToLower(u.Host)
}
