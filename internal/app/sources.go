// SPDX-License-Identifier: AGPL-3.0-only

package app

// Status source configuration, validation, server-side visibility and the poller manager. Author: Capri
//
// Sources live in instance.json (status_sources, managed in the admin UI) and optionally in bifroest.yaml
// (status_sources:, read-only "locked" sources). Secrets (API keys, auth values) never live in either file
// in plain text: a UI-managed source carries its secret sealed (AES-GCM, bound to the source id) in its own
// instance.json entry (secret_sealed, never sent to clients), so one atomic write covers definition and
// secret; locked ones come from secret_file/secret_env.
//
// Visibility is deny by default and evaluated on the server for every request:
//   - admins see every source and monitor;
//   - otherwise a monitor is visible if the first rule that matches it lists one of the user's groups in its
//     visible_to, or (no rule matches) the source's visible_to does. Missing or empty visible_to = nobody
//     but admins;
//   - source notices (incidents/maintenance) are shown only to users the source's own visible_to admits.
// Hidden monitors, their names, keys, groups and counts never leave the server.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	srcKumaPage    = "kuma-statuspage"
	srcKumaMetrics = "kuma-metrics"
	srcGatus       = "gatus"
	srcHTTP        = "http"

	maxSources        = 50
	maxRules          = 200
	maxVisibleGroups  = 50
	maxGroupName      = 200
	maxSecretLen      = 4096
	defaultIntervalS  = 30
	minIntervalS      = 10
	maxIntervalS      = 3600
	legacySourceID    = "legacy"
	maxPollTotal      = 60 * time.Second
	maxSourceNameRune = 60
	// maxSourceBytes caps one source as stored in instance.json (indented as there), so 50 sources plus a
	// template and the published themes always fit into maxInstanceSize.
	maxSourceBytes = 128 << 10
	// maxSealedLen bounds secret_sealed: the sealed form of the largest valid secret. The sealer encrypts the
	// JSON encoding of the secret, which can be 6 times as long as the secret itself (every '<', '>' or '&'
	// becomes \u00XX), plus 2 quotes, a 12-byte nonce and a 16-byte GCM tag, all base64 encoded (unpadded,
	// 4 characters per 3 bytes): 32808 characters for 4096 bytes. It is not part of maxSourceBytes, so setting
	// a secret never pushes a valid source over the cap.
	maxSealedLen = ((6*maxSecretLen+2+12+16)*4 + 2) / 3
)

var (
	sourceTypes  = []string{srcKumaPage, srcKumaMetrics, srcGatus, srcHTTP}
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)
	sealedRe     = regexp.MustCompile(`^[A-Za-z0-9_-]*$`) // b64 (RawURLEncoding) of a sealed secret, or empty
)

// RuleMatch: all non-empty fields must match exactly (at least one is required).
type RuleMatch struct {
	Group   string `json:"group,omitempty" yaml:"group"`
	Monitor string `json:"monitor,omitempty" yaml:"monitor"` // monitor key
	Name    string `json:"name,omitempty" yaml:"name"`
}

type Rule struct {
	Match     RuleMatch `json:"match" yaml:"match"`
	VisibleTo []string  `json:"visible_to" yaml:"visible_to"`
}

// SourceConfig is one status source. VisibleTo nil (missing) and [] both mean "admins only".
type SourceConfig struct {
	ID         string       `json:"id" yaml:"id"`
	Type       string       `json:"type" yaml:"type"`
	Name       string       `json:"name" yaml:"name"`
	URL        string       `json:"url,omitempty" yaml:"url"`   // base URL (kuma-*, gatus)
	Slug       string       `json:"slug,omitempty" yaml:"slug"` // kuma-statuspage
	Targets    []HTTPTarget `json:"targets,omitempty" yaml:"targets"`
	Auth       string       `json:"auth,omitempty" yaml:"auth"`               // gatus/http: "" | basic | bearer | header
	AuthUser   string       `json:"auth_user,omitempty" yaml:"auth_user"`     // basic auth user name
	AuthHeader string       `json:"auth_header,omitempty" yaml:"auth_header"` // header name for auth=header
	Interval   int          `json:"interval,omitempty" yaml:"interval"`       // seconds (default 30, 10..3600)
	Enabled    bool         `json:"enabled" yaml:"-"`
	PublicURL  string       `json:"public_url,omitempty" yaml:"public_url"` // link shown to users
	VisibleTo  []string     `json:"visible_to" yaml:"visible_to"`
	Rules      []Rule       `json:"rules,omitempty" yaml:"rules"`
	// SecretSealed is the source's secret sealed with the instance-secrets key (AAD source/<id>). Stored only in
	// instance.json; it is stripped before a config reaches a poller, an API response or a log line, and never
	// taken from a request or from bifroest.yaml.
	SecretSealed string `json:"secret_sealed,omitempty" yaml:"-"`
}

func (c SourceConfig) interval() time.Duration {
	if c.Interval == 0 {
		return defaultIntervalS * time.Second
	}
	return time.Duration(c.Interval) * time.Second
}

// needsSecret: types whose poll cannot work without a secret.
func (c SourceConfig) needsSecret() bool {
	return c.Type == srcKumaMetrics || c.Auth == "bearer" || c.Auth == "header"
}

func validGroupList(l []string) error {
	if len(l) > maxVisibleGroups {
		return fmt.Errorf("too many groups (max %d)", maxVisibleGroups)
	}
	for _, g := range l {
		if !validText(g, maxGroupName) {
			return fmt.Errorf("invalid group %q", clip(g, 40))
		}
	}
	return nil
}

func validBaseURL(raw string) bool {
	if !ValidLinkURL(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	return u.RawQuery == "" && u.Fragment == "" && !strings.HasSuffix(raw, "/")
}

// normalize trims what may be trimmed (trailing slash of URLs, defaults) before validation.
func (c *SourceConfig) normalize() {
	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	c.Name = strings.TrimSpace(c.Name)
	c.PublicURL = strings.TrimSpace(c.PublicURL)
	if c.Type != srcGatus && c.Type != srcHTTP {
		c.Auth, c.AuthUser, c.AuthHeader = "", "", ""
	}
	if c.Auth != "basic" {
		c.AuthUser = ""
	}
	if c.Auth != "header" {
		c.AuthHeader = ""
	}
	if c.Type != srcKumaPage {
		c.Slug = ""
	}
	if c.Type != srcHTTP {
		c.Targets = nil
	}
	if c.Type == srcHTTP {
		c.URL = ""
		for i := range c.Targets {
			t := &c.Targets[i]
			t.Name, t.Group, t.URL = strings.TrimSpace(t.Name), strings.TrimSpace(t.Group), strings.TrimSpace(t.URL)
			t.Method = strings.ToUpper(strings.TrimSpace(t.Method))
			if t.Method == "" {
				t.Method = "GET"
			}
			t.Expect = strings.ReplaceAll(strings.TrimSpace(t.Expect), " ", "")
		}
	}
}

// Validate checks one source (after normalize).
func (c *SourceConfig) Validate() error {
	if !idRe.MatchString(c.ID) {
		return errors.New("invalid id (a-z, 0-9, - and _; max 48)")
	}
	if !contains(sourceTypes, c.Type) {
		return fmt.Errorf("unknown type %q", clip(c.Type, 40))
	}
	if !validText(c.Name, maxSourceNameRune) {
		return errors.New("invalid name")
	}
	switch c.Type {
	case srcKumaPage, srcKumaMetrics, srcGatus:
		if !validBaseURL(c.URL) {
			return errors.New("invalid url (http/https base URL without credentials, query or fragment)")
		}
	}
	if c.Type == srcKumaPage && !idRe.MatchString(c.Slug) {
		return errors.New("invalid status page slug")
	}
	if c.Type == srcHTTP {
		if len(c.Targets) == 0 || len(c.Targets) > httpMaxTargets {
			return fmt.Errorf("http sources need 1 to %d targets", httpMaxTargets)
		}
		names := map[string]bool{}
		for _, t := range c.Targets {
			if !validText(t.Name, 100) || names[t.Name] {
				return fmt.Errorf("invalid or duplicate target name %q", clip(t.Name, 40))
			}
			names[t.Name] = true
			if t.Group != "" && !validText(t.Group, 80) {
				return fmt.Errorf("invalid group for target %q", t.Name)
			}
			if !ValidLinkURL(t.URL) {
				return fmt.Errorf("invalid url for target %q", t.Name)
			}
			if t.Method != "GET" && t.Method != "HEAD" {
				return fmt.Errorf("method for target %q must be GET or HEAD", t.Name)
			}
			if _, err := parseExpect(t.Expect); err != nil {
				return fmt.Errorf("target %q: %v", t.Name, err)
			}
			if t.Timeout < 0 || t.Timeout > httpMaxTimeout {
				return fmt.Errorf("timeout for target %q must be 1..%d seconds", t.Name, httpMaxTimeout)
			}
		}
	}
	switch c.Auth {
	case "", "bearer":
	case "basic":
		if strings.Contains(c.AuthUser, ":") || len(c.AuthUser) > 200 || strings.ContainsAny(c.AuthUser, "\r\n") {
			return errors.New("invalid auth user")
		}
	case "header":
		if !headerNameRe.MatchString(c.AuthHeader) || contains([]string{"host", "content-length", "transfer-encoding", "connection", "cookie"}, strings.ToLower(c.AuthHeader)) {
			return errors.New("invalid auth header name")
		}
	default:
		return errors.New("auth must be empty, basic, bearer or header")
	}
	if c.Interval != 0 && (c.Interval < minIntervalS || c.Interval > maxIntervalS) {
		return fmt.Errorf("interval must be %d..%d seconds", minIntervalS, maxIntervalS)
	}
	if c.PublicURL != "" && !ValidLinkURL(c.PublicURL) {
		return errors.New("invalid public_url")
	}
	if err := validGroupList(c.VisibleTo); err != nil {
		return fmt.Errorf("visible_to: %v", err)
	}
	if len(c.Rules) > maxRules {
		return fmt.Errorf("too many rules (max %d)", maxRules)
	}
	for i, r := range c.Rules {
		m := r.Match
		if m.Group == "" && m.Monitor == "" && m.Name == "" {
			return fmt.Errorf("rule %d: match needs group, monitor or name", i+1)
		}
		for _, v := range []string{m.Group, m.Monitor, m.Name} {
			if v != "" && !validText(v, 200) {
				return fmt.Errorf("rule %d: invalid match value", i+1)
			}
		}
		if err := validGroupList(r.VisibleTo); err != nil {
			return fmt.Errorf("rule %d visible_to: %v", i+1, err)
		}
	}
	if len(c.SecretSealed) > maxSealedLen || !sealedRe.MatchString(c.SecretSealed) {
		return errors.New("invalid secret_sealed")
	}
	// the size check comes last: a source failing only this one is otherwise valid (see validSourceList)
	bare := *c
	bare.SecretSealed = ""
	if b, err := json.MarshalIndent(bare, "    ", "  "); err != nil || len(b) > maxSourceBytes {
		return fmt.Errorf("%w (max %d KiB)", errSourceTooLarge, maxSourceBytes>>10)
	}
	return nil
}

// errSourceTooLarge: the source exceeds maxSourceBytes. Writes refuse it; instance.json loads keep such a
// source (stored before the cap existed) but disable it until an admin shrinks or deletes it.
var errSourceTooLarge = errors.New("source too large")

func validSecret(s string) bool {
	if len(s) > maxSecretLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// buildSource creates the poller implementation of one validated source.
func buildSource(c SourceConfig, secret string) (StatusSource, error) {
	switch c.Type {
	case srcKumaPage:
		return &kumaStatusPage{base: c.URL, slug: c.Slug, client: newSourceClient(false)}, nil
	case srcKumaMetrics:
		if secret == "" {
			return nil, errors.New("no API key set")
		}
		return &kumaMetrics{base: c.URL, key: secret, client: newSourceClient(false)}, nil
	case srcGatus:
		if c.needsSecret() && secret == "" {
			return nil, errors.New("no auth secret set")
		}
		return &gatusSource{base: c.URL, auth: authFor(c.Auth, c.AuthUser, c.AuthHeader, secret), client: newSourceClient(false)}, nil
	case srcHTTP:
		if c.needsSecret() && secret == "" {
			return nil, errors.New("no auth secret set")
		}
		return newHTTPSource(c.Targets, authFor(c.Auth, c.AuthUser, c.AuthHeader, secret))
	}
	return nil, fmt.Errorf("unknown type %q", c.Type)
}

// ---------- visibility ----------

// viewer is who asks: the admin flag and group list from the sealed session.
type viewer struct {
	admin  bool
	groups map[string]bool
}

func newViewer(s *Session) viewer {
	v := viewer{admin: s.Admin, groups: map[string]bool{}}
	for _, g := range s.Groups {
		v.groups[g] = true
	}
	return v
}

func (v viewer) anyOf(list []string) bool {
	for _, g := range list {
		if v.groups[g] {
			return true
		}
	}
	return false
}

func (r Rule) matches(m *MonitorState) bool {
	return (r.Match.Group == "" || r.Match.Group == m.Group) && (r.Match.Monitor == "" || r.Match.Monitor == m.Key) &&
		(r.Match.Name == "" || r.Match.Name == m.Name)
}

func (v viewer) sourceVisible(c *SourceConfig) bool { return v.admin || v.anyOf(c.VisibleTo) }

func (v viewer) monitorVisible(c *SourceConfig, m *MonitorState) bool {
	if v.admin {
		return true
	}
	for _, r := range c.Rules {
		if r.matches(m) {
			return v.anyOf(r.VisibleTo)
		}
	}
	return v.anyOf(c.VisibleTo)
}

// relevantGroups: every group any source or rule refers to (used when the session cookie must shrink).
func relevantGroups(cfgs []SourceConfig) map[string]bool {
	out := map[string]bool{}
	for _, c := range cfgs {
		for _, g := range c.VisibleTo {
			out[g] = true
		}
		for _, r := range c.Rules {
			for _, g := range r.VisibleTo {
				out[g] = true
			}
		}
	}
	return out
}

// ---------- poller ----------

type poller struct {
	sig    string // fetch-relevant config + secret hash; a change restarts the poller
	cancel context.CancelFunc
	src    StatusSource
	srcErr error // buildSource failure (e.g. missing secret)
	pollMu sync.Mutex

	mu      sync.RWMutex
	cfg     SourceConfig
	locked  bool
	last    *Snapshot
	lastOK  time.Time
	lastTry time.Time
	lastErr string
	failing bool
}

func (p *poller) config() (SourceConfig, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg, p.locked
}

// Sources manages one poller goroutine per enabled source.
type Sources struct {
	logf  func(string, ...any)
	now   func() time.Time
	build func(SourceConfig, string) (StatusSource, error)

	mu      sync.Mutex
	ctx     context.Context // nil until Start
	pollers map[string]*poller
	order   []string
}

func NewSources(logf func(string, ...any)) *Sources {
	return &Sources{logf: logf, now: time.Now, build: buildSource, pollers: map[string]*poller{}}
}

func fetchSig(c SourceConfig, secret string) string {
	f := struct {
		T, U, S, A, AU, AH string
		Tg                 []HTTPTarget
		I                  int
		E                  bool
		Sec                string
	}{c.Type, c.URL, c.Slug, c.Auth, c.AuthUser, c.AuthHeader, c.Targets, c.Interval, c.Enabled, sealHash(secret)}
	b, _ := json.Marshal(f)
	return string(b)
}

// ConfiguredSource is one entry for Apply: config, whether it comes from bifroest.yaml, and its secret.
type ConfiguredSource struct {
	Cfg    SourceConfig
	Locked bool
	Secret string
}

// Apply hot-applies a new source list: unchanged pollers keep running (visibility/name edits apply in place),
// changed ones restart and drop their old data, removed ones stop.
func (m *Sources) Apply(list []ConfiguredSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]*poller{}
	m.order = m.order[:0]
	for _, cs := range list {
		c := cs.Cfg
		sig := fetchSig(c, cs.Secret)
		if p, ok := m.pollers[c.ID]; ok && p.sig == sig {
			p.mu.Lock()
			p.cfg, p.locked = c, cs.Locked
			p.mu.Unlock()
			next[c.ID] = p
			m.order = append(m.order, c.ID)
			continue
		} else if ok {
			m.stopLocked(p)
		}
		p := &poller{sig: sig, cfg: c, locked: cs.Locked}
		p.src, p.srcErr = m.build(c, cs.Secret)
		next[c.ID] = p
		m.order = append(m.order, c.ID)
		if m.ctx != nil {
			m.startLocked(p)
		}
	}
	for id, p := range m.pollers {
		if _, ok := next[id]; !ok {
			m.stopLocked(p)
		}
	}
	m.pollers = next
}

func (m *Sources) stopLocked(p *poller) {
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
}

func (m *Sources) startLocked(p *poller) {
	c, _ := p.config()
	if !c.Enabled || p.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	p.cancel = cancel
	go m.run(ctx, p)
}

// Start launches the pollers; ctx ends them all.
func (m *Sources) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	for _, id := range m.order {
		m.startLocked(m.pollers[id])
	}
}

func (m *Sources) run(ctx context.Context, p *poller) {
	for {
		m.pollOnce(ctx, p)
		c, _ := p.config()
		t := time.NewTimer(c.interval())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// pollOnce runs one poll and records it (transition-only logging). Returns monitor count or error.
func (m *Sources) pollOnce(ctx context.Context, p *poller) (int, error) {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	c, _ := p.config()
	var snap Snapshot
	err := p.srcErr
	if err == nil {
		pctx, cancel := context.WithTimeout(ctx, maxPollTotal)
		snap, err = p.src.Poll(pctx)
		cancel()
	}
	if ctx.Err() != nil { // stopped meanwhile (config change or shutdown): record nothing
		return 0, ctx.Err()
	}
	now := m.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastTry = now
	if err != nil {
		p.lastErr = clip(err.Error(), 300)
		if !p.failing {
			m.logf("status: source %s (%s) fetch failed: %s", c.ID, c.Type, p.lastErr)
		}
		p.failing = true
		return 0, err
	}
	if p.failing {
		m.logf("status: source %s (%s) fetch recovered", c.ID, c.Type)
	}
	p.failing, p.lastErr = false, ""
	p.last, p.lastOK = &snap, now
	return len(snap.Monitors), nil
}

func (m *Sources) get(id string) *poller {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pollers[id]
}

func (m *Sources) list() []*poller {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*poller, 0, len(m.order))
	for _, id := range m.order {
		out = append(out, m.pollers[id])
	}
	return out
}

// PollNow is the admin "test now": one poll of the saved source (also for disabled ones), recorded like a
// regular poll for enabled sources.
func (m *Sources) PollNow(ctx context.Context, id string) (n int, found bool, err error) {
	p := m.get(id)
	if p == nil {
		return 0, false, nil
	}
	c, _ := p.config()
	if !c.Enabled {
		if p.srcErr != nil {
			return 0, true, p.srcErr
		}
		pctx, cancel := context.WithTimeout(ctx, maxPollTotal)
		defer cancel()
		snap, err := p.src.Poll(pctx)
		return len(snap.Monitors), true, err
	}
	n, err = m.pollOnce(ctx, p)
	return n, true, err
}

// ---------- views ----------

// SourceHealth is the admin view of a poller.
type SourceHealth struct {
	State    string `json:"state"` // disabled | pending | ok | error | stale
	At       int64  `json:"at,omitempty"`
	Tried    int64  `json:"tried,omitempty"`
	Error    string `json:"error,omitempty"`
	Monitors int    `json:"monitors"`
}

func (p *poller) health(now time.Time) SourceHealth {
	p.mu.RLock()
	defer p.mu.RUnlock()
	h := SourceHealth{}
	if !p.lastOK.IsZero() {
		h.At = p.lastOK.Unix()
	}
	if !p.lastTry.IsZero() {
		h.Tried = p.lastTry.Unix()
	}
	if p.last != nil {
		h.Monitors = len(p.last.Monitors)
	}
	h.Error = p.lastErr
	if h.Error == "" && p.srcErr != nil {
		h.Error = p.srcErr.Error()
	}
	switch {
	case !p.cfg.Enabled:
		h.State = "disabled"
	case p.lastTry.IsZero():
		h.State = "pending"
	case p.last != nil && now.Sub(p.lastOK) > sourceStaleAge:
		h.State = "stale"
	case p.failing:
		h.State = "error"
	default:
		h.State = "ok"
	}
	return h
}

/*
StatusResponse is GET /api/status, already filtered for the session:

	{
	  "now": 1766300000,
	  "sources": [{
	    "id": "homelab", "name": "Homelab", "url": "https://status.example.com/status/main",   // url = public_url, optional
	    "ok": true,          // last poll ok and data younger than 10 min
	    "stale": false,      // data present but older than 10 min (or last polls failed)
	    "at": 1766299990,    // time of the shown data (0 = none yet)
	    "notices": [{"kind": "incident", "style": "danger", "title": "…", "text": "…", "time": "…"}],
	    "groups": [{"name": "Web", "monitors": [{
	      "key": "12", "name": "Cloud", "status": "up",            // up | down | pending | maintenance | unknown
	      "ping": 34, "uptime": 99.98,                             // optional
	      "history": [["up", 1766299960, 34], …],                  // oldest first, ≤ 50
	      "msg": "…"                                               // admins only: upstream message of the last check
	    }]}]
	  }]
	}

Sources are listed in admin order, groups in upstream order of first appearance; a group or source without a
visible monitor is left out entirely (a source the user may see as a whole is listed even while empty).
*/
type StatusResponse struct {
	Now     int64          `json:"now"`
	Sources []SourceStatus `json:"sources"`
}

type SourceStatus struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	URL     string        `json:"url,omitempty"`
	OK      bool          `json:"ok"`
	Stale   bool          `json:"stale"`
	At      int64         `json:"at"`
	Notices []Notice      `json:"notices"`
	Groups  []GroupStatus `json:"groups"`
}

type GroupStatus struct {
	Name     string       `json:"name"`
	Monitors []MonitorOut `json:"monitors"`
}

type MonitorOut struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Ping    *int64   `json:"ping,omitempty"`
	Uptime  *float64 `json:"uptime,omitempty"`
	History []Beat   `json:"history"`
	Msg     string   `json:"msg,omitempty"`
}

func (m *Sources) Status(v viewer) StatusResponse {
	now := m.now()
	out := StatusResponse{Now: now.Unix(), Sources: []SourceStatus{}}
	for _, p := range m.list() {
		p.mu.RLock()
		c, last, lastOK := p.cfg, p.last, p.lastOK
		p.mu.RUnlock()
		if !c.Enabled {
			continue
		}
		ss := SourceStatus{ID: c.ID, Name: c.Name, URL: c.PublicURL, Notices: []Notice{}, Groups: []GroupStatus{}}
		srcVis := v.sourceVisible(&c)
		if last != nil {
			// a failed poll keeps the last good data valid for 10 minutes, then it is shown as stale
			ss.OK = now.Sub(lastOK) <= sourceStaleAge
			ss.Stale = !ss.OK
			ss.At = lastOK.Unix()
			gi := map[string]int{}
			for i := range last.Monitors {
				mon := &last.Monitors[i]
				if !v.monitorVisible(&c, mon) {
					continue
				}
				k, ok := gi[mon.Group]
				if !ok {
					k = len(ss.Groups)
					gi[mon.Group] = k
					ss.Groups = append(ss.Groups, GroupStatus{Name: mon.Group, Monitors: []MonitorOut{}})
				}
				mo := MonitorOut{Key: mon.Key, Name: mon.Name, Status: mon.Status, Ping: mon.Ping, Uptime: mon.Uptime24h, History: mon.History}
				if v.admin {
					mo.Msg = mon.Msg
				}
				ss.Groups[k].Monitors = append(ss.Groups[k].Monitors, mo)
			}
			if srcVis {
				ss.Notices = append(ss.Notices, last.Notices...)
			}
		}
		if len(ss.Groups) == 0 && !srcVis {
			continue
		}
		out.Sources = append(out.Sources, ss)
	}
	return out
}

// MonitorChoice is one entry of GET /api/monitors (what a user may link a tile to).
type MonitorChoice struct {
	Source     string `json:"source"`
	SourceName string `json:"source_name"`
	Key        string `json:"key"`
	Name       string `json:"name"`
	Group      string `json:"group"`
}

func (m *Sources) Monitors(v viewer) []MonitorChoice {
	out := []MonitorChoice{}
	for _, p := range m.list() {
		p.mu.RLock()
		c, last := p.cfg, p.last
		p.mu.RUnlock()
		if !c.Enabled || last == nil {
			continue
		}
		for i := range last.Monitors {
			mon := &last.Monitors[i]
			if v.monitorVisible(&c, mon) {
				out = append(out, MonitorChoice{Source: c.ID, SourceName: c.Name, Key: mon.Key, Name: mon.Name, Group: mon.Group})
			}
		}
	}
	return out
}
