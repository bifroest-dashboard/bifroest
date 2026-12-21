// SPDX-License-Identifier: AGPL-3.0-only

package app

// Source type http: Bifröst checks a list of targets itself (status code in the expected ranges = up) and
// keeps its own short history (last 50 checks per target, in memory only). Author: Capri

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	httpDefaultTimeout = 5
	httpMaxTimeout     = 15
	httpMaxTargets     = 100
	httpParallel       = 8
)

// HTTPTarget is one URL an http source checks.
type HTTPTarget struct {
	Name        string `json:"name" yaml:"name"`
	Group       string `json:"group,omitempty" yaml:"group"`
	URL         string `json:"url" yaml:"url"`
	Method      string `json:"method,omitempty" yaml:"method"`             // GET (default) or HEAD
	Expect      string `json:"expect,omitempty" yaml:"expect"`             // status codes, e.g. "200-399" (default) or "200,204,301-302"
	Timeout     int    `json:"timeout,omitempty" yaml:"timeout"`           // seconds, default 5, max 15
	InsecureTLS bool   `json:"insecure_tls,omitempty" yaml:"insecure_tls"` // skip certificate verification
}

func insecureTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit per-target admin opt-in
}

type codeRange struct{ lo, hi int }

// parseExpect parses "200-399" / "200,204,301-302" (empty = 200-399).
func parseExpect(s string) ([]codeRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return []codeRange{{200, 399}}, nil
	}
	if len(s) > 200 {
		return nil, errors.New("expect too long")
	}
	var out []codeRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 100 || b > 599 || a > b {
			return nil, fmt.Errorf("invalid status code range %q", part)
		}
		out = append(out, codeRange{a, b})
	}
	return out, nil
}

type httpCheck struct {
	t       HTTPTarget
	expect  []codeRange
	timeout time.Duration
	client  *http.Client
}

type httpSource struct {
	checks []httpCheck
	auth   sourceAuth
	now    func() time.Time

	mu   sync.Mutex
	hist map[string][]Beat
}

func newHTTPSource(targets []HTTPTarget, auth sourceAuth) (*httpSource, error) {
	secure, insecure := newSourceClient(false), newSourceClient(true)
	s := &httpSource{auth: auth, now: time.Now, hist: map[string][]Beat{}}
	for _, t := range targets {
		exp, err := parseExpect(t.Expect)
		if err != nil {
			return nil, err
		}
		to := t.Timeout
		if to <= 0 {
			to = httpDefaultTimeout
		}
		c := secure
		if t.InsecureTLS {
			c = insecure
		}
		s.checks = append(s.checks, httpCheck{t: t, expect: exp, timeout: time.Duration(min(to, httpMaxTimeout)) * time.Second, client: c})
	}
	return s, nil
}

func (s *httpSource) check(ctx context.Context, c httpCheck) (string, *int64, string) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	method := http.MethodGet
	if strings.EqualFold(c.t.Method, http.MethodHead) {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, c.t.URL, nil)
	if err != nil {
		return stDown, nil, "invalid request"
	}
	req.Header.Set("User-Agent", "bifroest-check")
	if s.auth != nil {
		s.auth(req)
	}
	start := time.Now()
	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectHost) {
			return stDown, nil, "redirect to another host refused"
		}
		return stDown, nil, err.Error()
	}
	ping := i64p(durMS(time.Since(start)))
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	for _, r := range c.expect {
		if resp.StatusCode >= r.lo && resp.StatusCode <= r.hi {
			return stUp, ping, ""
		}
	}
	return stDown, ping, "unexpected status " + strconv.Itoa(resp.StatusCode)
}

func (s *httpSource) Poll(ctx context.Context) (Snapshot, error) {
	type res struct {
		st   string
		ping *int64
		msg  string
	}
	out := make([]res, len(s.checks))
	sem := make(chan struct{}, httpParallel)
	var wg sync.WaitGroup
	for i, c := range s.checks {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			st, p, m := s.check(ctx, c)
			out[i] = res{st, p, m}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	now := s.now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{Notices: []Notice{}, Monitors: make([]MonitorState, 0, len(s.checks))}
	for i, c := range s.checks {
		key := c.t.Name
		h := append(s.hist[key], Beat{Status: out[i].st, Time: now, Ping: out[i].ping})
		if len(h) > historyCap {
			h = append([]Beat(nil), h[len(h)-historyCap:]...)
		}
		s.hist[key] = h
		hc := append([]Beat(nil), h...)
		snap.Monitors = append(snap.Monitors, MonitorState{Key: key, Name: c.t.Name, Group: c.t.Group, Status: out[i].st,
			Ping: out[i].ping, History: hc, Msg: cleanText(out[i].msg, 300)})
	}
	return snap, nil
}
