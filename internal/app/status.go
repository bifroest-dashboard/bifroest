// SPDX-License-Identifier: AGPL-3.0-only

package app

// Status sources: the common, normalized snapshot every source type produces, and the bounded HTTP client
// all of them share. Author: Capri
//
// Admins configure the targets, so internal addresses are allowed (unlike the icon fetcher). The limits still
// apply to every request: 3 s dial, 5 s per request, 2 MiB body, only http/https, no proxy from the
// environment, redirects only to the same origin (max 3). Upstream text that is not a normalized field
// (error messages, heartbeat messages) only ever reaches admins.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	sourceMaxBody     = 2 << 20
	sourceDialTimeout = 3 * time.Second
	sourceReqTimeout  = 5 * time.Second
	sourceRedirects   = 3
	sourceStaleAge    = 10 * time.Minute
	historyCap        = 50
	maxSnapshotMons   = 2000
)

// Monitor states (normalized over all source types).
const (
	stUp          = "up"
	stDown        = "down"
	stPending     = "pending"
	stMaintenance = "maintenance"
	stUnknown     = "unknown"
)

// StatusSource is one configured upstream. Poll is called by exactly one poller goroutine at a time.
type StatusSource interface {
	Poll(ctx context.Context) (Snapshot, error)
}

// Snapshot is what one successful poll of a source yields.
type Snapshot struct {
	Notices  []Notice
	Monitors []MonitorState // upstream order; Key is unique per source
}

// Notice is a source-level incident or maintenance text (only from sources that publish one, e.g. a Kuma status page).
type Notice struct {
	Kind  string `json:"kind"`            // incident | maintenance
	Style string `json:"style,omitempty"` // incident style from upstream (info, warning, danger, …)
	Title string `json:"title"`
	Text  string `json:"text,omitempty"`
	Time  string `json:"time,omitempty"`
}

type MonitorState struct {
	Key       string
	Name      string
	Group     string
	Status    string
	Ping      *int64   // ms
	Uptime24h *float64 // percent
	History   []Beat   // oldest first, at most historyCap
	Msg       string   // upstream message of the latest check (admins only)
}

// Beat is one past check; JSON as [status, unix, ping|null].
type Beat struct {
	Status string
	Time   int64
	Ping   *int64
}

func (b Beat) MarshalJSON() ([]byte, error) { return json.Marshal([]any{b.Status, b.Time, b.Ping}) }

func kumaStatusName(s int) string {
	switch s {
	case 0:
		return stDown
	case 1:
		return stUp
	case 2:
		return stPending
	case 3:
		return stMaintenance
	}
	return stUnknown
}

// newSourceClient: bounded client for admin-configured targets (internal addresses allowed).
func newSourceClient(insecureTLS bool) *http.Client {
	dialer := &net.Dialer{Timeout: sourceDialTimeout}
	tr := &http.Transport{
		Proxy:                 nil, // never from the environment
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   sourceDialTimeout,
		ResponseHeaderTimeout: 15 * time.Second, // the per-request context is the real limit
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if insecureTLS {
		tr.TLSClientConfig = insecureTLSConfig()
	}
	return &http.Client{Transport: tr, CheckRedirect: sameOriginRedirect}
}

var errRedirectHost = errors.New("redirect to another host refused")

func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > sourceRedirects {
		return errors.New("too many redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return errRedirectHost
	}
	return nil
}

// sourceAuth adds the configured credentials to a request (never logged).
type sourceAuth func(*http.Request)

func authFor(kind, user, header, secret string) sourceAuth {
	if secret == "" && kind != "basic" {
		return nil
	}
	switch kind {
	case "basic":
		return func(r *http.Request) { r.SetBasicAuth(user, secret) }
	case "bearer":
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+secret) }
	case "header":
		return func(r *http.Request) { r.Header.Set(header, secret) }
	}
	return nil
}

// fetchBody GETs url within the per-request limits and returns the (capped) body of a 200 response.
func fetchBody(ctx context.Context, c *http.Client, url, accept string, auth sourceAuth) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, sourceReqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "bifroest")
	if auth != nil {
		auth(req)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, sourceMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > sourceMaxBody {
		return nil, errors.New("response too large")
	}
	return b, nil
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// cleanText: clip + strip control characters (upstream names end up in titles and option labels).
func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return clip(s, n)
}

func i64p(v int64) *int64         { return &v }
func f64p(v float64) *float64     { return &v }
func durMS(d time.Duration) int64 { return (d + 500*time.Microsecond).Milliseconds() }
