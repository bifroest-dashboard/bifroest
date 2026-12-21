// SPDX-License-Identifier: AGPL-3.0-only

package app

// Link configuration: format and validation. Author: Capri

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxTitle      = 40
	maxCategories = 200  // hard cap; per-user limits (limits.categories) are lower
	maxLinks      = 2000 // hard cap; per-user limits (limits.links) are lower
	maxURL        = 2048
	maxConfigSize = 1 << 20
)

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	iconRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,80}\.(png|svg|jpg|webp|gif)$`)
	colorRe = regexp.MustCompile(`^#[0-9a-f]{6}$`)
)

type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Link struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	URL      string  `json:"url"`
	Category string  `json:"category"`
	Icon     *string `json:"icon"`
	Color    string  `json:"color,omitempty"`
	// Status links the tile to a monitor of a status source (no dot when the monitor is not visible).
	Status *StatusRef `json:"status,omitempty"`
	// LegacyMonitor is the v1/E2 form `"monitor": <kuma id>`; accepted on input and turned into
	// {"source": "legacy", "monitor": "<id>"} by Validate, never written again.
	LegacyMonitor *int `json:"monitor,omitempty"`
}

// StatusRef points at one monitor: source id + monitor key (Kuma id, Gatus key, metric name, target name).
type StatusRef struct {
	Source  string `json:"source"`
	Monitor string `json:"monitor"`
}

type KumaRef struct {
	Base       string `json:"base"`
	StatusPage string `json:"status_page"`
}

// Config is one user's dashboard (users/<uid>/links.json).
type Config struct {
	Version    int        `json:"version"`
	Categories []Category `json:"categories"`
	Links      []Link     `json:"links"`
	// LegacyKuma is the v1 status page reference. It is still accepted when parsing old files but
	// always dropped (status sources are instance-level now), so it is never written again.
	LegacyKuma *KumaRef `json:"kuma,omitempty"`
}

func ParseConfig(b []byte) (*Config, error) {
	if len(b) > maxConfigSize {
		return nil, errors.New("config too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config json: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config json: trailing data")
	}
	c.LegacyKuma = nil
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func validText(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ValidLinkURL accepts only absolute http(s) URLs without credentials.
func ValidLinkURL(raw string) bool {
	if raw == "" || len(raw) > maxURL || strings.ContainsAny(raw, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	return u.Hostname() != ""
}

// Validate checks the dashboard. It first normalizes the legacy monitor form (int) into a StatusRef, so every
// path that validates (load, save, import, template, migrate-v1) also migrates.
func (c *Config) Validate() error {
	for k := range c.Links {
		l := &c.Links[k]
		if l.LegacyMonitor != nil {
			if *l.LegacyMonitor < 1 || *l.LegacyMonitor > 1<<30 {
				return fmt.Errorf("invalid monitor for %q", l.ID)
			}
			if l.Status == nil {
				l.Status = &StatusRef{Source: legacySourceID, Monitor: strconv.Itoa(*l.LegacyMonitor)}
			}
			l.LegacyMonitor = nil
		}
	}
	if c.Version < 1 {
		return errors.New("version must be >= 1")
	}
	if len(c.Categories) == 0 || len(c.Categories) > maxCategories {
		return errors.New("category count out of range")
	}
	if len(c.Links) > maxLinks {
		return errors.New("too many links")
	}
	cats := map[string]bool{}
	for _, k := range c.Categories {
		if !idRe.MatchString(k.ID) {
			return fmt.Errorf("invalid category id %q", k.ID)
		}
		if cats[k.ID] {
			return fmt.Errorf("duplicate category id %q", k.ID)
		}
		if !validText(k.Name, maxTitle) {
			return fmt.Errorf("invalid category name for %q", k.ID)
		}
		cats[k.ID] = true
	}
	ids := map[string]bool{}
	for _, l := range c.Links {
		if !idRe.MatchString(l.ID) {
			return fmt.Errorf("invalid link id %q", l.ID)
		}
		if ids[l.ID] {
			return fmt.Errorf("duplicate link id %q", l.ID)
		}
		ids[l.ID] = true
		if !validText(l.Title, maxTitle) {
			return fmt.Errorf("invalid title for %q", l.ID)
		}
		if !ValidLinkURL(l.URL) {
			return fmt.Errorf("invalid url for %q", l.ID)
		}
		if !cats[l.Category] {
			return fmt.Errorf("unknown category for %q", l.ID)
		}
		if l.Icon != nil && !iconRe.MatchString(*l.Icon) {
			return fmt.Errorf("invalid icon for %q", l.ID)
		}
		if l.Color != "" && !colorRe.MatchString(l.Color) {
			return fmt.Errorf("invalid color for %q", l.ID)
		}
		if l.Status != nil && (!idRe.MatchString(l.Status.Source) || !validText(l.Status.Monitor, 200)) {
			return fmt.Errorf("invalid status monitor for %q", l.ID)
		}
	}
	return nil
}

// Valid reports whether k is a usable status page reference (bare https origin + page slug).
func (k KumaRef) Valid() bool {
	u, err := url.Parse(k.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	return idRe.MatchString(k.StatusPage)
}

func slugify(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	dash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case r == 'ä':
			b.WriteString("ae")
		case r == 'ö':
			b.WriteString("oe")
		case r == 'ü':
			b.WriteString("ue")
		case r == 'ß':
			b.WriteString("ss")
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		out = "link"
	}
	return out
}
