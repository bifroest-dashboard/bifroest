// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"strings"
	"testing"
)

func baseCfg() *Config {
	ic := "cloud.webp"
	return &Config{Version: 1,
		Categories: []Category{{ID: "alltag", Name: "Alltag & Daten"}, {ID: "server", Name: "Server"}},
		Links: []Link{{ID: "cloud", Title: "Cloud", URL: "https://cloud.example.com", Category: "alltag", Icon: &ic, Status: &StatusRef{Source: "homelab", Monitor: "34"}},
			{ID: "nas", Title: "NAS", URL: "http://nas", Category: "server"}}}
}

func TestValidateRejects(t *testing.T) {
	bad := map[string]func(c *Config){
		"javascript url":   func(c *Config) { c.Links[0].URL = "javascript:alert(1)" },
		"data url":         func(c *Config) { c.Links[0].URL = "data:text/html,x" },
		"relative url":     func(c *Config) { c.Links[0].URL = "/x" },
		"credentials url":  func(c *Config) { c.Links[0].URL = "https://a:b@x.de" },
		"missing category": func(c *Config) { c.Links[0].Category = "nope" },
		"icon traversal":   func(c *Config) { s := "../secrets/session_key"; c.Links[0].Icon = &s },
		"icon bad ext":     func(c *Config) { s := "x.html"; c.Links[0].Icon = &s },
		"duplicate link":   func(c *Config) { c.Links[1].ID = "cloud" },
		"duplicate cat":    func(c *Config) { c.Categories[1].ID = "alltag" },
		"long title":       func(c *Config) { c.Links[0].Title = strings.Repeat("x", 41) },
		"control char":     func(c *Config) { c.Links[0].Title = "a\nb" },
		"empty title":      func(c *Config) { c.Links[0].Title = "" },
		"bad color":        func(c *Config) { c.Links[1].Color = "red;x" },
		"neg monitor":      func(c *Config) { m := -1; c.Links[0].LegacyMonitor = &m },
		"bad status src":   func(c *Config) { c.Links[0].Status.Source = "../x" },
		"empty status key": func(c *Config) { c.Links[0].Status.Monitor = "" },
		"ctrl status key":  func(c *Config) { c.Links[0].Status.Monitor = "a\nb" },
		"no categories":    func(c *Config) { c.Categories = nil; c.Links = nil },
	}
	for name, mut := range bad {
		c := baseCfg()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	if err := baseCfg().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestParseRejectsUnknownFieldsAndTrailing(t *testing.T) {
	b, _ := encodeConfig(baseCfg())
	if _, err := ParseConfig(b); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig([]byte(strings.Replace(string(b), `"version"`, `"evil": 1, "version"`, 1))); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := ParseConfig(append(b, []byte("{}")...)); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{"Wiki.js": "wiki-js", "Öffentlich & Extern": "oeffentlich-extern", "!!": "link"} {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseAcceptsAndDropsLegacyKuma(t *testing.T) {
	b, _ := encodeConfig(baseCfg())
	old := strings.Replace(string(b), `"version": 1,`, `"version": 1, "kuma": {"base": "http://not-even-https", "status_page": "x y"},`, 1)
	c, err := ParseConfig([]byte(old))
	if err != nil {
		t.Fatalf("v1 file with kuma rejected: %v", err)
	}
	if c.LegacyKuma != nil {
		t.Fatal("legacy kuma kept")
	}
	out, _ := encodeConfig(c)
	if strings.Contains(string(out), "kuma") {
		t.Fatal("legacy kuma written back")
	}
	if !(KumaRef{Base: "https://status.example.com", StatusPage: "main"}).Valid() || (KumaRef{Base: "http://status.example.com", StatusPage: "main"}).Valid() {
		t.Fatal("KumaRef.Valid")
	}
}
