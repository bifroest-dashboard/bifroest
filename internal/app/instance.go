// SPDX-License-Identifier: AGPL-3.0-only

package app

// Instance-level data (instance.json): new-user template, admin-managed status sources, published themes. Author: Capri

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Template is the dashboard every new user starts with; its icons live in template/icons-<icon_gen>/
// (template/icons/ for templates set before generations existed).
type Template struct {
	Categories []Category `json:"categories"`
	Links      []Link     `json:"links"`
	Updated    time.Time  `json:"updated"`
	By         string     `json:"by"` // uid of the admin who set it
	// IconGen names the icon directory of this template. A new template is copied into a fresh generation
	// directory and becomes active only with the instance.json write that names it, so a failed update never
	// leaves the active template without its icons.
	IconGen string `json:"icon_gen,omitempty"`
}

var iconGenRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// maxInstanceSize bounds instance.json for the reader and the writer alike (validateInstance + encodeInstance).
// The per-item caps (50 sources of at most maxSourceBytes, one template of at most maxConfigSize, 50 themes)
// keep every valid instance below it (about 7.5 MiB at most); the writer still checks, so a file it wrote is
// always readable.
var maxInstanceSize = 10 << 20

// errInstanceTooLarge: an update would make instance.json larger than the reader accepts.
var errInstanceTooLarge = uerr("srv.instance_too_large")

// testHookInstanceWrite: tests simulate a failing instance.json write.
var testHookInstanceWrite func() error

type InstanceData struct {
	Template      *Template      `json:"template,omitempty"`
	StatusSources []SourceConfig `json:"status_sources,omitempty"`
	// LegacyKuma is E2's single status page reference; read only to migrate it into the source "legacy".
	LegacyKuma *KumaRef `json:"legacy_kuma,omitempty"`
	// Themes published by admins (visible to all users) and the admin's default theme ("" = ui.default_theme).
	Themes       []Theme `json:"themes,omitempty"`
	DefaultTheme string  `json:"default_theme,omitempty"`
}

type Instance struct {
	dir  string
	mu   sync.Mutex // serializes writers
	rmu  sync.RWMutex
	data InstanceData
}

func (i *Instance) path() string { return filepath.Join(i.dir, "instance.json") }

// iconPath is the icon directory of the active template.
func (i *Instance) iconPath() string { return templateIconPath(i.dir, i.Get().Template) }

func templateIconPath(dir string, t *Template) string {
	if t == nil || t.IconGen == "" {
		return filepath.Join(dir, "template", "icons")
	}
	return filepath.Join(dir, "template", "icons-"+t.IconGen)
}

// Get returns a copy whose slices must be treated as read-only (Update copies before changing them).
func (i *Instance) Get() InstanceData { i.rmu.RLock(); defer i.rmu.RUnlock(); return i.data }

func readInstance(dir string) (InstanceData, error) {
	b, err := os.ReadFile(filepath.Join(dir, "instance.json"))
	if errors.Is(err, os.ErrNotExist) {
		return InstanceData{}, nil
	}
	if err != nil {
		return InstanceData{}, err
	}
	return parseInstance(b)
}

// parseInstance is the reader's check (size, JSON, validateInstance). The writer runs it on the bytes it is
// about to write, so whatever was written can be read again at the next start.
func parseInstance(b []byte) (InstanceData, error) {
	var d InstanceData
	if len(b) > maxInstanceSize {
		return d, errInstanceTooLarge
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return d, fmt.Errorf("instance.json: %w", err)
	}
	if err := validateInstance(&d); err != nil {
		return d, fmt.Errorf("instance.json: %w", err)
	}
	return d, nil
}

// validateInstance is the structural check of instance.json (normalizes d in place; only call it on a fresh copy).
func validateInstance(d *InstanceData) error {
	if d.Template != nil {
		c := Config{Version: 1, Categories: d.Template.Categories, Links: d.Template.Links}
		if err := c.Validate(); err != nil {
			return fmt.Errorf("template: %w", err)
		}
		if b, err := encodeConfig(&c); err != nil || len(b) > maxConfigSize {
			return errors.New("template too large")
		}
		if d.Template.IconGen != "" && !iconGenRe.MatchString(d.Template.IconGen) {
			return errors.New("template: invalid icon_gen")
		}
	}
	if d.LegacyKuma != nil && !d.LegacyKuma.Valid() {
		return errors.New("invalid legacy_kuma")
	}
	if err := validSourceList(d.StatusSources); err != nil {
		return err
	}
	return validInstanceThemes(d.Themes, d.DefaultTheme)
}

// encodeInstance encodes d and parses the result exactly like the reader; it returns the bytes and the
// parsed data (what the next start will see). Too large = errInstanceTooLarge (a translatable userError).
func encodeInstance(d *InstanceData) ([]byte, InstanceData, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, InstanceData{}, err
	}
	b = append(b, '\n')
	nd, err := parseInstance(b)
	var ue *userError
	if err != nil && !errors.As(err, &ue) {
		err = uerr("srv.instance_invalid", "msg", err.Error())
	}
	if err != nil {
		return nil, InstanceData{}, err
	}
	return b, nd, nil
}

func validSourceList(list []SourceConfig) error {
	if len(list) > maxSources {
		return fmt.Errorf("too many status sources (max %d)", maxSources)
	}
	ids := map[string]bool{}
	for i := range list {
		list[i].normalize()
		if err := list[i].Validate(); err != nil {
			return fmt.Errorf("status source %q: %w", clip(list[i].ID, 48), err)
		}
		if ids[list[i].ID] {
			return fmt.Errorf("duplicate status source id %q", list[i].ID)
		}
		ids[list[i].ID] = true
	}
	return nil
}

// legacySource turns E2's legacy_kuma into a kuma-statuspage source that only admins see until an admin
// changes its visibility.
func legacySource(k KumaRef, adminGroup string) SourceConfig {
	vis := []string{}
	if adminGroup != "" {
		vis = []string{adminGroup}
	}
	return SourceConfig{ID: legacySourceID, Type: srcKumaPage, Name: "Status", URL: k.Base, Slug: k.StatusPage,
		PublicURL: k.Base + "/status/" + k.StatusPage, Enabled: true, VisibleTo: vis}
}

// MigrateLegacy moves legacy_kuma into the status source "legacy" (once; an existing "legacy" source wins).
func (i *Instance) MigrateLegacy(adminGroup string) (bool, error) {
	if i.Get().LegacyKuma == nil {
		return false, nil
	}
	return true, i.Update(func(d *InstanceData) error {
		k := d.LegacyKuma
		d.LegacyKuma = nil
		for _, s := range d.StatusSources {
			if s.ID == legacySourceID {
				return nil
			}
		}
		if len(d.StatusSources) >= maxSources {
			return errors.New("too many status sources to migrate legacy_kuma")
		}
		d.StatusSources = append(d.StatusSources, legacySource(*k, adminGroup))
		return nil
	})
}

func LoadInstance(dir string) (*Instance, error) {
	d, err := readInstance(dir)
	if err != nil {
		return nil, err
	}
	return &Instance{dir: dir, data: d}, nil
}

// Update applies fn to a copy and writes instance.json atomically (0600).
func (i *Instance) Update(fn func(*InstanceData) error) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.updateLocked(fn)
}

func (i *Instance) updateLocked(fn func(*InstanceData) error) error {
	d := i.Get()
	d.StatusSources = append([]SourceConfig(nil), d.StatusSources...) // fn may edit entries in place
	d.Themes = append([]Theme(nil), d.Themes...)
	if err := fn(&d); err != nil {
		return err
	}
	b, nd, err := encodeInstance(&d)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(i.dir, 0o700); err != nil {
		return err
	}
	if testHookInstanceWrite != nil {
		if err := testHookInstanceWrite(); err != nil {
			return err
		}
	}
	if err := atomicWrite(i.path(), b, 0o600); err != nil {
		return err
	}
	i.rmu.Lock()
	i.data = nd
	i.rmu.Unlock()
	return nil
}

// CopyTemplate copies the template icons into dst and returns the template dashboard (nil = no template).
// It holds the instance lock, so a template being replaced at the same time is never half-copied.
func (i *Instance) CopyTemplate(dst *IconDir) (*Config, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	t := i.Get().Template
	if t == nil {
		return nil, nil
	}
	c := &Config{Version: 1, Categories: append([]Category{}, t.Categories...), Links: append([]Link{}, t.Links...)}
	if err := copyIcons(&IconDir{path: i.iconPath()}, dst, referencedIcons(c)); err != nil {
		return nil, err
	}
	return c, nil
}

// SetTemplate makes c (and the icons it references from src) the template for new users. The icons are
// copied into a new generation directory that only becomes active with the instance.json write naming it;
// the previous generation is removed after that commit. A failure at any step leaves the old template intact.
func (i *Instance) SetTemplate(c *Config, src *IconDir, by string, now time.Time) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	tplDir := filepath.Join(i.dir, "template")
	if err := os.MkdirAll(tplDir, 0o700); err != nil {
		return err
	}
	gen := newIncarnation()[:16]
	t := &Template{IconGen: gen}
	stage := templateIconPath(i.dir, t)
	if err := os.Mkdir(stage, 0o700); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(stage)
		}
	}()
	stageDir := &IconDir{path: stage}
	if err := copyIcons(src, stageDir, referencedIcons(c)); err != nil {
		return err
	}
	if err := syncDir(stage); err != nil {
		return err
	}
	links := make([]Link, len(c.Links))
	copy(links, c.Links)
	for k := range links { // never hand new users references to icons that could not be copied
		if links[k].Icon != nil && !stageDir.Has(*links[k].Icon) {
			links[k].Icon = nil
		}
	}
	t.Categories, t.Links, t.Updated, t.By = append([]Category{}, c.Categories...), links, now.UTC().Truncate(time.Second), by
	if err := i.updateLocked(func(d *InstanceData) error { d.Template = t; return nil }); err != nil {
		return err
	}
	committed = true
	i.pruneTemplateDirs(stage)
	return nil
}

// pruneTemplateDirs removes every icon directory under template/ except keep (old generations, leftovers).
func (i *Instance) pruneTemplateDirs(keep string) {
	tplDir := filepath.Join(i.dir, "template")
	ents, err := os.ReadDir(tplDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		p := filepath.Join(tplDir, e.Name())
		if e.IsDir() && p != keep && (e.Name() == "icons" || strings.HasPrefix(e.Name(), "icons-") || strings.HasPrefix(e.Name(), ".icons-")) {
			os.RemoveAll(p)
		}
	}
}

func (i *Instance) ClearTemplate() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.updateLocked(func(d *InstanceData) error { d.Template = nil; return nil }); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(i.dir, "template"))
}
