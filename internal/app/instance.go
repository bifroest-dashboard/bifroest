// SPDX-License-Identifier: AGPL-3.0-only

package app

// Instance-level data (instance.json): new-user template, admin-managed status sources, published themes. Author: Capri

import (
	"bytes"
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
	// SecretsFolded: the 0.1.0 instance-secrets.json was moved into the sources' secret_sealed (see
	// foldLegacySecrets); a leftover copy of that file is never read again.
	SecretsFolded bool `json:"secrets_folded,omitempty"`
	// LegacySecretsKept lists sources whose readable 0.1.0 secret could not be moved; the old file is then
	// kept (never read again) so the admin can recover them, instead of being removed at a later start.
	LegacySecretsKept []string `json:"legacy_secrets_kept,omitempty"`
	// LegacySecretsDeferred is set while the fold of the 0.1.0 file could not complete (a stored secret could
	// not be opened, e.g. the session key is missing or was replaced, or the file is unusable). It records the
	// sources as they were then; a later fold only gives a stored secret to one of these sources that still
	// sends it to the same place, so a source created or redirected since can never receive an old secret.
	LegacySecretsDeferred *LegacyDeferral `json:"legacy_secrets_deferred,omitempty"`
	// LegacySecretsResult: the counts of the completed fold (logged again when the old file is removed).
	LegacySecretsResult *LegacyFoldCounts `json:"legacy_secrets_result,omitempty"`
}

// LegacyDeferral lists the sources (id + secretTarget) present when the fold was first deferred.
type LegacyDeferral struct {
	Sources []LegacySourceRef `json:"sources"`
}

type LegacySourceRef struct {
	ID     string `json:"id"`
	Target string `json:"target"`
}

// LegacyFoldCounts: secrets moved into instance.json, kept in the old file, and skipped (stored for a source
// that no longer exists, or replaced by a secret set since).
type LegacyFoldCounts struct {
	Moved   int `json:"moved"`
	Kept    int `json:"kept"`
	Skipped int `json:"skipped"`
}

type Instance struct {
	dir  string
	logf func(string, ...any)
	mu   sync.Mutex // serializes writers
	rmu  sync.RWMutex
	data InstanceData
	// oversized: ids of sources larger than maxSourceBytes found on load. They stay stored unchanged (so no
	// admin data is lost) but are never polled; an update must shrink or delete them.
	oversized map[string]bool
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

func readInstance(dir string) (InstanceData, map[string]bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "instance.json"))
	if errors.Is(err, os.ErrNotExist) {
		return InstanceData{}, nil, nil
	}
	if err != nil {
		return InstanceData{}, nil, err
	}
	return parseInstance(b)
}

// parseInstance is the reader's check (size, JSON, validateInstance). The writer runs it on the bytes it is
// about to write, so whatever was written can be read again at the next start. Sources that fail only the
// per-source size cap are returned in oversized instead of failing the whole file.
func parseInstance(b []byte) (d InstanceData, oversized map[string]bool, err error) {
	if len(b) > maxInstanceSize {
		return d, nil, errInstanceTooLarge
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return d, nil, fmt.Errorf("instance.json: %w", err)
	}
	oversized = map[string]bool{}
	if err := validateInstance(&d, oversized); err != nil {
		return d, nil, fmt.Errorf("instance.json: %w", err)
	}
	return d, oversized, nil
}

// validateInstance is the structural check of instance.json (normalizes d in place; only call it on a fresh
// copy). Oversized sources are collected in oversized (nil = refuse them).
func validateInstance(d *InstanceData, oversized map[string]bool) error {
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
	if err := validSourceList(d.StatusSources, oversized); err != nil {
		return err
	}
	if len(d.LegacySecretsKept) > maxSources {
		return errors.New("too many legacy_secrets_kept")
	}
	for _, id := range d.LegacySecretsKept {
		if !idRe.MatchString(id) {
			return errors.New("invalid legacy_secrets_kept")
		}
	}
	if def := d.LegacySecretsDeferred; def != nil {
		if len(def.Sources) > maxSources {
			return errors.New("too many legacy_secrets_deferred sources")
		}
		for _, s := range def.Sources {
			if !idRe.MatchString(s.ID) || !targetRe.MatchString(s.Target) {
				return errors.New("invalid legacy_secrets_deferred")
			}
		}
	}
	if r := d.LegacySecretsResult; r != nil {
		for _, n := range []int{r.Moved, r.Kept, r.Skipped} {
			if n < 0 || n > maxLegacyEntries {
				return errors.New("invalid legacy_secrets_result")
			}
		}
	}
	return validInstanceThemes(d.Themes, d.DefaultTheme)
}

// encodeInstance encodes d and parses the result exactly like the reader; it returns the bytes and the
// parsed data (what the next start will see). Too large = errInstanceTooLarge (a translatable userError).
// Writes stay strict: an oversized source is only accepted if it is one loaded as oversized (prev) and left
// exactly as it was.
func encodeInstance(d *InstanceData, prev *InstanceData, prevOversized map[string]bool) ([]byte, InstanceData, map[string]bool, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, InstanceData{}, nil, err
	}
	b = append(b, '\n')
	nd, oversized, err := parseInstance(b)
	if err == nil {
		for id := range oversized {
			if !prevOversized[id] || !sameSource(prev, &nd, id) {
				err = fmt.Errorf("status source %q: %w (max %d KiB)", clip(id, 48), errSourceTooLarge, maxSourceBytes>>10)
				break
			}
		}
	}
	var ue *userError
	if err != nil && !errors.As(err, &ue) {
		err = uerr("srv.instance_invalid", "msg", err.Error())
	}
	if err != nil {
		return nil, InstanceData{}, nil, err
	}
	return b, nd, oversized, nil
}

// sameSource reports whether source id is identical in a and b.
func sameSource(a, b *InstanceData, id string) bool {
	if a == nil {
		return false
	}
	var x, y []byte
	for _, c := range a.StatusSources {
		if c.ID == id {
			x, _ = json.Marshal(c)
		}
	}
	for _, c := range b.StatusSources {
		if c.ID == id {
			y, _ = json.Marshal(c)
		}
	}
	return x != nil && bytes.Equal(x, y)
}

// validSourceList checks a source list. With oversized != nil a source failing only the size cap is kept
// and recorded there (instance.json load and write checks); with nil it is an error (bifroest.yaml).
func validSourceList(list []SourceConfig, oversized map[string]bool) error {
	if len(list) > maxSources {
		return fmt.Errorf("too many status sources (max %d)", maxSources)
	}
	ids := map[string]bool{}
	for i := range list {
		list[i].normalize()
		if err := list[i].Validate(); err != nil {
			if oversized != nil && errors.Is(err, errSourceTooLarge) && idRe.MatchString(list[i].ID) {
				oversized[list[i].ID] = true
			} else {
				return fmt.Errorf("status source %q: %w", clip(list[i].ID, 48), err)
			}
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

// LoadInstance reads instance.json. Sources stored before the size cap existed are kept but disabled (logged
// here, shown to admins), so an upgrade never refuses to start over them.
func LoadInstance(dir string, logf func(string, ...any)) (*Instance, error) {
	if logf == nil {
		logf = defaultLogf
	}
	d, oversized, err := readInstance(dir)
	if err != nil {
		return nil, err
	}
	for _, c := range d.StatusSources {
		if oversized[c.ID] {
			logf("status: source %q in instance.json is larger than %d KiB; it is disabled until an admin shrinks or deletes it", c.ID, maxSourceBytes>>10)
		}
	}
	return &Instance{dir: dir, logf: logf, data: d, oversized: oversized}, nil
}

// Oversized reports whether source id was loaded above the size cap (disabled, see LoadInstance).
func (i *Instance) Oversized(id string) bool {
	i.rmu.RLock()
	defer i.rmu.RUnlock()
	return i.oversized[id]
}

// Update applies fn to a copy and writes instance.json atomically (0600). A committed but not durable write
// counts as success (logged, commit.go).
func (i *Instance) Update(fn func(*InstanceData) error) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return acceptCommitted(i.updateLocked(fn), i.logf)
}

// updateRaw is Update without acceptCommitted: the caller sees errCommittedNotDurable and decides.
func (i *Instance) updateRaw(fn func(*InstanceData) error) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.updateLocked(fn)
}

// committed reports whether err (from updateLocked) left the new instance.json visible.
func committed(err error) bool { return err == nil || errors.Is(err, errCommittedNotDurable) }

func (i *Instance) updateLocked(fn func(*InstanceData) error) error {
	d := i.Get()
	d.StatusSources = append([]SourceConfig(nil), d.StatusSources...) // fn may edit entries in place
	d.Themes = append([]Theme(nil), d.Themes...)
	if err := fn(&d); err != nil {
		return err
	}
	prev := i.Get()
	i.rmu.RLock()
	prevOversized := i.oversized
	i.rmu.RUnlock()
	b, nd, oversized, err := encodeInstance(&d, &prev, prevOversized)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(i.dir, 0o700); err != nil {
		return err
	}
	if testHookInstanceWrite != nil {
		if err := testHookInstanceWrite(); err != nil {
			return notCommitted(i.path(), err)
		}
	}
	// not committed: disk and memory keep the previous state. Committed (also if not durable): memory follows
	// the disk; the error still tells the caller whether the commit is durable (errCommittedNotDurable), so
	// nothing the previous state referenced is removed before it is.
	err = atomicWrite(i.path(), b, 0o600)
	if !committed(err) {
		return err
	}
	i.rmu.Lock()
	i.data, i.oversized = nd, oversized
	i.rmu.Unlock()
	return err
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
	done := false
	defer func() {
		if !done {
			os.RemoveAll(stage)
		}
	}()
	stageDir := &IconDir{path: stage}
	if err := copyIcons(src, stageDir, referencedIcons(c)); err != nil {
		return err
	}
	// the generation (its files and its own entry in template/) is durable before instance.json names it
	if err := syncDir(stage); err != nil {
		return err
	}
	if err := syncDir(tplDir); err != nil {
		return err
	}
	if err := syncDir(i.dir); err != nil { // template/ itself may be new
		return err
	}
	links := make([]Link, len(c.Links))
	copy(links, c.Links)
	for k := range links { // never hand new users references to icons that could not be copied
		if links[k].Icon == nil {
			continue
		}
		if ok, err := stageDir.Has(*links[k].Icon); err != nil {
			return err
		} else if !ok {
			links[k].Icon = nil
		}
	}
	t.Categories, t.Links, t.Updated, t.By = append([]Category{}, c.Categories...), links, now.UTC().Truncate(time.Second), by
	// once instance.json names the new generation (durable or not) the generation must stay; the old ones go
	// only when that commit is durable (after a power loss the old instance.json could otherwise come back
	// naming a removed generation). Otherwise they stay until the next start (PruneTemplateDirs).
	err := i.updateLocked(func(d *InstanceData) error { d.Template = t; return nil })
	if !committed(err) {
		return err
	}
	done = true
	if err != nil {
		acceptCommitted(err, i.logf)
		i.logf("template: old icon directories are kept until the next start")
		return nil
	}
	i.pruneTemplateDirs(stage)
	return nil
}

// PruneTemplateDirs removes template icon directories the current instance.json does not name (left behind
// by a template change whose commit was not known to be durable, or by a crash). It first makes the current
// instance.json durable; if that fails nothing is removed. Startup only.
func (i *Instance) PruneTemplateDirs() {
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, err := os.Lstat(filepath.Join(i.dir, "template")); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			i.logf("template: %v", err)
		}
		return
	}
	if err := syncDir(i.dir); err != nil {
		i.logf("template: not removing old icon directories, syncing the data dir failed: %v", err)
		return
	}
	keep := ""
	if t := i.Get().Template; t != nil {
		keep = templateIconPath(i.dir, t)
	}
	i.pruneTemplateDirs(keep)
}

// pruneTemplateDirs removes every icon directory under template/ except keep (old generations, leftovers).
func (i *Instance) pruneTemplateDirs(keep string) {
	tplDir := filepath.Join(i.dir, "template")
	ents, err := os.ReadDir(tplDir)
	if err != nil {
		i.logf("template: listing old icon directories failed: %v", err)
		return
	}
	for _, e := range ents {
		p := filepath.Join(tplDir, e.Name())
		if e.IsDir() && p != keep && (e.Name() == "icons" || strings.HasPrefix(e.Name(), "icons-") || strings.HasPrefix(e.Name(), ".icons-")) {
			if err := os.RemoveAll(p); err != nil {
				i.logf("template: removing old icon directory %s failed: %v", e.Name(), err)
			}
		}
	}
}

func (i *Instance) ClearTemplate() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	err := i.updateLocked(func(d *InstanceData) error { d.Template = nil; return nil })
	if !committed(err) {
		return err
	}
	if err != nil { // visible but not durable: the icons stay until the next start (PruneTemplateDirs)
		return acceptCommitted(err, i.logf)
	}
	// durable: leftovers are harmless (pruned at the next start), so a failing removal is only logged
	if err := os.RemoveAll(filepath.Join(i.dir, "template")); err != nil {
		i.logf("template: removing the icon directories failed: %v", err)
	}
	return nil
}
