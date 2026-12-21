// SPDX-License-Identifier: AGPL-3.0-only

package app

// Atomic config store with version backups (last 20) and hot reload. Author: Capri

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const keepBackups = 20

var (
	ErrConflict       = errors.New("config changed meanwhile")
	backupNameRe      = regexp.MustCompile(`^links-\d{8}-\d{6}(-\d+)?-v\d+\.json$`)
	errBadBackup      = errors.New("unknown backup")
	testHookPreRename func() error // tests: simulate a crash between tmp write and rename
)

type Store struct {
	dir   string
	mu    *sync.Mutex // serializes writers; shared per user so a re-loaded Store never races an evicted one
	lim   Limits      // zero values = only the hard caps of Validate
	rmu   sync.RWMutex
	cfg   *Config
	etag  string
	mtime time.Time
	size  int64
	logf  func(string, ...any)
	now   func() time.Time
}

func NewStore(dir string, logf func(string, ...any)) *Store {
	return &Store{dir: dir, mu: &sync.Mutex{}, logf: logf, now: time.Now}
}

// checkLimits enforces the per-user quotas on top of Validate's hard caps.
func (s *Store) checkLimits(c *Config) error {
	if s.lim.Links > 0 && len(c.Links) > s.lim.Links {
		return uerr("srv.limit_links", "max", strconv.Itoa(s.lim.Links))
	}
	if s.lim.Categories > 0 && len(c.Categories) > s.lim.Categories {
		return uerr("srv.limit_categories", "max", strconv.Itoa(s.lim.Categories))
	}
	return nil
}

// invalidConfig wraps a Validate error as a translatable message; the technical detail (which field) is kept
// as {msg}, it names only ids from the user's own dashboard.
func invalidConfig(err error) error { return uerr("srv.config_invalid", "msg", err.Error()) }

func (s *Store) path() string      { return filepath.Join(s.dir, "links.json") }
func (s *Store) backupDir() string { return filepath.Join(s.dir, "backups") }
func etagOf(b []byte) string       { h := sha256.Sum256(b); return `"` + hex.EncodeToString(h[:12]) + `"` }

func encodeConfig(c *Config) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DefaultConfig is the dashboard a new installation starts with: one empty category.
func DefaultConfig() *Config {
	return &Config{Version: 1, Categories: []Category{{ID: "start", Name: "Start"}}, Links: []Link{}}
}

// Load reads links.json; on first start it writes the empty default dashboard.
func (s *Store) Load() (created bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		if err := s.writeLocked(DefaultConfig(), false); err != nil {
			return false, err
		}
		s.logf("config: created empty dashboard (version 1)")
		return true, nil
	}
	if err != nil {
		return false, err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return false, err
	}
	st, err := os.Stat(s.path())
	if err != nil {
		return false, err
	}
	s.set(c, etagOf(b), st)
	return false, nil
}

func (s *Store) set(c *Config, etag string, st os.FileInfo) {
	s.rmu.Lock()
	s.cfg, s.etag = c, etag
	if st != nil {
		s.mtime, s.size = st.ModTime(), st.Size()
	}
	s.rmu.Unlock()
}

func (s *Store) Get() (*Config, string) {
	s.rmu.RLock()
	defer s.rmu.RUnlock()
	return s.cfg, s.etag
}

// Reload picks up manual edits (mtime/size change); invalid files keep the old version active.
func (s *Store) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := os.Stat(s.path())
	if err != nil {
		return
	}
	s.rmu.RLock()
	same := st.ModTime().Equal(s.mtime) && st.Size() == s.size
	s.rmu.RUnlock()
	if same {
		return
	}
	b, err := os.ReadFile(s.path())
	if err != nil {
		return
	}
	c, err := ParseConfig(b)
	if err != nil {
		s.logf("config: reload rejected, keeping previous version: %v", err)
		s.rmu.Lock()
		s.mtime, s.size = st.ModTime(), st.Size()
		s.rmu.Unlock()
		return
	}
	s.set(c, etagOf(b), st)
	s.logf("config: reloaded version %d from disk", c.Version)
}

// Save validates and atomically replaces links.json if ifMatch equals the current ETag.
func (s *Store) Save(c *Config, ifMatch string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, etag := s.Get()
	if ifMatch != etag {
		return "", ErrConflict
	}
	// disk may have been edited by hand since the last reload
	if b, err := os.ReadFile(s.path()); err == nil && etagOf(b) != etag {
		return "", ErrConflict
	}
	nc := *c
	nc.Version = cur.Version + 1
	nc.LegacyKuma = nil
	if err := nc.Validate(); err != nil {
		return "", invalidConfig(err)
	}
	if err := s.checkLimits(&nc); err != nil {
		return "", err
	}
	if err := s.writeLocked(&nc, true); err != nil {
		return "", err
	}
	_, e := s.Get()
	return e, nil
}

func (s *Store) writeLocked(c *Config, backup bool) error {
	data, err := encodeConfig(c)
	if err != nil {
		return err
	}
	if len(data) > maxConfigSize {
		return uerr("srv.config_too_large")
	}
	if backup {
		if err := s.backupLocked(); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
	}
	if err := atomicWrite(s.path(), data, 0o600); err != nil {
		return err
	}
	st, err := os.Stat(s.path())
	if err != nil {
		return err
	}
	s.set(c, etagOf(data), st)
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if testHookPreRename != nil {
		if err := testHookPreRename(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Store) backupLocked() error {
	b, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.backupDir(), 0o700); err != nil {
		return err
	}
	ver := 0
	if c, perr := ParseConfig(b); perr == nil {
		ver = c.Version
	}
	stamp := s.now().UTC().Format("20060102-150405")
	name := fmt.Sprintf("links-%s-v%d.json", stamp, ver)
	for i := 2; ; i++ {
		_, err := os.Lstat(filepath.Join(s.backupDir(), name))
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if i > 1000 {
			return errors.New("no free backup name")
		}
		name = fmt.Sprintf("links-%s-%d-v%d.json", stamp, i, ver)
	}
	if err := atomicWrite(filepath.Join(s.backupDir(), name), b, 0o600); err != nil {
		return err
	}
	return s.pruneLocked()
}

type BackupInfo struct {
	Name    string    `json:"name"`
	Time    time.Time `json:"time"`
	Version int       `json:"version"`
	Links   int       `json:"links"`
}

func (s *Store) backupNames() ([]backupEntry, error) {
	ents, err := os.ReadDir(s.backupDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []backupEntry
	for _, e := range ents {
		if !e.Type().IsRegular() || !backupNameRe.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if errors.Is(err, os.ErrNotExist) { // removed meanwhile
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, backupEntry{name: e.Name(), info: info})
	}
	// newest first: the version of the backed-up file only grows with every save
	sort.SliceStable(out, func(i, j int) bool {
		vi, vj := backupVersion(out[i].name), backupVersion(out[j].name)
		if vi != vj {
			return vi > vj
		}
		return out[i].info.ModTime().After(out[j].info.ModTime())
	})
	return out, nil
}

type backupEntry struct {
	name string
	info os.FileInfo
}

func backupVersion(name string) int {
	i := strings.LastIndex(name, "-v")
	if i < 0 {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSuffix(name[i+2:], ".json"))
	return n
}

func (s *Store) pruneLocked() error {
	ents, err := s.backupNames()
	if err != nil {
		return err
	}
	for i := keepBackups; i < len(ents); i++ {
		if err := os.Remove(filepath.Join(s.backupDir(), ents[i].name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Store) Backups() ([]BackupInfo, error) {
	ents, err := s.backupNames()
	if err != nil {
		return nil, err
	}
	out := []BackupInfo{}
	for _, e := range ents {
		bi := BackupInfo{Name: e.name, Time: e.info.ModTime().UTC()}
		if b, err := os.ReadFile(filepath.Join(s.backupDir(), e.name)); err == nil {
			if c, err := ParseConfig(b); err == nil {
				bi.Version, bi.Links = c.Version, len(c.Links)
			}
		}
		out = append(out, bi)
	}
	return out, nil
}

// Restore makes a backup the current config (as a new version; the current one is backed up too).
func (s *Store) Restore(name, ifMatch string) (string, error) {
	if !backupNameRe.MatchString(name) {
		return "", errBadBackup
	}
	ents, err := s.backupNames()
	if err != nil {
		return "", err
	}
	found := false
	for _, e := range ents {
		if e.name == name {
			found = true
		}
	}
	if !found {
		return "", errBadBackup
	}
	b, err := os.ReadFile(filepath.Join(s.backupDir(), name))
	if err != nil {
		return "", err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return "", invalidConfig(err)
	}
	return s.Save(c, ifMatch)
}
