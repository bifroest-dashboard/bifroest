// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	b, _ := encodeConfig(baseCfg())
	if err := os.WriteFile(filepath.Join(dir, "links.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(dir, func(string, ...any) {})
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSaveCreatesBackupAndBumpsVersion(t *testing.T) {
	s := newTestStore(t)
	c, etag := s.Get()
	nc := *c
	nc.Links = append([]Link{}, c.Links...)
	nc.Links[0].Title = "Cloud new"
	etag2, err := s.Save(&nc, etag)
	if err != nil {
		t.Fatal(err)
	}
	cur, e := s.Get()
	if cur.Version != 2 || e != etag2 || cur.Links[0].Title != "Cloud new" {
		t.Fatalf("unexpected state v%d", cur.Version)
	}
	bs, _ := s.Backups()
	if len(bs) != 1 || bs[0].Version != 1 {
		t.Fatalf("backups = %+v", bs)
	}
	st, _ := os.Stat(filepath.Join(s.dir, "links.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	// stale ETag -> conflict
	if _, err := s.Save(&nc, etag); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestSaveRejectsInvalidKeepsOld(t *testing.T) {
	s := newTestStore(t)
	c, etag := s.Get()
	bad := *c
	bad.Links = []Link{{ID: "x", Title: "x", URL: "javascript:alert(1)", Category: "alltag"}}
	if _, err := s.Save(&bad, etag); err == nil {
		t.Fatal("invalid config saved")
	}
	if cur, e := s.Get(); cur.Version != 1 || e != etag {
		t.Fatal("state changed after rejected save")
	}
}

func TestCrashBetweenTmpAndRenameKeepsOldFile(t *testing.T) {
	s := newTestStore(t)
	before, _ := os.ReadFile(filepath.Join(s.dir, "links.json"))
	c, etag := s.Get()
	testHookPreRename = func(string) error { return errors.New("simulated crash") }
	defer func() { testHookPreRename = nil }()
	nc := *c
	if _, err := s.Save(&nc, etag); err == nil {
		t.Fatal("expected failure")
	}
	after, _ := os.ReadFile(filepath.Join(s.dir, "links.json"))
	if string(before) != string(after) {
		t.Fatal("links.json changed despite failed write")
	}
	ents, _ := os.ReadDir(s.dir)
	for _, e := range ents {
		if filepath.Ext(e.Name()) != ".json" && e.Name() != "backups" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	if cur, _ := s.Get(); cur.Version != 1 {
		t.Fatal("memory state changed")
	}
}

func TestKeepsOnly20Backups(t *testing.T) {
	s := newTestStore(t)
	base := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 25; i++ {
		s.now = func() time.Time { return base } // same second: name collision handling too
		c, etag := s.Get()
		nc := *c
		if _, err := s.Save(&nc, etag); err != nil {
			t.Fatal(err)
		}
	}
	bs, _ := s.Backups()
	if len(bs) != 20 {
		t.Fatalf("got %d backups", len(bs))
	}
	if bs[0].Version != 25 || bs[19].Version != 6 {
		t.Fatalf("wrong backups kept: newest v%d oldest v%d", bs[0].Version, bs[19].Version)
	}
	if cur, _ := s.Get(); cur.Version != 26 {
		t.Fatalf("version %d", cur.Version)
	}
}

func TestParallelSaveOnlyOneWins(t *testing.T) {
	s := newTestStore(t)
	c, etag := s.Get()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, conflict := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nc := *c
			_, err := s.Save(&nc, etag)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if errors.Is(err, ErrConflict) {
				conflict++
			}
		}()
	}
	wg.Wait()
	if ok != 1 || conflict != 7 {
		t.Fatalf("ok=%d conflict=%d", ok, conflict)
	}
}

func TestRestoreAndManualEdit(t *testing.T) {
	s := newTestStore(t)
	c, etag := s.Get()
	nc := *c
	nc.Links = c.Links[:1]
	etag, _ = s.Save(&nc, etag)
	bs, _ := s.Backups()
	if _, err := s.Restore("../links.json", etag); !errors.Is(err, errBadBackup) {
		t.Fatal("traversal name accepted")
	}
	if _, err := s.Restore(bs[0].Name, etag); err != nil {
		t.Fatal(err)
	}
	cur, etag := s.Get()
	if len(cur.Links) != 2 || cur.Version != 3 {
		t.Fatalf("restore: v%d links %d", cur.Version, len(cur.Links))
	}
	// manual edit on disk: Save with old ETag must conflict, reload picks it up, invalid edits are ignored
	b, _ := encodeConfig(&Config{Version: 9, Categories: cur.Categories, Links: cur.Links[:1]})
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(s.dir, "links.json"), b, 0o600)
	if _, err := s.Save(cur, etag); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict after manual edit, got %v", err)
	}
	s.Reload()
	if v, _ := s.Get(); v.Version != 9 {
		t.Fatalf("reload: v%d", v.Version)
	}
	os.WriteFile(filepath.Join(s.dir, "links.json"), []byte("{broken"), 0o600)
	s.Reload()
	if v, _ := s.Get(); v.Version != 9 {
		t.Fatal("broken manual edit replaced the active config")
	}
}

func TestFirstStartCreatesEmptyDashboard(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir, func(string, ...any) {})
	created, err := s.Load()
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	s2 := NewStore(dir, func(string, ...any) {})
	if created, err := s2.Load(); err != nil || created {
		t.Fatal("second start must not recreate")
	}
	if c, _ := s2.Get(); c.Version != 1 || len(c.Links) != 0 || len(c.Categories) != 1 {
		t.Fatalf("v%d links %d cats %d", c.Version, len(c.Links), len(c.Categories))
	}
}
