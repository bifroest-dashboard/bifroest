// SPDX-License-Identifier: AGPL-3.0-only

package app

// Commit model of every file write. Author: Capri
//
// A write is committed the moment its rename makes the new content visible; everything before that leaves the
// old state untouched, everything after it (directory fsync) only decides whether the commit is known to be
// durable. atomicWrite and commitRename therefore return
//
//	nil                         committed and durable
//	error matching errNotCommitted         nothing visible changed (roll back freely)
//	error matching errCommittedNotDurable  the new state is visible; never roll back what it references
//
// Callers treat a committed-but-not-durable write as success (acceptCommitted logs it loudly): the new state is
// visible and consistent, and rolling it back would delete data it already references.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

var (
	errNotCommitted        = errors.New("not committed")
	errCommittedNotDurable = errors.New("committed, durability unconfirmed")
)

// Test hooks: testHookPreRename fails a write before its rename (nothing changes), testHookPostRename fails the
// directory sync right after the rename (the new state is visible). Both get the path being committed.
var (
	testHookPreRename  func(path string) error
	testHookPostRename func(path string) error
)

// commitError carries the stage a write failed at; errors.Is matches errNotCommitted or errCommittedNotDurable.
type commitError struct {
	path      string
	committed bool
	err       error
}

func (e *commitError) Error() string {
	if e.committed {
		return fmt.Sprintf("%s: saved, but syncing its directory failed: %v", e.path, e.err)
	}
	return e.err.Error()
}

func (e *commitError) Unwrap() error { return e.err }

func (e *commitError) Is(target error) bool {
	return (target == errNotCommitted && !e.committed) || (target == errCommittedNotDurable && e.committed)
}

func notCommitted(path string, err error) error {
	if err == nil {
		return nil
	}
	var ce *commitError
	if errors.As(err, &ce) {
		return err
	}
	return &commitError{path: path, err: err}
}

// defaultLogf is used by components created without a logger (tests, the migrate CLI's helpers).
var defaultLogf = log.Printf

// acceptCommitted turns a committed-but-not-durable error into success after logging it; any other error is
// returned unchanged.
func acceptCommitted(err error, logf func(string, ...any)) error {
	if err == nil || !errors.Is(err, errCommittedNotDurable) {
		return err
	}
	if logf == nil {
		logf = defaultLogf
	}
	logf("warning: %v; the change is saved and in use, but may be lost on a power failure", err)
	return nil
}

// syncDirAfterCommit makes a rename in dir durable; a failure is reported as committed-but-not-durable.
func syncDirAfterCommit(dir, path string) error {
	err := error(nil)
	if testHookPostRename != nil {
		err = testHookPostRename(path)
	}
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		return &commitError{path: path, committed: true, err: err}
	}
	return nil
}

// commitRename renames from to to (both in dir) and syncs dir: the commit point of directory swaps.
func commitRename(from, to string) error {
	if testHookPreRename != nil {
		if err := testHookPreRename(to); err != nil {
			return notCommitted(to, err)
		}
	}
	if err := os.Rename(from, to); err != nil {
		return notCommitted(to, err)
	}
	return syncDirAfterCommit(filepath.Dir(to), to)
}

// testHookSyncDir: tests simulate a failing directory sync (any caller of syncDir; filter by dir).
var testHookSyncDir func(dir string) error

func syncDir(dir string) error {
	if testHookSyncDir != nil {
		if err := testHookSyncDir(dir); err != nil {
			return err
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// atomicWrite replaces path with data (temp file + fsync + rename + directory fsync); see the commit model above.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return notCommitted(path, err)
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
		return notCommitted(path, err)
	}
	if testHookPreRename != nil {
		if err := testHookPreRename(path); err != nil {
			return notCommitted(path, err)
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return notCommitted(path, err)
	}
	ok = true
	return syncDirAfterCommit(dir, path)
}
