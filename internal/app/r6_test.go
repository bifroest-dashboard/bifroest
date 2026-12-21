// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A data dir whose secrets_folded marker was set without a fold record (only unreleased development builds
// did that, possibly without moving every secret) never loses the old file automatically.
func TestLegacyFoldedWithoutRecordKeepsFile(t *testing.T) {
	e := newEnv(t)
	addSources(t, e.app, "s1")
	legacy := write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "one")})
	if err := e.app.inst.Update(func(d *InstanceData) error {
		d.SecretsFolded = true
		d.LegacySecretsResult = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		a, lb := restartAt(t, e, e.dir)
		if _, err := os.Stat(filepath.Join(e.dir, legacySecretsFile)); err != nil {
			t.Fatalf("start %d: legacy file removed", i)
		}
		if !strings.Contains(lb.String(), "marked as folded by an earlier development build") {
			t.Fatalf("start %d: not logged:\n%s", i, lb.String())
		}
		if c, _ := sourceByID(a, "s1"); c.SecretSealed != "" {
			t.Fatal("old secret re-imported automatically")
		}
	}
	if got := mustRead(t, filepath.Join(e.dir, legacySecretsFile)); string(got) != string(legacy) {
		t.Fatal("legacy file changed")
	}
}

// Deleting a source while a 0.1.0 fold is deferred drops its deferral entry, so a new source with the same
// id and target never receives the old secret.
func TestDeletedSourceLeavesDeferral(t *testing.T) {
	e := newEnv(t)
	sa, ta := e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	body := httpSourceJSON("s1", 1, 30, `,"auth":"bearer"`)
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("create -> %d", w.Code)
	}
	// undecryptable entry (sealed for another id): the fold is deferred and s1 is recorded
	write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "other", "old-secret")})
	a, _ := restartAt(t, e, e.dir)
	if a.inst.Get().LegacySecretsDeferred == nil || len(a.inst.Get().LegacySecretsDeferred.Sources) != 1 {
		t.Fatal("fold not deferred")
	}
	a.authRL, a.editRL, a.adminRL = e.app.authRL, e.app.editRL, e.app.adminRL
	a.prov = e.app.prov
	e.app, e.h = a, a.Handler()
	sa, ta = e.loginAs("sub-alice", "alice", []string{"bifroest_admin"})
	if w := e.do("DELETE", "/api/admin/sources/s1", nil, mutHdr(ta), sa); w.Code != 204 && w.Code != 200 {
		t.Fatalf("delete -> %d %s", w.Code, w.Body.String())
	}
	if d := a.inst.Get().LegacySecretsDeferred; d == nil || len(d.Sources) != 0 {
		t.Fatalf("deferral entry kept after delete: %+v", d)
	}
	if w := e.do("POST", "/api/admin/sources", strings.NewReader(body), mutHdr(ta), sa); w.Code != 201 {
		t.Fatalf("re-create -> %d", w.Code)
	}
	// the old file now opens: the re-created source must still not inherit it
	write010Secrets(t, e.dir, map[string]string{"s1": seal4(t, e, "s1", "old-secret")})
	a, _ = restartAt(t, e, e.dir)
	if c, _ := sourceByID(a, "s1"); a.sourceSecret(c) == "old-secret" {
		t.Fatal("re-created source inherited the old secret")
	}
}
