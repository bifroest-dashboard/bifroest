// SPDX-License-Identifier: AGPL-3.0-only

package app

// Admin API (session admin flag + CSRF + admin rate limiter). Every action writes an audit line
// "admin: <action> target=<uid> by=<uid>". Author: Capri

import (
	"errors"
	"net/http"
)

const (
	msgNoSelfDelete = "srv.no_self_delete"
	msgUnknownUser  = "unknown user"
)

func (a *App) audit(r *http.Request, action, target string) {
	a.logf("admin: %s target=%s by=%s", action, target, sess(r).UID)
}

func (a *App) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	list, err := a.users.List()
	if err != nil {
		jsonErr(w, 500, "users unreadable")
		return
	}
	me := sess(r).UID
	for i := range list {
		list[i].Self = list[i].UID == me
	}
	tpl := map[string]any{"set": false}
	if t := a.inst.Get().Template; t != nil {
		tpl = map[string]any{"set": true, "links": len(t.Links), "categories": len(t.Categories), "updated": t.Updated}
	}
	writeJSON(w, 200, map[string]any{"users": list, "template": tpl,
		"limits": map[string]any{"links": a.set.Limits.Links, "categories": a.set.Limits.Categories, "icons_bytes": a.set.Limits.IconsBytes}})
}

func (a *App) targetUID(w http.ResponseWriter, r *http.Request) (string, bool) {
	uid := r.PathValue("uid")
	if !uidRe.MatchString(uid) {
		jsonErr(w, 404, msgUnknownUser)
		return "", false
	}
	return uid, true
}

func (a *App) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.targetUID(w, r)
	if !ok {
		return
	}
	if err := a.users.EndSessions(uid); errors.Is(err, ErrNoUser) {
		jsonErr(w, 404, msgUnknownUser)
		return
	} else if err != nil {
		a.logf("admin: end sessions failed target=%s: %v", uid, err)
		jsonErr(w, 500, "failed")
		return
	}
	a.audit(r, "end-sessions", uid)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.targetUID(w, r)
	if !ok {
		return
	}
	if uid == sess(r).UID {
		jsonErr(w, http.StatusConflict, a.msg(r, msgNoSelfDelete))
		return
	}
	trash, err := a.users.Delete(uid)
	if errors.Is(err, ErrNoUser) {
		jsonErr(w, 404, msgUnknownUser)
		return
	} else if err != nil {
		a.logf("admin: delete failed target=%s: %v", uid, err)
		jsonErr(w, 500, "failed")
		return
	}
	a.audit(r, "delete", uid)
	a.logf("users: %s moved to trash/%s", uid, trash)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleAdminExport(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.targetUID(w, r)
	if !ok {
		return
	}
	u, err := a.users.Get(uid)
	if err != nil {
		jsonErr(w, 404, msgUnknownUser)
		return
	}
	if !a.acquireBulk(w, r) {
		return
	}
	defer a.releaseBulk()
	a.audit(r, "export", uid)
	a.writeExport(w, u)
}

func (a *App) handleSetTemplate(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	c, _ := u.Store.Get()
	if err := a.inst.SetTemplate(c, u.Icons, u.UID, a.now()); err != nil {
		a.instErr(w, r, "set template", err)
		return
	}
	a.audit(r, "set-template", "template")
	writeJSON(w, 200, map[string]any{"ok": true, "links": len(c.Links)})
}

func (a *App) handleClearTemplate(w http.ResponseWriter, r *http.Request) {
	if err := a.inst.ClearTemplate(); err != nil {
		a.logf("admin: clear template failed: %v", err)
		jsonErr(w, 500, "failed")
		return
	}
	a.audit(r, "clear-template", "template")
	writeJSON(w, 200, map[string]bool{"ok": true})
}
