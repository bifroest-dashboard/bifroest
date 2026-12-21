// SPDX-License-Identifier: AGPL-3.0-only

package app

// Admin API for status sources: list (with health), create, update, delete, test, order. Secrets are
// write-only (requests may set or clear them; responses only say secret_set). Sources from bifroest.yaml are
// locked: listed and testable, not editable. Author: Capri

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Admin-facing messages (German until i18n in E5).
const (
	msgSourceExists   = "srv.source_exists"
	msgSourceUnknown  = "unknown source"
	msgSourceLocked   = "srv.source_locked"
	msgSourceTooMany  = "srv.source_too_many"
	msgSourceInvalid  = "srv.source_invalid"
	msgSourceSecret   = "srv.source_secret"
	msgSourceIDChange = "srv.source_id_change"
	msgSourceOrder    = "srv.source_order"
)

// sourceConfigs: locked (YAML) sources first, then the UI-managed ones (a UI id that collides with a YAML id
// is ignored).
func (a *App) sourceConfigs() []SourceConfig {
	out := append([]SourceConfig(nil), a.set.StatusSources...)
	locked := map[string]bool{}
	for _, c := range a.set.StatusSources {
		locked[c.ID] = true
	}
	for _, c := range a.inst.Get().StatusSources {
		if !locked[c.ID] {
			out = append(out, c)
		}
	}
	return out
}

func (a *App) isLocked(id string) bool {
	for _, c := range a.set.StatusSources {
		if c.ID == id {
			return true
		}
	}
	return false
}

func (a *App) sourceSecret(id string) string {
	if a.isLocked(id) {
		return a.set.SourceSecrets[id]
	}
	return a.secrets.Get(id)
}

// applySources hot-applies the current configuration to the pollers.
func (a *App) applySources() {
	var list []ConfiguredSource
	for _, c := range a.sourceConfigs() {
		locked := a.isLocked(c.ID)
		if !locked && a.inst.Oversized(c.ID) {
			c.Enabled = false // stored before the size cap: kept, never polled (see LoadInstance)
		}
		list = append(list, ConfiguredSource{Cfg: c, Locked: locked, Secret: a.sourceSecret(c.ID)})
	}
	for _, c := range a.inst.Get().StatusSources {
		if a.isLocked(c.ID) {
			a.logf("status: source %q in instance.json is shadowed by bifroest.yaml", c.ID)
		}
	}
	a.sources.Apply(list)
}

type sourceView struct {
	SourceConfig
	Locked    bool         `json:"locked"`
	SecretSet bool         `json:"secret_set"`
	Health    SourceHealth `json:"health"`
	// Invalid explains why a stored source is disabled (larger than the cap, see LoadInstance).
	Invalid string `json:"invalid,omitempty"`
}

func (a *App) sourceViews(r *http.Request) []sourceView {
	out := []sourceView{}
	now := a.now()
	for _, p := range a.sources.list() {
		c, locked := p.config()
		if c.VisibleTo == nil {
			c.VisibleTo = []string{}
		}
		v := sourceView{SourceConfig: c, Locked: locked, SecretSet: a.sourceSecret(c.ID) != "", Health: p.health(now)}
		if !locked && a.inst.Oversized(c.ID) {
			v.Invalid = a.msg(r, "srv.source_oversized", "max", strconv.Itoa(maxSourceBytes>>10))
			v.Health.State, v.Health.Error = "disabled", v.Invalid
		}
		out = append(out, v)
	}
	return out
}

func (a *App) handleAdminSources(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"sources": a.sourceViews(r), "types": sourceTypes,
		"groups": map[string]string{"admin": a.set.AdminGroup, "user": a.set.UserGroup}})
}

type sourceInput struct {
	SourceConfig
	Secret      *string `json:"secret,omitempty"`
	ClearSecret bool    `json:"clear_secret,omitempty"`
}

func (a *App) readSourceInput(w http.ResponseWriter, r *http.Request) (*sourceInput, bool) {
	dec := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
	dec.DisallowUnknownFields()
	var in sourceInput
	if err := dec.Decode(&in); err != nil {
		jsonErr(w, 400, "invalid json")
		return nil, false
	}
	in.normalize()
	if err := in.SourceConfig.Validate(); err != nil {
		jsonErr(w, 422, a.msg(r, msgSourceInvalid, "msg", err.Error()))
		return nil, false
	}
	if in.Secret != nil && (!validSecret(*in.Secret) || strings.TrimSpace(*in.Secret) != *in.Secret) {
		jsonErr(w, 422, a.msg(r, msgSourceSecret))
		return nil, false
	}
	return &in, true
}

// secretChange returns the secret the request asks for and whether it changes anything.
func secretChange(in *sourceInput) (string, bool) {
	switch {
	case in.ClearSecret:
		return "", true
	case in.Secret != nil && *in.Secret != "":
		return *in.Secret, true
	}
	return "", false
}

// testHookSecretWrite: tests simulate a failing instance-secrets.json write.
var testHookSecretWrite func() error

func (a *App) setSecret(id, v string) error {
	if testHookSecretWrite != nil {
		if err := testHookSecretWrite(); err != nil {
			return err
		}
	}
	return a.secrets.Set(id, v)
}

// changeSource applies a source definition change together with its secret as one step (caller holds srcMu):
// the secret is written first, then instance.json; if the second write was not committed the previous secret
// is put back. Both writes follow the commit model (commit.go): a write that is visible counts as done even if
// its directory sync failed, so a committed definition is never paired with a rolled-back secret. A crash
// between the two writes leaves either an orphan secret (removed at the next start) or a source without its
// secret (shown as secret_set false). The pollers are re-applied after both succeeded, and also after a failed
// rollback, so they always run what is stored.
func (a *App) changeSource(id string, secret string, setSecret bool, update func(*InstanceData) error) error {
	prev := a.secrets.Get(id)
	if setSecret && secret != prev {
		if err := a.setSecret(id, secret); err != nil {
			return fmt.Errorf("secret: %w", err)
		}
	}
	if err := a.inst.Update(update); err != nil {
		if setSecret && secret != prev {
			if rerr := a.setSecret(id, prev); rerr != nil {
				a.logf("admin: source %q: instance.json not saved (%v) and restoring the previous secret failed: %v", id, err, rerr)
				a.applySources()
				return fmt.Errorf("%v; restoring the previous secret failed: %w", err, rerr) // always a 500
			}
		}
		return err
	}
	a.applySources()
	return nil
}

// pruneOrphanSecrets removes stored secrets whose source is gone (interrupted create/delete); startup only.
func (a *App) pruneOrphanSecrets() {
	known := map[string]bool{}
	for _, c := range a.inst.Get().StatusSources {
		known[c.ID] = true
	}
	gone, err := a.secrets.PruneExcept(known)
	if len(gone) > 0 {
		a.logf("status: removing %d stored secret(s) of unknown sources %q", len(gone), gone)
	}
	if err != nil {
		a.logf("status: removing secrets of unknown sources failed (they stay unused): %v", err)
	}
}

// instErr answers a failed instance.json update: too large 413, invalid 422 (translated), otherwise 500.
func (a *App) instErr(w http.ResponseWriter, r *http.Request, what string, err error) {
	var ue *userError
	switch {
	case errors.Is(err, errInstanceTooLarge):
		jsonErr(w, http.StatusRequestEntityTooLarge, a.errText(r, err))
	case errors.As(err, &ue):
		jsonErr(w, 422, a.errText(r, err))
	default:
		a.logf("admin: %s failed: %v", what, err)
		jsonErr(w, 500, a.msg(r, "srv.save_failed"))
	}
}

func (a *App) viewOf(r *http.Request, id string) any {
	for _, v := range a.sourceViews(r) {
		if v.ID == id {
			return v
		}
	}
	return map[string]bool{"ok": true}
}

func (a *App) handleAdminSourceCreate(w http.ResponseWriter, r *http.Request) {
	in, ok := a.readSourceInput(w, r)
	if !ok {
		return
	}
	a.srcMu.Lock()
	defer a.srcMu.Unlock()
	if a.isLocked(in.ID) {
		jsonErr(w, http.StatusConflict, a.msg(r, msgSourceExists))
		return
	}
	errExists, errMany := errors.New("exists"), errors.New("many")
	for _, c := range a.inst.Get().StatusSources { // checked before the secret is touched
		if c.ID == in.ID {
			jsonErr(w, http.StatusConflict, a.msg(r, msgSourceExists))
			return
		}
	}
	secret, _ := secretChange(in)
	// a new source starts without a leftover secret of an earlier source with the same id
	err := a.changeSource(in.ID, secret, true, func(d *InstanceData) error {
		for _, c := range d.StatusSources {
			if c.ID == in.ID {
				return errExists
			}
		}
		if len(d.StatusSources)+len(a.set.StatusSources) >= maxSources {
			return errMany
		}
		d.StatusSources = append(d.StatusSources, in.SourceConfig)
		return nil
	})
	switch {
	case errors.Is(err, errExists):
		jsonErr(w, http.StatusConflict, a.msg(r, msgSourceExists))
		return
	case errors.Is(err, errMany):
		jsonErr(w, 422, a.msg(r, msgSourceTooMany))
		return
	case err != nil:
		a.instErr(w, r, "source create", err)
		return
	}
	a.audit(r, "source-create", in.ID)
	writeJSON(w, http.StatusCreated, a.viewOf(r, in.ID))
}

func (a *App) handleAdminSourceUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	in, ok := a.readSourceInput(w, r)
	if !ok {
		return
	}
	if in.ID != id {
		jsonErr(w, 422, a.msg(r, msgSourceIDChange))
		return
	}
	a.srcMu.Lock()
	defer a.srcMu.Unlock()
	if a.isLocked(id) {
		jsonErr(w, http.StatusForbidden, a.msg(r, msgSourceLocked))
		return
	}
	found := false
	for _, c := range a.inst.Get().StatusSources {
		found = found || c.ID == id
	}
	if !found {
		jsonErr(w, 404, msgSourceUnknown)
		return
	}
	secret, set := secretChange(in)
	err := a.changeSource(id, secret, set, func(d *InstanceData) error {
		for i, c := range d.StatusSources {
			if c.ID == id {
				d.StatusSources[i] = in.SourceConfig
				return nil
			}
		}
		return ErrNoUser
	})
	if errors.Is(err, ErrNoUser) {
		jsonErr(w, 404, msgSourceUnknown)
		return
	}
	if err != nil {
		a.instErr(w, r, "source update", err)
		return
	}
	a.audit(r, "source-update", id)
	writeJSON(w, 200, a.viewOf(r, id))
}

func (a *App) handleAdminSourceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.srcMu.Lock()
	defer a.srcMu.Unlock()
	if a.isLocked(id) {
		jsonErr(w, http.StatusForbidden, a.msg(r, msgSourceLocked))
		return
	}
	found := false
	for _, c := range a.inst.Get().StatusSources {
		found = found || c.ID == id
	}
	if !found {
		jsonErr(w, 404, msgSourceUnknown)
		return
	}
	// the secret goes first: if removing it fails, nothing changed; if the definition cannot be removed
	// afterwards, the secret is restored
	err := a.changeSource(id, "", true, func(d *InstanceData) error {
		out := make([]SourceConfig, 0, len(d.StatusSources))
		for _, c := range d.StatusSources {
			if c.ID != id {
				out = append(out, c)
			}
		}
		if len(out) == len(d.StatusSources) {
			return ErrNoUser
		}
		d.StatusSources = out
		return nil
	})
	if errors.Is(err, ErrNoUser) {
		jsonErr(w, 404, msgSourceUnknown)
		return
	}
	if err != nil {
		a.instErr(w, r, "source delete", err)
		return
	}
	a.audit(r, "source-delete", id)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleAdminSourceTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), maxPollTotal)
	defer cancel()
	n, found, err := a.sources.PollNow(ctx, id)
	if !found {
		jsonErr(w, 404, msgSourceUnknown)
		return
	}
	a.audit(r, "source-test", id)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": clip(err.Error(), 300)})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "monitors": n})
}

func (a *App) handleAdminSourceOrder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	a.srcMu.Lock()
	defer a.srcMu.Unlock()
	bad := errors.New("order")
	err := a.inst.Update(func(d *InstanceData) error {
		if len(req.IDs) != len(d.StatusSources) {
			return bad
		}
		idx := map[string]int{}
		for i, c := range d.StatusSources {
			idx[c.ID] = i
		}
		out := make([]SourceConfig, 0, len(req.IDs))
		for _, id := range req.IDs {
			i, ok := idx[id]
			if !ok {
				return bad
			}
			delete(idx, id)
			out = append(out, d.StatusSources[i])
		}
		d.StatusSources = out
		return nil
	})
	if errors.Is(err, bad) {
		jsonErr(w, 422, a.msg(r, msgSourceOrder))
		return
	} else if err != nil {
		a.instErr(w, r, "source order", err)
		return
	}
	a.applySources()
	a.audit(r, "source-order", "sources")
	writeJSON(w, 200, map[string]any{"sources": a.sourceViews(r)})
}
