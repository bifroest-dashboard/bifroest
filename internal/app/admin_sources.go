// SPDX-License-Identifier: AGPL-3.0-only

package app

// Admin API for status sources: list (with health), create, update, delete, test, order. Secrets are
// write-only (requests may set or clear them; responses only say secret_set). Sources from bifroest.yaml are
// locked: listed and testable, not editable. Author: Capri

import (
	"context"
	"encoding/json"
	"errors"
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

// sourceSecret returns the secret of c (locked: from bifroest.yaml; else opened from c.SecretSealed). An
// unreadable sealed secret counts as none (logged by applySources).
func (a *App) sourceSecret(c SourceConfig) string {
	if a.isLocked(c.ID) {
		return a.set.SourceSecrets[c.ID]
	}
	v, _ := openSecret(a.secS, c)
	return v
}

// applySources hot-applies the current configuration to the pollers. Pollers get the opened secret
// separately and a config without secret_sealed, so the sealed form never leaves instance.json.
func (a *App) applySources() {
	var list []ConfiguredSource
	for _, c := range a.sourceConfigs() {
		locked := a.isLocked(c.ID)
		if !locked && a.inst.Oversized(c.ID) {
			c.Enabled = false // stored before the size cap: kept, never polled (see LoadInstance)
		}
		secret := a.set.SourceSecrets[c.ID]
		if !locked {
			var err error
			if secret, err = openSecret(a.secS, c); err != nil {
				a.logf("status: source %q: %v; please set its secret again", c.ID, err)
			}
		}
		c.SecretSealed = ""
		list = append(list, ConfiguredSource{Cfg: c, Locked: locked, Secret: secret})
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
		secretSet := a.set.SourceSecrets[c.ID] != ""
		if !locked {
			secretSet = a.storedSecretSet(c.ID)
		}
		c.SecretSealed = "" // pollers never hold it; stripped again so no view can ever carry it
		v := sourceView{SourceConfig: c, Locked: locked, SecretSet: secretSet, Health: p.health(now)}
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
	in.SecretSealed = "" // only ever set by the server (from in.Secret)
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

// storedSecretSet reports whether the UI-managed source id has a readable secret.
func (a *App) storedSecretSet(id string) bool {
	for _, c := range a.inst.Get().StatusSources {
		if c.ID == id {
			return a.sourceSecret(c) != ""
		}
	}
	return false
}

// sealedFor returns the secret_sealed value a create/update stores: the new secret sealed, "" to clear it, or
// keep (the stored value) when the request does not change the secret. Definition and secret are then written
// together by one instance.json update (caller holds srcMu), so they can never come from different requests.
func (a *App) sealedFor(id string, in *sourceInput, keep string) (string, error) {
	secret, change := secretChange(in)
	if !change {
		return keep, nil
	}
	return sealSecret(a.secS, id, secret)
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
	sealed, err := a.sealedFor(in.ID, in, "")
	if err != nil {
		a.instErr(w, r, "source create", err)
		return
	}
	in.SecretSealed = sealed
	err = a.inst.Update(func(d *InstanceData) error {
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
	a.applySources()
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
	err := a.inst.Update(func(d *InstanceData) error {
		for i, c := range d.StatusSources {
			if c.ID == id {
				next := in.SourceConfig
				sealed, err := a.sealedFor(id, in, c.SecretSealed)
				if err != nil {
					return err
				}
				next.SecretSealed = sealed
				d.StatusSources[i] = next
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
	a.applySources()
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
	// the secret lives in the definition: one write removes both
	err := a.inst.Update(func(d *InstanceData) error {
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
		// a deferred 0.1.0 secret fold must never hand the old secret to a later source with the same id
		if def := d.LegacySecretsDeferred; def != nil {
			keep := make([]LegacySourceRef, 0, len(def.Sources))
			for _, r := range def.Sources {
				if r.ID != id {
					keep = append(keep, r)
				}
			}
			d.LegacySecretsDeferred = &LegacyDeferral{Sources: keep}
		}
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
	a.applySources()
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
