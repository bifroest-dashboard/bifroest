// SPDX-License-Identifier: AGPL-3.0-only

package app

// User-scoped API: every handler works on the session's own user only (user(r)), never on an id from the
// request. Author: Capri

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// User-facing messages: catalog keys (web/i18n), translated per request with a.msg.
const (
	msgConflict     = "srv.conflict"
	msgIconTooLarge = "srv.icon_too_large"
	msgIconMissing  = "srv.icon_missing"
	msgBadSlug      = "srv.bad_slug"
	msgIconFetch    = "srv.icon_fetch"   // {msg}
	msgIconInvalid  = "srv.icon_invalid" // {msg}
	msgIconSave     = "srv.icon_save"
	msgIconQuota    = "srv.icon_quota" // {max}
	msgBusy         = "srv.busy"
	msgImportFormat = "srv.import_format"
	msgImportIcon   = "srv.import_icon" // {msg}
	msgImportBig    = "srv.import_big"
	msgThemeInvalid = "srv.theme_invalid" // {msg}
	msgThemeLimit   = "srv.theme_limit"   // {max}
	msgLibraryOff   = "srv.icon_library_off"
	msgLibraryDown  = "srv.icon_library_down"
)

func (a *App) iconQuotaMsg(r *http.Request) string {
	return a.msg(r, msgIconQuota, "max", strconv.FormatInt(a.set.Limits.IconsBytes>>20, 10))
}

func (a *App) handleIcon(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	b, err := user(r).Icons.Read(name)
	if err != nil {
		jsonErr(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", iconContentType(name))
	w.Header().Set("Cache-Control", "private, max-age=86400, immutable")
	if strings.HasSuffix(name, ".svg") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	w.Write(b)
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	s := sess(r)
	writeJSON(w, 200, map[string]any{"user": s.User, "name": s.displayName(), "admin": s.Admin, "csrf": CSRFToken(s),
		"ui": a.uiPayload(r, user(r).UI.Get()), "lang": a.langFor(r), "icon_library": !a.lib.off})
}

func (a *App) handleLinks(w http.ResponseWriter, r *http.Request) {
	c, _ := user(r).Store.Get()
	writeJSON(w, 200, map[string]any{"categories": c.Categories, "links": c.Links})
}

func (a *App) handleGetDashboard(w http.ResponseWriter, r *http.Request) {
	c, etag := user(r).Store.Get()
	w.Header().Set("ETag", etag)
	writeJSON(w, 200, map[string]any{"config": c, "etag": etag, "csrf": CSRFToken(sess(r)),
		"limits": map[string]any{"links": a.set.Limits.Links, "categories": a.set.Limits.Categories, "icons_bytes": a.set.Limits.IconsBytes}})
}

func diffSummary(old, nu *Config) string {
	oldIdx := map[string]Link{}
	for _, l := range old.Links {
		oldIdx[l.ID] = l
	}
	added, changed := 0, 0
	newIDs := map[string]bool{}
	for _, l := range nu.Links {
		newIDs[l.ID] = true
		if o, ok := oldIdx[l.ID]; !ok {
			added++
		} else if ob, _ := json.Marshal(o); string(ob) != mustJSON(l) {
			changed++
		}
	}
	removed := 0
	for id := range oldIdx {
		if !newIDs[id] {
			removed++
		}
	}
	return fmt.Sprintf("+%d -%d ~%d links, %d categories", added, removed, changed, len(nu.Categories))
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func (a *App) handlePutDashboard(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	ifMatch := r.Header.Get("If-Match")
	if ifMatch == "" {
		jsonErr(w, http.StatusPreconditionRequired, "If-Match required")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigSize))
	if err != nil {
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	old, _ := u.Store.Get()
	var in Config
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	in.Version = old.Version
	a.saveDashboard(w, r, u, old, &in, ifMatch, "saved")
}

// storeErr answers a failed save: validation/limit errors as translated 422, anything else (disk, permissions)
// as a generic 500 with the detail only in the log.
func (a *App) storeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ue *userError
	if errors.As(err, &ue) {
		jsonErr(w, 422, a.errText(r, err))
		return
	}
	a.logf("config: save failed for %s: %v", sess(r).User, err)
	jsonErr(w, 500, a.msg(r, "srv.save_failed"))
}

func (a *App) saveDashboard(w http.ResponseWriter, r *http.Request, u *User, old, in *Config, ifMatch, verb string) {
	etag, err := u.Store.Save(in, ifMatch)
	if errors.Is(err, ErrConflict) {
		jsonErr(w, http.StatusConflict, a.msg(r, msgConflict))
		return
	}
	if err != nil {
		a.storeErr(w, r, err)
		return
	}
	nc, _ := u.Store.Get()
	a.logf("config: %s v%d by %s: %s", verb, nc.Version, sess(r).User, diffSummary(old, nc))
	w.Header().Set("ETag", etag)
	writeJSON(w, 200, map[string]any{"config": nc, "etag": etag})
}

func (a *App) handleBackups(w http.ResponseWriter, r *http.Request) {
	b, err := user(r).Store.Backups()
	if err != nil {
		jsonErr(w, 500, "backups unreadable")
		return
	}
	writeJSON(w, 200, b)
}

func (a *App) handleRestore(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	name := r.PathValue("name")
	etag, err := u.Store.Restore(name, r.Header.Get("If-Match"))
	switch {
	case errors.Is(err, ErrConflict):
		jsonErr(w, 409, a.msg(r, msgConflict))
		return
	case errors.Is(err, errBadBackup):
		jsonErr(w, 404, "unknown backup")
		return
	case err != nil:
		a.storeErr(w, r, err)
		return
	}
	nc, _ := u.Store.Get()
	a.logf("config: restored %s as v%d by %s", name, nc.Version, sess(r).User)
	writeJSON(w, 200, map[string]any{"config": nc, "etag": etag})
}

func (a *App) handleIconUpload(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	if used, err := u.Icons.Usage(); err == nil && used >= a.set.Limits.IconsBytes {
		jsonErr(w, http.StatusRequestEntityTooLarge, a.iconQuotaMsg(r))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIconBytes+64<<10)
	var data []byte
	base := "icon"
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt == "multipart/form-data" {
		if err := r.ParseMultipartForm(maxIconBytes + 64<<10); err != nil {
			jsonErr(w, 413, a.msg(r, msgIconTooLarge))
			return
		}
		defer r.MultipartForm.RemoveAll()
		f, _, err := r.FormFile("file")
		if err != nil {
			jsonErr(w, 400, a.msg(r, msgIconMissing))
			return
		}
		data, err = io.ReadAll(io.LimitReader(f, maxIconBytes+1))
		f.Close()
		if err != nil || len(data) > maxIconBytes {
			jsonErr(w, 413, a.msg(r, msgIconTooLarge))
			return
		}
		if n := r.FormValue("name"); n != "" {
			base = n
		}
	} else {
		var req struct {
			URL  string `json:"url"`
			Slug string `json:"slug"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			jsonErr(w, 400, "invalid json")
			return
		}
		src := req.URL
		if req.Slug != "" {
			if a.lib.off {
				jsonErr(w, http.StatusNotFound, a.msg(r, msgLibraryOff))
				return
			}
			if !slugRe.MatchString(req.Slug) {
				jsonErr(w, 400, a.msg(r, msgBadSlug))
				return
			}
			base = req.Slug
		} else if req.Name != "" {
			base = req.Name
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		var err error
		if req.Slug != "" {
			data, _, err = a.lib.Icon(ctx, req.Slug)
			src = a.lib.base + "/"
		} else {
			data, err = FetchIcon(ctx, a.fetch, src)
		}
		if err != nil {
			host := ""
			if u, perr := url.Parse(src); perr == nil {
				host = u.Hostname()
			}
			a.logf("icons: fetch refused host=%s reason=%s", host, err)
			jsonErr(w, 422, a.msg(r, msgIconFetch, "msg", err.Error()))
			return
		}
	}
	ext, err := SniffIcon(data)
	if err != nil {
		jsonErr(w, 422, a.msg(r, msgIconInvalid, "msg", err.Error()))
		return
	}
	name := IconName(base, ext, data)
	if err := u.StoreIcon(name, data, a.set.Limits.IconsBytes); errors.Is(err, errIconCap) {
		jsonErr(w, http.StatusRequestEntityTooLarge, a.iconQuotaMsg(r))
		return
	} else if err != nil {
		a.logf("icons: write failed: %v", err)
		jsonErr(w, 500, a.msg(r, msgIconSave))
		return
	}
	a.logf("icons: stored %s (%d bytes) by %s", name, len(data), sess(r).User)
	writeJSON(w, 200, map[string]string{"icon": name})
}

// acquireBulk bounds concurrent exports/imports, which hold whole dashboards incl. icons in memory.
func (a *App) acquireBulk(w http.ResponseWriter, r *http.Request) bool {
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	select {
	case a.bulk <- struct{}{}:
		return true
	case <-t.C:
	case <-r.Context().Done():
	}
	w.Header().Set("Retry-After", "10")
	jsonErr(w, http.StatusServiceUnavailable, a.msg(r, msgBusy))
	return false
}

func (a *App) releaseBulk() { <-a.bulk }

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	if !a.acquireBulk(w, r) {
		return
	}
	defer a.releaseBulk()
	a.writeExport(w, user(r))
}

func (a *App) writeExport(w http.ResponseWriter, u *User) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="bifroest-dashboard-`+a.now().UTC().Format("20060102")+`.json"`)
	if err := writeExportTo(w, u, a.now()); err != nil { // streamed: the status is already sent
		a.logf("export: user %s failed: %v", u.UID, err)
	}
}

func (a *App) handleImport(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	ifMatch := r.Header.Get("If-Match")
	if ifMatch == "" {
		jsonErr(w, http.StatusPreconditionRequired, "If-Match required")
		return
	}
	if !a.acquireBulk(w, r) {
		return
	}
	defer a.releaseBulk()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImportBytes(a.set.Limits)))
	if err != nil {
		jsonErr(w, http.StatusRequestEntityTooLarge, a.msg(r, msgImportBig))
		return
	}
	old, etag := u.Store.Get()
	if ifMatch != etag { // cheap early answer; importDashboard checks again under the lock
		jsonErr(w, http.StatusConflict, a.msg(r, msgConflict))
		return
	}
	cfg, icons, err := parseImport(body, old.Version)
	if err != nil {
		jsonErr(w, 422, a.errText(r, err))
		return
	}
	// dry run first: a rejected dashboard must not leave icons behind
	dry := *cfg
	if err := dry.Validate(); err != nil {
		a.storeErr(w, r, invalidConfig(err))
		return
	}
	if err := u.Store.checkLimits(&dry); err != nil {
		a.storeErr(w, r, err)
		return
	}
	netag, err := importDashboard(u, cfg, icons, a.set.Limits.IconsBytes, ifMatch)
	switch {
	case errors.Is(err, ErrConflict):
		jsonErr(w, http.StatusConflict, a.msg(r, msgConflict))
		return
	case errors.Is(err, errIconCap):
		jsonErr(w, http.StatusRequestEntityTooLarge, a.iconQuotaMsg(r))
		return
	case err != nil:
		a.storeErr(w, r, err)
		return
	}
	nc, _ := u.Store.Get()
	a.logf("config: imported v%d by %s: %s", nc.Version, sess(r).User, diffSummary(old, nc))
	w.Header().Set("ETag", netag)
	writeJSON(w, 200, map[string]any{"config": nc, "etag": netag})
}
