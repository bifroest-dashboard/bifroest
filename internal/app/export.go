// SPDX-License-Identifier: AGPL-3.0-only

package app

// Dashboard export/import: one JSON document with the dashboard and its icons (base64). Author: Capri
//
//	{"format":"bifroest-dashboard","format_version":1,"exported":"…",
//	 "dashboard":{"categories":[…],"links":[…]},"icons":{"<name>":"<base64>"}}
//
// Imports are validated exactly like PUT /api/dashboard; every icon is re-sniffed and stored under a new
// server-chosen name (links are rewritten), and counted against the user's icon quota.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

const exportFormat = "bifroest-dashboard"

type exportDashboard struct {
	Categories []Category `json:"categories"`
	Links      []Link     `json:"links"`
}

type DashboardExport struct {
	Format        string            `json:"format"`
	FormatVersion int               `json:"format_version"`
	Exported      time.Time         `json:"exported"`
	Dashboard     exportDashboard   `json:"dashboard"`
	Icons         map[string]string `json:"icons"`
}

// maxImportCap bounds the request body (held in memory). limits.icons_mb is capped (maxLimitIconsMB) so that
// maxImportBytes never reaches it: every export of a user within the quota can be imported again.
const maxImportCap = 64 << 20

// importIconOverhead bounds the JSON around one icon in an export ("name":"<base64 padding>",).
const importIconOverhead = 192

// maxImportBytes: dashboard + base64 of icons up to the quota + per-icon JSON overhead + slack.
func maxImportBytes(l Limits) int64 {
	return min(maxConfigSize+l.IconsBytes*4/3+maxLinks*importIconOverhead+64<<10, maxImportCap)
}

// writeExportTo streams the dashboard and the icons its links reference: one icon is in memory at a time,
// base64-encoded straight into w.
func writeExportTo(w io.Writer, u *User, now time.Time) error {
	c, _ := u.Store.Get()
	head, err := json.Marshal(struct {
		Format        string          `json:"format"`
		FormatVersion int             `json:"format_version"`
		Exported      time.Time       `json:"exported"`
		Dashboard     exportDashboard `json:"dashboard"`
	}{exportFormat, 1, now.UTC().Truncate(time.Second), exportDashboard{Categories: c.Categories, Links: c.Links}})
	if err != nil {
		return err
	}
	names := make([]string, 0)
	for n := range referencedIcons(c) {
		names = append(names, n)
	}
	sort.Strings(names)
	bw := bufio.NewWriterSize(w, 64<<10)
	bw.Write(head[:len(head)-1]) // without the closing brace
	bw.WriteString(`,"icons":{`)
	first := true
	for _, n := range names {
		b, err := u.Icons.Read(n)
		if err != nil {
			continue // missing icon: the link shows a letter icon anyway
		}
		if !first {
			bw.WriteByte(',')
		}
		first = false
		key, _ := json.Marshal(n)
		bw.Write(key)
		bw.WriteString(`:"`)
		enc := base64.NewEncoder(base64.StdEncoding, bw)
		enc.Write(b)
		enc.Close()
		bw.WriteByte('"')
	}
	bw.WriteString("}}\n")
	return bw.Flush()
}

var iconHashSuffix = regexp.MustCompile(`-[0-9a-f]{8}$`)

// parseImport decodes and checks the document; icons are sniffed and renamed, links rewritten.
func parseImport(body []byte, version int) (*Config, map[string][]byte, error) {
	var ex DashboardExport
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ex); err != nil || dec.More() {
		return nil, nil, uerr(msgImportFormat)
	}
	if ex.Format != exportFormat || ex.FormatVersion != 1 {
		return nil, nil, uerr(msgImportFormat)
	}
	if len(ex.Icons) > maxLinks {
		return nil, nil, uerr(msgImportIcon, "msg", "too many")
	}
	rename := map[string]string{}
	icons := map[string][]byte{}
	for name, enc := range ex.Icons {
		if !iconRe.MatchString(name) {
			return nil, nil, uerr(msgImportIcon, "msg", "name")
		}
		data, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, nil, uerr(msgImportIcon, "msg", name)
		}
		ext, err := SniffIcon(data)
		if err != nil {
			return nil, nil, uerr(msgImportIcon, "msg", name+": "+err.Error())
		}
		base := iconHashSuffix.ReplaceAllString(name[:strings.LastIndex(name, ".")], "")
		nn := IconName(base, ext, data)
		rename[name] = nn
		icons[nn] = data
	}
	c := &Config{Version: version, Categories: ex.Dashboard.Categories, Links: ex.Dashboard.Links}
	if c.Categories == nil {
		c.Categories = []Category{}
	}
	if c.Links == nil {
		c.Links = []Link{}
	}
	for k := range c.Links {
		if c.Links[k].Icon == nil {
			continue
		}
		if nn, ok := rename[*c.Links[k].Icon]; ok {
			n := nn
			c.Links[k].Icon = &n
		}
	}
	return c, icons, nil
}

// testHookIconDirSync: tests simulate a failing sync of an icon directory before a reference is published.
var testHookIconDirSync func(path string) error

func syncIconDir(d *IconDir) error {
	if testHookIconDirSync != nil {
		if err := testHookIconDirSync(d.path); err != nil {
			return err
		}
	}
	if err := syncDir(d.path); err != nil {
		return fmt.Errorf("icons: %w", err)
	}
	return nil
}

// importDashboard stores the imported dashboard and the icons it references as one step under the user's meta
// lock (the store lock is only taken inside, so the lock order meta -> store holds). The version is checked
// before any icon is written. Store.Save fails only if links.json was not replaced (commit model, commit.go;
// a visible but not durable save counts as saved), so the icons this import created are removed exactly when
// no visible dashboard references them, and a rejected import never leaves files counting against the quota.
func importDashboard(u *User, c *Config, icons map[string][]byte, quota int64, ifMatch string) (string, error) {
	u.lock.Lock()
	defer u.lock.Unlock()
	if _, etag := u.Store.Get(); etag != ifMatch {
		return "", ErrConflict
	}
	created, err := importIconsLocked(u, c, icons, quota)
	if err == nil && len(referencedIcons(c)) > 0 {
		// every icon the new links.json references (created now or kept from earlier writes) is durable
		// before it is published; if the directory cannot be synced, nothing is published
		err = syncIconDir(u.Icons)
	}
	if err == nil {
		var etag string
		if etag, err = u.Store.Save(c, ifMatch); err == nil {
			return etag, nil
		}
	}
	var failed []string
	for _, n := range created {
		if rerr := u.Icons.Remove(n); rerr != nil {
			u.Store.logf("import: removing icon %s of the failed import failed: %v", n, rerr)
			failed = append(failed, n)
		}
	}
	if len(failed) > 0 { // unreferenced leftovers only cost quota; reported as a server error, never as 422
		return "", fmt.Errorf("import not saved (%v); %d unreferenced icon(s) could not be removed", err, len(failed))
	}
	return "", err
}

// importIconsLocked stores the icons the imported links reference and returns the ones it created.
// References to icons that are neither in the file nor already in the user's directory become letter icons.
// The quota is checked up front.
func importIconsLocked(u *User, c *Config, icons map[string][]byte, quota int64) ([]string, error) {
	need := map[string][]byte{}
	for k := range c.Links {
		ic := c.Links[k].Icon
		if ic == nil {
			continue
		}
		have, err := u.Icons.Has(*ic)
		if err != nil {
			return nil, err
		}
		if data, ok := icons[*ic]; ok {
			if !have {
				need[*ic] = data
			}
			continue
		}
		if !have {
			c.Links[k].Icon = nil
		}
	}
	var add int64
	for _, d := range need {
		add += int64(len(d))
	}
	if used, err := u.Icons.Usage(); err != nil {
		return nil, err
	} else if quota > 0 && used+add > quota {
		return nil, errIconCap
	}
	names := make([]string, 0, len(need))
	for n := range need {
		names = append(names, n)
	}
	sort.Strings(names)
	var created []string
	for _, n := range names {
		ok, err := u.storeIconLocked(n, need[n], quota)
		if ok {
			created = append(created, n)
		}
		if err != nil {
			return created, err
		}
	}
	return created, nil
}
