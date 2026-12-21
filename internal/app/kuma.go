// SPDX-License-Identifier: AGPL-3.0-only

package app

// Source type kuma-statuspage: a published Uptime Kuma status page (no API key), read through
// GET {url}/api/status-page/{slug} and GET {url}/api/status-page/heartbeat/{slug}. Author: Capri
//
// Heartbeat times are "YYYY-MM-DD HH:MM:SS.mmm" in UTC; group names can carry trailing newlines (trimmed).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type kumaStatusPage struct {
	base, slug string
	client     *http.Client
}

func (k *kumaStatusPage) Poll(ctx context.Context) (Snapshot, error) {
	slug := url.PathEscape(k.slug)
	page, err := fetchBody(ctx, k.client, k.base+"/api/status-page/"+slug, "application/json", nil)
	if err != nil {
		return Snapshot{}, err
	}
	hb, err := fetchBody(ctx, k.client, k.base+"/api/status-page/heartbeat/"+slug, "application/json", nil)
	if err != nil {
		return Snapshot{}, err
	}
	return ParseKuma(page, hb, historyCap)
}

// --- parser (tolerant: unknown fields are ignored, wrong types skip the item) ---

type rawPage struct {
	Incident        json.RawMessage   `json:"incident"`
	Incidents       []json.RawMessage `json:"incidents"`
	PublicGroupList []struct {
		Name        string `json:"name"`
		MonitorList []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"monitorList"`
	} `json:"publicGroupList"`
	MaintenanceList []json.RawMessage `json:"maintenanceList"`
}

type rawHB struct {
	HeartbeatList map[string][]struct {
		Status int             `json:"status"`
		Time   string          `json:"time"`
		Msg    string          `json:"msg"`
		Ping   json.RawMessage `json:"ping"`
	} `json:"heartbeatList"`
	UptimeList map[string]float64 `json:"uptimeList"`
}

func parseNotice(raw json.RawMessage, kind string) (Notice, bool) {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return Notice{}, false
	}
	str := func(k string) string { v, _ := m[k].(string); return v }
	text := str("content")
	if text == "" {
		text = str("description")
	}
	t := str("lastUpdatedDate")
	if t == "" {
		t = str("createdDate")
	}
	n := Notice{Kind: kind, Title: cleanText(str("title"), 200), Text: clip(text, 1000), Style: cleanText(str("style"), 20), Time: cleanText(t, 40)}
	if n.Title == "" && n.Text == "" {
		return Notice{}, false
	}
	return n, true
}

func parseKumaTime(s string) (int64, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.Unix(), true
		}
	}
	return 0, false
}

// ParseKuma turns the two status page documents into a snapshot (Key = Kuma monitor id).
func ParseKuma(pageJSON, hbJSON []byte, keep int) (Snapshot, error) {
	var p rawPage
	if err := json.Unmarshal(pageJSON, &p); err != nil {
		return Snapshot{}, fmt.Errorf("status page json: %w", err)
	}
	var h rawHB
	if err := json.Unmarshal(hbJSON, &h); err != nil {
		return Snapshot{}, fmt.Errorf("heartbeat json: %w", err)
	}
	if len(p.PublicGroupList) == 0 {
		return Snapshot{}, errors.New("status page has no groups")
	}
	s := Snapshot{Notices: []Notice{}, Monitors: []MonitorState{}}
	if len(p.Incident) > 0 && string(p.Incident) != "null" {
		if n, ok := parseNotice(p.Incident, "incident"); ok {
			s.Notices = append(s.Notices, n)
		}
	}
	for _, raw := range p.Incidents {
		if n, ok := parseNotice(raw, "incident"); ok && len(s.Notices) < 20 {
			s.Notices = append(s.Notices, n)
		}
	}
	for _, raw := range p.MaintenanceList {
		if n, ok := parseNotice(raw, "maintenance"); ok && len(s.Notices) < 20 {
			s.Notices = append(s.Notices, n)
		}
	}
	seen := map[int]bool{}
	for _, g := range p.PublicGroupList {
		group := cleanText(g.Name, 80)
		for _, m := range g.MonitorList {
			if m.ID <= 0 || seen[m.ID] || len(s.Monitors) >= maxSnapshotMons {
				continue // a monitor shown in two groups keeps its first place (keys are unique per source)
			}
			seen[m.ID] = true
			id := strconv.Itoa(m.ID)
			mon := MonitorState{Key: id, Name: cleanText(m.Name, 100), Group: group, Status: stUnknown, History: []Beat{}}
			if mon.Name == "" {
				mon.Name = "#" + id
			}
			beats := h.HeartbeatList[id]
			if len(beats) > keep {
				beats = beats[len(beats)-keep:]
			}
			msg := ""
			for _, b := range beats {
				ts, ok := parseKumaTime(b.Time)
				if !ok || b.Status < 0 || b.Status > 3 {
					continue
				}
				var ping *int64
				if f, err := strconv.ParseFloat(strings.TrimSpace(string(b.Ping)), 64); err == nil && f >= 0 && f < 1e9 {
					ping = i64p(int64(f + 0.5))
				}
				mon.History = append(mon.History, Beat{Status: kumaStatusName(b.Status), Time: ts, Ping: ping})
				msg = b.Msg
			}
			if n := len(mon.History); n > 0 {
				last := mon.History[n-1]
				mon.Status = last.Status
				for i := n - 1; i >= 0; i-- {
					if mon.History[i].Status == stUp && mon.History[i].Ping != nil {
						mon.Ping = mon.History[i].Ping
						break
					}
				}
				if last.Status != stUp {
					mon.Msg = cleanText(msg, 300)
				}
			}
			if u, ok := h.UptimeList[id+"_24"]; ok && u >= 0 && u <= 1 {
				mon.Uptime24h = f64p(u * 100)
			}
			s.Monitors = append(s.Monitors, mon)
		}
	}
	return s, nil
}
