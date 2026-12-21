// SPDX-License-Identifier: AGPL-3.0-only

package app

// Source type gatus: GET {url}/api/v1/endpoints/statuses?page=1&pageSize=50. Gatus returns every endpoint;
// page/pageSize page through each endpoint's results (newest last). Optional Basic or Bearer auth for a
// protected Gatus (OIDC-only Gatus instances cannot be polled). Author: Capri

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type gatusSource struct {
	base   string
	auth   sourceAuth
	client *http.Client
}

func (g *gatusSource) Poll(ctx context.Context) (Snapshot, error) {
	b, err := fetchBody(ctx, g.client, fmt.Sprintf("%s/api/v1/endpoints/statuses?page=1&pageSize=%d", g.base, historyCap), "application/json", g.auth)
	if err != nil {
		return Snapshot{}, err
	}
	return ParseGatus(b, historyCap)
}

type rawGatus struct {
	Name    string `json:"name"`
	Group   string `json:"group"`
	Key     string `json:"key"`
	Results []struct {
		Duration         json.Number `json:"duration"` // nanoseconds
		Errors           []string    `json:"errors"`
		ConditionResults []struct {
			Condition string `json:"condition"`
			Success   bool   `json:"success"`
		} `json:"conditionResults"`
		Success   bool   `json:"success"`
		Timestamp string `json:"timestamp"`
	} `json:"results"`
}

func ParseGatus(b []byte, keep int) (Snapshot, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return Snapshot{}, fmt.Errorf("gatus json: %w", err)
	}
	s := Snapshot{Notices: []Notice{}, Monitors: []MonitorState{}}
	seen := map[string]bool{}
	for _, r := range raw {
		var e rawGatus
		dec := json.NewDecoder(strings.NewReader(string(r)))
		dec.UseNumber()
		if dec.Decode(&e) != nil {
			continue
		}
		key := cleanText(e.Key, 200)
		name := cleanText(e.Name, 100)
		if key == "" || name == "" || seen[key] || len(s.Monitors) >= maxSnapshotMons {
			continue
		}
		seen[key] = true
		m := MonitorState{Key: key, Name: name, Group: cleanText(e.Group, 80), Status: stUnknown, History: []Beat{}}
		res := e.Results
		if len(res) > keep {
			res = res[len(res)-keep:]
		}
		for _, x := range res {
			t, err := time.Parse(time.RFC3339Nano, x.Timestamp)
			if err != nil {
				continue
			}
			st := stDown
			if x.Success {
				st = stUp
			}
			var ping *int64
			if ns, err := x.Duration.Int64(); err == nil && ns >= 0 {
				ping = i64p(durMS(time.Duration(ns)))
			}
			m.History = append(m.History, Beat{Status: st, Time: t.Unix(), Ping: ping})
			if x.Success {
				m.Msg = ""
			} else {
				var why []string
				why = append(why, x.Errors...)
				for _, c := range x.ConditionResults {
					if !c.Success {
						why = append(why, c.Condition)
					}
				}
				m.Msg = cleanText(strings.Join(why, "; "), 300)
			}
		}
		if n := len(m.History); n > 0 {
			m.Status = m.History[n-1].Status
			m.Ping = m.History[n-1].Ping
		}
		s.Monitors = append(s.Monitors, m)
	}
	if len(raw) > 0 && len(s.Monitors) == 0 {
		return Snapshot{}, errors.New("gatus: no usable endpoints in response")
	}
	return s, nil
}
