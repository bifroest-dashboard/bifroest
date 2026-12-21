// SPDX-License-Identifier: AGPL-3.0-only

package app

// Source type kuma-metrics: Uptime Kuma's Prometheus endpoint GET {url}/metrics with HTTP Basic auth
// (empty user, API key as password). Author: Capri
//
// Uses monitor_status (0 down, 1 up, 2 pending, 3 maintenance), monitor_response_time (ms, -1 = none) and,
// where present (Kuma 2.x), monitor_uptime_ratio{window="1d"}. The key is the monitor_id label (Kuma 2.x),
// else monitor_name (older versions have no id label). No history.

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
)

type kumaMetrics struct {
	base   string
	key    string
	client *http.Client
}

func (k *kumaMetrics) Poll(ctx context.Context) (Snapshot, error) {
	b, err := fetchBody(ctx, k.client, k.base+"/metrics", "text/plain", func(r *http.Request) { r.SetBasicAuth("", k.key) })
	if err != nil {
		return Snapshot{}, err
	}
	return ParseKumaMetrics(b)
}

type promSample struct {
	name   string
	labels map[string]string
	value  float64
}

const (
	promMaxSamples = 20000
	promMaxLabels  = 64
	promMaxLabel   = 1024
	promMaxLine    = 64 << 10
)

// parsePromText is a small, bounded parser for the Prometheus text exposition format. Only samples whose
// metric name passes want are kept; malformed lines are skipped.
func parsePromText(b []byte, want func(string) bool) []promSample {
	var out []promSample
	for len(b) > 0 && len(out) < promMaxSamples {
		i := bytes.IndexByte(b, '\n')
		var raw []byte
		if i < 0 {
			raw, b = b, nil
		} else {
			raw, b = b[:i], b[i+1:]
		}
		if len(raw) > promMaxLine {
			continue
		}
		line := strings.TrimSpace(string(raw))
		if line == "" || line[0] == '#' {
			continue
		}
		if s, ok := parsePromLine(line, want); ok {
			out = append(out, s)
		}
	}
	return out
}

func parsePromLine(line string, want func(string) bool) (promSample, bool) {
	n := 0
	for n < len(line) && (line[n] == '_' || line[n] == ':' || line[n] >= 'a' && line[n] <= 'z' || line[n] >= 'A' && line[n] <= 'Z' || n > 0 && line[n] >= '0' && line[n] <= '9') {
		n++
	}
	if n == 0 || !want(line[:n]) {
		return promSample{}, false
	}
	s := promSample{name: line[:n], labels: map[string]string{}}
	rest := line[n:]
	if strings.HasPrefix(rest, "{") {
		rest = rest[1:]
		for nl := 0; ; nl++ {
			rest = strings.TrimLeft(rest, " \t,")
			if strings.HasPrefix(rest, "}") {
				rest = rest[1:]
				break
			}
			eq := strings.IndexByte(rest, '=')
			if eq <= 0 || nl >= promMaxLabels {
				return promSample{}, false
			}
			key := strings.TrimSpace(rest[:eq])
			rest = strings.TrimLeft(rest[eq+1:], " \t")
			if !strings.HasPrefix(rest, `"`) {
				return promSample{}, false
			}
			var val strings.Builder
			j, closed := 1, false
			for j < len(rest) {
				c := rest[j]
				if c == '\\' && j+1 < len(rest) {
					switch rest[j+1] {
					case 'n':
						val.WriteByte('\n')
					default:
						val.WriteByte(rest[j+1])
					}
					j += 2
					continue
				}
				if c == '"' {
					closed = true
					j++
					break
				}
				if val.Len() < promMaxLabel {
					val.WriteByte(c)
				}
				j++
			}
			if !closed {
				return promSample{}, false
			}
			s.labels[key] = val.String()
			rest = rest[j:]
		}
	}
	f := strings.Fields(rest)
	if len(f) < 1 || len(f) > 2 {
		return promSample{}, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return promSample{}, false
	}
	s.value = v
	return s, true
}

func ParseKumaMetrics(b []byte) (Snapshot, error) {
	want := func(n string) bool {
		return n == "monitor_status" || n == "monitor_response_time" || n == "monitor_uptime_ratio"
	}
	samples := parsePromText(b, want)
	key := func(l map[string]string) string {
		if id := strings.TrimSpace(l["monitor_id"]); id != "" {
			return cleanText(id, 100)
		}
		return cleanText(l["monitor_name"], 200)
	}
	s := Snapshot{Notices: []Notice{}, Monitors: []MonitorState{}}
	idx := map[string]int{}
	for _, x := range samples {
		if x.name != "monitor_status" {
			continue
		}
		k := key(x.labels)
		if k == "" || len(s.Monitors) >= maxSnapshotMons {
			continue
		}
		st := stUnknown
		if x.value == math.Trunc(x.value) && x.value >= 0 && x.value <= 3 {
			st = kumaStatusName(int(x.value))
		}
		if i, dup := idx[k]; dup {
			s.Monitors[i].Status = st
			continue
		}
		name := cleanText(x.labels["monitor_name"], 100)
		if name == "" {
			name = k
		}
		idx[k] = len(s.Monitors)
		s.Monitors = append(s.Monitors, MonitorState{Key: k, Name: name, Status: st, History: []Beat{}})
	}
	if len(samples) == 0 || len(s.Monitors) == 0 {
		return Snapshot{}, errors.New("no monitor_status metrics (not an Uptime Kuma /metrics endpoint, or no monitors)")
	}
	for _, x := range samples {
		i, ok := idx[key(x.labels)]
		if !ok || math.IsNaN(x.value) || math.IsInf(x.value, 0) {
			continue
		}
		switch x.name {
		case "monitor_response_time":
			if x.value >= 0 && x.value < 1e9 {
				s.Monitors[i].Ping = i64p(int64(x.value + 0.5))
			}
		case "monitor_uptime_ratio":
			if x.labels["window"] == "1d" && x.value >= 0 && x.value <= 1 {
				s.Monitors[i].Uptime24h = f64p(x.value * 100)
			}
		}
	}
	return s, nil
}
