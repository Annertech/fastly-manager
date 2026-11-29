package backend

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Traffic numbers for the dashboard. Every call here is a GET with
// parameters the backend parses and rebuilds itself, and every response is
// cut down to a fixed list of fields before it reaches the UI.

// statsFields are the historical stats fields the dashboard uses (a row from
// Fastly carries about 200).
var statsFields = []string{
	"start_time",
	"requests", "compute_requests", "edge_requests",
	"hits", "miss", "pass", "synth", "errors", "origin_fetches", "bandwidth",
	"status_1xx", "status_2xx", "status_3xx", "status_4xx", "status_5xx",
	"all_status_1xx", "all_status_2xx", "all_status_3xx", "all_status_4xx", "all_status_5xx",
	"status_200", "status_301", "status_302", "status_304",
	"status_400", "status_401", "status_403", "status_404", "status_406", "status_416", "status_429",
	"status_500", "status_502", "status_503", "status_504",
	"bot_requests_total_count", "bot_challenges_issued", "bot_challenges_succeeded", "bot_challenges_failed",
	"ngwaf_requests_total_count", "ngwaf_requests_blocked_count", "ngwaf_requests_allowed_count",
	"ddos_protection_requests_detect_count", "ddos_protection_requests_allow_count", "ddos_protection_requests_detect_preview_count",
	"waf_blocked", "waf_logged", "waf_passed",
}

// rtFields are the real-time fields the live view uses.
var rtFields = []string{
	"requests", "compute_requests", "hits", "miss", "pass", "synth", "origin_fetches", "bandwidth",
	"status_4xx", "status_5xx", "all_status_4xx", "all_status_5xx", "status_403", "status_429",
}

// Longest range per granularity. Fastly keeps minute data for about a day;
// the caps mainly bound the response size.
var statsSpan = map[string]int64{"minute": 48 * 3600, "hour": 62 * 86400, "day": 400 * 86400}

func project(row map[string]json.RawMessage, keys []string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(keys))
	for _, k := range keys {
		if v, ok := row[k]; ok && string(v) != "null" {
			out[k] = v
		}
	}
	return out
}

// GET .../services/{sid}/stats?from=<unix>&to=<unix>&by=minute|hour|day
func (p *API) serviceStats(w http.ResponseWriter, r *http.Request, c svcCtx, _ []string) {
	q := r.URL.Query()
	by := q.Get("by")
	maxSpan, ok := statsSpan[by]
	if !ok {
		writeErr(w, http.StatusBadRequest, "by must be minute, hour or day")
		return
	}
	from, err1 := strconv.ParseInt(q.Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(q.Get("to"), 10, 64)
	if err1 != nil || err2 != nil || from <= 0 || from >= to || to > time.Now().Unix()+3600 {
		writeErr(w, http.StatusBadRequest, "from and to must be unix seconds, with from before to")
		return
	}
	if to-from > maxSpan {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("a range by %s can span at most %d hours", by, maxSpan/3600))
		return
	}
	v := url.Values{"from": {strconv.FormatInt(from, 10)}, "to": {strconv.FormatInt(to, 10)}, "by": {by}}
	var in struct {
		Status string                       `json:"status"`
		Msg    *string                      `json:"msg"`
		Data   []map[string]json.RawMessage `json:"data"`
	}
	if err := p.getJSON(c.tok, "/stats/service/"+url.PathEscape(c.sid)+"?"+v.Encode(), &in); err != nil {
		writeUpstreamErr(w, err)
		return
	}
	if in.Status != "" && in.Status != "success" {
		msg := "Fastly stats error"
		if in.Msg != nil && *in.Msg != "" {
			msg += ": " + *in.Msg
		}
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	rows := make([]map[string]json.RawMessage, 0, len(in.Data))
	for _, row := range in.Data {
		rows = append(rows, project(row, statsFields))
	}
	writeJSON(w, http.StatusOK, map[string]any{"by": by, "from": from, "to": to, "data": rows})
}

// GET .../services/{sid}/realtime/{h|timestamp}: one long-poll step of
// rt.fastly.com. The UI starts with "h" (the last 120 seconds) and then
// passes back the Timestamp of each answer.
func (p *API) serviceRealtime(w http.ResponseWriter, _ *http.Request, c svcCtx, m []string) {
	var in struct {
		Data []struct {
			Recorded   int64                      `json:"recorded"`
			Aggregated map[string]json.RawMessage `json:"aggregated"`
		} `json:"Data"`
		Timestamp      json.Number `json:"Timestamp"`
		AggregateDelay json.Number `json:"AggregateDelay"`
		Error          string      `json:"Error"`
	}
	if err := p.getJSONAt(p.opts.RTURL, c.tok, "/v1/channel/"+url.PathEscape(c.sid)+"/ts/"+m[3], &in); err != nil {
		writeUpstreamErr(w, err)
		return
	}
	type rec struct {
		Recorded   int64                      `json:"recorded"`
		Aggregated map[string]json.RawMessage `json:"aggregated"`
	}
	out := make([]rec, 0, len(in.Data))
	for _, d := range in.Data {
		out = append(out, rec{d.Recorded, project(d.Aggregated, rtFields)})
	}
	ts, _ := in.Timestamp.Int64()
	delay, _ := in.AggregateDelay.Int64()
	writeJSON(w, http.StatusOK, map[string]any{"Data": out, "Timestamp": ts, "AggregateDelay": delay, "Error": in.Error})
}

var reVersionInText = regexp.MustCompile(`(?i)\bversion\s*#?\s*(\d+)`)

type activation struct {
	Version     int    `json:"version"`
	At          string `json:"at"`
	Description string `json:"description,omitempty"`
}

// GET .../services/{sid}/activations: when each version went live, from
// Fastly's event log. Not every token may read events, so a refusal is
// returned as {"unavailable": "..."} with 200 and the UI falls back to the
// version timestamps.
func (p *API) serviceActivations(w http.ResponseWriter, _ *http.Request, c svcCtx, _ []string) {
	// Same query as a verified real request: Fastly answers newest first,
	// 20 per page, which covers every range the Traffic page offers.
	q := url.Values{
		"filter[service_id]": {c.sid},
		"filter[event_type]": {"version.activate"},
	}
	var in struct {
		Data []struct {
			Attributes *eventAttrs `json:"attributes"`
			eventAttrs
		} `json:"data"`
	}
	if err := p.getJSON(c.tok, "/events?"+q.Encode(), &in); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"unavailable": err.Error(), "activations": []activation{}})
		return
	}
	out := []activation{}
	for _, d := range in.Data {
		a := d.eventAttrs
		if d.Attributes != nil {
			a = *d.Attributes
		}
		if a.EventType != "" && a.EventType != "version.activate" {
			continue
		}
		if a.ServiceID != "" && a.ServiceID != c.sid {
			continue
		}
		out = append(out, activation{Version: a.version(), At: a.CreatedAt, Description: a.Description})
	}
	writeJSON(w, http.StatusOK, map[string]any{"activations": out})
}

type eventAttrs struct {
	CreatedAt   string         `json:"created_at"`
	Description string         `json:"description"`
	EventType   string         `json:"event_type"`
	ServiceID   string         `json:"service_id"`
	Metadata    map[string]any `json:"metadata"`
}

// version finds the activated version number in an event. Fastly puts it in
// metadata.version_number ("Version 23 was activated"); the other keys and the
// description are fallbacks.
func (a eventAttrs) version() int {
	for _, k := range []string{"version", "version_number", "number", "service_version"} {
		switch v := a.Metadata[k].(type) {
		case float64:
			return int(v)
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	if m := reVersionInText.FindStringSubmatch(a.Description); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}
