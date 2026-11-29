package fakefastly

import (
	"hash/fnv"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Made-up but self-consistent traffic for the dashboard. Requests follow a
// daily curve with noise and occasional bot surges. While the active version
// has a snippet that returns `error 403`, most bot traffic is blocked: 403s
// rise and origin fetches fall, so activating a version shows a step.

const rtDelay = 8 // seconds real-time data runs behind the clock

func noise(parts ...string) float64 { // deterministic, in [0, 1)
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return float64(h.Sum64()%1000000) / 1000000
}

// activeAt returns the version that was active at t, or nil.
func activeAt(svc *service, t time.Time) *Version {
	var v *Version
	for _, a := range svc.activation {
		if a.at.After(t) {
			break
		}
		v = svc.versions[a.version-1]
	}
	return v
}

func (f *Fake) blocks(v *Version) bool {
	for _, s := range v.snippets {
		c := ""
		if s.Content != nil {
			c = *s.Content
		} else {
			c = f.dynamic[s.ID]
		}
		if strings.Contains(c, "error 403") {
			return true
		}
	}
	return false
}

// traffic returns the counters for [start, start+secs). Rates are sampled
// per minute (per second for real time), so hour and day buckets are sums.
func (f *Fake) traffic(sid string, svc *service, start, secs int64) map[string]int64 {
	step := int64(60)
	if secs < 60 {
		step = 1
	}
	acc := map[string]float64{}
	for t := start; t < start+secs; t += step {
		f.trafficStep(sid, svc, t, float64(step), acc)
	}
	out := make(map[string]int64, len(acc))
	for k, v := range acc {
		out[k] = int64(math.Round(v))
	}
	// Classes add up to the total.
	out["status_2xx"] = max(0, out["requests"]-out["status_3xx"]-out["status_4xx"]-out["status_5xx"])
	out["status_200"] = out["status_2xx"]
	for _, c := range []string{"2xx", "3xx", "4xx", "5xx"} {
		out["all_status_"+c] = out["status_"+c]
	}
	return out
}

func (f *Fake) trafficStep(sid string, svc *service, t int64, dt float64, acc map[string]float64) {
	v := activeAt(svc, time.Unix(t, 0))
	if v == nil {
		return
	}
	minute := strconv.FormatInt(t/60, 10)
	hour := strconv.FormatInt(t/3600, 10)
	base := 4 + 10*noise(sid)
	daily := 1 + 0.45*math.Sin(2*math.Pi*(float64(t%86400)/86400-0.375))
	jitter := 0.85 + 0.3*noise(sid, minute)
	if dt == 1 {
		jitter = 0.6 + 0.8*noise(sid, strconv.FormatInt(t, 10))
	}
	human := base * daily * jitter * dt
	botShare := 0.25 + 0.15*noise(sid, "bots", hour)
	if noise(sid, "surge", hour) > 0.85 {
		botShare *= 3
	}
	bots := human * botShare

	blocked := bots * 0.02 // a few odd 403s from the origin either way
	if f.blocks(v) {
		blocked = bots * 0.85
	}
	through := bots - blocked
	limited := (human + bots) * 0.002
	req := human + bots

	acc["requests"] += req
	acc["edge_requests"] += req
	acc["status_403"] += blocked + human*0.002
	acc["status_429"] += limited
	acc["status_404"] += human*0.015 + through*0.3
	acc["status_400"] += human * 0.001
	acc["status_4xx"] += blocked + human*0.002 + limited + human*0.015 + through*0.3 + human*0.001
	acc["status_3xx"] += human * 0.07
	acc["status_301"] += human * 0.02
	acc["status_304"] += human * 0.05
	acc["status_5xx"] += req * 0.0015
	acc["status_503"] += req * 0.001
	acc["synth"] += blocked + limited
	served := req - blocked - limited
	hits := human*0.86 + through*0.25
	acc["hits"] += hits
	acc["miss"] += human*0.1 + through*0.55
	acc["pass"] += max(0, served-hits-human*0.1-through*0.55)
	acc["origin_fetches"] += served - hits
	acc["bandwidth"] += human*38000 + through*21000 + (blocked+limited)*600
	acc["tls_v13"] += req * 0.9 // not used by the app: tests check it is dropped
}

// GET /stats/service/{sid}?from=&to=&by=  (from/to as unix seconds)
func (f *Fake) stats(w http.ResponseWriter, r *http.Request, sid string, svc *service) {
	q := r.URL.Query()
	step := map[string]int64{"minute": 60, "hour": 3600, "day": 86400}[q.Get("by")]
	from, err1 := strconv.ParseInt(q.Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(q.Get("to"), 10, 64)
	if step == 0 || err1 != nil || err2 != nil || from >= to {
		writeJSON(w, 400, map[string]any{"status": "error", "msg": "invalid from, to or by", "data": nil})
		return
	}
	nowS := time.Now().Unix()
	rows := []map[string]any{}
	for b := (from + step - 1) / step * step; b < to && b <= nowS; b += step {
		if step == 60 && b < nowS-25*3600 { // minute data is kept for about a day
			continue
		}
		secs := min(step, nowS-b) // the newest bucket is still filling
		row := map[string]any{"start_time": b, "service_id": sid}
		for k, v := range f.traffic(sid, svc, b, secs) {
			row[k] = v
		}
		rows = append(rows, row)
	}
	writeJSON(w, 200, map[string]any{"status": "success", "msg": nil,
		"meta": map[string]any{"from": from, "to": to, "by": q.Get("by"), "region": "all"}, "data": rows})
}

// GET /v1/channel/{sid}/ts/{h|timestamp} (rt.fastly.com)
func (f *Fake) realtime(w http.ResponseWriter, sid string, svc *service, ts string) {
	last := time.Now().Unix() - rtDelay
	first := last - 119
	if ts != "h" {
		n, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			fail(w, 400, "Bad request", "bad timestamp")
			return
		}
		if n == 0 {
			first = last
		} else if n+1 > first {
			first = n + 1
		}
	}
	data := []map[string]any{}
	for s := first; s <= last; s++ {
		agg := f.traffic(sid, svc, s, 1)
		if agg["requests"] == 0 {
			continue // like Fastly, only seconds that carried traffic
		}
		split := map[string]map[string]int64{"LHR": {}, "FRA": {}}
		for k, v := range agg {
			split["LHR"][k] = v / 2
			split["FRA"][k] = v - v/2
		}
		data = append(data, map[string]any{"recorded": s, "aggregated": agg, "datacenter": split})
	}
	out := map[string]any{"Data": data, "Timestamp": last, "AggregateDelay": rtDelay}
	if len(data) == 0 {
		out["Error"] = "No data available, please retry"
	}
	writeJSON(w, 200, out)
}

// GET /events: version.activate events from the activation history.
func (f *Fake) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	type ev struct {
		svc string
		a   activation
	}
	var all []ev
	for _, id := range f.order {
		if s := q.Get("filter[service_id]"); s != "" && s != id {
			continue
		}
		for _, a := range f.services[id].activation {
			all = append(all, ev{id, a})
		}
	}
	if et := q.Get("filter[event_type]"); et != "" && et != "version.activate" {
		all = nil
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].a.at.After(all[j].a.at) })
	data := []map[string]any{}
	for i, e := range all {
		data = append(data, map[string]any{
			"id": "evt" + strconv.Itoa(i), "type": "event",
			"attributes": map[string]any{
				"event_type": "version.activate", "service_id": e.svc,
				"created_at":  e.a.at.UTC().Format(time.RFC3339),
				"description": "Version " + strconv.Itoa(e.a.version) + " was activated",
				"metadata":    map[string]any{"version_number": e.a.version},
			},
		})
	}
	writeJSON(w, 200, map[string]any{"data": data, "meta": map[string]any{"record_count": len(data)}})
}
