package fakefastly

import (
	"net/http"
	"sort"
	"time"
)

// Made-up security products: product enablement and configuration, Next-Gen
// WAF workspaces with flagged-IP events, and DDoS Protection events. Tokens
// limited to services (like Upsun-issued ones) are refused all of these.

type workspace struct {
	ID, Name, Mode string
	events         []map[string]any
	traffic        bool // made-up tagged requests (requests.go)
}

// EnableProduct turns a product on for a service with the given configuration.
func (f *Fake) EnableProduct(sid, product string, config map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.products[sid] == nil {
		f.products[sid] = map[string]map[string]any{}
	}
	f.products[sid][product] = config
}

// AddWorkspace adds a Next-Gen WAF workspace.
func (f *Fake) AddWorkspace(id, name, mode string, events []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.workspaces[id] = &workspace{ID: id, Name: name, Mode: mode, events: events}
}

// AddDDoSEvent records a DDoS Protection event for a service.
func (f *Fake) AddDDoSEvent(sid string, ev map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ev["service_id"] = sid
	f.ddosEvents = append(f.ddosEvents, ev)
}

func (f *Fake) security(w http.ResponseWriter, r *http.Request, tok TokenInfo, seg []string) bool {
	if len(seg) < 2 {
		return false
	}
	switch {
	case seg[0] == "enabled-products" && len(seg) >= 5 && seg[1] == "v1" && seg[3] == "services":
	case seg[0] == "ngwaf" && seg[1] == "v1":
	case seg[0] == "ddos-protection" && seg[1] == "v1":
	default:
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, "Method not allowed", "the fake only reads security products")
		return true
	}
	if len(tok.Services) > 0 {
		fail(w, 403, "Unauthorized", "this token cannot read security products")
		return true
	}
	switch seg[0] {
	case "enabled-products": // /enabled-products/v1/{product}/services/{sid}[/configuration]
		product, sid := seg[2], seg[4]
		cfg, ok := f.products[sid][product]
		if !ok {
			fail(w, 404, "Not found", "product is not enabled on this service")
			return true
		}
		if len(seg) == 6 && seg[5] == "configuration" {
			writeJSON(w, 200, cfg)
			return true
		}
		writeJSON(w, 200, map[string]any{"product": map[string]string{"id": product, "object": "product"},
			"service": map[string]string{"id": sid, "object": "service"}})
	case "ngwaf": // /ngwaf/v1/workspaces[/{id}[/events|/requests]]
		if len(seg) == 3 && seg[2] == "workspaces" {
			out := []map[string]any{}
			for _, ws := range f.workspaces {
				out = append(out, map[string]any{"id": ws.ID, "name": ws.Name, "mode": ws.Mode})
			}
			sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
			writeJSON(w, 200, map[string]any{"data": out, "meta": map[string]any{"total": len(out)}})
			return true
		}
		if len(seg) < 4 || seg[2] != "workspaces" || f.workspaces[seg[3]] == nil {
			fail(w, 404, "Not found", "workspace not found")
			return true
		}
		ws := f.workspaces[seg[3]]
		if len(seg) == 5 && seg[4] == "requests" {
			f.ngwafRequests(w, r, ws)
			return true
		}
		if len(seg) == 5 && seg[4] == "events" {
			writeJSON(w, 200, map[string]any{"data": ws.events, "meta": map[string]any{"total": len(ws.events)}})
			return true
		}
		writeJSON(w, 200, map[string]any{"id": ws.ID, "name": ws.Name, "mode": ws.Mode, "description": "",
			"attack_signal_thresholds": map[string]any{"one_minute": 10000, "ten_minutes": 10000, "one_hour": 10000, "immediate": true}})
	case "ddos-protection": // /ddos-protection/v1/events?service_id=
		sid := r.URL.Query().Get("service_id")
		out := []map[string]any{}
		for _, ev := range f.ddosEvents {
			if sid == "" || ev["service_id"] == sid {
				out = append(out, ev)
			}
		}
		writeJSON(w, 200, map[string]any{"data": out, "meta": map[string]any{"next_cursor": ""}})
	}
	return true
}

// seedSecurity gives the demo services something to show: www has DDoS
// Protection in log mode and the legacy NGWAF edge markers (added with its
// snippets), api has a Next-Gen WAF workspace in block mode.
func (f *Fake) seedSecurity(www, api string, t time.Time) {
	f.EnableProduct(www, "ddos_protection", map[string]any{"mode": "log"})
	f.AddDDoSEvent(www, map[string]any{"id": "ddosEvt0001", "started_at": t.Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339),
		"ended_at": t.Add(-10*24*time.Hour + 40*time.Minute).UTC().Format(time.RFC3339), "max_rps": 1850, "action": "log"})
	f.AddDDoSEvent(www, map[string]any{"id": "ddosEvt0002", "started_at": t.Add(-26 * time.Hour).UTC().Format(time.RFC3339),
		"ended_at": t.Add(-25 * time.Hour).UTC().Format(time.RFC3339), "max_rps": 920, "action": "log"})
	f.EnableProduct(api, "ngwaf", map[string]any{"workspace_id": "wsDemo0001", "traffic_ramp": "100"})
	defer func() { f.workspaces["wsDemo0001"].traffic = true }()
	f.AddWorkspace("wsDemo0001", "api.example.com (demo)", "block", []map[string]any{
		{"id": "ngEvt01", "source": "198.51.100.23", "country": "NL", "action": "flagged", "type": "attack",
			"reasons": map[string]any{"SQLI": 41}, "request_count": 41, "created_at": t.Add(-3 * time.Hour).UTC().Format(time.RFC3339)},
		{"id": "ngEvt02", "source": "203.0.113.50", "country": "US", "action": "flagged", "type": "attack",
			"reasons": map[string]any{"XSS": 12, "TRAVERSAL": 9}, "request_count": 21, "created_at": t.Add(-30 * time.Hour).UTC().Format(time.RFC3339)},
	})
}
