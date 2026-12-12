package fakefastly

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Made-up Next-Gen WAF requests for workspaces with traffic: a steady trickle
// of tagged requests over the last two days, and a scanner that started 20
// minutes ago (a new User-Agent probing for files from one /24). Timestamps
// are on fixed steps relative to now, so a search returns the same requests
// within a step.

type ngReq struct {
	at                 time.Time
	ip, country, ua    string
	method, host, path string
	status, agent      int
	signals            []string
}

func demoNGRequests(now time.Time) []ngReq {
	now = now.UTC().Truncate(10 * time.Second)
	out := []ngReq{}
	noise := []struct {
		ip, country, ua, method, path string
		status, agent                 int
		signals                       []string
	}{
		{"198.51.100.23", "NL", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "GET", "/search", 406, 406, []string{"SQLI"}},
		{"203.0.113.50", "US", "Mozilla/5.0 (X11; Linux x86_64)", "GET", "/api/items", 406, 406, []string{"XSS"}},
		{"192.0.2.77", "DE", "", "GET", "/api/status", 200, 200, []string{"NOUA"}},
		{"2001:db8:aa::5", "FR", "python-requests/2.31", "GET", "/old-page", 404, 200, []string{"HTTP404"}},
		{"203.0.113.9", "US", "Mozilla/5.0 (compatible; Googlebot/2.1)", "GET", "/missing", 404, 200, []string{"HTTP404"}},
	}
	// One noise request every 4 minutes for 48 hours.
	for i := 0; i < 48*15; i++ {
		n := noise[i%len(noise)]
		out = append(out, ngReq{at: now.Add(-time.Duration(i)*4*time.Minute - 90*time.Second), ip: n.ip, country: n.country, ua: n.ua,
			method: n.method, host: "api.example.com", path: n.path, status: n.status, agent: n.agent, signals: n.signals})
	}
	// The scanner: every 10 seconds for the last 20 minutes.
	probes := []string{"/wp-login.php", "/.env", "/xmlrpc.php", "/.git/config", "/wp-admin/setup-config.php"}
	for i := 0; i < 120; i++ {
		ip := "192.0.2." + strconv.Itoa(10+i%4)
		agent, status := 200, 404
		if i%3 == 0 {
			agent, status = 406, 406
		}
		out = append(out, ngReq{at: now.Add(-time.Duration(i) * 10 * time.Second), ip: ip, country: "SG",
			ua: "Mozilla/5.0 (compatible; FooScan/2.1; +http://scan.example)", method: "GET", host: "api.example.com",
			path: probes[i%len(probes)], status: status, agent: agent, signals: []string{"HTTP404", "SCANNER"}})
	}
	return out
}

// relTime parses the relative times of NGWAF search ("-15min", "-2h", "-1d").
func relTime(now time.Time, v string) (time.Time, bool) {
	if !strings.HasPrefix(v, "-") {
		return time.Time{}, false
	}
	v = v[1:]
	units := []struct {
		suffix string
		d      time.Duration
	}{{"min", time.Minute}, {"s", time.Second}, {"h", time.Hour}, {"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour}}
	for _, u := range units {
		if strings.HasSuffix(v, u.suffix) {
			n, err := strconv.Atoi(strings.TrimSuffix(v, u.suffix))
			if err != nil || n < 0 {
				return time.Time{}, false
			}
			return now.Add(-time.Duration(n) * u.d), true
		}
	}
	return time.Time{}, false
}

// GET /ngwaf/v1/workspaces/{id}/requests?q=from:-1h until:-5min sort:time-desc&limit=&page=
func (f *Fake) ngwafRequests(w http.ResponseWriter, r *http.Request, ws *workspace) {
	now := time.Now()
	from, until := now.Add(-7*24*time.Hour), now.Add(time.Minute)
	for _, term := range strings.Fields(r.URL.Query().Get("q")) {
		k, v, _ := strings.Cut(term, ":")
		switch k {
		case "from", "until":
			t, ok := relTime(now, v)
			if !ok {
				fail(w, 400, "Bad request", "unsupported time "+v)
				return
			}
			if k == "from" {
				from = t
			} else {
				until = t
			}
		case "sort":
		default:
			fail(w, 400, "Bad request", "the fake supports only from:, until: and sort:")
			return
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	all := []ngReq{}
	if ws.traffic {
		for _, rq := range demoNGRequests(now) {
			if !rq.at.Before(from) && rq.at.Before(until) {
				all = append(all, rq)
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.After(all[j].at) }) // newest first
	out := []map[string]any{}
	for i := (page - 1) * limit; i < len(all) && i < page*limit; i++ {
		rq := all[i]
		sigs := []map[string]any{}
		for _, s := range rq.signals {
			sigs = append(sigs, map[string]any{"id": s, "location": "", "value": "", "detector": s})
		}
		out = append(out, map[string]any{
			"id": "req" + strconv.Itoa(i), "timestamp": rq.at.Format(time.RFC3339), "workspace_id": ws.ID,
			"remote_ip": rq.ip, "remote_hostname": "", "country": rq.country, "method": rq.method,
			"path": rq.path, "uri": rq.path + "?x=1", "protocol": "HTTP/1.1", "scheme": "https", "user_agent": rq.ua,
			"server_hostname": rq.host, "server_name": rq.host, "response_code": rq.status, "agent_response_code": rq.agent,
			"response_size": 512, "response_time": 12, "signals": sigs,
		})
	}
	writeJSON(w, 200, map[string]any{"data": out, "meta": map[string]any{"total": len(all)}})
}
