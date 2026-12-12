package fakefastly

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A small imitation of the Upsun API the Threats page reads: the API token
// exchange and the HTTP traffic breakdowns of one demo project ("demoproj01",
// environment "main"). Traffic is made up from the clock: steady visitors and
// bots, plus a BarProbe scanner from 198.51.100.40-43 in the last 20 minutes
// that probes paths the site does not have (404).

const (
	UpsunProject = "demoproj01"
	UpsunEnv     = "main"
)

type upsunHit struct {
	t      time.Time
	ip, ua string
	method string
	path   string
	code   int
}

var upsunBrowsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
}

var upsunPages = []string{"/", "/about", "/news", "/news/2026/12/winter-update", "/contact", "/search"}

const upsunStep = 20 * time.Second

// upsunHits returns the made-up requests in [from, to).
func upsunHits(now, from, to time.Time) []upsunHit {
	var out []upsunHit
	start := from.Truncate(upsunStep)
	if start.Before(from) {
		start = start.Add(upsunStep)
	}
	for t := start; t.Before(to); t = t.Add(upsunStep) {
		n := int(t.Unix() / int64(upsunStep/time.Second))
		ip := fmt.Sprintf("203.0.113.%d", 10+n%40)
		code := 200
		path := upsunPages[n%len(upsunPages)]
		if n%17 == 0 {
			path, code = "/old-page", 404
		}
		out = append(out, upsunHit{t, ip, upsunBrowsers[n%len(upsunBrowsers)], "GET", path, code})
		if n%6 == 0 {
			out = append(out, upsunHit{t, "66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "GET", upsunPages[(n/6)%len(upsunPages)], 200})
		}
		if age := now.Sub(t); age >= 0 && age < 20*time.Minute {
			probes := []string{"/wp-login.php", "/.env", "/xmlrpc.php", "/phpmyadmin/", "/.git/config"}
			for i := 0; i < 4; i++ {
				out = append(out, upsunHit{t, fmt.Sprintf("198.51.100.%d", 40+(n+i)%4), "Mozilla/5.0 (compatible; BarProbe/3.0)", "GET", probes[(n+i)%len(probes)], 404})
			}
		}
	}
	return out
}

func (f *Fake) upsun(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if path == "/oauth2/token" && r.Method == "POST" {
		_ = r.ParseForm()
		user, _, _ := r.BasicAuth()
		if user != "platform-api-user" || r.PostForm.Get("grant_type") != "api_token" || r.PostForm.Get("api_token") != f.upsunToken {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Invalid API token."})
			return true
		}
		writeJSON(w, 200, map[string]any{"access_token": "fake-bearer-" + f.upsunToken, "expires_in": 900, "token_type": "bearer"})
		return true
	}
	if !strings.HasPrefix(path, "/projects/") {
		return false
	}
	if r.Header.Get("Authorization") != "Bearer fake-bearer-"+f.upsunToken {
		writeJSON(w, 401, map[string]string{"title": "Unauthorized", "message": "Invalid bearer token."})
		return true
	}
	seg := strings.Split(strings.Trim(path, "/"), "/")
	if r.Method != "GET" || seg[1] != UpsunProject {
		w.WriteHeader(403)
		return true
	}
	if len(seg) == 2 {
		writeJSON(w, 200, map[string]any{"id": UpsunProject, "title": "Demo project", "default_branch": UpsunEnv})
		return true
	}
	if len(seg) < 5 || seg[2] != "environments" || seg[3] != UpsunEnv || seg[4] != "observability" {
		w.WriteHeader(403)
		return true
	}
	base := "https://api.upsun.com/projects/" + UpsunProject + "/environments/" + UpsunEnv + "/observability"
	switch strings.Join(seg[5:], "/") {
	case "":
		writeJSON(w, 200, map[string]any{
			"project_id": UpsunProject, "environment_id": UpsunEnv, "environment_type": "production", "vendor": "upsun",
			"_links": map[string]any{
				"http_metrics_timeline_urls":        map[string]string{"href": base + "/http/breakdown/urls"},
				"http_metrics_timeline_ips":         map[string]string{"href": base + "/http/breakdown/ips"},
				"http_metrics_timeline_user_agents": map[string]string{"href": base + "/http/breakdown/user-agents"},
			},
			"data_retention": map[string]any{"_unit": "minute", "http_traffic": map[string]int{"retention_period": 1440, "max_range": 64800}},
		})
	case "http/breakdown/urls":
		f.upsunBreakdown(w, r, "url")
	case "http/breakdown/ips":
		f.upsunBreakdown(w, r, "ip")
	case "http/breakdown/user-agents":
		f.upsunBreakdown(w, r, "user_agent")
	default:
		writeJSON(w, 404, map[string]string{"title": "Not Found"})
	}
	return true
}

func (f *Fake) upsunBreakdown(w http.ResponseWriter, r *http.Request, kind string) {
	q := r.URL.Query()
	from, err1 := strconv.ParseInt(q.Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(q.Get("to"), 10, 64)
	now := time.Now()
	if err1 != nil || err2 != nil || to <= from || from > now.Unix() {
		writeJSON(w, 400, map[string]any{"type": "validation", "title": "Bad Request", "status": 400,
			"violations": map[string]string{"from": "from and to must be Unix timestamps in the past, to after from"}})
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 200
	}
	slots, codes := q["code_slots[]"], q["codes[]"]
	if len(slots) > 0 { // the real API answers 500 to code_slots[]
		writeJSON(w, 500, map[string]any{"title": "Internal Server Error", "status": 500})
		return
	}
	keep := func(code int) bool {
		if len(codes) > 0 {
			for _, c := range codes {
				if c == strconv.Itoa(code) {
					return true
				}
			}
			return false
		}
		if len(slots) > 0 {
			for _, s := range slots {
				if s == strconv.Itoa(code/100)+"XX" {
					return true
				}
			}
			return false
		}
		return true
	}
	span := time.Duration(to-from) * time.Second
	grain := max(10*time.Second, (span / 360).Truncate(10*time.Second))
	type agg struct {
		count       int
		url, method string
	}
	groups := map[string]*agg{}
	buckets := map[int64]map[string]int{}
	total := 0
	for _, hit := range upsunHits(now, time.Unix(from, 0), time.Unix(to, 0)) {
		if !keep(hit.code) {
			continue
		}
		total++
		var k string
		switch kind {
		case "url":
			k = hit.method + " " + hit.path
		case "ip":
			k = hit.ip
		default:
			k = hit.ua
		}
		g := groups[k]
		if g == nil {
			g = &agg{url: hit.path, method: hit.method}
			groups[k] = g
		}
		g.count++
		b := hit.t.Truncate(grain).Unix()
		if buckets[b] == nil {
			buckets[b] = map[string]int{}
		}
		buckets[b]["_total"]++
		buckets[b][strconv.Itoa(hit.code/100)+"XX"]++
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if groups[keys[i]].count != groups[keys[j]].count {
			return groups[keys[i]].count > groups[keys[j]].count
		}
		return keys[i] < keys[j]
	})
	data := []map[string]any{}
	for i, k := range keys {
		if i >= limit {
			break
		}
		g := groups[k]
		item := map[string]any{"impact": 1.0, "average": 120.0, "p_50": 110.0, "p_96": 300.0, "count": g.count, "top_hit": i < 10}
		if kind == "url" {
			item["url"], item["method"] = g.url, g.method
		} else {
			item["name"] = k
		}
		data = append(data, item)
	}
	times := make([]int64, 0, len(buckets))
	for t := range buckets {
		times = append(times, t)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	tl := []map[string]any{}
	for _, t := range times {
		b := buckets[t]
		tl = append(tl, map[string]any{"timestamp": t, "_total_count": b["_total"],
			"codes": map[string]int{"1XX": b["1XX"], "2XX": b["2XX"], "3XX": b["3XX"], "4XX": b["4XX"], "5XX": b["5XX"]}})
	}
	writeJSON(w, 200, map[string]any{
		"_grain": int(grain / time.Second), "_from": from, "_to": to, "_project_id": UpsunProject, "_environment_id": UpsunEnv,
		"_breakdown_limit": limit, "_codes": codes, "_code_slots": slots,
		"breakdown":         map[string]any{"kind": kind, "total": total, "data": data},
		"top_hits_timeline": map[string]any{"data": tl},
	})
}
