package backend

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GET .../services/{sid}/security: which Fastly security products are on for
// a service, and what this token may read of them. Every probe is a GET on a
// fixed path; a refusal or a missing product is reported, never fatal. The
// answer is cached for a few minutes per account and service (?fresh=1
// bypasses the cache).

const secCacheTTL = 5 * time.Minute

type secCache struct {
	mu sync.Mutex
	m  map[string]secCached
}

type secCached struct {
	at   time.Time
	body map[string]any
}

// Probe outcome, from the HTTP status Fastly answered with.
const (
	stOK       = "ok"
	stNotFound = "not_found"
	stNoAccess = "no_access"
	stError    = "error"
)

func (p *API) probe(tok, path string, out any) (string, string) {
	err := p.getJSON(tok, path, out)
	if err == nil {
		return stOK, ""
	}
	var ue *upstreamError
	if errors.As(err, &ue) {
		switch ue.code {
		case http.StatusUnauthorized, http.StatusForbidden:
			return stNoAccess, ue.Error()
		case http.StatusNotFound, http.StatusBadRequest:
			return stNotFound, ue.Error()
		}
		return stError, ue.Error()
	}
	return stError, err.Error()
}

// flatScalars keeps the string, number and boolean fields of a JSON object,
// one level of nesting deep ("configuration.mode"). Field names Fastly does
// not document stay visible without the backend passing arbitrary JSON on.
func flatScalars(m map[string]json.RawMessage) map[string]any {
	out := map[string]any{}
	var walk func(prefix string, m map[string]json.RawMessage, depth int)
	walk = func(prefix string, m map[string]json.RawMessage, depth int) {
		for k, raw := range m {
			var v any
			if json.Unmarshal(raw, &v) != nil {
				continue
			}
			switch x := v.(type) {
			case string, float64, bool:
				out[prefix+k] = x
			case map[string]any:
				if depth > 0 {
					var sub map[string]json.RawMessage
					if json.Unmarshal(raw, &sub) == nil {
						walk(prefix+k+".", sub, depth-1)
					}
				}
			}
		}
	}
	walk("", m, 1)
	return out
}

// pick finds a field by name, also under one level of nesting.
func pick(m map[string]any, name string) string {
	if v, ok := m[name]; ok {
		return scalarString(v)
	}
	for k, v := range m {
		if strings.HasSuffix(k, "."+name) {
			return scalarString(v)
		}
	}
	return ""
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// list reads a list endpoint that answers either [..] or {"data":[..]} and
// keeps the scalar fields of at most max items.
func (p *API) list(tok, path string, max int) (string, string, []map[string]any) {
	var raw json.RawMessage
	st, msg := p.probe(tok, path, &raw)
	if st != stOK {
		return st, msg, nil
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		var env struct {
			Data []map[string]json.RawMessage `json:"data"`
		}
		_ = json.Unmarshal(raw, &env)
		items = env.Data
	}
	out := []map[string]any{}
	for i, it := range items {
		if i >= max {
			break
		}
		out = append(out, flatScalars(it))
	}
	return stOK, "", out
}

// product reports enablement and configuration of one product on a service.
func (p *API) product(tok, name, sid string) map[string]any {
	base := "/enabled-products/v1/" + name + "/services/" + url.PathEscape(sid)
	out := map[string]any{}
	var en json.RawMessage
	st, msg := p.probe(tok, base, &en)
	switch st {
	case stOK:
		out["status"] = "enabled"
	case stNotFound:
		out["status"] = "not_enabled"
	default:
		out["status"] = st
	}
	if msg != "" {
		out["msg"] = msg
	}
	if st == stOK {
		var cfg map[string]json.RawMessage
		if cst, cmsg := p.probe(tok, base+"/configuration", &cfg); cst == stOK {
			out["config"] = flatScalars(cfg)
		} else {
			out["config_status"], out["config_msg"] = cst, cmsg
		}
	}
	return out
}

func part(st, msg string, data any) map[string]any {
	out := map[string]any{"status": st}
	if msg != "" {
		out["msg"] = msg
	}
	if data != nil {
		out["data"] = data
	}
	return out
}

// legacyEdge looks for the markers the Signal Sciences edge integration
// leaves on a delivery service: ngwaf_config_* snippets and the
// Edge_Security dictionary, whose "Enabled" item is the share of requests
// sent to the WAF. A heuristic, reported as such.
func (p *API) legacyEdge(tok, sid string) map[string]any {
	out := map[string]any{"detected": false}
	var d struct {
		ActiveVersion *struct {
			Number int `json:"number"`
		} `json:"active_version"`
	}
	if st, msg := p.probe(tok, "/service/"+url.PathEscape(sid)+"/details", &d); st != stOK {
		out["status"], out["msg"] = st, msg
		return out
	}
	if d.ActiveVersion == nil {
		out["status"] = stOK
		return out
	}
	ver := "/service/" + url.PathEscape(sid) + "/version/" + strconv.Itoa(d.ActiveVersion.Number)
	out["version"] = d.ActiveVersion.Number
	var snips []struct {
		Name string `json:"name"`
	}
	snipNames := []string{}
	if st, _ := p.probe(tok, ver+"/snippet", &snips); st == stOK {
		for _, s := range snips {
			if strings.HasPrefix(strings.ToLower(s.Name), "ngwaf_config") {
				snipNames = append(snipNames, s.Name)
			}
		}
	}
	out["snippets"] = snipNames
	var dicts []struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		WriteOnly any    `json:"write_only"`
	}
	if st, _ := p.probe(tok, ver+"/dictionary", &dicts); st == stOK {
		for _, dict := range dicts {
			if !strings.EqualFold(dict.Name, "Edge_Security") || !reEntryID.MatchString(dict.ID) {
				continue
			}
			out["dictionary"], out["dictionary_id"] = dict.Name, dict.ID
			if wo := scalarString(dict.WriteOnly); wo == "true" || wo == "1" {
				out["write_only"] = true
				break
			}
			var items []struct {
				Key   string `json:"item_key"`
				Value string `json:"item_value"`
			}
			if st, _ := p.probe(tok, "/service/"+url.PathEscape(sid)+"/dictionary/"+dict.ID+"/items?per_page=100", &items); st == stOK {
				for _, it := range items {
					if strings.EqualFold(it.Key, "Enabled") {
						out["enabled"] = it.Value
					}
				}
			}
		}
	}
	out["detected"] = len(snipNames) > 0 || out["dictionary"] != nil
	out["status"] = stOK
	return out
}

func (p *API) serviceSecurity(w http.ResponseWriter, r *http.Request, c svcCtx, _ []string) {
	key := c.acct.ID + "|" + c.sid
	fresh := r.URL.Query().Get("fresh") == "1"
	p.sec.mu.Lock()
	if hit, ok := p.sec.m[key]; ok && !fresh && time.Since(hit.at) < secCacheTTL {
		p.sec.mu.Unlock()
		writeJSON(w, http.StatusOK, hit.body)
		return
	}
	p.sec.mu.Unlock()

	now := time.Now().UTC()
	var ngwaf, bot, ddos map[string]any
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		ngwaf = p.product(c.tok, "ngwaf", c.sid)
		if ngwaf["status"] == "enabled" {
			cfg, _ := ngwaf["config"].(map[string]any)
			ws := pick(cfg, "workspace_id")
			if reEntryID.MatchString(ws) {
				base := "/ngwaf/v1/workspaces/" + ws
				var raw map[string]json.RawMessage
				st, msg := p.probe(c.tok, base, &raw)
				var data any
				if st == stOK {
					data = flatScalars(raw)
				}
				ngwaf["workspace"] = part(st, msg, data)
				q := url.Values{"from": {now.Add(-7 * 24 * time.Hour).Format(time.RFC3339)}, "limit": {"20"}}
				est, emsg, events := p.list(c.tok, base+"/events?"+q.Encode(), 20)
				ngwaf["events"] = part(est, emsg, events)
			}
		}
		ngwaf["legacy_edge"] = p.legacyEdge(c.tok, c.sid)
	}()
	go func() {
		defer wg.Done()
		bot = p.product(c.tok, "bot_management", c.sid)
	}()
	go func() {
		defer wg.Done()
		ddos = p.product(c.tok, "ddos_protection", c.sid)
		if ddos["status"] == "enabled" || ddos["status"] == stNoAccess {
			q := url.Values{"service_id": {c.sid}, "from": {now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)},
				"to": {now.Format(time.RFC3339)}, "limit": {"20"}}
			st, msg, events := p.list(c.tok, "/ddos-protection/v1/events?"+q.Encode(), 20)
			ddos["events"] = part(st, msg, events)
		}
	}()
	wg.Wait()
	body := map[string]any{"ngwaf": ngwaf, "bot_management": bot, "ddos_protection": ddos, "checked_at": now.Format(time.RFC3339)}
	p.sec.mu.Lock()
	if p.sec.m == nil {
		p.sec.m = map[string]secCached{}
	}
	p.sec.m[key] = secCached{at: time.Now(), body: body}
	p.sec.mu.Unlock()
	writeJSON(w, http.StatusOK, body)
}
