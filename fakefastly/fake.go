// Package fakefastly is an in-memory imitation of the subset of the Fastly API
// that Fastly Manager (fastman) uses. It exists for tests and for trying the UI
// without touching a real service. It is not a faithful Fastly emulator.
package fakefastly

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Snippet and Version carry only the fields the app reads.
type Snippet struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Priority string  `json:"priority"`
	Dynamic  string  `json:"dynamic"`
	Content  *string `json:"content"`
}

type Version struct {
	Number    int    `json:"number"`
	Active    bool   `json:"active"`
	Locked    bool   `json:"locked"`
	Comment   string `json:"comment"`
	UpdatedAt string `json:"updated_at"`
	snippets  []*Snippet
	acls      []aclRef
	dicts     []dictRef
}

type service struct {
	name       string
	versions   []*Version
	activation []activation // in time order
}

type activation struct {
	version int
	at      time.Time
}

// TokenInfo describes a token the fake accepts (mirrors GET /tokens/self).
type TokenInfo struct {
	Name     string   `json:"name"`
	Scope    string   `json:"scope"`    // "global" or "global:read"
	Services []string `json:"services"` // non-empty: token limited to these services
}

type Fake struct {
	// DenyList makes GET /service fail with 403 for every token.
	DenyList bool
	tokens   map[string]TokenInfo
	// upsunToken is the Upsun API token the fake Upsun endpoints accept
	// (upsun.go): the Fastly token name plus "-upsun".
	upsunToken string

	mu         sync.Mutex
	services   map[string]*service
	order      []string
	dynamic    map[string]string // dynamic snippet id -> live content
	aclEntries map[string][]*ACLEntry
	dictItems  map[string][]*DictItem
	products   map[string]map[string]map[string]any // service -> product -> configuration
	workspaces map[string]*workspace
	ddosEvents []map[string]any
	domains    map[string][]string // service -> domain names (purge.go)
	purges     []PurgeRecord
	seq        int
}

// New returns an empty fake that accepts token with global scope.
func New(token string) *Fake {
	f := &Fake{tokens: map[string]TokenInfo{}, services: map[string]*service{}, dynamic: map[string]string{}, aclEntries: map[string][]*ACLEntry{},
		dictItems: map[string][]*DictItem{}, products: map[string]map[string]map[string]any{}, workspaces: map[string]*workspace{}, domains: map[string][]string{},
		upsunToken: token + "-upsun"}
	f.AddToken(token, TokenInfo{Name: "default", Scope: "global"})
	return f
}

func (f *Fake) AddToken(token string, info TokenInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if info.Services == nil {
		info.Services = []string{}
	}
	f.tokens[token] = info
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func (f *Fake) nextID() string {
	f.seq++
	return fmt.Sprintf("snip%06dAbCdEf", f.seq)
}

// AddService creates a service with one draft version.
func (f *Fake) AddService(id, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.services[id] = &service{name: name, versions: []*Version{{Number: 1, UpdatedAt: now()}}}
	f.order = append(f.order, id)
}

func (f *Fake) AddSnippet(sid string, version int, name, typ string, priority int, dynamic bool, content string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.services[sid].versions[version-1]
	f.addSnippetLocked(v, name, typ, strconv.Itoa(priority), dynamic, content)
}

func (f *Fake) addSnippetLocked(v *Version, name, typ, prio string, dynamic bool, content string) *Snippet {
	s := &Snippet{ID: f.nextID(), Name: name, Type: typ, Priority: prio, Dynamic: "0"}
	if dynamic {
		s.Dynamic = "1"
		f.dynamic[s.ID] = content
	} else {
		c := content
		s.Content = &c
	}
	v.snippets = append(v.snippets, s)
	return s
}

// Clone and Activate are exported so seeds can build history.
func (f *Fake) Clone(sid string, version int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cloneLocked(f.services[sid], f.services[sid].versions[version-1])
}

func (f *Fake) cloneLocked(svc *service, src *Version) *Version {
	nv := &Version{Number: len(svc.versions) + 1, Comment: src.Comment, UpdatedAt: now()}
	for _, s := range src.snippets {
		c := *s
		if s.Dynamic != "1" {
			c.ID = f.nextID()
			content := *s.Content
			c.Content = &content
		}
		nv.snippets = append(nv.snippets, &c)
	}
	nv.acls = append([]aclRef(nil), src.acls...) // same ids: entries and items are shared across versions
	nv.dicts = append([]dictRef(nil), src.dicts...)
	svc.versions = append(svc.versions, nv)
	return nv
}

func (f *Fake) Activate(sid string, version int) { f.ActivateAt(sid, version, time.Now()) }

// ActivateAt activates a version as of time t, so seeds can have history
// that the fake traffic and event log reflect.
func (f *Fake) ActivateAt(sid string, version int, t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activateLocked(f.services[sid], f.services[sid].versions[version-1], t)
}

func (f *Fake) activateLocked(svc *service, v *Version, t time.Time) {
	for _, o := range svc.versions {
		o.Active = false
	}
	v.Active, v.Locked = true, true
	v.UpdatedAt = t.UTC().Format(time.RFC3339)
	svc.activation = append(svc.activation, activation{v.Number, t})
	sort.SliceStable(svc.activation, func(i, j int) bool { return svc.activation[i].at.Before(svc.activation[j].at) })
}

func (f *Fake) SetComment(sid string, version int, c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.services[sid].versions[version-1].Comment = c
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg, detail string) {
	writeJSON(w, code, map[string]string{"msg": msg, "detail": detail})
}

func validate(v *Version) []string {
	var errs []string
	for _, s := range v.snippets {
		if s.Content == nil {
			continue
		}
		depth := 0
		for _, ch := range *s.Content {
			switch ch {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth != 0 {
			errs = append(errs, fmt.Sprintf("Unbalanced braces in snippet %q", s.Name))
		}
	}
	return errs
}

// UpsunToken is the Upsun API token the fake accepts.
func (f *Fake) UpsunToken() string { return f.upsunToken }

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.upsun(w, r) { // upsun.go; static data, no lock needed
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, ok := f.tokens[r.Header.Get("Fastly-Key")]
	if !ok {
		fail(w, 401, "Provided credentials are missing or invalid", "")
		return
	}
	if r.URL.Path == "/tokens/self" && r.Method == "GET" {
		writeJSON(w, 200, map[string]any{"name": tok.Name, "scope": tok.Scope, "services": tok.Services,
			"created_at": "2026-01-01T00:00:00Z", "expires_at": nil})
		return
	}
	if r.Method != "GET" && tok.Scope == "global:read" {
		fail(w, 403, "Unauthorized", "token has read-only scope")
		return
	}

	raw := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
	seg := make([]string, len(raw))
	for i, s := range raw {
		seg[i], _ = url.PathUnescape(s)
	}
	_ = r.ParseForm()
	m := r.Method

	if f.security(w, r, tok, seg) { // security.go
		return
	}
	// Traffic and event log (fake data, see traffic.go).
	switch {
	case len(seg) == 1 && seg[0] == "events" && m == "GET":
		if len(tok.Services) > 0 {
			fail(w, 403, "Unauthorized", "token cannot read account events")
			return
		}
		f.events(w, r)
		return
	case len(seg) == 3 && seg[0] == "stats" && seg[1] == "service" && m == "GET":
		if svc := f.serviceFor(w, tok, seg[2]); svc != nil {
			f.stats(w, r, seg[2], svc)
		}
		return
	case len(seg) == 5 && seg[0] == "v1" && seg[1] == "channel" && seg[3] == "ts" && m == "GET":
		if svc := f.serviceFor(w, tok, seg[2]); svc != nil {
			f.realtime(w, seg[2], svc, seg[4])
		}
		return
	}

	if len(seg) >= 2 && seg[0] == "purge" && m == "POST" {
		f.purgeURL(w, r, tok)
		return
	}
	if len(seg) == 1 && seg[0] == "service" && m == "GET" {
		if f.DenyList || len(tok.Services) > 0 {
			fail(w, 403, "Unauthorized", "token cannot list services")
			return
		}
		out := []map[string]any{}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page <= 1 {
			for _, id := range f.order {
				svc := f.services[id]
				out = append(out, map[string]any{"id": id, "name": svc.name, "version": activeNum(svc)})
			}
		}
		writeJSON(w, 200, out)
		return
	}
	if len(seg) < 2 || seg[0] != "service" {
		fail(w, 404, "Record not found", "")
		return
	}
	svc := f.serviceFor(w, tok, seg[1])
	if svc == nil {
		return
	}
	rest := seg[2:]

	switch {
	case len(rest) == 1 && rest[0] == "details" && m == "GET":
		d := map[string]any{"name": svc.name}
		for _, v := range svc.versions {
			if v.Active {
				d["active_version"] = v
			}
		}
		writeJSON(w, 200, d)
		return
	case len(rest) == 1 && rest[0] == "version" && m == "GET":
		writeJSON(w, 200, svc.versions)
		return
	case len(rest) == 2 && rest[0] == "snippet":
		for _, v := range svc.versions {
			for _, s := range v.snippets {
				if s.ID == rest[1] && s.Dynamic == "1" {
					if m == "PUT" {
						if c, ok := r.PostForm["content"]; ok {
							f.dynamic[s.ID] = c[0]
						}
					}
					writeJSON(w, 200, map[string]string{"content": f.dynamic[s.ID]})
					return
				}
			}
		}
		fail(w, 404, "Record not found", "dynamic snippet not found")
		return
	case len(rest) == 3 && rest[0] == "acl" && rest[2] == "entries":
		f.aclEntriesHandler(w, r, seg[1], svc, rest[1])
		return
	case len(rest) == 3 && rest[0] == "dictionary" && rest[2] == "items":
		f.dictItemsHandler(w, r, seg[1], svc, rest[1])
		return
	case len(rest) == 1 && (rest[0] == "purge" || rest[0] == "purge_all") && m == "POST":
		f.purgeService(w, r, seg[1], rest[0])
		return
	}

	if len(rest) < 2 || rest[0] != "version" {
		fail(w, 404, "Record not found", "")
		return
	}
	n, err := strconv.Atoi(rest[1])
	if err != nil || n < 1 || n > len(svc.versions) {
		fail(w, 404, "Record not found", "version not found")
		return
	}
	v := svc.versions[n-1]
	rest = rest[2:]
	locked := func() bool {
		if v.Locked {
			fail(w, 400, "Bad request", fmt.Sprintf("Version %d is locked", v.Number))
			return true
		}
		return false
	}

	switch {
	case len(rest) == 0 && m == "PUT":
		if c, ok := r.PostForm["comment"]; ok {
			v.Comment = c[0]
		}
		writeJSON(w, 200, v)
	case len(rest) == 1 && rest[0] == "clone" && m == "PUT":
		writeJSON(w, 200, f.cloneLocked(svc, v))
	case len(rest) == 1 && rest[0] == "activate" && m == "PUT":
		if errs := validate(v); len(errs) > 0 {
			fail(w, 400, "Bad request", strings.Join(errs, "; "))
			return
		}
		f.activateLocked(svc, v, time.Now())
		writeJSON(w, 200, v)
	case len(rest) == 1 && rest[0] == "validate" && m == "GET":
		if errs := validate(v); len(errs) > 0 {
			writeJSON(w, 200, map[string]any{"status": "error", "msg": "Validation failed", "errors": errs, "warnings": []string{}})
			return
		}
		writeJSON(w, 200, map[string]any{"status": "ok", "msg": nil, "errors": []string{}, "warnings": []string{}})
	case len(rest) == 1 && rest[0] == "domain" && m == "GET":
		writeJSON(w, 200, f.domainList(seg[1]))
	case len(rest) == 1 && rest[0] == "generated_vcl" && m == "GET":
		writeJSON(w, 200, map[string]string{"content": f.generate(v)})
	case len(rest) >= 1 && rest[0] == "acl":
		f.aclHandler(w, r, seg[1], v, rest[1:], locked)
	case len(rest) >= 1 && rest[0] == "dictionary":
		f.dictHandler(w, r, seg[1], v, rest[1:], locked)
	case len(rest) == 1 && rest[0] == "snippet" && m == "GET":
		out := v.snippets
		if out == nil {
			out = []*Snippet{}
		}
		writeJSON(w, 200, out)
	case len(rest) == 1 && rest[0] == "snippet" && m == "POST":
		if locked() {
			return
		}
		name := r.PostForm.Get("name")
		if name == "" {
			fail(w, 400, "Bad request", "name is required")
			return
		}
		for _, s := range v.snippets {
			if s.Name == name {
				fail(w, 409, "Duplicate record", "snippet with that name already exists")
				return
			}
		}
		prio := r.PostForm.Get("priority")
		if prio == "" {
			prio = "100"
		}
		typ := r.PostForm.Get("type")
		if typ == "" {
			typ = "none"
		}
		writeJSON(w, 200, f.addSnippetLocked(v, name, typ, prio, r.PostForm.Get("dynamic") == "1", r.PostForm.Get("content")))
	case len(rest) == 2 && rest[0] == "snippet":
		idx := -1
		for i, s := range v.snippets {
			if s.Name == rest[1] {
				idx = i
			}
		}
		if idx < 0 {
			fail(w, 404, "Record not found", "snippet not found")
			return
		}
		s := v.snippets[idx]
		switch m {
		case "GET":
			writeJSON(w, 200, s)
		case "PUT":
			if locked() {
				return
			}
			if x, ok := r.PostForm["name"]; ok {
				s.Name = x[0]
			}
			if x, ok := r.PostForm["type"]; ok {
				s.Type = x[0]
			}
			if x, ok := r.PostForm["priority"]; ok {
				s.Priority = x[0]
			}
			if x, ok := r.PostForm["content"]; ok && s.Dynamic != "1" {
				s.Content = &x[0]
			}
			writeJSON(w, 200, s)
		case "DELETE":
			if locked() {
				return
			}
			v.snippets = append(v.snippets[:idx], v.snippets[idx+1:]...)
			writeJSON(w, 200, map[string]string{"status": "ok"})
		default:
			fail(w, 405, "Method not allowed", "")
		}
	default:
		fail(w, 404, "Record not found", "")
	}
}

// serviceFor returns the service a request names, after checking that the
// token may use it. It writes the error itself and returns nil otherwise.
func (f *Fake) serviceFor(w http.ResponseWriter, tok TokenInfo, sid string) *service {
	if len(tok.Services) > 0 {
		allowed := false
		for _, id := range tok.Services {
			allowed = allowed || id == sid
		}
		if !allowed {
			fail(w, 403, "Unauthorized", "token is not authorized for this service")
			return nil
		}
	}
	svc := f.services[sid]
	if svc == nil {
		fail(w, 404, "Record not found", "service not found")
	}
	return svc
}

func activeNum(svc *service) int {
	for _, v := range svc.versions {
		if v.Active {
			return v.Number
		}
	}
	return 0
}

var subOrder = []string{"init", "recv", "hash", "hit", "miss", "pass", "fetch", "error", "deliver", "log"}

func (f *Fake) generate(v *Version) string {
	snips := append([]*Snippet(nil), v.snippets...)
	sort.SliceStable(snips, func(i, j int) bool {
		a, _ := strconv.Atoi(snips[i].Priority)
		b, _ := strconv.Atoi(snips[j].Priority)
		return a < b
	})
	body := func(s *Snippet) string {
		if s.Dynamic == "1" {
			return f.dynamic[s.ID]
		}
		return *s.Content
	}
	var b strings.Builder
	b.WriteString("pragma optional_param geoip_opt_in true;\n# Generated by fakefastly (not real Fastly output)\n\n")
	for _, a := range v.acls {
		b.WriteString(f.aclVCL(a))
	}
	for _, d := range v.dicts {
		b.WriteString(f.dictVCL(d))
	}
	for _, s := range snips {
		if s.Type == "init" {
			fmt.Fprintf(&b, "# Snippet %s : %s\n%s\n\n", s.Name, s.Priority, body(s))
		}
	}
	for _, sub := range subOrder[1:] {
		fmt.Fprintf(&b, "sub vcl_%s {\n#--FASTLY %s BEGIN\n", sub, strings.ToUpper(sub))
		for _, s := range snips {
			if s.Type == sub {
				fmt.Fprintf(&b, "  # Snippet %s : %s\n", s.Name, s.Priority)
				for _, line := range strings.Split(body(s), "\n") {
					b.WriteString("  " + line + "\n")
				}
			}
		}
		fmt.Fprintf(&b, "#--FASTLY %s END\n}\n\n", strings.ToUpper(sub))
	}
	return b.String()
}

// Demo returns a fake pre-populated with a realistic-looking history.
func Demo(token string) *Fake {
	f := New(token)
	sid := "DEMOwwwExampleService1"
	f.AddService(sid, "www.example.com (demo)")
	f.AddSnippet(sid, 1, "Force TLS", "recv", 10, false, "if (!req.is_ssl) {\n  error 801 \"Force TLS\";\n}")
	f.AddSnippet(sid, 1, "Security headers", "deliver", 100, false, "set resp.http.Strict-Transport-Security = \"max-age=31536000\";\nset resp.http.X-Frame-Options = \"DENY\";")
	f.SetComment(sid, 1, "Initial config")
	t := time.Now()
	f.ActivateAt(sid, 1, t.Add(-40*24*time.Hour))
	f.Clone(sid, 1)
	f.AddSnippet(sid, 2, "Block bad bots", "recv", 50, false, "if (req.http.User-Agent ~ \"(?i)(badbot|evilcrawler)\") {\n  error 403 \"Forbidden\";\n}")
	f.AddSnippet(sid, 2, "IP blocklist", "recv", 5, true, "if (client.ip ~ blocklist) {\n  error 403;\n}")
	f.AddSnippet(sid, 2, "ACLs", "init", 100, false, "acl blocklist {\n  \"192.0.2.0\"/24;\n}")
	f.AddSnippet(sid, 2, "Block bot IPs", "recv", 6, false, "if (client.ip ~ bad_bot_ips) {\n  error 403 \"Forbidden\";\n}")
	acl := f.AddACL(sid, 2, "bad_bot_ips")
	f.AddACLEntry(sid, acl, "203.0.113.0", 24, false, "scraper range (demo)")
	f.AddACLEntry(sid, acl, "198.51.100.23", -1, false, "credential stuffing (demo)")
	f.AddACLEntry(sid, acl, "2001:db8:bad::", 48, false, "")
	limits := f.AddDictionary(sid, 2, "rate_limits", false)
	f.SetDictItem(sid, limits, "BotLimit", "30")
	f.SetDictItem(sid, limits, "UserLimit", "200")
	f.AddSnippet(sid, 2, "Rate limit bots", "recv", 60, false, "# Requests per 10 s before a client is limited, from the rate_limits dictionary.\n"+
		"if (req.http.User-Agent ~ \"(?i)bot|crawl|spider\") {\n  set req.http.X-Limit = table.lookup(rate_limits, \"BotLimit\", \"30\");\n} else {\n"+
		"  set req.http.X-Limit = table.lookup(rate_limits, \"UserLimit\", \"200\");\n}\n"+
		"if (fastly.ff.visits_this_service == 0 && ratelimit.check_rate(client.ip, rc_clients, 1, 10, std.atoi(req.http.X-Limit), pb_clients, 2m)) {\n  error 429 \"Too Many Requests\";\n}")
	edge := f.AddDictionary(sid, 2, "Edge_Security", false)
	f.SetDictItem(sid, edge, "Enabled", "100")
	secrets := f.AddDictionary(sid, 2, "origin_secrets", true)
	f.SetDictItem(sid, secrets, "shared_key", "demo-not-a-real-secret")
	// Markers the legacy Next-Gen WAF edge integration adds to a delivery service.
	f.AddSnippet(sid, 2, "ngwaf_config_init", "init", 0, true, "# Managed by the Next-Gen WAF edge integration (demo)")
	f.AddSnippet(sid, 2, "ngwaf_config_deliver", "deliver", 9000, true, "# Managed by the Next-Gen WAF edge integration (demo)")
	f.SetComment(sid, 2, "Bot blocking + dynamic IP blocklist")
	f.ActivateAt(sid, 2, t.Add(-5*time.Hour))
	f.Clone(sid, 2)
	f.SetComment(sid, 3, "WIP: cache tweaks")
	f.AddSnippet(sid, 3, "Cache static assets", "fetch", 100, false, "if (req.url.ext ~ \"(?i)^(css|js|png|jpg|svg|woff2)$\") {\n  set beresp.ttl = 7d;\n}")

	sid2 := "DEMOapiExampleService2"
	f.AddService(sid2, "api.example.com (demo)")
	f.AddSnippet(sid2, 1, "CORS", "deliver", 100, false, "set resp.http.Access-Control-Allow-Origin = \"*\";")
	f.ActivateAt(sid2, 1, t.Add(-60*24*time.Hour))

	sid3 := "DEMOstageExampleSvc03"
	f.AddService(sid3, "stage.client2.example (demo)")
	f.AddSnippet(sid3, 1, "Basic auth on stage", "recv", 1, false, "if (!req.http.Authorization) {\n  error 401 \"Restricted\";\n}")
	f.ActivateAt(sid3, 1, t.Add(-10*24*time.Hour))

	f.seedSecurity(sid, sid2, t)
	f.AddDomain(sid, "www.example.com")
	f.AddDomain(sid, "example.com")
	f.AddDomain(sid, "*.cdn.example.com")
	f.AddDomain(sid2, "api.example.com")
	f.AddDomain(sid3, "stage.client2.example")

	// Extra demo tokens: read-only, and one scoped to a single service (like a service-scoped token).
	f.AddToken(token+"-readonly", TokenInfo{Name: "read only", Scope: "global:read"})
	f.AddToken(token+"-stage", TokenInfo{Name: "client2 stage", Scope: "global", Services: []string{sid3}})
	return f
}
