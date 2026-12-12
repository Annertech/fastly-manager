package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"fastly-snippet-ui/fakefastly"
)

const (
	sid      = "DEMOwwwExampleService1"
	sidOther = "DEMOapiExampleService2"
	sidStage = "DEMOstageExampleSvc03"
)

type env struct {
	t     *testing.T
	srv   *httptest.Server
	store *Store
	dir   string
	fake  *fakefastly.Fake
}

func setup(t *testing.T, opts Options) *env {
	t.Helper()
	fake := fakefastly.Demo("tok")
	up := httptest.NewServer(fake)
	t.Cleanup(up.Close)
	dir := t.TempDir()
	store, err := OpenStore(dir, NewFileVault(dir))
	if err != nil {
		t.Fatal(err)
	}
	opts.APIURL, opts.UpsunAPIURL, opts.UpsunAuthURL = up.URL, up.URL, up.URL
	assets := fstest.MapFS{"index.html": {Data: []byte("<title>Fastly Manager</title>")}}
	s := httptest.NewServer(WebHandler(NewAPI(store, opts), assets, WebSecurity{AllowedHosts: []string{"127.0.0.1"}}))
	t.Cleanup(s.Close)
	return &env{t, s, store, dir, fake}
}

func (e *env) call(method, path, body string, hdr ...string) (int, string) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set(CSRFHeader, "test")
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			req.Host = hdr[i+1]
		} else if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) addAccount(body string) string {
	e.t.Helper()
	code, out := e.call("POST", "/api/accounts", body)
	must(e.t, 200, code, out)
	var a Account
	_ = json.Unmarshal([]byte(out), &a)
	return a.ID
}

func must(t *testing.T, want, code int, body string) {
	t.Helper()
	if code != want {
		t.Fatalf("want %d, got %d: %s", want, code, body)
	}
}

func TestAccountsLifecycle(t *testing.T) {
	e := setup(t, Options{CanManage: true})

	id := e.addAccount(`{"name":"Client1","token":"tok","color":"red"}`)
	code, body := e.call("GET", "/api/accounts", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"Client1"`) || !strings.Contains(body, `"token_hint"`) {
		t.Fatalf("accounts: %s", body)
	}
	if strings.Contains(body, `"tok"`) {
		t.Fatal("token leaked to the UI")
	}

	// Duplicate names, missing token, bad service IDs, unknown fields are rejected.
	code, _ = e.call("POST", "/api/accounts", `{"name":"client1","token":"x"}`)
	must(t, 400, code, "duplicate name")
	code, _ = e.call("POST", "/api/accounts", `{"name":"Nope"}`)
	must(t, 400, code, "missing token")
	code, _ = e.call("POST", "/api/accounts", `{"name":"Bad","token":"x","service_ids":["../x"]}`)
	must(t, 400, code, "bad service id")
	code, _ = e.call("POST", "/api/accounts", `{"name":"Bad","token":"x","admin":true}`)
	must(t, 400, code, "unknown field")

	// Rename keeps the token when none is sent.
	code, body = e.call("PUT", "/api/accounts/"+id, `{"name":"Client 1 Prod","service_ids":[" `+sid+` ",""]}`)
	must(t, 200, code, body)
	code, body = e.call("GET", "/api/accounts/"+id+"/services", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "www.example.com") || strings.Contains(body, sidOther) || !strings.Contains(body, `"restricted":true`) {
		t.Fatalf("services after restriction: %s", body)
	}

	// Persisted to disk: metadata in accounts.json, token in the vault file (0600), not in accounts.json.
	meta, _ := os.ReadFile(filepath.Join(e.dir, "accounts.json"))
	if !strings.Contains(string(meta), "Client 1 Prod") || strings.Contains(string(meta), `"tok"`) {
		t.Fatalf("accounts.json: %s", meta)
	}
	st, _ := os.Stat(filepath.Join(e.dir, "tokens.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("tokens.json mode %v", st.Mode())
	}
	reopened, _ := OpenStore(e.dir, NewFileVault(e.dir))
	if tok, err := reopened.Token(id); err != nil || tok != "tok" {
		t.Fatalf("reopened token: %q %v", tok, err)
	}

	code, body = e.call("DELETE", "/api/accounts/"+id, "")
	must(t, 200, code, body)
	code, _ = e.call("GET", "/api/accounts/"+id+"/services", "")
	must(t, 404, code, "deleted account")
	vault, _ := os.ReadFile(filepath.Join(e.dir, "tokens.json"))
	if strings.Contains(string(vault), id) {
		t.Fatal("token not removed from vault")
	}
}

func TestTokenCheck(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	code, body := e.call("POST", "/api/token-check", `{"token":"tok-stage"}`)
	must(t, 200, code, body)
	if !strings.Contains(body, sidStage) || !strings.Contains(body, `"scope":"global"`) {
		t.Fatalf("token check: %s", body)
	}
	code, body = e.call("POST", "/api/token-check", `{"token":"wrong"}`)
	must(t, 400, code, body)
	id := e.addAccount(`{"name":"RO","token":"tok-readonly"}`)
	code, body = e.call("POST", "/api/accounts/"+id+"/check", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "global:read") {
		t.Fatalf("check: %s", body)
	}
}

func TestSeparateTokensPerAccount(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	full := e.addAccount(`{"name":"Client1","token":"tok"}`)
	stage := e.addAccount(`{"name":"Client2 Stage","token":"tok-stage"}`)

	// The scoped token cannot list services: the UI gets list_error and asks for an ID.
	code, body := e.call("GET", "/api/accounts/"+stage+"/services", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "list_error") {
		t.Fatalf("expected list_error: %s", body)
	}
	// ...but can reach its own service, and Fastly refuses the others.
	code, body = e.call("GET", "/api/accounts/"+stage+"/services/"+sidStage+"/versions", "")
	must(t, 200, code, body)
	code, body = e.call("GET", "/api/accounts/"+stage+"/services/"+sid+"/versions", "")
	must(t, 403, code, body)
	// The full token reaches everything.
	code, body = e.call("GET", "/api/accounts/"+full+"/services", "")
	must(t, 200, code, body)
	if !strings.Contains(body, sidOther) || !strings.Contains(body, sidStage) {
		t.Fatalf("full services: %s", body)
	}
}

func TestFullSnippetWorkflow(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"Client1","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid

	code, body := e.call("GET", base+"/versions", "")
	must(t, 200, code, body)
	var vers []struct {
		Number         int
		Active, Locked bool
	}
	_ = json.Unmarshal([]byte(body), &vers)
	if len(vers) != 3 || !vers[1].Active || vers[2].Locked {
		t.Fatalf("versions: %s", body)
	}

	code, body = e.call("POST", base+"/versions/2/snippets", `{"name":"x","type":"recv","content":"x"}`)
	must(t, 400, code, body)
	if !strings.Contains(body, "locked") {
		t.Fatalf("expected locked error: %s", body)
	}

	code, body = e.call("POST", base+"/versions/2/clone", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"number":4`) {
		t.Fatalf("clone: %s", body)
	}
	code, body = e.call("POST", base+"/versions/4/snippets", `{"name":"My Snippet","type":"recv","priority":20,"dynamic":false,"content":"set req.http.X = \"1\";"}`)
	must(t, 200, code, body)
	code, body = e.call("PUT", base+"/versions/4/snippets/My%20Snippet", `{"name":"Renamed","type":"deliver","priority":30,"content":"set resp.http.Y = \"2\";"}`)
	must(t, 200, code, body)
	code, body = e.call("GET", base+"/versions/4/snippets/Renamed", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"type":"deliver"`) || !strings.Contains(body, `"priority":"30"`) {
		t.Fatalf("updated snippet: %s", body)
	}
	code, body = e.call("DELETE", base+"/versions/4/snippets/Renamed", "")
	must(t, 200, code, body)

	e.call("POST", base+"/versions/4/snippets", `{"name":"broken","type":"recv","content":"if (true) {"}`)
	code, body = e.call("GET", base+"/versions/4/validate", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"status":"error"`) {
		t.Fatalf("validate: %s", body)
	}
	code, body = e.call("POST", base+"/versions/4/activate", "")
	must(t, 400, code, body)
	e.call("PUT", base+"/versions/4/snippets/broken", `{"content":"if (true) { }"}`)
	code, body = e.call("POST", base+"/versions/4/activate", "")
	must(t, 200, code, body)

	code, body = e.call("GET", base+"/versions/4/vcl", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "sub vcl_recv") {
		t.Fatalf("vcl: %s", body)
	}
	code, body = e.call("PUT", base+"/versions/4", `{"comment":"shipped"}`)
	must(t, 200, code, body)

	// Dynamic snippet live update.
	_, body = e.call("GET", base+"/versions/2/snippets", "")
	var list []struct{ ID, Dynamic string }
	_ = json.Unmarshal([]byte(body), &list)
	dyn := ""
	for _, x := range list {
		if x.Dynamic == "1" {
			dyn = x.ID
		}
	}
	code, body = e.call("PUT", base+"/dynamic-snippets/"+dyn, `{"content":"# live"}`)
	must(t, 200, code, body)
	_, body = e.call("GET", base+"/dynamic-snippets/"+dyn, "")
	if !strings.Contains(body, "# live") {
		t.Fatalf("dynamic: %s", body)
	}
}

func TestReadOnly(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	ro := e.addAccount(`{"name":"Viewer","token":"tok","read_only":true}`)
	code, body := e.call("POST", "/api/accounts/"+ro+"/services/"+sid+"/versions/3/clone", "")
	must(t, 403, code, body)
	code, body = e.call("GET", "/api/accounts/"+ro+"/services/"+sid+"/versions", "")
	must(t, 200, code, body)

	g := setup(t, Options{CanManage: true, ReadOnly: true})
	a := g.addAccount(`{"name":"A","token":"tok"}`)
	code, body = g.call("POST", "/api/accounts/"+a+"/services/"+sid+"/versions/3/clone", "")
	must(t, 403, code, body)
}

func TestManagementDisabledAndStaticAccount(t *testing.T) {
	e := setup(t, Options{CanManage: false})
	e.store.AddStatic(Account{ID: "env", Name: "Default (env)", ServiceIDs: []string{sid}}, "tok")
	code, body := e.call("POST", "/api/accounts", `{"name":"x","token":"tok"}`)
	must(t, 403, code, body)
	code, body = e.call("GET", "/api/accounts/env/services/"+sid+"/versions", "")
	must(t, 200, code, body)
	code, body = e.call("GET", "/api/accounts/env/services/"+sidOther+"/versions", "")
	must(t, 403, code, body)

	m := setup(t, Options{CanManage: true})
	m.store.AddStatic(Account{ID: "env", Name: "Default (env)"}, "tok")
	code, body = m.call("DELETE", "/api/accounts/env", "")
	must(t, 400, code, body)
	code, body = m.call("PUT", "/api/accounts/env", `{"name":"x"}`)
	must(t, 400, code, body)
}

func TestSecurityControls(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid

	code, _ := e.call("GET", base+"/versions", "", CSRFHeader, "")
	must(t, 403, code, "missing CSRF header")
	code, _ = e.call("GET", "/", "", "Host", "evil.example:8080")
	must(t, 403, code, "foreign Host")
	code, body := e.call("POST", base+"/versions/3/snippets", `{"name":"x","service_id":"other"}`)
	must(t, 400, code, body)
	code, body = e.call("GET", "/api/anything/else", "")
	must(t, 404, code, body)
	code, body = e.call("PATCH", base+"/versions", "")
	must(t, 405, code, body)
	code, body = e.call("GET", base+"/versions/3/snippets/a%2Fb", "")
	must(t, 400, code, body)
	code, body = e.call("GET", "/api/accounts/nope/services/"+sid+"/versions", "")
	must(t, 404, code, body)
}

func TestBasicAuth(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenStore(dir, NewFileVault(dir))
	assets := fstest.MapFS{"index.html": {Data: []byte("ok")}}
	s := httptest.NewServer(WebHandler(NewAPI(store, Options{}), assets, WebSecurity{AllowedHosts: []string{"*"}, BasicUser: "u", BasicPass: "p"}))
	defer s.Close()
	resp, _ := http.Get(s.URL + "/")
	resp.Body.Close()
	must(t, 401, resp.StatusCode, "")
	req, _ := http.NewRequest("GET", s.URL+"/", nil)
	req.SetBasicAuth("u", "p")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	must(t, 200, resp.StatusCode, "")
}

func TestStats(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	now := time.Now().Unix()
	q := func(acct, service string, from, to int64, by string) string {
		return fmt.Sprintf("/api/accounts/%s/services/%s/stats?from=%d&to=%d&by=%s", acct, service, from, to, by)
	}

	code, body := e.call("GET", q(a, sid, now-48*3600, now, "hour"), "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"status_403"`) || strings.Contains(body, "tls_v13") || strings.Contains(body, "service_id") {
		t.Fatalf("stats rows not projected: %.300s", body)
	}
	var res struct {
		By   string
		Data []map[string]float64
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil || res.By != "hour" || len(res.Data) < 40 {
		t.Fatalf("stats: %v %.300s", err, body)
	}
	// The demo activated its bot-blocking version 5 hours ago, so the share
	// of 403s jumps after that.
	share := func(lo, hi int64) float64 {
		var blocked, req float64
		for _, r := range res.Data {
			if st := int64(r["start_time"]); st >= lo && st+3600 <= hi {
				blocked += r["status_403"]
				req += r["requests"]
			}
		}
		return blocked / req
	}
	before, after := share(now-40*3600, now-6*3600), share(now-4*3600, now)
	if after < 3*before {
		t.Fatalf("403 share before %.3f, after %.3f: expected a step at the activation", before, after)
	}

	for _, bad := range []string{
		q(a, sid, now-3600, now, "week"),
		q(a, sid, now, now-3600, "minute"),
		q(a, sid, now-49*3600, now, "minute"),
		"/api/accounts/" + a + "/services/" + sid + "/stats?from=x&to=1&by=hour",
		"/api/accounts/" + a + "/services/" + sid + "/stats",
	} {
		code, body = e.call("GET", bad, "")
		must(t, 400, code, bad+" "+body)
	}
	code, body = e.call("POST", q(a, sid, now-3600, now, "minute"), "")
	must(t, 405, code, body)

	// Read-only accounts may read stats; restricted accounts only their services.
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true}`)
	code, body = e.call("GET", q(ro, sid, now-3600, now, "minute"), "")
	must(t, 200, code, body)
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sid + `"]}`)
	code, body = e.call("GET", q(restricted, sidOther, now-3600, now, "minute"), "")
	must(t, 403, code, body)
	// A token Fastly limits to another service: Fastly's 403 comes through.
	stage := e.addAccount(`{"name":"S","token":"tok-stage"}`)
	code, body = e.call("GET", q(stage, sid, now-3600, now, "minute"), "")
	must(t, 403, code, body)
}

func TestRealtime(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid + "/realtime/"

	code, body := e.call("GET", base+"h", "")
	must(t, 200, code, body)
	if strings.Contains(body, "datacenter") || strings.Contains(body, "tls_v13") || !strings.Contains(body, `"requests"`) {
		t.Fatalf("realtime not projected: %.300s", body)
	}
	var rt struct {
		Data      []struct{ Recorded int64 }
		Timestamp int64
	}
	if err := json.Unmarshal([]byte(body), &rt); err != nil || len(rt.Data) == 0 || rt.Timestamp == 0 {
		t.Fatalf("realtime: %v %.300s", err, body)
	}
	code, body = e.call("GET", base+strconv.FormatInt(rt.Timestamp, 10), "")
	must(t, 200, code, body)
	code, body = e.call("GET", base+"abc", "")
	must(t, 404, code, body)

	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sid + `"]}`)
	code, body = e.call("GET", "/api/accounts/"+restricted+"/services/"+sidOther+"/realtime/h", "")
	must(t, 403, code, body)
}

func TestActivations(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	code, body := e.call("GET", "/api/accounts/"+a+"/services/"+sid+"/activations", "")
	must(t, 200, code, body)
	var res struct {
		Activations []struct {
			Version int
			At      string
		}
		Unavailable string
	}
	_ = json.Unmarshal([]byte(body), &res)
	if res.Unavailable != "" || len(res.Activations) != 2 || res.Activations[0].Version != 2 || res.Activations[1].Version != 1 {
		t.Fatalf("activations: %s", body)
	}
	at, err := time.Parse(time.RFC3339, res.Activations[0].At)
	if err != nil || time.Since(at) < 4*time.Hour || time.Since(at) > 6*time.Hour {
		t.Fatalf("v2 activation time: %s", body)
	}

	// A token that cannot read the event log still gets a 200, marked unavailable.
	stage := e.addAccount(`{"name":"S","token":"tok-stage"}`)
	code, body = e.call("GET", "/api/accounts/"+stage+"/services/"+sidStage+"/activations", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"unavailable"`) {
		t.Fatalf("expected unavailable: %s", body)
	}
}

func TestACL(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid

	code, body := e.call("GET", base+"/versions/2/acls", "")
	must(t, 200, code, body)
	var acls []struct{ ID, Name string }
	_ = json.Unmarshal([]byte(body), &acls)
	if len(acls) != 1 || acls[0].Name != "bad_bot_ips" {
		t.Fatalf("acls: %s", body)
	}
	entries := base + "/acls/" + acls[0].ID + "/entries"
	list := func(acct string) []struct{ ID, IP string } {
		t.Helper()
		code, body := e.call("GET", strings.Replace(entries, a, acct, 1), "")
		must(t, 200, code, body)
		var out []struct{ ID, IP string }
		_ = json.Unmarshal([]byte(body), &out)
		return out
	}
	if n := len(list(a)); n != 3 {
		t.Fatalf("want 3 seeded entries, got %d", n)
	}

	var audit bytes.Buffer
	log.SetOutput(&audit)
	defer log.SetOutput(os.Stderr)
	code, body = e.call("PATCH", entries, `{"add":[{"value":"192.0.2.55","comment":"scraper"},{"value":" 198.51.100.77/24 "},{"value":"2001:db8:1::/64","negated":true}]}`)
	must(t, 200, code, body)
	got := list(a)
	if len(got) != 6 {
		t.Fatalf("after add: %v", got)
	}
	found := false
	for _, x := range got {
		found = found || x.IP == "198.51.100.0" // a CIDR is reduced to its network address
	}
	if !found {
		t.Fatalf("CIDR not normalised: %v", got)
	}
	code, body = e.call("PATCH", entries, `{"remove":["`+got[0].ID+`"]}`)
	must(t, 200, code, body)
	if n := len(list(a)); n != 5 {
		t.Fatalf("after remove: %d entries", n)
	}
	if !strings.Contains(audit.String(), "AUDIT [A] update ACL entries (live)") || !strings.Contains(audit.String(), "+3 -0") ||
		strings.Contains(audit.String(), `"tok"`) || strings.Contains(audit.String(), " tok ") {
		t.Fatalf("audit log: %s", audit.String())
	}

	many := make([]string, 1001)
	for i := range many {
		many[i] = `"abc` + strconv.Itoa(i) + `"`
	}
	for _, bad := range []string{
		`{"add":[{"value":"not-an-ip"}]}`,
		`{"add":[{"value":"10.0.0.0/33"}]}`,
		`{"add":[{"value":"1.2.3.4"}],"extra":1}`,
		`{"add":[{"value":"1.2.3.4","comment":"a\nb"}]}`,
		`{"remove":["../x"]}`,
		`{"remove":[` + strings.Join(many, ",") + `]}`,
		`{}`,
	} {
		code, body = e.call("PATCH", entries, bad)
		must(t, 400, code, bad+" "+body)
	}
	code, body = e.call("PUT", entries, `{}`)
	must(t, 405, code, body)

	// Versioned ACL containers: only in drafts.
	code, body = e.call("POST", base+"/versions/3/acls", `{"name":"new_list"}`)
	must(t, 200, code, body)
	code, body = e.call("POST", base+"/versions/2/acls", `{"name":"other"}`)
	must(t, 400, code, body)
	code, body = e.call("DELETE", base+"/versions/3/acls/new_list", "")
	must(t, 200, code, body)
	code, body = e.call("GET", base+"/versions/2/vcl", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "acl bad_bot_ips") {
		t.Fatalf("generated VCL lacks the ACL: %.300s", body)
	}

	// Read-only accounts can look but not change; restrictions apply.
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true}`)
	if n := len(list(ro)); n != 5 {
		t.Fatalf("read-only list: %d", n)
	}
	code, body = e.call("PATCH", strings.Replace(entries, a, ro, 1), `{"add":[{"value":"192.0.2.9"}]}`)
	must(t, 403, code, body)
	code, body = e.call("POST", "/api/accounts/"+ro+"/services/"+sid+"/versions/3/acls", `{"name":"x"}`)
	must(t, 403, code, body)
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sidOther + `"]}`)
	code, body = e.call("PATCH", strings.Replace(entries, a, restricted, 1), `{"add":[{"value":"192.0.2.9"}]}`)
	must(t, 403, code, body)

	g := setup(t, Options{CanManage: true, ReadOnly: true})
	ga := g.addAccount(`{"name":"A","token":"tok"}`)
	code, body = g.call("PATCH", "/api/accounts/"+ga+"/services/"+sid+"/acls/"+acls[0].ID+"/entries", `{"add":[{"value":"192.0.2.9"}]}`)
	must(t, 403, code, body)
}

func TestSecurity(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	type probe struct {
		Status, Msg string
		Config      map[string]any
		Workspace   struct {
			Status string
			Data   map[string]any
		}
		Events struct {
			Status string
			Data   []map[string]any
		}
		LegacyEdge struct {
			Detected bool
			Snippets []string
			Enabled  string
		} `json:"legacy_edge"`
	}
	type result struct {
		NGWAF probe `json:"ngwaf"`
		Bot   probe `json:"bot_management"`
		DDoS  probe `json:"ddos_protection"`
	}
	get := func(acct, service, query string) result {
		t.Helper()
		code, body := e.call("GET", "/api/accounts/"+acct+"/services/"+service+"/security"+query, "")
		must(t, 200, code, body)
		var r result
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	// www: no NGWAF product, but the legacy edge integration's markers; DDoS Protection in log mode.
	r := get(a, sid, "")
	if r.NGWAF.Status != "not_enabled" || !r.NGWAF.LegacyEdge.Detected || r.NGWAF.LegacyEdge.Enabled != "100" || len(r.NGWAF.LegacyEdge.Snippets) != 2 {
		t.Fatalf("www ngwaf: %+v", r.NGWAF)
	}
	if r.DDoS.Status != "enabled" || r.DDoS.Config["mode"] != "log" || r.DDoS.Events.Status != "ok" || len(r.DDoS.Events.Data) != 2 {
		t.Fatalf("www ddos: %+v", r.DDoS)
	}
	if r.Bot.Status != "not_enabled" {
		t.Fatalf("www bot: %+v", r.Bot)
	}

	// api: NGWAF enabled with a readable workspace.
	r = get(a, sidOther, "")
	if r.NGWAF.Status != "enabled" || r.NGWAF.Workspace.Data["mode"] != "block" || len(r.NGWAF.Events.Data) != 2 || r.NGWAF.LegacyEdge.Detected {
		t.Fatalf("api ngwaf: %+v", r.NGWAF)
	}

	// Cached for a few minutes; fresh=1 asks Fastly again.
	e.fake.EnableProduct(sid, "bot_management", map[string]any{"contentguard": "on"})
	if r = get(a, sid, ""); r.Bot.Status != "not_enabled" {
		t.Fatalf("expected the cached answer: %+v", r.Bot)
	}
	if r = get(a, sid, "?fresh=1"); r.Bot.Status != "enabled" || r.Bot.Config["contentguard"] != "on" {
		t.Fatalf("fresh: %+v", r.Bot)
	}

	// A service-scoped token is refused the products, and the card says so.
	stage := e.addAccount(`{"name":"S","token":"tok-stage"}`)
	r = get(stage, sidStage, "")
	if r.NGWAF.Status != "no_access" || r.DDoS.Status != "no_access" || r.DDoS.Events.Status != "no_access" {
		t.Fatalf("stage: %+v", r)
	}
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sid + `"]}`)
	code, body := e.call("GET", "/api/accounts/"+restricted+"/services/"+sidOther+"/security", "")
	must(t, 403, code, body)
}

func TestDictionaries(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid

	code, body := e.call("GET", base+"/versions/2/dictionaries", "")
	must(t, 200, code, body)
	var dicts []struct {
		ID, Name  string
		WriteOnly bool `json:"write_only"`
	}
	_ = json.Unmarshal([]byte(body), &dicts)
	ids := map[string]string{}
	for _, d := range dicts {
		ids[d.Name] = d.ID
	}
	if len(dicts) != 3 || ids["rate_limits"] == "" || ids["origin_secrets"] == "" {
		t.Fatalf("dictionaries: %s", body)
	}
	items := func(acct, name string) map[string]*string {
		t.Helper()
		code, body := e.call("GET", "/api/accounts/"+acct+"/services/"+sid+"/dictionaries/"+ids[name]+"/items", "")
		must(t, 200, code, body)
		var list []struct {
			Key   string  `json:"item_key"`
			Value *string `json:"item_value"`
		}
		_ = json.Unmarshal([]byte(body), &list)
		out := map[string]*string{}
		for _, it := range list {
			out[it.Key] = it.Value
		}
		return out
	}
	if got := items(a, "rate_limits"); got["BotLimit"] == nil || *got["BotLimit"] != "30" {
		t.Fatalf("rate_limits: %v", got)
	}
	if got := items(a, "origin_secrets"); len(got) != 1 || got["shared_key"] != nil {
		t.Fatal("a write-only dictionary must list keys without values")
	}

	var audit bytes.Buffer
	log.SetOutput(&audit)
	defer log.SetOutput(os.Stderr)
	itemsPath := base + "/dictionaries/" + ids["rate_limits"] + "/items"
	code, body = e.call("PATCH", itemsPath, `{"upsert":[{"key":"BotLimit","value":"40"},{"key":"NewKey","value":"x"}]}`)
	must(t, 200, code, body)
	code, body = e.call("PATCH", itemsPath, `{"delete":["NewKey"]}`)
	must(t, 200, code, body)
	if got := items(a, "rate_limits"); *got["BotLimit"] != "40" || got["NewKey"] != nil {
		t.Fatalf("after update: %v", got)
	}
	code, body = e.call("PATCH", base+"/dictionaries/"+ids["origin_secrets"]+"/items", `{"upsert":[{"key":"shared_key","value":"TOPSECRETVALUE"}]}`)
	must(t, 200, code, body)
	logged := audit.String()
	if !strings.Contains(logged, "update dictionary items (live)") || !strings.Contains(logged, `"BotLimit"`) ||
		strings.Contains(logged, "TOPSECRETVALUE") || strings.Contains(logged, `"40"`) || strings.Contains(logged, " tok ") {
		t.Fatalf("audit log: %s", logged)
	}

	many := make([]string, 1001)
	for i := range many {
		many[i] = `"k` + strconv.Itoa(i) + `"`
	}
	for _, bad := range []string{
		`{"upsert":[{"key":"","value":"x"}]}`,
		`{"upsert":[{"key":"` + strings.Repeat("k", 257) + `","value":"x"}]}`,
		`{"upsert":[{"key":"a","value":"` + strings.Repeat("v", 8001) + `"}]}`,
		`{"upsert":[{"key":"a\tb","value":"x"}]}`,
		`{"upsert":[{"key":"a","value":"x","extra":1}]}`,
		`{"delete":[` + strings.Join(many, ",") + `]}`,
		`{}`,
	} {
		code, body = e.call("PATCH", itemsPath, bad)
		must(t, 400, code, bad[:min(len(bad), 60)]+" "+body)
	}

	// Versioned containers: only in drafts.
	code, body = e.call("POST", base+"/versions/3/dictionaries", `{"name":"new_table","write_only":true}`)
	must(t, 200, code, body)
	if !strings.Contains(body, `"write_only":true`) {
		t.Fatalf("create: %s", body)
	}
	code, body = e.call("POST", base+"/versions/2/dictionaries", `{"name":"other"}`)
	must(t, 400, code, body)
	code, body = e.call("DELETE", base+"/versions/3/dictionaries/new_table", "")
	must(t, 200, code, body)
	code, body = e.call("GET", base+"/versions/2/vcl", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "table rate_limits") || strings.Contains(body, "TOPSECRETVALUE") {
		t.Fatalf("generated VCL: %.400s", body)
	}

	// Read-only accounts can look but not change; restrictions apply.
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true}`)
	if got := items(ro, "rate_limits"); *got["BotLimit"] != "40" {
		t.Fatal("read-only list")
	}
	code, body = e.call("PATCH", strings.Replace(itemsPath, a, ro, 1), `{"upsert":[{"key":"BotLimit","value":"1"}]}`)
	must(t, 403, code, body)
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sidOther + `"]}`)
	code, body = e.call("PATCH", strings.Replace(itemsPath, a, restricted, 1), `{"upsert":[{"key":"BotLimit","value":"1"}]}`)
	must(t, 403, code, body)
	g := setup(t, Options{CanManage: true, ReadOnly: true})
	ga := g.addAccount(`{"name":"A","token":"tok"}`)
	code, body = g.call("PATCH", "/api/accounts/"+ga+"/services/"+sid+"/dictionaries/"+ids["rate_limits"]+"/items", `{"upsert":[{"key":"BotLimit","value":"1"}]}`)
	must(t, 403, code, body)
}

func TestPurge(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/" + sid

	code, body := e.call("GET", base+"/purge", "")
	must(t, 200, code, body)
	var info struct {
		ActiveVersion int      `json:"active_version"`
		Domains       []string `json:"domains"`
		PathKeys      bool     `json:"path_keys"`
	}
	_ = json.Unmarshal([]byte(body), &info)
	if info.ActiveVersion != 2 || len(info.Domains) != 3 || info.PathKeys {
		t.Fatalf("purge info: %s", body)
	}

	var audit bytes.Buffer
	log.SetOutput(&audit)
	defer log.SetOutput(os.Stderr)

	// Purge all needs the service ID as confirmation.
	code, body = e.call("POST", base+"/purge-all", `{}`)
	must(t, 400, code, body)
	code, body = e.call("POST", base+"/purge-all", `{"confirm":"`+sidOther+`"}`)
	must(t, 400, code, body)
	code, body = e.call("POST", base+"/purge-all", `{"confirm":"`+sid+`"}`)
	must(t, 200, code, body)

	code, body = e.call("POST", base+"/purge", `{"soft":true,"urls":[
		"https://www.example.com/blog/post?page=2&q=a?b",
		"example.com",
		"img.cdn.example.com/logo.png",
		"WWW.example.com/blog/*",
		"www.example.com/*",
		"www.example.com/a/b/c/d/*"],
		"keys":["node:1","fm-path:www.example.com/blog"]}`)
	must(t, 200, code, body)
	var res struct {
		Results []purgeResult `json:"results"`
	}
	_ = json.Unmarshal([]byte(body), &res)
	if len(res.Results) != 8 {
		t.Fatalf("results: %s", body)
	}
	for _, r := range res.Results {
		if !r.OK || r.ID == "" {
			t.Fatalf("result %+v", r)
		}
	}
	got := map[string]bool{}
	for _, p := range e.fake.Purges() {
		got[fmt.Sprintf("%s|%s|%s|%v", p.Kind, p.Service, p.Target, p.Soft)] = true
	}
	for _, want := range []string{
		"all|" + sid + "||false",
		"url||www.example.com/blog/post?page=2&q=a?b|true",
		"url||example.com/|true",
		"url||img.cdn.example.com/logo.png|true",
		"key|" + sid + "|fm-path:www.example.com/blog|true",
		"key|" + sid + "|fm-path:www.example.com|true",
		"key|" + sid + "|fm-path:www.example.com/a/b/c/d|true",
		"key|" + sid + "|node:1|true",
	} {
		if !got[want] {
			t.Fatalf("missing purge %s in %v", want, got)
		}
	}
	if n := len(e.fake.Purges()); n != 8 { // the duplicate blog key is sent once
		t.Fatalf("want 8 purges, got %d", n)
	}
	logged := audit.String()
	if !strings.Contains(logged, "PURGE ALL") || !strings.Contains(logged, "purge URL (soft)") || !strings.Contains(logged, "purge keys (soft)") {
		t.Fatalf("audit log: %s", logged)
	}

	// Nothing is purged when any target is invalid.
	before := len(e.fake.Purges())
	for _, bad := range []string{
		`{"urls":["www.example.com/blog*"]}`,
		`{"urls":["www.example.com/*/x"]}`,
		`{"urls":["www.example.com/a/b/c/d/e/*"]}`,
		`{"urls":["www.example.com/a/*?x=1"]}`,
		`{"urls":["*.example.com/x"]}`,
		`{"urls":["ftp://www.example.com/x"]}`,
		`{"urls":["www.example.com:8080/x"]}`,
		`{"urls":["www.example.com/a b"]}`,
		`{"urls":["www.example.com/x#top"]}`,
		`{"urls":["www.example.com/ok","other.example.org/x"]}`,
		`{"urls":["deep.img.cdn.example.com/x"]}`,
		`{"urls":["api.example.com/x"]}`,
		`{"keys":["two words"]}`,
		`{"keys":[""]}`,
		`{"keys":["` + strings.Repeat("k", 1025) + `"]}`,
		`{"urls":[],"keys":[]}`,
		`{"urls":["www.example.com/"],"extra":1}`,
	} {
		code, body = e.call("POST", base+"/purge", bad)
		must(t, 400, code, bad[:min(len(bad), 60)]+" "+body)
	}
	many := make([]string, 101)
	for i := range many {
		many[i] = `"www.example.com/` + strconv.Itoa(i) + `"`
	}
	code, body = e.call("POST", base+"/purge", `{"urls":[`+strings.Join(many, ",")+`]}`)
	must(t, 400, code, body)
	if len(e.fake.Purges()) != before {
		t.Fatal("an invalid request purged something")
	}

	// Read-only and restricted accounts cannot purge.
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true}`)
	code, body = e.call("GET", "/api/accounts/"+ro+"/services/"+sid+"/purge", "")
	must(t, 200, code, body)
	code, body = e.call("POST", "/api/accounts/"+ro+"/services/"+sid+"/purge-all", `{"confirm":"`+sid+`"}`)
	must(t, 403, code, body)
	code, body = e.call("POST", "/api/accounts/"+ro+"/services/"+sid+"/purge", `{"keys":["x"]}`)
	must(t, 403, code, body)
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sidOther + `"]}`)
	code, body = e.call("POST", "/api/accounts/"+restricted+"/services/"+sid+"/purge", `{"keys":["x"]}`)
	must(t, 403, code, body)
	g := setup(t, Options{CanManage: true, ReadOnly: true})
	ga := g.addAccount(`{"name":"A","token":"tok"}`)
	code, body = g.call("POST", "/api/accounts/"+ga+"/services/"+sid+"/purge-all", `{"confirm":"`+sid+`"}`)
	must(t, 403, code, body)
	if len(e.fake.Purges()) != before || len(g.fake.Purges()) != 0 {
		t.Fatal("a refused request purged something")
	}

	// The template snippet in the active version turns wildcard support on.
	e.fake.Clone(sid, 2)
	e.fake.AddSnippet(sid, 4, "Path-prefix surrogate keys", "fetch", 100, false, `set var.h = "fm-path:" req.http.host;`)
	e.fake.Activate(sid, 4)
	code, body = e.call("GET", base+"/purge", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"path_keys":true`) || !strings.Contains(body, "Path-prefix surrogate keys") {
		t.Fatalf("purge info after activation: %s", body)
	}
}

func TestAccountGrouping(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	e.addAccount(`{"name":"Zeta stage","token":"tok","client":"Zeta","env":"staging"}`)
	e.addAccount(`{"name":"Loose","token":"tok"}`)
	e.addAccount(`{"name":"Acme stage","token":"tok","client":"  Acme ","env":"staging"}`)
	e.addAccount(`{"name":"Acme prod","token":"tok","client":"acme","env":"production"}`)
	code, _ := e.call("POST", "/api/accounts", `{"name":"Bad env","token":"tok","env":"qa"}`)
	must(t, 400, code, "unknown env")
	code, _ = e.call("POST", "/api/accounts", `{"name":"Long","token":"tok","client":"`+strings.Repeat("c", 61)+`"}`)
	must(t, 400, code, "client too long")

	code, body := e.call("GET", "/api/accounts", "")
	must(t, 200, code, body)
	var d struct{ Accounts []Account }
	_ = json.Unmarshal([]byte(body), &d)
	var order []string
	for _, a := range d.Accounts {
		order = append(order, a.Name)
	}
	if got := strings.Join(order, ","); got != "Acme prod,Acme stage,Zeta stage,Loose" {
		t.Fatalf("order: %s", got)
	}
	if d.Accounts[1].Client != "Acme" || d.Accounts[1].Env != "staging" {
		t.Fatalf("client/env not saved: %+v", d.Accounts[1])
	}
	reopened, _ := OpenStore(e.dir, NewFileVault(e.dir))
	if a := reopened.List()[0]; a.Client != "acme" || a.Env != "production" {
		t.Fatalf("not persisted: %+v", a)
	}
}

type portOut struct {
	Results []portResult
	Error   string
}

func (e *env) port(target, svc string, v int, body string) (int, portOut, string) {
	e.t.Helper()
	code, out := e.call("POST", "/api/accounts/"+target+"/services/"+svc+"/versions/"+strconv.Itoa(v)+"/port", body)
	var p portOut
	_ = json.Unmarshal([]byte(out), &p)
	return code, p, out
}

func actions(p portOut) string {
	var s []string
	for _, r := range p.Results {
		s = append(s, r.Kind+":"+r.Name+"="+r.Action)
	}
	return strings.Join(s, " ")
}

func TestPort(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	prod := e.addAccount(`{"name":"Prod","token":"tok","client":"Demo","env":"production"}`)
	stage := e.addAccount(`{"name":"Stage","token":"tok-stage","client":"Demo","env":"staging"}`)
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true}`)
	other := e.addAccount(`{"name":"Other","token":"tok","service_ids":["` + sidOther + `"]}`)
	src := func(acct, svc string, v int) string {
		return `"source":{"account":"` + acct + `","service":"` + svc + `","version":` + strconv.Itoa(v) + `}`
	}

	var audit bytes.Buffer
	log.SetOutput(&audit)
	defer log.SetOutput(os.Stderr)

	// Stage -> prod draft v3: create, then unchanged on a second run.
	body := `{` + src(stage, sidStage, 1) + `,"snippets":["Basic auth on stage"]}`
	code, p, raw := e.port(prod, sid, 3, body)
	must(t, 200, code, raw)
	if actions(p) != "snippet:Basic auth on stage=created" || p.Error != "" {
		t.Fatalf("first port: %s", raw)
	}
	code, out := e.call("GET", "/api/accounts/"+prod+"/services/"+sid+"/versions/3/snippets/Basic%20auth%20on%20stage", "")
	must(t, 200, code, out)
	if !strings.Contains(out, `"recv"`) || !strings.Contains(out, "Restricted") {
		t.Fatalf("ported snippet: %s", out)
	}
	_, p, raw = e.port(prod, sid, 3, body)
	if actions(p) != "snippet:Basic auth on stage=unchanged" {
		t.Fatalf("second port: %s", raw)
	}
	if !strings.Contains(audit.String(), "create snippet") || !strings.Contains(audit.String(), "port from Stage/"+sidStage+"/v1") {
		t.Fatalf("audit: %s", audit.String())
	}

	// Refusals: active target, read-only target, source service not allowed,
	// unknown snippet, same version, bad mode, nothing to do.
	code, _, raw = e.port(prod, sid, 2, body)
	must(t, 400, code, raw)
	code, _, raw = e.port(ro, sid, 3, body)
	must(t, 403, code, raw)
	code, _, raw = e.port(prod, sid, 3, `{`+src(other, sid, 2)+`,"snippets":["Force TLS"]}`)
	must(t, 403, code, raw)
	code, _, raw = e.port(stage, sid, 3, body)
	must(t, 403, code, raw) // the stage token cannot write the www service: Fastly says no
	code, _, raw = e.port(prod, sid, 3, `{`+src(prod, sid, 2)+`,"snippets":["Nope"]}`)
	must(t, 400, code, raw)
	code, _, raw = e.port(prod, sid, 3, `{`+src(prod, sid, 3)+`,"snippets":["Force TLS"]}`)
	must(t, 400, code, raw)
	code, _, raw = e.port(prod, sid, 3, `{`+src(prod, sid, 2)+`,"acls":[{"name":"bad_bot_ips","entries":"all"}]}`)
	must(t, 400, code, raw)
	code, _, raw = e.port(prod, sid, 3, `{`+src(prod, sid, 2)+`}`)
	must(t, 400, code, raw)

	// Prod v2 -> new stage draft: regular + dynamic snippets, delete, ACL with
	// entries, dictionaries (write-only items are skipped).
	code, out = e.call("POST", "/api/accounts/"+stage+"/services/"+sidStage+"/versions/1/clone", "")
	must(t, 200, code, out)
	code, p, raw = e.port(stage, sidStage, 2, `{`+src(prod, sid, 2)+`,
		"snippets":["Block bad bots","IP blocklist"],"delete_snippets":["Basic auth on stage"],
		"acls":[{"name":"bad_bot_ips","entries":"mirror"}],
		"dictionaries":[{"name":"rate_limits","items":"upsert"},{"name":"origin_secrets","items":"upsert"}]}`)
	must(t, 200, code, raw)
	want := "snippet:Block bad bots=created snippet:IP blocklist=created snippet:Basic auth on stage=deleted acl:bad_bot_ips=created dictionary:rate_limits=created dictionary:origin_secrets=created"
	if actions(p) != want || p.Error != "" {
		t.Fatalf("full port: %s", raw)
	}
	if !strings.Contains(p.Results[5].Detail, "write-only") || !strings.Contains(p.Results[3].Detail, "+3 -0") {
		t.Fatalf("details: %s", raw)
	}
	code, out = e.call("GET", "/api/accounts/"+stage+"/services/"+sidStage+"/versions/2/vcl", "")
	must(t, 200, code, out)
	if !strings.Contains(out, "203.0.113.0") || !strings.Contains(out, "badbot") || strings.Contains(out, "Restricted") {
		t.Fatalf("stage v2 VCL: %s", out)
	}
	if strings.Contains(audit.String(), "UserLimit\\\"=\\\"200") || strings.Contains(audit.String(), "\"200\"") {
		t.Fatal("dictionary values in the audit log")
	}

	// Dynamic content is live: only changed on request.
	code, out = e.call("GET", "/api/accounts/"+prod+"/services/"+sid+"/versions/2/snippets", "")
	must(t, 200, code, out)
	var snips []struct{ ID, Name string }
	_ = json.Unmarshal([]byte(out), &snips)
	dynID := ""
	for _, s := range snips {
		if s.Name == "IP blocklist" {
			dynID = s.ID
		}
	}
	code, out = e.call("PUT", "/api/accounts/"+prod+"/services/"+sid+"/dynamic-snippets/"+dynID, `{"content":"# new live rule"}`)
	must(t, 200, code, out)
	dyn := `{` + src(prod, sid, 2) + `,"snippets":["IP blocklist"]`
	_, p, raw = e.port(stage, sidStage, 2, dyn+`}`)
	if actions(p) != "snippet:IP blocklist=skipped" {
		t.Fatalf("dynamic without flag: %s", raw)
	}
	_, p, raw = e.port(stage, sidStage, 2, dyn+`,"update_live_dynamic":true}`)
	if actions(p) != "snippet:IP blocklist=updated" {
		t.Fatalf("dynamic with flag: %s", raw)
	}

	// Update a regular snippet and mirror ACL entries into an existing ACL.
	code, out = e.call("PUT", "/api/accounts/"+prod+"/services/"+sid+"/versions/3/snippets/Block%20bad%20bots", `{"content":"# changed"}`)
	must(t, 200, code, out)
	code, out = e.call("PATCH", "/api/accounts/"+prod+"/services/"+sid+"/acls/"+aclID(e, prod)+"/entries", `{"add":[{"value":"192.0.2.9"}]}`)
	must(t, 200, code, out)
	_, p, raw = e.port(stage, sidStage, 2, `{`+src(prod, sid, 3)+`,"snippets":["Block bad bots"],"acls":[{"name":"bad_bot_ips","entries":"add"}]}`)
	if actions(p) != "snippet:Block bad bots=updated acl:bad_bot_ips=updated" || !strings.Contains(p.Results[1].Detail, "+1 -0 (live)") {
		t.Fatalf("update port: %s", raw)
	}
}

func aclID(e *env, acct string) string {
	e.t.Helper()
	_, out := e.call("GET", "/api/accounts/"+acct+"/services/"+sid+"/versions/2/acls", "")
	var list []struct{ ID, Name string }
	_ = json.Unmarshal([]byte(out), &list)
	for _, a := range list {
		if a.Name == "bad_bot_ips" {
			return a.ID
		}
	}
	e.t.Fatal("no bad_bot_ips ACL")
	return ""
}

// Accounts saved by 0.0.3 have no client or env; they can be moved into
// clients, and clients can be renamed and dissolved.
func TestClients(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	old := `{"accounts":[{"id":"aaaa1111","name":"Acme live","service_ids":null,"read_only":false,"color":"red","token_hint":"…"},` +
		`{"id":"bbbb2222","name":"Acme stage","service_ids":null,"read_only":false,"color":"","token_hint":"…"},` +
		`{"id":"cccc3333","name":"Other","service_ids":null,"read_only":false,"color":"","token_hint":"…"}]}`
	if err := os.WriteFile(filepath.Join(e.dir, "accounts.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(e.dir, NewFileVault(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(store, Options{CanManage: true, APIURL: "http://127.0.0.1:1"})
	call := func(body string) (int, string) {
		req := httptest.NewRequest("PUT", "/api/clients", strings.NewReader(body))
		req.Header.Set(CSRFHeader, "t")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	clientOf := func(id string) (string, string) {
		a, _ := store.Get(id)
		return a.Client, a.Env
	}

	code, body := call(`{"name":" Acme ","accounts":[{"id":"aaaa1111","env":"production"},{"id":"bbbb2222","env":"staging"}]}`)
	must(t, 200, code, body)
	if c, env := clientOf("aaaa1111"); c != "Acme" || env != "production" {
		t.Fatalf("move: %q %q", c, env)
	}
	// Adding to an existing client under another case keeps its spelling and its members.
	code, body = call(`{"name":"acme","accounts":[{"id":"cccc3333","env":""}]}`)
	must(t, 200, code, body)
	if c, _ := clientOf("cccc3333"); c != "Acme" {
		t.Fatalf("merge spelling: %q", c)
	}
	if c, _ := clientOf("aaaa1111"); c != "Acme" {
		t.Fatal("adding must not remove existing members")
	}
	// Edit: rename and drop a member.
	code, body = call(`{"from":"Acme","name":"Acme Corp","accounts":[{"id":"aaaa1111","env":"production"},{"id":"bbbb2222","env":"staging"}]}`)
	must(t, 200, code, body)
	if c, _ := clientOf("bbbb2222"); c != "Acme Corp" {
		t.Fatalf("rename: %q", c)
	}
	if c, _ := clientOf("cccc3333"); c != "" {
		t.Fatalf("dropped member still in client: %q", c)
	}
	// Persisted.
	reopened, _ := OpenStore(e.dir, NewFileVault(e.dir))
	if a, _ := reopened.Get("aaaa1111"); a.Client != "Acme Corp" || a.Color != "red" {
		t.Fatalf("persisted: %+v", a)
	}
	// Dissolve.
	code, body = call(`{"from":"Acme Corp","name":""}`)
	must(t, 200, code, body)
	if c, _ := clientOf("aaaa1111"); c != "" {
		t.Fatalf("dissolve: %q", c)
	}
	for _, bad := range []string{
		`{"name":"","accounts":[{"id":"aaaa1111","env":""}]}`,
		`{"name":"X","accounts":[{"id":"nope","env":""}]}`,
		`{"name":"X","accounts":[{"id":"aaaa1111","env":"qa"}]}`,
		`{"name":"X","accounts":[{"id":"aaaa1111","env":""},{"id":"aaaa1111","env":""}]}`,
		`{"name":"` + strings.Repeat("x", 61) + `"}`,
		`{"name":"X","admin":true}`,
	} {
		code, body = call(bad)
		must(t, 400, code, bad+" -> "+body)
	}
	store.AddStatic(Account{ID: "env", Name: "Env"}, "tok")
	code, body = call(`{"name":"X","accounts":[{"id":"env","env":""}]}`)
	must(t, 400, code, body)

	locked := NewAPI(store, Options{CanManage: false})
	req := httptest.NewRequest("PUT", "/api/clients", strings.NewReader(`{"name":"X"}`))
	req.Header.Set(CSRFHeader, "t")
	rec := httptest.NewRecorder()
	locked.ServeHTTP(rec, req)
	must(t, 403, rec.Code, rec.Body.String())
}

func TestThreats(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/"
	const scanner = "Mozilla/5.0 (compatible; FooScan/2.1; +http://scan.example)"

	code, body := e.call("GET", base+sidOther+"/threats?window=1h", "")
	must(t, 200, code, body)
	var rep threatReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Total < 120 || rep.Blocked == 0 || rep.PrevTotal == 0 || rep.Workspace["mode"] != "block" || rep.Truncated {
		t.Fatalf("totals: %+v", rep)
	}
	find := func(rows []threatRow, key string) *threatRow {
		for i := range rows {
			if rows[i].Key == key {
				return &rows[i]
			}
		}
		return nil
	}
	if r := find(rep.Top["ua"], scanner); r == nil || !r.New || !r.Unusual || r.Count != 120 || r.Blocked != 40 {
		t.Fatalf("scanner UA: %+v", rep.Top["ua"])
	}
	if r := find(rep.Top["path"], "/wp-login.php"); r == nil || !r.New {
		t.Fatalf("paths: %+v", rep.Top["path"])
	}
	if r := find(rep.Top["net"], "192.0.2.0/24"); r == nil || r.Count < 120 {
		t.Fatalf("nets: %+v", rep.Top["net"])
	}
	if r := find(rep.Top["path"], "/search"); r == nil || r.New || r.Unusual {
		t.Fatalf("steady noise must not be new: %+v", r)
	}
	if find(rep.Unusual, scanner) == nil || len(rep.Sample) == 0 || strings.Contains(rep.Sample[0].Path, "?") {
		t.Fatalf("unusual/sample: %+v %+v", rep.Unusual, rep.Sample)
	}
	if len(rep.Timeline) < 60 || rep.Events["status"] != "ok" {
		t.Fatalf("timeline/events: %d %+v", len(rep.Timeline), rep.Events)
	}

	code, body = e.call("GET", base+sidOther+"/threats?window=7d", "")
	must(t, 400, code, body)

	// No NGWAF on www: answered, not an error, and a workspace may be picked.
	code, body = e.call("GET", base+sid+"/threats", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"reason":"legacy_edge"`) || !strings.Contains(body, "Signal Sciences") || !strings.Contains(body, `"can_pick":true`) {
		t.Fatal(body)
	}
	code, body = e.call("GET", base+sid+"/threats/workspaces", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "wsDemo0001") {
		t.Fatal(body)
	}
	code, body = e.call("GET", base+sid+"/threats?window=15m&workspace=wsDemo0001", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "FooScan") {
		t.Fatal(body)
	}
	code, body = e.call("GET", base+sid+"/threats?workspace=bad%2Fid", "")
	must(t, 400, code, body)

	// A service-restricted account may not pick workspaces.
	restricted := e.addAccount(`{"name":"R","token":"tok","service_ids":["` + sid + `"]}`)
	code, body = e.call("GET", "/api/accounts/"+restricted+"/services/"+sid+"/threats?workspace=wsDemo0001", "")
	must(t, 403, code, body)
	code, body = e.call("GET", "/api/accounts/"+restricted+"/services/"+sid+"/threats/workspaces", "")
	must(t, 403, code, body)
	code, body = e.call("GET", "/api/accounts/"+restricted+"/services/"+sidOther+"/threats", "")
	must(t, 403, code, body)

	// A service-scoped token cannot read NGWAF: reported, not a failure.
	stage := e.addAccount(`{"name":"S","token":"tok-stage"}`)
	code, body = e.call("GET", "/api/accounts/"+stage+"/services/"+sidStage+"/threats", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "may not read") {
		t.Fatal(body)
	}

	// The prompt: masked IPs by default, VCL only on request.
	prompt := func(svc, q string) string {
		t.Helper()
		code, body := e.call("GET", base+svc+"/threats/prompt?window=1h"+q, "")
		must(t, 200, code, body)
		var out struct{ Prompt string }
		_ = json.Unmarshal([]byte(body), &out)
		if !strings.Contains(out.Prompt, "FooScan/2.1") || !strings.Contains(out.Prompt, "/wp-login.php") {
			t.Fatalf("prompt: %s", out.Prompt)
		}
		return out.Prompt
	}
	if p := prompt(sidOther, ""); !strings.Contains(p, `service "api.example.com (demo)"`) || strings.Contains(p, "192.0.2.10 ") || !strings.Contains(p, "192.0.2.0/24") || strings.Contains(p, "```vcl") {
		t.Fatalf("masked prompt: %s", p)
	}
	// www has recv snippets in its active version; its workspace is picked.
	if p := prompt(sid, "&workspace=wsDemo0001&mask_ips=0&vcl=1"); !strings.Contains(p, "192.0.2.10") || !strings.Contains(p, "```vcl") ||
		!strings.Contains(p, `snippet "Block bad bots"`) || !strings.Contains(p, "dynamic snippet, content not included") {
		t.Fatalf("full prompt: %s", p)
	}
}

func TestUpsun(t *testing.T) {
	e := setup(t, Options{CanManage: true})
	a := e.addAccount(`{"name":"A","token":"tok"}`)
	base := "/api/accounts/" + a + "/services/"
	upTok := e.fake.UpsunToken()
	const probe = "Mozilla/5.0 (compatible; BarProbe/3.0)"

	// The token is checked with Upsun, stored in the vault, never echoed.
	code, body := e.call("GET", "/api/upsun", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"configured":false`) {
		t.Fatal(body)
	}
	code, body = e.call("PUT", "/api/upsun", `{"token":"wrong-token"}`)
	must(t, 400, code, body)
	code, body = e.call("PUT", "/api/upsun", `{"token":"`+upTok+`"}`)
	must(t, 200, code, body)
	if !strings.Contains(body, `"configured":true`) || strings.Contains(body, upTok) {
		t.Fatal(body)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "upsun.json")); strings.Contains(string(b), upTok) {
		t.Fatal("token written to upsun.json")
	}

	// Before linking, www (legacy edge, no NGWAF) offers the link.
	code, body = e.call("GET", base+sid+"/threats", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"linked":false`) || !strings.Contains(body, `"can_manage":true`) {
		t.Fatal(body)
	}

	// Linking checks the project; an empty environment means the default branch.
	for _, bad := range []string{`{"project":"Bad/x"}`, `{"project":"nope"}`, `{"project":"demoproj01","environment":"other"}`, `{"project":"demoproj01","extra":1}`} {
		code, body = e.call("PUT", base+sid+"/upsun", bad)
		must(t, 400, code, body)
	}
	code, body = e.call("PUT", base+sid+"/upsun", `{"project":"demoproj01"}`)
	must(t, 200, code, body)
	if !strings.Contains(body, `"environment":"main"`) {
		t.Fatal(body)
	}

	code, body = e.call("GET", base+sid+"/threats?window=1h", "")
	must(t, 200, code, body)
	var rep threatReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	find := func(rows []threatRow, key string) *threatRow {
		for i := range rows {
			if rows[i].Key == key {
				return &rows[i]
			}
		}
		return nil
	}
	if rep.Source != "upsun" || rep.Total < 400 || rep.PrevTotal == 0 || len(rep.Sources) != 1 || len(rep.Timeline) < 60 {
		t.Fatalf("report: %+v", rep)
	}
	if r := find(rep.Top["ua"], probe); r == nil || !r.New || !r.Unusual {
		t.Fatalf("probe UA: %+v", rep.Top["ua"])
	}
	if r := find(rep.Top["path"], "/wp-login.php"); r == nil || !r.New {
		t.Fatalf("paths: %+v", rep.Top["path"])
	}
	if r := find(rep.Top["net"], "198.51.100.0/24"); r == nil || r.Count < 232 || r.Count > 248 { // 60 steps of 4 probes, give or take one at the edges
		t.Fatalf("nets: %+v", rep.Top["net"])
	}
	if r := find(rep.Top["ua"], "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"); r == nil || r.New || r.Unusual {
		t.Fatalf("steady bot must not be new: %+v", r)
	}
	if find(rep.Top["status"], "4XX") == nil || find(rep.Unusual, probe) == nil {
		t.Fatalf("status/unusual: %+v %+v", rep.Top["status"], rep.Unusual)
	}

	// Status filter, and the 24 h window outlives Upsun's retention for its baseline.
	code, body = e.call("GET", base+sid+"/threats?window=1h&codes=404", "")
	must(t, 200, code, body)
	rep = threatReport{}
	_ = json.Unmarshal([]byte(body), &rep)
	if r := find(rep.Top["status"], "2XX"); r != nil || find(rep.Top["status"], "4XX") == nil {
		t.Fatalf("404 filter: %+v", rep.Top["status"])
	}
	code, body = e.call("GET", base+sid+"/threats?window=1h&codes=4xx", "") // sent as codes[], Upsun answers 500 to code_slots[]
	must(t, 200, code, body)
	rep = threatReport{}
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Source != "upsun" || find(rep.Top["status"], "2XX") != nil || find(rep.Top["path"], "/wp-login.php") == nil {
		t.Fatalf("4xx filter: %s", body)
	}
	code, body = e.call("GET", base+sid+"/threats?codes=200", "")
	must(t, 400, code, body)
	code, body = e.call("GET", base+sid+"/threats?window=24h", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "keeps HTTP metrics") {
		t.Fatal(body)
	}

	// The prompt describes the source.
	code, body = e.call("GET", base+sid+"/threats/prompt?window=1h", "")
	must(t, 200, code, body)
	if !strings.Contains(body, "Upsun") || !strings.Contains(body, "BarProbe/3.0") || strings.Contains(body, "Next-Gen WAF already blocks") {
		t.Fatal(body)
	}

	// A service with NGWAF and a link uses NGWAF and offers the switch.
	code, body = e.call("PUT", base+sidOther+"/upsun", `{"project":"demoproj01","environment":"main"}`)
	must(t, 200, code, body)
	code, body = e.call("GET", base+sidOther+"/threats", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"source":"ngwaf"`) || !strings.Contains(body, `"sources":["ngwaf","upsun"]`) {
		t.Fatal(body[:300])
	}
	code, body = e.call("GET", base+sidOther+"/threats?source=upsun", "")
	must(t, 200, code, body)
	if !strings.Contains(body, `"source":"upsun"`) || !strings.Contains(body, `"sources":["ngwaf","upsun"]`) {
		t.Fatal(body[:300])
	}
	code, body = e.call("GET", base+sidOther+"/threats?source=x", "")
	must(t, 400, code, body)

	// Linking is app configuration: allowed on read-only accounts, but only
	// for their services and only with account management.
	ro := e.addAccount(`{"name":"RO","token":"tok","read_only":true,"service_ids":["` + sid + `"]}`)
	code, body = e.call("PUT", "/api/accounts/"+ro+"/services/"+sid+"/upsun", `{"project":"demoproj01"}`)
	must(t, 200, code, body)
	code, body = e.call("PUT", "/api/accounts/"+ro+"/services/"+sidOther+"/upsun", `{"project":"demoproj01"}`)
	must(t, 403, code, body)
	code, body = e.call("PUT", base+sidOther+"/upsun", `{"project":""}`)
	must(t, 200, code, body)
	if !strings.Contains(body, `"linked":false`) {
		t.Fatal(body)
	}

	// Links and the token survive a restart.
	s2, err := OpenStore(e.dir, NewFileVault(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	if l, ok := s2.UpsunLink(sid); !ok || l.Environment != "main" {
		t.Fatalf("link not kept: %+v", l)
	}
	if tok, err := s2.UpsunToken(); err != nil || tok != upTok {
		t.Fatalf("token not kept: %v", err)
	}

	// An env-defined token cannot be changed in the UI.
	e.store.SetUpsunStatic("env-token")
	code, body = e.call("PUT", "/api/upsun", `{"token":""}`)
	must(t, 400, code, body)

	m := setup(t, Options{CanManage: false})
	code, body = m.call("PUT", "/api/upsun", `{"token":"x"}`)
	must(t, 403, code, body)
}
