package backend

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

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
}

func setup(t *testing.T, opts Options) *env {
	t.Helper()
	up := httptest.NewServer(fakefastly.Demo("tok"))
	t.Cleanup(up.Close)
	dir := t.TempDir()
	store, err := OpenStore(dir, NewFileVault(dir))
	if err != nil {
		t.Fatal(err)
	}
	opts.APIURL = up.URL
	assets := fstest.MapFS{"index.html": {Data: []byte("<title>Fastly Snippets</title>")}}
	s := httptest.NewServer(WebHandler(NewAPI(store, opts), assets, WebSecurity{AllowedHosts: []string{"127.0.0.1"}}))
	t.Cleanup(s.Close)
	return &env{t, s, store, dir}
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
