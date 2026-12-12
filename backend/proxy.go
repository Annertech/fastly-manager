// Package backend implements the HTTP API the UI talks to. It is shared by the
// desktop app (called in-process) and the web/Docker server.
//
// Fastly tokens never reach the UI: requests name an account ID, and the
// backend looks up that account's token and forwards a fixed allowlist of
// calls to the Fastly API.
package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CSRFHeader must be present on every API call. Browsers cannot attach custom
// headers to cross-origin requests without a CORS preflight, which is never
// approved, so other websites cannot drive this API.
const CSRFHeader = "X-Requested-By"

type Options struct {
	APIURL    string // default https://api.fastly.com
	RTURL     string // real-time stats; default https://rt.fastly.com, or APIURL when that is customised (the fake serves both)
	ReadOnly  bool   // global: block every write
	CanManage bool   // allow creating/editing/deleting accounts from the UI

	UpsunAPIURL  string // default https://api.upsun.com (set both to the fake's URL to use its demo project)
	UpsunAuthURL string // default https://auth.upsun.com
}

type API struct {
	store     *Store
	opts      Options
	client    *http.Client
	sec       secCache    // security status answers, see security.go
	threats   threatCache // Threats page answers, see threats.go
	upsunAuth upsunAuth   // Upsun bearer token and entrypoint cache, see upsun.go
}

const defaultAPIURL = "https://api.fastly.com"

func NewAPI(store *Store, opts Options) *API {
	opts.APIURL = strings.TrimRight(opts.APIURL, "/")
	if opts.APIURL == "" {
		opts.APIURL = defaultAPIURL
	}
	if opts.RTURL == "" {
		opts.RTURL = "https://rt.fastly.com"
		if opts.APIURL != defaultAPIURL {
			opts.RTURL = opts.APIURL
		}
	}
	opts.RTURL = strings.TrimRight(opts.RTURL, "/")
	// Upsun never follows a custom APIURL: a real Upsun token typed into a
	// dev setup against the fake Fastly must still reach the real Upsun.
	if opts.UpsunAPIURL == "" {
		opts.UpsunAPIURL = "https://api.upsun.com"
	}
	if opts.UpsunAuthURL == "" {
		opts.UpsunAuthURL = "https://auth.upsun.com"
	}
	opts.UpsunAPIURL = strings.TrimRight(opts.UpsunAPIURL, "/")
	opts.UpsunAuthURL = strings.TrimRight(opts.UpsunAuthURL, "/")
	return &API{store: store, opts: opts, client: &http.Client{Timeout: 60 * time.Second}}
}

type route struct {
	method   string
	re       *regexp.Regexp
	upMethod string
	upPath   string // fmt template filled with the captures after the account ID
	form     bool   // translate the JSON request body into a form body
	audit    string // non-empty: log this mutating call
}

const (
	reAcct = `([A-Za-z0-9]+)`
	reSID  = `([A-Za-z0-9]+)`
	reVer  = `([0-9]+)`
	reName = `([^/]+)`
)

var reSIDFull = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

func rt(method, pattern, upMethod, upPath string, form bool, audit string) route {
	return route{method, regexp.MustCompile("^/api/accounts/" + reAcct + "/services/" + pattern + "$"), upMethod, upPath, form, audit}
}

// Only these Fastly endpoints are reachable through the UI.
var routes = []route{
	rt("GET", reSID+`/versions`, "GET", "/service/%s/version", false, ""),
	rt("PUT", reSID+`/versions/`+reVer, "PUT", "/service/%s/version/%s", true, "update version"),
	rt("POST", reSID+`/versions/`+reVer+`/clone`, "PUT", "/service/%s/version/%s/clone", false, "clone version"),
	rt("POST", reSID+`/versions/`+reVer+`/activate`, "PUT", "/service/%s/version/%s/activate", false, "ACTIVATE version"),
	rt("GET", reSID+`/versions/`+reVer+`/validate`, "GET", "/service/%s/version/%s/validate", false, ""),
	rt("GET", reSID+`/versions/`+reVer+`/vcl`, "GET", "/service/%s/version/%s/generated_vcl", false, ""),
	rt("GET", reSID+`/versions/`+reVer+`/snippets`, "GET", "/service/%s/version/%s/snippet", false, ""),
	rt("POST", reSID+`/versions/`+reVer+`/snippets`, "POST", "/service/%s/version/%s/snippet", true, "create snippet"),
	rt("GET", reSID+`/versions/`+reVer+`/snippets/`+reName, "GET", "/service/%s/version/%s/snippet/%s", false, ""),
	rt("PUT", reSID+`/versions/`+reVer+`/snippets/`+reName, "PUT", "/service/%s/version/%s/snippet/%s", true, "update snippet"),
	rt("DELETE", reSID+`/versions/`+reVer+`/snippets/`+reName, "DELETE", "/service/%s/version/%s/snippet/%s", false, "delete snippet"),
	rt("GET", reSID+`/dynamic-snippets/`+reSID, "GET", "/service/%s/snippet/%s", false, ""),
	rt("PUT", reSID+`/dynamic-snippets/`+reSID, "PUT", "/service/%s/snippet/%s", true, "update DYNAMIC snippet (live)"),
	rt("GET", reSID+`/versions/`+reVer+`/acls`, "GET", "/service/%s/version/%s/acl", false, ""),
	rt("POST", reSID+`/versions/`+reVer+`/acls`, "POST", "/service/%s/version/%s/acl", true, "create ACL"),
	rt("DELETE", reSID+`/versions/`+reVer+`/acls/`+reName, "DELETE", "/service/%s/version/%s/acl/%s", false, "delete ACL"),
	rt("GET", reSID+`/versions/`+reVer+`/dictionaries`, "GET", "/service/%s/version/%s/dictionary", false, ""),
	rt("POST", reSID+`/versions/`+reVer+`/dictionaries`, "POST", "/service/%s/version/%s/dictionary", true, "create dictionary"),
	rt("DELETE", reSID+`/versions/`+reVer+`/dictionaries/`+reName, "DELETE", "/service/%s/version/%s/dictionary/%s", false, "delete dictionary"),
}

// svcRoute is an API endpoint with its own handler (stats, ACL entries, ...)
// instead of a plain forward. Its path starts with an account and a service.
type svcRoute struct {
	re     *regexp.Regexp
	method string
	h      func(p *API, w http.ResponseWriter, r *http.Request, c svcCtx, m []string)
	appCfg bool // changes app settings, not Fastly: gated by CanManage, allowed on read-only accounts
}

func svcRe(tail string) *regexp.Regexp {
	return regexp.MustCompile("^/api/accounts/" + reAcct + "/services/" + reSID + tail + "$")
}

var (
	reACLEntries = svcRe(`/acls/([A-Za-z0-9]{1,64})/entries`)
	reDictItems  = svcRe(`/dictionaries/([A-Za-z0-9]{1,64})/items`)
	svcRoutes    = []svcRoute{
		{svcRe(`/stats`), "GET", (*API).serviceStats, false},
		{svcRe(`/realtime/(h|[0-9]{1,12})`), "GET", (*API).serviceRealtime, false},
		{svcRe(`/activations`), "GET", (*API).serviceActivations, false},
		{reACLEntries, "GET", (*API).listACLEntries, false},
		{reACLEntries, "PATCH", (*API).updateACLEntries, false},
		{reDictItems, "GET", (*API).listDictItems, false},
		{reDictItems, "PATCH", (*API).updateDictItems, false},
		{svcRe(`/security`), "GET", (*API).serviceSecurity, false},
		{svcRe(`/threats`), "GET", (*API).serviceThreats, false},
		{svcRe(`/threats/prompt`), "GET", (*API).threatPrompt, false},
		{svcRe(`/threats/workspaces`), "GET", (*API).threatWorkspaces, false},
		{svcRe(`/upsun`), "GET", (*API).serviceUpsun, false},
		{svcRe(`/upsun`), "PUT", (*API).linkUpsun, true},
		{svcRe(`/purge`), "GET", (*API).purgeInfo, false},
		{svcRe(`/purge`), "POST", (*API).purge, false},
		{svcRe(`/purge-all`), "POST", (*API).purgeAll, false},
		{svcRe(`/versions/([0-9]{1,9})/port`), "POST", (*API).portVersion, false},
	}
)

// svcCtx is an account and one of its services, already checked.
type svcCtx struct {
	acct Account
	tok  string
	sid  string
}

var (
	reAccountServices = regexp.MustCompile(`^/api/accounts/` + reAcct + `/services$`)
	reAccount         = regexp.MustCompile(`^/api/accounts/` + reAcct + `$`)
	reAccountCheck    = regexp.MustCompile(`^/api/accounts/` + reAcct + `/check$`)
)

// Fields the UI may send to Fastly.
var allowedFormKeys = map[string]bool{
	"name": true, "type": true, "content": true, "priority": true, "dynamic": true, "comment": true,
	"write_only": true, // dictionaries
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"msg": msg})
}

func serviceAllowed(a Account, sid string) bool {
	if len(a.ServiceIDs) == 0 {
		return true
	}
	for _, s := range a.ServiceIDs {
		if s == sid {
			return true
		}
	}
	return false
}

func (p *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(CSRFHeader) == "" {
		writeErr(w, http.StatusForbidden, "missing "+CSRFHeader+" header")
		return
	}
	path := r.URL.EscapedPath()

	// ----- account management -----
	switch {
	case path == "/api/accounts" && r.Method == http.MethodGet:
		p.listAccounts(w)
		return
	case path == "/api/accounts" && r.Method == http.MethodPost:
		p.saveAccount(w, r, "")
		return
	case path == "/api/upsun" && (r.Method == http.MethodGet || r.Method == http.MethodPut):
		p.upsunToken(w, r)
		return
	case path == "/api/clients" && r.Method == http.MethodPut:
		p.setClient(w, r)
		return
	case path == "/api/token-check" && r.Method == http.MethodPost:
		if !p.opts.CanManage {
			writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
			return
		}
		var in struct{ Token string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil || strings.TrimSpace(in.Token) == "" {
			writeErr(w, http.StatusBadRequest, "token is required")
			return
		}
		p.checkToken(w, strings.TrimSpace(in.Token))
		return
	}
	if m := reAccount.FindStringSubmatch(path); m != nil {
		switch r.Method {
		case http.MethodPut:
			p.saveAccount(w, r, m[1])
		case http.MethodDelete:
			if !p.opts.CanManage {
				writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
				return
			}
			if err := p.store.Delete(m[1]); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			log.Printf("AUDIT account deleted id=%s", m[1])
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	if m := reAccountCheck.FindStringSubmatch(path); m != nil && r.Method == http.MethodPost {
		tok, err := p.store.Token(m[1])
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.checkToken(w, tok)
		return
	}

	// ----- Fastly calls on behalf of an account -----
	if m := reAccountServices.FindStringSubmatch(path); m != nil && r.Method == http.MethodGet {
		acct, tok, ok := p.resolve(w, m[1])
		if ok {
			p.listServices(w, acct, tok)
		}
		return
	}

	pathMatched := false
	for _, sr := range svcRoutes {
		m := sr.re.FindStringSubmatch(path)
		if m == nil {
			continue
		}
		pathMatched = true
		if sr.method != r.Method {
			continue
		}
		if c, ok := p.serviceCtx(w, m[1], m[2], r.Method != http.MethodGet && !sr.appCfg); ok {
			sr.h(p, w, r, c, m)
		}
		return
	}
	for _, rt := range routes {
		m := rt.re.FindStringSubmatch(path)
		if m == nil {
			continue
		}
		pathMatched = true
		if rt.method != r.Method {
			continue
		}
		acct, tok, ok := p.resolve(w, m[1])
		if !ok {
			return
		}
		if r.Method != http.MethodGet && p.readOnly(acct) {
			writeErr(w, http.StatusForbidden, "account \""+acct.Name+"\" is read-only")
			return
		}
		args := make([]any, 0, len(m)-2)
		for i, seg := range m[2:] {
			dec, err := url.PathUnescape(seg)
			if err != nil || dec == "" || dec == "." || dec == ".." || strings.Contains(dec, "/") {
				writeErr(w, http.StatusBadRequest, "invalid path segment")
				return
			}
			if i == 0 && !serviceAllowed(acct, dec) {
				writeErr(w, http.StatusForbidden, "service "+dec+" is not enabled for account \""+acct.Name+"\"")
				return
			}
			args = append(args, url.PathEscape(dec))
		}
		p.forward(w, r, rt, acct, tok, fmt.Sprintf(rt.upPath, args...))
		return
	}
	if pathMatched {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeErr(w, http.StatusNotFound, "unknown API endpoint")
}

func (p *API) readOnly(a Account) bool { return p.opts.ReadOnly || a.ReadOnly }

// serviceCtx resolves an account and checks that it may use service sid,
// and, for writes, that it is not read-only.
func (p *API) serviceCtx(w http.ResponseWriter, acctID, sid string, write bool) (svcCtx, bool) {
	acct, tok, ok := p.resolve(w, acctID)
	if !ok {
		return svcCtx{}, false
	}
	if write && p.readOnly(acct) {
		writeErr(w, http.StatusForbidden, "account \""+acct.Name+"\" is read-only")
		return svcCtx{}, false
	}
	if !reSIDFull.MatchString(sid) {
		writeErr(w, http.StatusBadRequest, "invalid service ID")
		return svcCtx{}, false
	}
	if !serviceAllowed(acct, sid) {
		writeErr(w, http.StatusForbidden, "service "+sid+" is not enabled for account \""+acct.Name+"\"")
		return svcCtx{}, false
	}
	return svcCtx{acct, tok, sid}, true
}

func (p *API) resolve(w http.ResponseWriter, id string) (Account, string, bool) {
	acct, ok := p.store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown account")
		return Account{}, "", false
	}
	tok, err := p.store.Token(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return Account{}, "", false
	}
	return acct, tok, true
}

func (p *API) listAccounts(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"accounts":   p.store.List(),
		"vault":      p.store.VaultKind(),
		"warning":    p.store.Warning,
		"can_manage": p.opts.CanManage,
	})
}

func (p *API) saveAccount(w http.ResponseWriter, r *http.Request, id string) {
	if !p.opts.CanManage {
		writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
		return
	}
	var in AccountInput
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	var (
		a   Account
		err error
	)
	if id == "" {
		a, err = p.store.Create(in)
	} else {
		a, err = p.store.Update(id, in)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("AUDIT account saved id=%s name=%q token_changed=%v", a.ID, a.Name, in.Token != "")
	writeJSON(w, http.StatusOK, a)
}

// setClient creates, edits, renames or dissolves a client (see ClientInput).
func (p *API) setClient(w http.ResponseWriter, r *http.Request) {
	if !p.opts.CanManage {
		writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
		return
	}
	var in ClientInput
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	changed, err := p.store.SetClient(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, a := range changed {
		log.Printf("AUDIT account client set id=%s name=%q client=%q env=%q", a.ID, a.Name, a.Client, a.Env)
	}
	writeJSON(w, http.StatusOK, map[string]any{"changed": changed})
}

// checkToken asks Fastly what a token is: its name, scope, service limits and
// expiry. The UI uses it to verify a token and pre-fill service IDs.
func (p *API) checkToken(w http.ResponseWriter, tok string) {
	var info struct {
		Name      string   `json:"name"`
		Scope     string   `json:"scope"`
		Services  []string `json:"services"`
		ExpiresAt *string  `json:"expires_at"`
		CreatedAt string   `json:"created_at"`
	}
	if err := p.getJSON(tok, "/tokens/self", &info); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if info.Services == nil {
		info.Services = []string{}
	}
	writeJSON(w, http.StatusOK, info)
}

func formFromJSON(r *http.Request) (string, error) {
	var in map[string]any
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		return "", fmt.Errorf("invalid JSON body: %w", err)
	}
	form := url.Values{}
	for k, v := range in {
		if !allowedFormKeys[k] {
			return "", fmt.Errorf("field %q is not allowed", k)
		}
		switch x := v.(type) {
		case nil:
		case string:
			form.Set(k, x)
		case json.Number:
			form.Set(k, x.String())
		case bool:
			if k == "write_only" { // documented as true/false; snippet flags take 1/0
				form.Set(k, strconv.FormatBool(x))
			} else {
				form.Set(k, map[bool]string{true: "1", false: "0"}[x])
			}
		default:
			return "", fmt.Errorf("field %q has an unsupported type", k)
		}
	}
	return form.Encode(), nil
}

func (p *API) upstream(tok, method, path, contentType string, body io.Reader) (*http.Response, error) {
	return p.upstreamURL(tok, method, p.opts.APIURL+path, contentType, body)
}

// upstreamURL calls a Fastly host. The token travels only as Fastly-Key.
func (p *API) upstreamURL(tok, method, fullURL, contentType string, body io.Reader) (*http.Response, error) {
	return p.upstreamH(tok, method, fullURL, nil, contentType, body)
}

// upstreamH is upstreamURL with extra request headers (e.g. Fastly-Soft-Purge).
func (p *API) upstreamH(tok, method, fullURL string, hdr http.Header, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, fullURL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Fastly-Key", tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "fastman/2.0")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return p.client.Do(req)
}

func (p *API) forward(w http.ResponseWriter, r *http.Request, rt route, acct Account, tok, upPath string) {
	var body io.Reader
	ct := ""
	if rt.form {
		enc, err := formFromJSON(r)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		body, ct = strings.NewReader(enc), "application/x-www-form-urlencoded"
	}
	resp, err := p.upstream(tok, rt.upMethod, upPath, ct, body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Fastly API unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if rt.audit != "" {
		log.Printf("AUDIT [%s] %-30s %s %s -> %d", acct.Name, rt.audit, rt.upMethod, upPath, resp.StatusCode)
	}
	if v := resp.Header.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 64<<20))
}

type serviceSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ActiveVersion int    `json:"active_version,omitempty"`
	Error         string `json:"error,omitempty"`
}

// upstreamError is a non-200 answer from Fastly. Handlers pass its status on.
type upstreamError struct {
	code int
	msg  string
}

func (e *upstreamError) Error() string { return fmt.Sprintf("Fastly returned %d: %s", e.code, e.msg) }

func (p *API) getJSON(tok, path string, out any) error {
	return p.getJSONAt(p.opts.APIURL, tok, path, out)
}

func (p *API) getJSONAt(base, tok, path string, out any) error {
	resp, err := p.upstreamURL(tok, "GET", base+path, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != http.StatusOK {
		return &upstreamError{resp.StatusCode, fastlyMsg(b)}
	}
	return json.Unmarshal(b, out)
}

// writeUpstreamErr reports a failed Fastly call: Fastly's own status when it
// answered, 502 when it could not be reached or sent something unreadable.
func writeUpstreamErr(w http.ResponseWriter, err error) {
	var ue *upstreamError
	if errors.As(err, &ue) {
		code := ue.code
		if code < 400 || code > 599 {
			code = http.StatusBadGateway
		}
		writeErr(w, code, ue.Error())
		return
	}
	writeErr(w, http.StatusBadGateway, "Fastly API: "+err.Error())
}

func fastlyMsg(b []byte) string {
	var e struct{ Msg, Detail string }
	if json.Unmarshal(b, &e) == nil && (e.Msg != "" || e.Detail != "") {
		return strings.TrimSpace(e.Msg + " " + e.Detail)
	}
	s := string(b)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// listServices returns the account's configured services, or every service
// its token can list. A token scoped to specific services usually cannot
// list; the UI then lets the user type a service ID.
func (p *API) listServices(w http.ResponseWriter, acct Account, tok string) {
	out := struct {
		Services   []serviceSummary `json:"services"`
		Restricted bool             `json:"restricted"`
		ReadOnly   bool             `json:"read_only"`
		ListError  string           `json:"list_error,omitempty"`
	}{Services: []serviceSummary{}, Restricted: len(acct.ServiceIDs) > 0, ReadOnly: p.opts.ReadOnly || acct.ReadOnly}

	if len(acct.ServiceIDs) > 0 {
		for _, id := range acct.ServiceIDs {
			var d struct {
				Name          string `json:"name"`
				ActiveVersion *struct {
					Number int `json:"number"`
				} `json:"active_version"`
			}
			s := serviceSummary{ID: id}
			if err := p.getJSON(tok, "/service/"+url.PathEscape(id)+"/details", &d); err != nil {
				s.Error = err.Error()
			} else {
				s.Name = d.Name
				if d.ActiveVersion != nil {
					s.ActiveVersion = d.ActiveVersion.Number
				}
			}
			out.Services = append(out.Services, s)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	for page := 1; page <= 50; page++ {
		var list []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Version int    `json:"version"`
		}
		if err := p.getJSON(tok, "/service?per_page=100&page="+strconv.Itoa(page), &list); err != nil {
			out.ListError = err.Error()
			break
		}
		for _, s := range list {
			out.Services = append(out.Services, serviceSummary{ID: s.ID, Name: s.Name, ActiveVersion: s.Version})
		}
		if len(list) < 100 {
			break
		}
	}
	writeJSON(w, http.StatusOK, out)
}
