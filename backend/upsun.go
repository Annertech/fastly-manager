package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Upsun as a second data source for the Threats page. Services behind Upsun's
// managed Fastly run the WAF through the older Signal Sciences edge
// integration, whose data a Fastly token cannot read. Upsun's own
// observability API has top lists of URLs, client IPs and User-Agents per
// environment, for requests that reached the application (cache hits are not
// in it). The app reads them with one Upsun API token (a person's, from the
// Upsun console) and a link from each Fastly service to an Upsun project and
// environment.
//
// Only these Upsun endpoints are called, all GET except the token exchange:
//   POST {auth}/oauth2/token (grant_type=api_token)
//   GET  {api}/projects/{project}
//   GET  {api}/projects/{project}/environments/{env}/observability
//   GET  {api}/projects/{project}/environments/{env}/observability/http/breakdown/{urls,ips,user-agents}
// The token travels only to the auth host; the API gets the short-lived
// bearer token it returns.

const upsunVaultID = "upsun" // not a valid account ID (those are 16 hex digits)

var (
	reUpsunProject = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	reUpsunEnv     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// UpsunLink ties a Fastly service to an Upsun project environment.
type UpsunLink struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
}

type upsunState struct {
	path      string
	tokenHint string               // stored token, "" = none
	links     map[string]UpsunLink // Fastly service ID -> link
	static    string               // from UPSUN_API_TOKEN, memory only
	cache     string
}

type upsunFile struct {
	TokenHint string               `json:"token_hint"`
	Links     map[string]UpsunLink `json:"links"`
}

func (s *Store) loadUpsun(dir string) error {
	s.upsun = upsunState{path: filepath.Join(dir, "upsun.json"), links: map[string]UpsunLink{}}
	b, err := os.ReadFile(s.upsun.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f upsunFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("%s: %w", s.upsun.path, err)
	}
	s.upsun.tokenHint = f.TokenHint
	for sid, l := range f.Links {
		if reSIDFull.MatchString(sid) && reUpsunProject.MatchString(l.Project) && reUpsunEnv.MatchString(l.Environment) {
			s.upsun.links[sid] = l
		}
	}
	return nil
}

func (s *Store) saveUpsunLocked() error {
	return writeJSONFile(s.upsun.path, upsunFile{TokenHint: s.upsun.tokenHint, Links: s.upsun.links})
}

// SetUpsunStatic sets an Upsun token that exists only for this process (env var).
func (s *Store) SetUpsunStatic(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsun.static = strings.TrimSpace(tok)
}

// UpsunStatus says whether an Upsun token is configured, never the token.
type UpsunStatus struct {
	Configured bool   `json:"configured"`
	TokenHint  string `json:"token_hint"`
	FromEnv    bool   `json:"from_env"` // set by UPSUN_API_TOKEN, not editable in the UI
}

func (s *Store) UpsunStatus() UpsunStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsun.static != "" {
		return UpsunStatus{Configured: true, TokenHint: hint(s.upsun.static), FromEnv: true}
	}
	return UpsunStatus{Configured: s.upsun.tokenHint != "", TokenHint: s.upsun.tokenHint}
}

// UpsunToken returns the Upsun API token, or "" when none is configured.
func (s *Store) UpsunToken() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsun.static != "" {
		return s.upsun.static, nil
	}
	if s.upsun.tokenHint == "" {
		return "", nil
	}
	if s.upsun.cache != "" {
		return s.upsun.cache, nil
	}
	t, err := s.vault.Get(upsunVaultID)
	if err != nil {
		return "", fmt.Errorf("cannot read the Upsun token from %s: %w", s.vault.Kind(), err)
	}
	s.upsun.cache = t
	return t, nil
}

func (s *Store) SetUpsunToken(tok string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsun.static != "" {
		return errors.New("the Upsun token comes from the UPSUN_API_TOKEN environment variable and cannot be changed here")
	}
	if tok == "" {
		if err := s.vault.Delete(upsunVaultID); err != nil {
			return fmt.Errorf("cannot remove the Upsun token from %s: %w", s.vault.Kind(), err)
		}
		s.upsun.cache, s.upsun.tokenHint = "", ""
		return s.saveUpsunLocked()
	}
	if err := s.vault.Set(upsunVaultID, tok); err != nil {
		return fmt.Errorf("cannot store the Upsun token in %s: %w", s.vault.Kind(), err)
	}
	s.upsun.cache, s.upsun.tokenHint = tok, hint(tok)
	return s.saveUpsunLocked()
}

func (s *Store) UpsunLink(sid string) (UpsunLink, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.upsun.links[sid]
	return l, ok
}

// SetUpsunLink links a service; an empty project removes the link.
func (s *Store) SetUpsunLink(sid string, l UpsunLink) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.Project == "" {
		delete(s.upsun.links, sid)
	} else {
		s.upsun.links[sid] = l
	}
	return s.saveUpsunLocked()
}

// ---------- Upsun HTTP ----------

type upsunAuth struct {
	mu     sync.Mutex
	tok    string // the API token the bearer was made from
	bearer string
	exp    time.Time
	retent map[string]upsunRetention // project|env -> entrypoint data, cached
}

type upsunRetention struct {
	at      time.Time
	minutes int
	envType string
}

// upsunError is a non-2xx answer from Upsun.
type upsunError struct {
	code int
	msg  string
}

func (e *upsunError) Error() string {
	switch e.code {
	case http.StatusUnauthorized:
		return "Upsun refused the API token (401): " + e.msg
	case http.StatusForbidden:
		return "Upsun returned 403: the project or environment does not exist, or the token's user may not read it"
	case http.StatusNotFound:
		return "Upsun returned 404: no such project or environment"
	}
	return fmt.Sprintf("Upsun returned %d: %s", e.code, e.msg)
}

func upsunMsg(b []byte) string {
	var e struct {
		Title       string            `json:"title"`
		Message     string            `json:"message"`
		Error       string            `json:"error"`
		Description string            `json:"error_description"`
		Detail      string            `json:"detail"`
		Violations  map[string]string `json:"violations"`
	}
	if json.Unmarshal(b, &e) == nil {
		parts := []string{}
		for _, s := range []string{e.Title, e.Message, e.Error, e.Description, e.Detail} {
			if s != "" {
				parts = append(parts, s)
			}
		}
		keys := make([]string, 0, len(e.Violations))
		for k := range e.Violations {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, k+": "+e.Violations[k])
		}
		if len(parts) > 0 {
			return cleanText(strings.Join(parts, "; "))
		}
	}
	if len(b) > 0 && b[0] == '<' {
		return "(HTML error page)"
	}
	return cleanText(string(b))
}

// upsunBearer exchanges the API token for a bearer token, cached until a
// minute before it expires (Upsun gives 15 minutes).
func (p *API) upsunBearer(force bool) (string, error) {
	tok, err := p.store.UpsunToken()
	if err != nil {
		return "", err
	}
	if tok == "" {
		return "", errors.New("no Upsun API token is configured")
	}
	p.upsunAuth.mu.Lock()
	defer p.upsunAuth.mu.Unlock()
	if !force && p.upsunAuth.tok == tok && p.upsunAuth.bearer != "" && time.Now().Before(p.upsunAuth.exp) {
		return p.upsunAuth.bearer, nil
	}
	b, exp, err := p.upsunExchange(tok)
	if err != nil {
		return "", err
	}
	p.upsunAuth.tok, p.upsunAuth.bearer, p.upsunAuth.exp = tok, b, time.Now().Add(exp-time.Minute)
	return b, nil
}

func (p *API) upsunExchange(tok string) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"api_token"}, "api_token": {tok}}
	req, err := http.NewRequest("POST", p.opts.UpsunAuthURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.SetBasicAuth("platform-api-user", "")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "fastman/2.0")
	resp, err := p.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("Upsun auth unreachable: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		if code == http.StatusBadRequest {
			code = http.StatusUnauthorized // an unknown or revoked token
		}
		return "", 0, &upsunError{code, upsunMsg(b)}
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.AccessToken == "" {
		return "", 0, errors.New("Upsun auth sent no access token")
	}
	if out.ExpiresIn < 120 {
		out.ExpiresIn = 120
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// upsunGet calls one Upsun API path (built here, never taken from the UI).
func (p *API) upsunGet(path string, q url.Values, out any) error {
	full := p.opts.UpsunAPIURL + path
	if len(q) > 0 {
		full += "?" + q.Encode()
	}
	for try := 0; try < 2; try++ {
		bearer, err := p.upsunBearer(try > 0)
		if err != nil {
			return err
		}
		req, err := http.NewRequest("GET", full, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "fastman/2.0")
		resp, err := p.client.Do(req)
		if err != nil {
			return fmt.Errorf("Upsun API unreachable: %w", err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && try == 0 {
			continue // bearer expired early: get a new one once
		}
		if resp.StatusCode != http.StatusOK {
			return &upsunError{resp.StatusCode, upsunMsg(b)}
		}
		return json.Unmarshal(b, out)
	}
	return &upsunError{http.StatusUnauthorized, "the bearer token was refused"}
}

func upsunEnvPath(l UpsunLink) string {
	return "/projects/" + url.PathEscape(l.Project) + "/environments/" + url.PathEscape(l.Environment) + "/observability"
}

// upsunRetentionFor reads the observability entrypoint: it proves access and
// says how long HTTP metrics are kept. Cached for 10 minutes.
func (p *API) upsunRetentionFor(l UpsunLink) (upsunRetention, error) {
	key := l.Project + "|" + l.Environment
	p.upsunAuth.mu.Lock()
	if r, ok := p.upsunAuth.retent[key]; ok && time.Since(r.at) < 10*time.Minute {
		p.upsunAuth.mu.Unlock()
		return r, nil
	}
	p.upsunAuth.mu.Unlock()
	var ep struct {
		EnvironmentType string `json:"environment_type"`
		DataRetention   struct {
			HTTP struct {
				RetentionPeriod int `json:"retention_period"`
			} `json:"http_traffic"`
		} `json:"data_retention"`
	}
	if err := p.upsunGet(upsunEnvPath(l), nil, &ep); err != nil {
		return upsunRetention{}, err
	}
	r := upsunRetention{at: time.Now(), minutes: ep.DataRetention.HTTP.RetentionPeriod, envType: ep.EnvironmentType}
	if r.minutes <= 0 {
		r.minutes = 24 * 60
	}
	p.upsunAuth.mu.Lock()
	if p.upsunAuth.retent == nil {
		p.upsunAuth.retent = map[string]upsunRetention{}
	}
	p.upsunAuth.retent[key] = r
	p.upsunAuth.mu.Unlock()
	return r, nil
}

// ---------- routes ----------

func (p *API) upsunInfo(sid string) map[string]any {
	l, linked := p.store.UpsunLink(sid)
	out := map[string]any{"token": p.store.UpsunStatus(), "can_manage": p.opts.CanManage, "linked": linked}
	if linked {
		out["link"] = l
	}
	return out
}

// GET /api/upsun, PUT /api/upsun {"token": "..."} (empty token removes it).
func (p *API) upsunToken(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, p.store.UpsunStatus())
		return
	}
	if !p.opts.CanManage {
		writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	tok := strings.TrimSpace(in.Token)
	if tok != "" {
		if _, _, err := p.upsunExchange(tok); err != nil {
			writeErr(w, http.StatusBadRequest, "Upsun did not accept this token: "+err.Error())
			return
		}
	}
	if err := p.store.SetUpsunToken(tok); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.upsunAuth.mu.Lock()
	p.upsunAuth.bearer, p.upsunAuth.retent = "", nil
	p.upsunAuth.mu.Unlock()
	log.Printf("AUDIT upsun token set=%v", tok != "")
	writeJSON(w, http.StatusOK, p.store.UpsunStatus())
}

// GET .../services/{sid}/upsun: the link and whether a token is set.
func (p *API) serviceUpsun(w http.ResponseWriter, _ *http.Request, c svcCtx, _ []string) {
	writeJSON(w, http.StatusOK, p.upsunInfo(c.sid))
}

// PUT .../services/{sid}/upsun {"project","environment"}: link the service,
// after checking that the token can read that environment's metrics. An empty
// environment means the project's default branch. An empty project unlinks.
func (p *API) linkUpsun(w http.ResponseWriter, r *http.Request, c svcCtx, _ []string) {
	if !p.opts.CanManage {
		writeErr(w, http.StatusForbidden, "account management is disabled on this instance")
		return
	}
	var in UpsunLink
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	in.Project, in.Environment = strings.TrimSpace(in.Project), strings.TrimSpace(in.Environment)
	if in.Project != "" {
		if !reUpsunProject.MatchString(in.Project) {
			writeErr(w, http.StatusBadRequest, "the Upsun project ID has only lowercase letters and digits (see the console URL)")
			return
		}
		if in.Environment == "" {
			var proj struct {
				DefaultBranch string `json:"default_branch"`
			}
			if err := p.upsunGet("/projects/"+url.PathEscape(in.Project), nil, &proj); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			in.Environment = proj.DefaultBranch
		}
		if !reUpsunEnv.MatchString(in.Environment) {
			writeErr(w, http.StatusBadRequest, "invalid Upsun environment name")
			return
		}
		if _, err := p.upsunRetentionFor(in); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := p.store.SetUpsunLink(c.sid, in); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.threats.mu.Lock()
	p.threats.m = nil
	p.threats.mu.Unlock()
	log.Printf("AUDIT [%s] upsun link service=%s project=%q environment=%q", c.acct.Name, c.sid, in.Project, in.Environment)
	writeJSON(w, http.StatusOK, p.upsunInfo(c.sid))
}

// ---------- the Threats report from Upsun ----------

// Status filters the page offers, sent as codes[] lists. Upsun's code_slots[]
// (4XX, 5XX) answers 500 on every breakdown, so the classes are spelled out.
var upsunCodes = map[string][]string{
	"":    nil,
	"4xx": {"400", "401", "403", "404", "405", "406", "408", "409", "410", "411", "412", "413", "414", "415", "416", "421", "422", "429", "431", "444", "451", "499"},
	"5xx": {"500", "501", "502", "503", "504", "505", "507", "508", "520", "521", "522", "523", "524"},
	"403": {"403"},
	"404": {"404"},
	"429": {"429"},
}

const upsunLimit = 300 // Upsun's maximum list length

type upsunItem struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Method string `json:"method"`
	Count  int    `json:"count"`
}

type upsunBreakdown struct {
	Grain     int `json:"_grain"`
	Breakdown struct {
		Total int         `json:"total"`
		Data  []upsunItem `json:"data"`
	} `json:"breakdown"`
	Timeline struct {
		Data []map[string]json.RawMessage `json:"data"`
	} `json:"top_hits_timeline"`
}

// upsunLists is one window: counts per dimension and the per-bucket totals.
type upsunLists struct {
	total  int
	counts map[string]map[string]int // dim -> key -> count
	full   map[string]bool           // the list hit Upsun's limit
	min    map[string]int            // smallest count listed, when full
	points []upsunPoint
	status map[string]int // 2XX, 4XX ... summed over the timeline
}

type upsunPoint struct {
	t      time.Time
	total  int
	errors int
}

func (p *API) upsunWindow(l UpsunLink, from, to time.Time, codes string) (*upsunLists, error) {
	base := upsunEnvPath(l) + "/http/breakdown/"
	q := url.Values{"from": {strconv.FormatInt(from.Unix(), 10)}, "to": {strconv.FormatInt(to.Unix(), 10)},
		"limit": {strconv.Itoa(upsunLimit)}, "top_hits_count": {"15"}}
	for _, c := range upsunCodes[codes] {
		q.Add("codes[]", c)
	}
	kinds := map[string]string{"path": "urls", "ip": "ips", "ua": "user-agents"}
	res := map[string]*upsunBreakdown{}
	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for dim, kind := range kinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var b upsunBreakdown
			err := p.upsunGet(base+kind, q, &b)
			mu.Lock()
			res[dim], errs[dim] = &b, err
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, dim := range []string{"path", "ip", "ua"} {
		if errs[dim] != nil {
			return nil, errs[dim]
		}
	}
	out := &upsunLists{counts: map[string]map[string]int{}, full: map[string]bool{}, min: map[string]int{}, status: map[string]int{}}
	out.total = res["path"].Breakdown.Total
	for _, dim := range []string{"path", "ip", "ua", "net"} {
		out.counts[dim] = map[string]int{}
	}
	for dim, b := range res {
		for _, it := range b.Breakdown.Data {
			var k string
			switch dim {
			case "path":
				k = it.URL
				if i := strings.IndexByte(k, '?'); i >= 0 {
					k = k[:i]
				}
			case "ip":
				if a, err := netip.ParseAddr(it.Name); err == nil {
					a = a.Unmap()
					k = a.String()
					bits := 24
					if a.Is6() {
						bits = 48
					}
					if pfx, err := a.Prefix(bits); err == nil {
						out.counts["net"][pfx.String()] += it.Count
					}
				}
			case "ua":
				k = it.Name
				if k == "" {
					k = "(none)"
				}
			}
			if k = cleanText(k); k != "" {
				out.counts[dim][k] += it.Count
			}
		}
		if len(b.Breakdown.Data) >= upsunLimit {
			out.full[dim] = true
			out.min[dim] = b.Breakdown.Data[len(b.Breakdown.Data)-1].Count
		}
	}
	out.full["net"], out.min["net"] = out.full["ip"], out.min["ip"]
	for _, pt := range res["path"].Timeline.Data {
		t, ok := upsunTime(pt["timestamp"])
		if !ok {
			continue
		}
		var codes map[string]int
		_ = json.Unmarshal(pt["codes"], &codes)
		total := 0
		_ = json.Unmarshal(pt["_total_count"], &total)
		for k, v := range codes {
			if v > 0 {
				out.status[strings.ToUpper(k)] += v
			}
		}
		out.points = append(out.points, upsunPoint{t, total, codes["4XX"] + codes["5XX"]})
	}
	return out, nil
}

func upsunTime(raw json.RawMessage) (time.Time, bool) {
	var n int64
	if json.Unmarshal(raw, &n) == nil && n > 0 {
		return time.Unix(n, 0).UTC(), true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC(), true
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

var upsunDims = []string{"ua", "path", "ip", "net", "status"}

func (p *API) upsunReport(c svcCtx, l UpsunLink, name string, win threatWindow, codes string, fresh bool) (*threatReport, string) {
	key := "upsun|" + c.sid + "|" + l.Project + "|" + l.Environment + "|" + name + "|" + codes
	p.threats.mu.Lock()
	if hit, ok := p.threats.m[key]; ok && !fresh && time.Since(hit.at) < threatCacheTTL {
		p.threats.mu.Unlock()
		return hit.rep, ""
	}
	p.threats.mu.Unlock()

	ret, err := p.upsunRetentionFor(l)
	if err != nil {
		return nil, "Could not read Upsun HTTP metrics of " + l.Project + " / " + l.Environment + ": " + err.Error()
	}
	now := time.Now().UTC().Truncate(time.Second)
	from, prevFrom := now.Add(-win.span), now.Add(-2*win.span)
	keep := time.Duration(ret.minutes) * time.Minute
	comparable := now.Sub(prevFrom) <= keep

	var cur, prev *upsunLists
	var curErr, prevErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); cur, curErr = p.upsunWindow(l, from, now, codes) }()
	if comparable {
		wg.Add(1)
		go func() { defer wg.Done(); prev, prevErr = p.upsunWindow(l, prevFrom, from, codes) }()
	}
	wg.Wait()
	if curErr != nil {
		return nil, "Could not read Upsun HTTP metrics: " + curErr.Error()
	}

	rep := &threatReport{
		Source: "upsun", Window: name, From: from.Format(time.RFC3339), To: now.Format(time.RFC3339),
		Upsun: map[string]any{"project": l.Project, "environment": l.Environment, "environment_type": ret.envType,
			"codes": codes, "retention_hours": ret.minutes / 60},
		Total: cur.total, CheckedAt: now.Format(time.RFC3339), Top: map[string][]threatRow{}, Sample: []ngRequest{},
	}
	switch {
	case !comparable:
		rep.PrevNote = fmt.Sprintf("Upsun keeps HTTP metrics of this environment for %d hours, so the %s before this window cannot be compared.", ret.minutes/60, name)
	case prevErr != nil:
		rep.PrevNote = "The previous window could not be read, so nothing is compared: " + prevErr.Error()
	default:
		rep.PrevTotal = prev.total
	}
	compared := comparable && prevErr == nil
	for _, dim := range []string{"path", "ip", "ua", "net"} {
		if cur.full[dim] {
			rep.Truncated = true
		}
	}
	cur.counts["status"] = cur.status
	if compared {
		prev.counts["status"] = prev.status
	}

	minCount := max(3, rep.Total/50)
	for _, d := range upsunDims {
		list := make([]threatRow, 0, len(cur.counts[d]))
		for k, n := range cur.counts[d] {
			row := threatRow{Key: k, Count: n}
			if compared {
				pc, seen := prev.counts[d][k]
				if !seen && prev.full[d] {
					// Below the previous top list: at most its smallest count.
					row.Prev = prev.min[d]
				} else {
					row.Prev = pc
					row.New = !seen
				}
				row.Unusual = d != "status" && n >= minCount && (row.Prev == 0 || n >= 3*row.Prev)
			}
			list = append(list, row)
		}
		sortRows(list)
		for _, row := range list {
			if row.Unusual {
				u := row
				u.Dim = d
				rep.Unusual = append(rep.Unusual, u)
			}
		}
		if len(list) > threatTop {
			list = list[:threatTop]
		}
		rep.Top[d] = list
	}
	sortRows(rep.Unusual)
	if len(rep.Unusual) > threatTop {
		rep.Unusual = rep.Unusual[:threatTop]
	}
	if rep.Unusual == nil {
		rep.Unusual = []threatRow{}
	}
	rep.Blocked = cur.status["4XX"] + cur.status["5XX"] // shown as "errors" for this source
	if compared {
		rep.PrevBlocked = prev.status["4XX"] + prev.status["5XX"]
	}

	start := from.Truncate(win.bucket)
	nb := int(now.Sub(start)/win.bucket) + 1
	tl := make([]threatPoint, nb)
	for i := range tl {
		tl[i].T = start.Add(time.Duration(i) * win.bucket).Format(time.RFC3339)
	}
	for _, pt := range cur.points {
		if i := int(pt.t.Sub(start) / win.bucket); i >= 0 && i < nb {
			tl[i].Total += pt.total
			tl[i].Blocked += pt.errors
		}
	}
	rep.Timeline = tl

	p.threats.mu.Lock()
	if p.threats.m == nil {
		p.threats.m = map[string]threatCached{}
	}
	p.threats.m[key] = threatCached{at: time.Now(), rep: rep}
	p.threats.mu.Unlock()
	return rep, ""
}
