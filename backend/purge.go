package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// Cache purging. Three kinds, all audited:
//   - purge all:   POST /service/{id}/purge_all (always hard)
//   - single URLs: POST /purge/{host}/{path}, one call per URL
//   - surrogate keys: POST /service/{id}/purge, one batch
//
// Fastly cannot purge by pattern. A wildcard URL "host/dir/*" is turned into
// the surrogate key "fm-path:host/dir", which the "Path-prefix surrogate
// keys" snippet template (frontend/templates.js) adds to every cached object.
//
// /purge/{url} is not scoped to a service on Fastly's side, so URL purges are
// only sent for hosts that are domains of the selected service's active
// version. That keeps account service restrictions meaningful.

const (
	purgeMaxURLs   = 100  // one upstream call each
	purgeMaxKeys   = 256  // Fastly's batch limit
	purgeKeyMax    = 1024 // bytes per surrogate key
	purgeWorkers   = 8
	purgePathDepth = 4 // directory levels the snippet template tags
	// PathKeyPrefix starts the surrogate keys the path-prefix snippet adds.
	PathKeyPrefix = "fm-path:"
)

type purgeResult struct {
	Target string `json:"target"`        // what the user asked for
	Kind   string `json:"kind"`          // url, key or prefix
	Key    string `json:"key,omitempty"` // surrogate key used (key, prefix)
	OK     bool   `json:"ok"`            //
	ID     string `json:"id,omitempty"`  // Fastly purge ID
	Error  string `json:"error,omitempty"`
}

// domains returns the active version and its domain names (lower case).
func (p *API) activeDomains(c svcCtx) (int, []string, error) {
	var d struct {
		ActiveVersion *struct {
			Number int `json:"number"`
		} `json:"active_version"`
	}
	if err := p.getJSON(c.tok, "/service/"+url.PathEscape(c.sid)+"/details", &d); err != nil {
		return 0, nil, err
	}
	if d.ActiveVersion == nil {
		return 0, []string{}, nil
	}
	var list []struct {
		Name string `json:"name"`
	}
	n := d.ActiveVersion.Number
	if err := p.getJSON(c.tok, "/service/"+url.PathEscape(c.sid)+"/version/"+strconv.Itoa(n)+"/domain", &list); err != nil {
		return n, nil, err
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, strings.ToLower(x.Name))
	}
	return n, out, nil
}

// domainCovers reports whether a service domain serves host. A wildcard
// domain "*.example.com" covers one label in place of the star.
func domainCovers(domain, host string) bool {
	if domain == host {
		return true
	}
	if rest, ok := strings.CutPrefix(domain, "*."); ok {
		if label, ok := strings.CutSuffix(host, "."+rest); ok {
			return label != "" && !strings.Contains(label, ".")
		}
	}
	return false
}

// GET .../services/{sid}/purge: what the Purge page needs to know.
func (p *API) purgeInfo(w http.ResponseWriter, _ *http.Request, c svcCtx, _ []string) {
	n, domains, err := p.activeDomains(c)
	if err != nil {
		writeUpstreamErr(w, err)
		return
	}
	out := map[string]any{"active_version": n, "domains": domains, "path_keys": false, "path_keys_snippets": []string{}}
	if n > 0 {
		var snips []struct {
			Name    string  `json:"name"`
			Content *string `json:"content"`
		}
		if err := p.getJSON(c.tok, "/service/"+url.PathEscape(c.sid)+"/version/"+strconv.Itoa(n)+"/snippet", &snips); err == nil {
			names := []string{}
			for _, s := range snips {
				if s.Content != nil && strings.Contains(*s.Content, PathKeyPrefix) {
					names = append(names, s.Name)
				}
			}
			out["path_keys"], out["path_keys_snippets"] = len(names) > 0, names
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST .../services/{sid}/purge-all with {"confirm":"<service id>"}.
func (p *API) purgeAll(w http.ResponseWriter, r *http.Request, c svcCtx, _ []string) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<12))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Confirm != c.sid {
		writeErr(w, http.StatusBadRequest, `purge all needs {"confirm":"<service id>"} naming this service`)
		return
	}
	upPath := "/service/" + url.PathEscape(c.sid) + "/purge_all"
	resp, err := p.upstreamH(c.tok, "POST", p.opts.APIURL+upPath, nil, "", nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Fastly API unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	log.Printf("AUDIT [%s] %-30s POST %s -> %d", c.acct.Name, "PURGE ALL", upPath, resp.StatusCode)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		writeUpstreamErr(w, &upstreamError{resp.StatusCode, fastlyMsg(b)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// purgeTarget is a parsed URL or wildcard from the request.
type purgeTarget struct {
	raw    string
	host   string
	cached string // host + escaped path (+ %3F + query): the /purge/ path
	key    string // wildcard: the surrogate key
}

// Characters kept as they are in the query part of /purge/{url}.
func queryByteOK(b byte) bool {
	return b < 0x80 && (unicode.IsLetter(rune(b)) || unicode.IsDigit(rune(b)) || strings.IndexByte("-._~!$&'()*+,;=:@/%", b) >= 0)
}

// parsePurgeURL accepts "https://host/path?q", "host/path" or a wildcard
// "host/dir/*" (a trailing "/*" after at most purgePathDepth directories).
func parsePurgeURL(raw string) (purgeTarget, error) {
	t := purgeTarget{raw: raw}
	s := strings.TrimSpace(raw)
	if s == "" {
		return t, fmt.Errorf("empty URL")
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return t, fmt.Errorf("URL contains spaces or control characters (encode them, e.g. %%20)")
	}
	if strings.HasPrefix(s, "//") {
		s = "https:" + s
	} else if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return t, fmt.Errorf("not a URL: %v", err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return t, fmt.Errorf("only http and https URLs can be purged")
	case u.User != nil:
		return t, fmt.Errorf("URL must not contain a user name or password")
	case u.Port() != "":
		return t, fmt.Errorf("URL must not contain a port")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return t, fmt.Errorf("URL must not contain a #fragment (it never reaches the cache)")
	}
	t.host = strings.ToLower(u.Hostname())
	if t.host == "" || strings.ContainsAny(t.host, "*/%") {
		return t, fmt.Errorf("URL needs a host name (wildcards only work in the path)")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if strings.Contains(path, "*") || strings.Contains(u.RawQuery, "*") {
		prefix, ok := strings.CutSuffix(path, "/*")
		if !ok || strings.Contains(prefix, "*") || u.RawQuery != "" || u.ForceQuery {
			return t, fmt.Errorf("Fastly cannot purge by pattern: only a trailing /* works, as in host/dir/*")
		}
		segs := 0
		if prefix != "" {
			segs = strings.Count(prefix, "/")
			if strings.Contains(prefix+"/", "//") {
				return t, fmt.Errorf("wildcard path has an empty directory")
			}
		}
		if segs > purgePathDepth {
			return t, fmt.Errorf("wildcards work up to %d directories deep (host/a/b/c/d/*)", purgePathDepth)
		}
		t.key = PathKeyPrefix + t.host + prefix
		if len(t.key) > purgeKeyMax {
			return t, fmt.Errorf("wildcard is too long for a surrogate key")
		}
		return t, nil
	}
	t.cached = t.host + path
	if u.RawQuery != "" || u.ForceQuery {
		for i := 0; i < len(u.RawQuery); i++ {
			if !queryByteOK(u.RawQuery[i]) && u.RawQuery[i] != '?' {
				return t, fmt.Errorf("query string has a character that must be percent-encoded: %q", u.RawQuery[i])
			}
		}
		// The ? must not end the API path, so it travels encoded.
		t.cached += "%3F" + strings.ReplaceAll(u.RawQuery, "?", "%3F")
	}
	return t, nil
}

func validSurrogateKey(k string) error {
	switch {
	case k == "":
		return fmt.Errorf("empty key")
	case len(k) > purgeKeyMax:
		return fmt.Errorf("key is longer than %d bytes", purgeKeyMax)
	case strings.IndexFunc(k, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII }) >= 0:
		return fmt.Errorf("key must be printable ASCII without spaces")
	}
	return nil
}

// POST .../services/{sid}/purge with {"urls":[...],"keys":[...],"soft":true}.
// Every target is validated before anything is purged. The answer lists a
// result per target; a failed target does not stop the others.
func (p *API) purge(w http.ResponseWriter, r *http.Request, c svcCtx, _ []string) {
	var in struct {
		URLs []string `json:"urls"`
		Keys []string `json:"keys"`
		Soft bool     `json:"soft"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if len(in.URLs)+len(in.Keys) == 0 {
		writeErr(w, http.StatusBadRequest, "nothing to purge")
		return
	}
	if len(in.URLs) > purgeMaxURLs {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d URLs per request (got %d)", purgeMaxURLs, len(in.URLs)))
		return
	}

	var bad []string
	var urls []purgeTarget
	keys := []string{}        // surrogate keys to send, unique
	keyOf := map[string]int{} // key -> index in keys
	var results []purgeResult
	addKey := func(target, kind, k string) {
		if _, ok := keyOf[k]; !ok {
			keyOf[k] = len(keys)
			keys = append(keys, k)
		}
		results = append(results, purgeResult{Target: target, Kind: kind, Key: k})
	}
	for _, raw := range in.URLs {
		t, err := parsePurgeURL(raw)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", raw, err))
			continue
		}
		if t.key != "" {
			addKey(t.raw, "prefix", t.key)
		} else {
			urls = append(urls, t)
		}
	}
	for _, k := range in.Keys {
		if err := validSurrogateKey(k); err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", k, err))
			continue
		}
		addKey(k, "key", k)
	}
	if len(bad) > 0 {
		writeErr(w, http.StatusBadRequest, "cannot purge: "+tooMany(bad))
		return
	}
	if len(keys) > purgeMaxKeys {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d surrogate keys per request (got %d)", purgeMaxKeys, len(keys)))
		return
	}
	if len(urls) > 0 {
		_, domains, err := p.activeDomains(c)
		if err != nil {
			writeUpstreamErr(w, err)
			return
		}
		for _, t := range urls {
			ok := false
			for _, d := range domains {
				ok = ok || domainCovers(d, t.host)
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("%s is not a domain of this service's active version", t.host))
			}
		}
		if len(bad) > 0 {
			writeErr(w, http.StatusBadRequest, "cannot purge: "+tooMany(bad))
			return
		}
	}

	var hdr http.Header
	mode := "hard"
	if in.Soft {
		hdr, mode = http.Header{"Fastly-Soft-Purge": {"1"}}, "soft"
	}

	urlResults := make([]purgeResult, len(urls))
	var wg sync.WaitGroup
	sem := make(chan struct{}, purgeWorkers)
	for i, t := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			urlResults[i] = p.purgeURL(c, t, hdr, mode)
		}()
	}

	if len(keys) > 0 {
		ids, err := p.purgeKeys(c, keys, hdr, mode)
		for i := range results {
			if err != nil {
				results[i].Error = err.Error()
			} else if id, ok := ids[results[i].Key]; ok {
				results[i].OK, results[i].ID = true, id
			} else {
				results[i].Error = "Fastly did not confirm this key"
			}
		}
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"soft": in.Soft, "results": append(urlResults, results...)})
}

func (p *API) purgeURL(c svcCtx, t purgeTarget, hdr http.Header, mode string) purgeResult {
	res := purgeResult{Target: t.raw, Kind: "url"}
	upPath := "/purge/" + t.cached
	resp, err := p.upstreamH(c.tok, "POST", p.opts.APIURL+upPath, hdr, "", nil)
	if err != nil {
		log.Printf("AUDIT [%s] %-30s POST %s -> unreachable", c.acct.Name, "purge URL ("+mode+")", upPath)
		res.Error = "Fastly API unreachable: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	log.Printf("AUDIT [%s] %-30s POST %s -> %d", c.acct.Name, "purge URL ("+mode+")", upPath, resp.StatusCode)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		res.Error = (&upstreamError{resp.StatusCode, fastlyMsg(b)}).Error()
		return res
	}
	var out struct {
		Status string `json:"status"`
		ID     string `json:"id"`
	}
	_ = json.Unmarshal(b, &out)
	res.OK, res.ID = true, out.ID
	return res
}

// purgeKeys sends one batch and returns Fastly's key -> purge ID map.
func (p *API) purgeKeys(c svcCtx, keys []string, hdr http.Header, mode string) (map[string]string, error) {
	upPath := "/service/" + url.PathEscape(c.sid) + "/purge"
	body, _ := json.Marshal(map[string]any{"surrogate_keys": keys})
	resp, err := p.upstreamH(c.tok, "POST", p.opts.APIURL+upPath, hdr, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("AUDIT [%s] %-30s POST %s keys=%s -> unreachable", c.acct.Name, "purge keys ("+mode+")", upPath, auditKeys(keys))
		return nil, fmt.Errorf("Fastly API unreachable: %w", err)
	}
	defer resp.Body.Close()
	log.Printf("AUDIT [%s] %-30s POST %s keys=%s -> %d", c.acct.Name, "purge keys ("+mode+")", upPath, auditKeys(keys), resp.StatusCode)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamError{resp.StatusCode, fastlyMsg(b)}
	}
	ids := map[string]string{}
	if err := json.Unmarshal(b, &ids); err != nil {
		return nil, fmt.Errorf("unexpected answer from Fastly: %v", err)
	}
	return ids, nil
}
