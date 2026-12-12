package fakefastly

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Domains (kept per service, not per version) and cache purges. Purges
// change nothing here; they are recorded so tests can check what was sent.

// PurgeRecord is one purge the fake received.
type PurgeRecord struct {
	Kind    string // all, url or key
	Service string // empty for url purges
	Target  string // the URL (host/path?query) or the surrogate key
	Soft    bool
}

// AddDomain adds a domain to a service.
func (f *Fake) AddDomain(sid, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains[sid] = append(f.domains[sid], name)
}

// Purges returns the purges received so far.
func (f *Fake) Purges() []PurgeRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PurgeRecord(nil), f.purges...)
}

func (f *Fake) purgeID() string {
	f.seq++
	return fmt.Sprintf("108-1700000000-%07d", f.seq)
}

// purgeURL handles POST /purge/{host}/{path}. Like Fastly, it is not scoped
// to a service: the host decides which service's cache is purged.
func (f *Fake) purgeURL(w http.ResponseWriter, r *http.Request, tok TokenInfo) {
	target, err := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/purge/"))
	if err != nil {
		fail(w, 400, "Bad request", "invalid URL")
		return
	}
	host, _, _ := strings.Cut(target, "/")
	for sid, list := range f.domains {
		for _, d := range list {
			if !strings.EqualFold(d, host) {
				continue
			}
			if len(tok.Services) > 0 && !contains(tok.Services, sid) {
				fail(w, 403, "Unauthorized", "token cannot purge this service")
				return
			}
		}
	}
	f.purges = append(f.purges, PurgeRecord{Kind: "url", Target: target, Soft: r.Header.Get("Fastly-Soft-Purge") == "1"})
	writeJSON(w, 200, map[string]string{"status": "ok", "id": f.purgeID()})
}

// purgeService handles POST /service/{id}/purge_all and /service/{id}/purge.
func (f *Fake) purgeService(w http.ResponseWriter, r *http.Request, sid, what string) {
	soft := r.Header.Get("Fastly-Soft-Purge") == "1"
	if what == "purge_all" {
		f.purges = append(f.purges, PurgeRecord{Kind: "all", Service: sid})
		writeJSON(w, 200, map[string]string{"status": "ok"})
		return
	}
	var in struct {
		Keys []string `json:"surrogate_keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Keys) == 0 || len(in.Keys) > 256 {
		fail(w, 400, "Bad request", "surrogate_keys must list 1 to 256 keys")
		return
	}
	out := map[string]string{}
	for _, k := range in.Keys {
		f.purges = append(f.purges, PurgeRecord{Kind: "key", Service: sid, Target: k, Soft: soft})
		out[k] = f.purgeID()
	}
	writeJSON(w, 200, out)
}

func (f *Fake) domainList(sid string) []map[string]any {
	out := []map[string]any{}
	for _, d := range f.domains[sid] {
		out = append(out, map[string]any{"name": d, "comment": "", "service_id": sid})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
