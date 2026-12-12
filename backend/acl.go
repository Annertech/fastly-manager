package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ACL entries are versionless: adding or removing one changes live traffic on
// every version that uses the ACL, like a dynamic snippet. The ACL containers
// themselves are versioned and go through the plain routes in proxy.go.

const (
	aclPageSize = 100
	aclMaxPages = 100
	aclMaxOps   = 1000 // Fastly's batch limit
)

var reEntryID = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// Fastly returns some numbers as strings, so entries are passed on as raw
// JSON values, cut down to these fields.
var aclEntryFields = []string{"id", "ip", "subnet", "negated", "comment", "created_at"}

// pagedList reads every page of a Fastly list endpoint (?page=&per_page=)
// and returns the items cut down to fields.
func (p *API) pagedList(w http.ResponseWriter, tok, path string, fields []string) {
	out, err := p.fetchPaged(tok, path, fields)
	if err != nil {
		writeUpstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// fetchPaged is pagedList without the response: it returns the items.
func (p *API) fetchPaged(tok, path string, fields []string) ([]map[string]json.RawMessage, error) {
	out := []map[string]json.RawMessage{}
	for page := 1; page <= aclMaxPages; page++ {
		var list []map[string]json.RawMessage
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(aclPageSize)}}
		if err := p.getJSON(tok, path+"?"+q.Encode(), &list); err != nil {
			return nil, err
		}
		for _, e := range list {
			out = append(out, project(e, fields))
		}
		if len(list) < aclPageSize {
			break
		}
	}
	return out, nil
}

// batchPatch sends a validated JSON batch to Fastly, writes the audit line
// (detail must never contain secrets) and passes Fastly's answer on.
func (p *API) batchPatch(w http.ResponseWriter, c svcCtx, upPath, action, detail string, body []byte) {
	resp, err := p.upstream(c.tok, "PATCH", upPath, "application/json", bytes.NewReader(body))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Fastly API unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	log.Printf("AUDIT [%s] %-30s PATCH %s %s -> %d", c.acct.Name, action, upPath, detail, resp.StatusCode)
	if v := resp.Header.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

// tooMany caps a list of validation errors for the message.
func tooMany(bad []string) string {
	if len(bad) > 20 {
		bad = append(bad[:20], fmt.Sprintf("… and %d more", len(bad)-20))
	}
	return strings.Join(bad, "; ")
}

// GET .../services/{sid}/acls/{aclId}/entries: every entry, all pages.
func (p *API) listACLEntries(w http.ResponseWriter, _ *http.Request, c svcCtx, m []string) {
	p.pagedList(w, c.tok, "/service/"+url.PathEscape(c.sid)+"/acl/"+url.PathEscape(m[3])+"/entries", aclEntryFields)
}

type aclAdd struct {
	Value   string `json:"value"` // "203.0.113.7", "198.51.100.0/24", "2001:db8::/64"
	Negated bool   `json:"negated"`
	Comment string `json:"comment"`
}

type aclBatchOp struct {
	Op      string `json:"op"`
	ID      string `json:"id,omitempty"`
	IP      string `json:"ip,omitempty"`
	Subnet  *int   `json:"subnet,omitempty"`
	Negated *int   `json:"negated,omitempty"`
	Comment string `json:"comment,omitempty"`
}

// parseACLValue turns an IP or CIDR into Fastly's ip + subnet. A CIDR is
// reduced to its network address; a bare IP carries no subnet.
func parseACLValue(s string) (ip string, subnet *int, err error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", nil, fmt.Errorf("not a valid IP range")
		}
		pfx = pfx.Masked()
		bits := pfx.Bits()
		return pfx.Addr().String(), &bits, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", nil, fmt.Errorf("not a valid IP address")
	}
	return addr.String(), nil, nil
}

func cleanComment(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 255 {
		return "", fmt.Errorf("comment is longer than 255 characters")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("comment contains a control character")
		}
	}
	return s, nil
}

// PATCH .../services/{sid}/acls/{aclId}/entries with
// {"add":[{"value":"203.0.113.0/24","negated":false,"comment":"..."}],"remove":["<entry id>"]}
// becomes one Fastly batch update. Read-only accounts never get here
// (serviceCtx refuses writes for them).
func (p *API) updateACLEntries(w http.ResponseWriter, r *http.Request, c svcCtx, m []string) {
	var in struct {
		Add    []aclAdd `json:"add"`
		Remove []string `json:"remove"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	n := len(in.Add) + len(in.Remove)
	if n == 0 {
		writeErr(w, http.StatusBadRequest, "nothing to add or remove")
		return
	}
	if n > aclMaxOps {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d changes per request (got %d)", aclMaxOps, n))
		return
	}
	ops := make([]aclBatchOp, 0, n)
	var bad []string
	for _, a := range in.Add {
		ip, subnet, err := parseACLValue(a.Value)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", a.Value, err))
			continue
		}
		comment, err := cleanComment(a.Comment)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", a.Value, err))
			continue
		}
		neg := 0
		if a.Negated {
			neg = 1
		}
		ops = append(ops, aclBatchOp{Op: "create", IP: ip, Subnet: subnet, Negated: &neg, Comment: comment})
	}
	for _, id := range in.Remove {
		if !reEntryID.MatchString(id) {
			bad = append(bad, fmt.Sprintf("%q: not a valid entry ID", id))
			continue
		}
		ops = append(ops, aclBatchOp{Op: "delete", ID: id})
	}
	if len(bad) > 0 {
		writeErr(w, http.StatusBadRequest, "invalid entries: "+tooMany(bad))
		return
	}
	body, _ := json.Marshal(map[string]any{"entries": ops})
	upPath := "/service/" + url.PathEscape(c.sid) + "/acl/" + url.PathEscape(m[3]) + "/entries"
	p.batchPatch(w, c, upPath, "update ACL entries (live)", fmt.Sprintf("+%d -%d", len(in.Add), len(in.Remove)), body)
}
