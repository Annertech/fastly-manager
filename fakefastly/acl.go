package fakefastly

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ACLs: the container is versioned (each version lists the ACLs it has), the
// entries are not (they live per ACL id and every version that has the ACL
// sees the same entries).

type aclRef struct {
	ID        string
	Name      string
	CreatedAt string
}

// ACLEntry mirrors the fields of a Fastly ACL entry the app reads.
type ACLEntry struct {
	ID        string `json:"id"`
	ACLID     string `json:"acl_id"`
	ServiceID string `json:"service_id"`
	IP        string `json:"ip"`
	Subnet    *int   `json:"subnet"`
	Negated   string `json:"negated"`
	Comment   string `json:"comment"`
	CreatedAt string `json:"created_at"`
}

// AddACL adds an ACL to a version and returns its id.
func (f *Fake) AddACL(sid string, version int, name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addACLLocked(f.services[sid].versions[version-1], name)
}

func (f *Fake) addACLLocked(v *Version, name string) string {
	f.seq++
	id := fmt.Sprintf("acl%06dXyZ", f.seq)
	v.acls = append(v.acls, aclRef{ID: id, Name: name, CreatedAt: now()})
	f.aclEntries[id] = []*ACLEntry{}
	return id
}

// AddACLEntry adds an entry; subnet < 0 means none.
func (f *Fake) AddACLEntry(sid, aclID, ip string, subnet int, negated bool, comment string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var sp *int
	if subnet >= 0 {
		sp = &subnet
	}
	f.addEntryLocked(sid, aclID, ip, sp, negated, comment)
}

func (f *Fake) addEntryLocked(sid, aclID, ip string, subnet *int, negated bool, comment string) {
	f.seq++
	e := &ACLEntry{ID: fmt.Sprintf("ent%06dQwE", f.seq), ACLID: aclID, ServiceID: sid, IP: ip, Subnet: subnet, Negated: "0", Comment: comment, CreatedAt: now()}
	if negated {
		e.Negated = "1"
	}
	f.aclEntries[aclID] = append(f.aclEntries[aclID], e)
}

func aclJSON(sid string, v *Version, a aclRef) map[string]any {
	return map[string]any{"id": a.ID, "name": a.Name, "service_id": sid, "version": strconv.Itoa(v.Number), "created_at": a.CreatedAt}
}

// /service/{sid}/version/{v}/acl[/{name}]
func (f *Fake) aclHandler(w http.ResponseWriter, r *http.Request, sid string, v *Version, rest []string, locked func() bool) {
	switch {
	case len(rest) == 0 && r.Method == "GET":
		out := []map[string]any{}
		for _, a := range v.acls {
			out = append(out, aclJSON(sid, v, a))
		}
		writeJSON(w, 200, out)
	case len(rest) == 0 && r.Method == "POST":
		if locked() {
			return
		}
		name := r.PostForm.Get("name")
		if name == "" {
			fail(w, 400, "Bad request", "name is required")
			return
		}
		for _, a := range v.acls {
			if a.Name == name {
				fail(w, 409, "Duplicate record", "an ACL with that name already exists")
				return
			}
		}
		f.addACLLocked(v, name)
		writeJSON(w, 200, aclJSON(sid, v, v.acls[len(v.acls)-1]))
	case len(rest) == 1 && (r.Method == "GET" || r.Method == "DELETE"):
		for i, a := range v.acls {
			if a.Name != rest[0] {
				continue
			}
			if r.Method == "GET" {
				writeJSON(w, 200, aclJSON(sid, v, a))
				return
			}
			if locked() {
				return
			}
			v.acls = append(v.acls[:i], v.acls[i+1:]...)
			writeJSON(w, 200, map[string]string{"status": "ok"})
			return
		}
		fail(w, 404, "Record not found", "ACL not found")
	default:
		fail(w, 404, "Record not found", "")
	}
}

func serviceHasACL(svc *service, id string) bool {
	for _, v := range svc.versions {
		for _, a := range v.acls {
			if a.ID == id {
				return true
			}
		}
	}
	return false
}

// /service/{sid}/acl/{id}/entries: GET (paged) and PATCH (batch).
func (f *Fake) aclEntriesHandler(w http.ResponseWriter, r *http.Request, sid string, svc *service, id string) {
	if !serviceHasACL(svc, id) {
		fail(w, 404, "Record not found", "ACL not found")
		return
	}
	switch r.Method {
	case "GET":
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if page < 1 {
			page = 1
		}
		if per < 1 || per > 100 {
			per = 100
		}
		all := f.aclEntries[id]
		lo, hi := (page-1)*per, page*per
		if lo > len(all) {
			lo = len(all)
		}
		if hi > len(all) {
			hi = len(all)
		}
		writeJSON(w, 200, all[lo:hi])
	case "PATCH":
		var in struct {
			Entries []struct {
				Op      string `json:"op"`
				ID      string `json:"id"`
				IP      string `json:"ip"`
				Subnet  *int   `json:"subnet"`
				Negated *int   `json:"negated"`
				Comment string `json:"comment"`
			} `json:"entries"`
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			fail(w, 415, "Unsupported Media Type", "batch updates take application/json")
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			fail(w, 400, "Bad request", "invalid JSON")
			return
		}
		if len(in.Entries) == 0 || len(in.Entries) > 1000 {
			fail(w, 400, "Bad request", "between 1 and 1000 entries per batch")
			return
		}
		// Validate everything first so a batch applies all or nothing.
		existing := map[string]bool{}
		ids := map[string]bool{}
		for _, e := range f.aclEntries[id] {
			existing[entryKey(e.IP, e.Subnet)] = true
			ids[e.ID] = true
		}
		for _, e := range in.Entries {
			switch e.Op {
			case "create":
				if net.ParseIP(e.IP) == nil {
					fail(w, 400, "Bad request", "invalid ip "+e.IP)
					return
				}
				if existing[entryKey(e.IP, e.Subnet)] {
					fail(w, 400, "Duplicate record", "entry "+e.IP+" already exists")
					return
				}
				existing[entryKey(e.IP, e.Subnet)] = true
			case "delete":
				if !ids[e.ID] {
					fail(w, 404, "Record not found", "entry "+e.ID+" not found")
					return
				}
			default:
				fail(w, 400, "Bad request", "unsupported op "+e.Op)
				return
			}
		}
		for _, e := range in.Entries {
			if e.Op == "create" {
				f.addEntryLocked(sid, id, e.IP, e.Subnet, e.Negated != nil && *e.Negated == 1, e.Comment)
				continue
			}
			list := f.aclEntries[id]
			for i, x := range list {
				if x.ID == e.ID {
					f.aclEntries[id] = append(list[:i], list[i+1:]...)
					break
				}
			}
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	default:
		fail(w, 405, "Method not allowed", "")
	}
}

func entryKey(ip string, subnet *int) string {
	if subnet == nil {
		return ip
	}
	return ip + "/" + strconv.Itoa(*subnet)
}

func (f *Fake) aclVCL(a aclRef) string {
	var b strings.Builder
	fmt.Fprintf(&b, "acl %s {\n", a.Name)
	for _, e := range f.aclEntries[a.ID] {
		neg := ""
		if e.Negated == "1" {
			neg = "!"
		}
		fmt.Fprintf(&b, "  %s\"%s\"", neg, e.IP)
		if e.Subnet != nil {
			fmt.Fprintf(&b, "/%d", *e.Subnet)
		}
		b.WriteString(";")
		if e.Comment != "" {
			b.WriteString(" # " + e.Comment)
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n\n")
	return b.String()
}
