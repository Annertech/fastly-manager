package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Porting copies VCL snippets, ACLs and edge dictionaries from one service
// version into a draft version of another service, usually staging to
// production of the same client or back. The backend reads the source with
// the source account's token and writes the target with the target's token,
// so content never passes through the UI. Only endpoints that are already on
// the allowlist are used. Backends, domains and settings are never copied:
// they differ per environment.
//
// The target version must be a draft (not active, not locked). Snippets and
// containers then change nothing live until that draft is activated. ACL
// entries and dictionary items are the exception: they are shared by every
// version that has the container, so copying them into an existing container
// is live at once. Dynamic snippet content is live too and is only changed
// with update_live_dynamic.

const (
	portMaxSnippets   = 200
	portMaxContainers = 50
)

type portSide struct {
	Account string `json:"account"`
	Service string `json:"service"`
	Version int    `json:"version"`
}

type portACL struct {
	Name    string `json:"name"`
	Entries string `json:"entries"` // none | add | mirror
}

type portDict struct {
	Name  string `json:"name"`
	Items string `json:"items"` // none | upsert | mirror
}

type portRequest struct {
	Source            portSide   `json:"source"`
	Snippets          []string   `json:"snippets"`
	DeleteSnippets    []string   `json:"delete_snippets"`
	ACLs              []portACL  `json:"acls"`
	Dictionaries      []portDict `json:"dictionaries"`
	UpdateLiveDynamic bool       `json:"update_live_dynamic"`
}

type portResult struct {
	Kind   string `json:"kind"` // snippet | acl | dictionary
	Name   string `json:"name"`
	Action string `json:"action"` // created | updated | replaced | deleted | unchanged | skipped | error
	Detail string `json:"detail,omitempty"`
}

// flex reads a JSON value Fastly sends as a string or a number ("100" or 100).
type flex string

func (f *flex) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*f = ""
		return nil
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		*f = flex(s)
		return nil
	}
	*f = flex(strings.TrimSpace(string(b)))
	return nil
}

func (f flex) bool() bool { return f == "1" || f == "true" }

type portSnippet struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Priority flex    `json:"priority"`
	Dynamic  flex    `json:"dynamic"`
	Content  *string `json:"content"`
}

type portContainer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	WriteOnly flex   `json:"write_only"`
}

// validPortName accepts a snippet, ACL or dictionary name as it may appear in a path.
func validPortName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 255 || strings.Contains(s, "/") {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

func (in *portRequest) validate() error {
	if !reSIDFull.MatchString(in.Source.Service) || in.Source.Version < 1 {
		return fmt.Errorf("source needs an account, a service and a version")
	}
	if len(in.Snippets)+len(in.DeleteSnippets) > portMaxSnippets {
		return fmt.Errorf("at most %d snippets per port", portMaxSnippets)
	}
	if len(in.ACLs) > portMaxContainers || len(in.Dictionaries) > portMaxContainers {
		return fmt.Errorf("at most %d ACLs and %d dictionaries per port", portMaxContainers, portMaxContainers)
	}
	seen := map[string]bool{}
	for _, list := range [][]string{in.Snippets, in.DeleteSnippets} {
		for _, n := range list {
			if !validPortName(n) {
				return fmt.Errorf("invalid snippet name %q", n)
			}
			if seen[n] {
				return fmt.Errorf("snippet %q is listed twice", n)
			}
			seen[n] = true
		}
	}
	seen = map[string]bool{}
	for i, a := range in.ACLs {
		if !validPortName(a.Name) || seen[a.Name] {
			return fmt.Errorf("invalid or repeated ACL name %q", a.Name)
		}
		seen[a.Name] = true
		if a.Entries == "" {
			in.ACLs[i].Entries = "none"
		} else if a.Entries != "none" && a.Entries != "add" && a.Entries != "mirror" {
			return fmt.Errorf("ACL %q: entries must be none, add or mirror", a.Name)
		}
	}
	seen = map[string]bool{}
	for i, d := range in.Dictionaries {
		if !validPortName(d.Name) || seen[d.Name] {
			return fmt.Errorf("invalid or repeated dictionary name %q", d.Name)
		}
		seen[d.Name] = true
		if d.Items == "" {
			in.Dictionaries[i].Items = "none"
		} else if d.Items != "none" && d.Items != "upsert" && d.Items != "mirror" {
			return fmt.Errorf("dictionary %q: items must be none, upsert or mirror", d.Name)
		}
	}
	if len(in.Snippets)+len(in.DeleteSnippets)+len(in.ACLs)+len(in.Dictionaries) == 0 {
		return fmt.Errorf("nothing to port")
	}
	return nil
}

// porter carries one port run: both sides, the audit context and the results.
type porter struct {
	p        *API
	src, dst svcCtx
	sv, dv   int
	from     string // audit context
	results  []portResult
}

func (pt *porter) add(kind, name, action, detail string) {
	pt.results = append(pt.results, portResult{kind, name, action, detail})
}

func esc(s string) string { return url.PathEscape(s) }

func (pt *porter) srcVer() string {
	return "/service/" + esc(pt.src.sid) + "/version/" + strconv.Itoa(pt.sv)
}
func (pt *porter) dstVer() string {
	return "/service/" + esc(pt.dst.sid) + "/version/" + strconv.Itoa(pt.dv)
}

// write sends one change to the target service and logs it.
func (pt *porter) write(method, path, action, detail, contentType string, body []byte) ([]byte, error) {
	resp, err := pt.p.upstream(pt.dst.tok, method, path, contentType, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("Fastly API unreachable: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if detail != "" {
		detail = " " + detail
	}
	log.Printf("AUDIT [%s] %-30s %s %s%s (%s) -> %d", pt.dst.acct.Name, action, method, path, detail, pt.from, resp.StatusCode)
	if resp.StatusCode/100 != 2 {
		return nil, &upstreamError{resp.StatusCode, fastlyMsg(b)}
	}
	return b, nil
}

func (pt *porter) writeForm(method, path, action string, form url.Values) ([]byte, error) {
	var body []byte
	ct := ""
	if form != nil {
		body, ct = []byte(form.Encode()), "application/x-www-form-urlencoded"
	}
	return pt.write(method, path, action, "", ct, body)
}

// POST .../services/{sid}/versions/{v}/port: copy from the source in the body
// into this (draft) version. Answers 200 with per-item results; when a step
// fails it stops and adds "error", so the UI can show what was already done.
func (p *API) portVersion(w http.ResponseWriter, r *http.Request, dst svcCtx, m []string) {
	var in portRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if err := in.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	dv, err := strconv.Atoi(m[3])
	if err != nil || dv < 1 {
		writeErr(w, http.StatusBadRequest, "invalid version")
		return
	}
	src, ok := p.serviceCtx(w, in.Source.Account, in.Source.Service, false)
	if !ok {
		return
	}
	if src.acct.ID == dst.acct.ID && src.sid == dst.sid && in.Source.Version == dv {
		writeErr(w, http.StatusBadRequest, "source and target are the same version")
		return
	}
	pt := &porter{p: p, src: src, dst: dst, sv: in.Source.Version, dv: dv,
		from: fmt.Sprintf("port from %s/%s/v%d", src.acct.Name, src.sid, in.Source.Version)}

	// The target must be a draft: copying into an active or locked version would fail
	// half way, and the whole point is to review and activate it afterwards.
	var versions []struct {
		Number int  `json:"number"`
		Active bool `json:"active"`
		Locked bool `json:"locked"`
	}
	if err := p.getJSON(dst.tok, "/service/"+esc(dst.sid)+"/version", &versions); err != nil {
		writeUpstreamErr(w, err)
		return
	}
	found := false
	for _, v := range versions {
		if v.Number == dv {
			found = true
			if v.Active || v.Locked {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("target version %d is active or locked; clone it and port into the new draft", dv))
				return
			}
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("target version %d not found", dv))
		return
	}

	// Read everything first, so a bad name fails before any change.
	pl, err := pt.prepare(&in)
	if err != nil {
		var ue *upstreamError
		if errors.As(err, &ue) {
			writeUpstreamErr(w, err)
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	out := map[string]any{"results": &pt.results}
	if err := pt.run(&in, pl); err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

type portPlan struct {
	srcSnip, dstSnip map[string]portSnippet
	srcACL, dstACL   map[string]portContainer
	srcDict, dstDict map[string]portContainer
}

func byName[T any](list []T, name func(T) string) map[string]T {
	m := make(map[string]T, len(list))
	for _, x := range list {
		m[name(x)] = x
	}
	return m
}

func (pt *porter) prepare(in *portRequest) (*portPlan, error) {
	pl := &portPlan{}
	if len(in.Snippets)+len(in.DeleteSnippets) > 0 {
		var s, d []portSnippet
		if err := pt.p.getJSON(pt.src.tok, pt.srcVer()+"/snippet", &s); err != nil {
			return nil, err
		}
		if err := pt.p.getJSON(pt.dst.tok, pt.dstVer()+"/snippet", &d); err != nil {
			return nil, err
		}
		sn := func(x portSnippet) string { return x.Name }
		pl.srcSnip, pl.dstSnip = byName(s, sn), byName(d, sn)
		for _, n := range in.Snippets {
			if _, ok := pl.srcSnip[n]; !ok {
				return nil, fmt.Errorf("snippet %q is not in source v%d", n, pt.sv)
			}
		}
		for _, n := range in.DeleteSnippets {
			if _, ok := pl.dstSnip[n]; !ok {
				return nil, fmt.Errorf("snippet %q is not in target v%d", n, pt.dv)
			}
		}
	}
	cn := func(x portContainer) string { return x.Name }
	if len(in.ACLs) > 0 {
		var s, d []portContainer
		if err := pt.p.getJSON(pt.src.tok, pt.srcVer()+"/acl", &s); err != nil {
			return nil, err
		}
		if err := pt.p.getJSON(pt.dst.tok, pt.dstVer()+"/acl", &d); err != nil {
			return nil, err
		}
		pl.srcACL, pl.dstACL = byName(s, cn), byName(d, cn)
		for _, a := range in.ACLs {
			if _, ok := pl.srcACL[a.Name]; !ok {
				return nil, fmt.Errorf("ACL %q is not in source v%d", a.Name, pt.sv)
			}
		}
	}
	if len(in.Dictionaries) > 0 {
		var s, d []portContainer
		if err := pt.p.getJSON(pt.src.tok, pt.srcVer()+"/dictionary", &s); err != nil {
			return nil, err
		}
		if err := pt.p.getJSON(pt.dst.tok, pt.dstVer()+"/dictionary", &d); err != nil {
			return nil, err
		}
		pl.srcDict, pl.dstDict = byName(s, cn), byName(d, cn)
		for _, x := range in.Dictionaries {
			if _, ok := pl.srcDict[x.Name]; !ok {
				return nil, fmt.Errorf("dictionary %q is not in source v%d", x.Name, pt.sv)
			}
		}
	}
	return pl, nil
}

func (pt *porter) run(in *portRequest, pl *portPlan) error {
	for _, n := range in.Snippets {
		if err := pt.copySnippet(pl.srcSnip[n], pl.dstSnip, in.UpdateLiveDynamic); err != nil {
			pt.add("snippet", n, "error", err.Error())
			return err
		}
	}
	for _, n := range in.DeleteSnippets {
		if _, err := pt.writeForm("DELETE", pt.dstVer()+"/snippet/"+esc(n), "delete snippet", nil); err != nil {
			pt.add("snippet", n, "error", err.Error())
			return err
		}
		pt.add("snippet", n, "deleted", "")
	}
	for _, a := range in.ACLs {
		if err := pt.copyACL(pl.srcACL[a.Name], pl.dstACL, a.Entries); err != nil {
			pt.add("acl", a.Name, "error", err.Error())
			return err
		}
	}
	for _, d := range in.Dictionaries {
		if err := pt.copyDict(pl.srcDict[d.Name], pl.dstDict, d.Items); err != nil {
			pt.add("dictionary", d.Name, "error", err.Error())
			return err
		}
	}
	return nil
}

// liveContent reads a dynamic snippet's current content.
func (p *API) liveContent(tok, sid, id string) (string, error) {
	var d struct {
		Content *string `json:"content"`
	}
	if err := p.getJSON(tok, "/service/"+esc(sid)+"/snippet/"+esc(id), &d); err != nil {
		return "", err
	}
	if d.Content == nil {
		return "", nil
	}
	return *d.Content, nil
}

func (pt *porter) copySnippet(s portSnippet, dst map[string]portSnippet, updateLive bool) error {
	content := ""
	if s.Dynamic.bool() {
		c, err := pt.p.liveContent(pt.src.tok, pt.src.sid, s.ID)
		if err != nil {
			return err
		}
		content = c
	} else if s.Content != nil {
		content = *s.Content
	}
	create := func() error {
		form := url.Values{"name": {s.Name}, "type": {s.Type}, "priority": {string(s.Priority)}, "content": {content}, "dynamic": {"0"}}
		if s.Dynamic.bool() {
			form.Set("dynamic", "1")
		}
		_, err := pt.writeForm("POST", pt.dstVer()+"/snippet", "create snippet", form)
		return err
	}
	t, exists := dst[s.Name]
	switch {
	case !exists:
		if err := create(); err != nil {
			return err
		}
		pt.add("snippet", s.Name, "created", "")
	case t.Dynamic.bool() != s.Dynamic.bool():
		// The dynamic flag cannot be changed in place. The target is a draft,
		// so delete and create is safe.
		if _, err := pt.writeForm("DELETE", pt.dstVer()+"/snippet/"+esc(s.Name), "delete snippet", nil); err != nil {
			return err
		}
		if err := create(); err != nil {
			return err
		}
		pt.add("snippet", s.Name, "replaced", "dynamic flag changed")
	case !s.Dynamic.bool():
		if t.Type == s.Type && t.Priority == s.Priority && t.Content != nil && *t.Content == content {
			pt.add("snippet", s.Name, "unchanged", "")
			return nil
		}
		form := url.Values{"type": {s.Type}, "priority": {string(s.Priority)}, "content": {content}}
		if _, err := pt.writeForm("PUT", pt.dstVer()+"/snippet/"+esc(s.Name), "update snippet", form); err != nil {
			return err
		}
		pt.add("snippet", s.Name, "updated", "")
	default: // dynamic in both
		var did []string
		if t.Type != s.Type || t.Priority != s.Priority {
			form := url.Values{"type": {s.Type}, "priority": {string(s.Priority)}}
			if _, err := pt.writeForm("PUT", pt.dstVer()+"/snippet/"+esc(s.Name), "update snippet", form); err != nil {
				return err
			}
			did = append(did, "type/priority updated")
		}
		live, err := pt.p.liveContent(pt.dst.tok, pt.dst.sid, t.ID)
		if err != nil {
			return err
		}
		skipped := false
		if live != content {
			if updateLive {
				if _, err := pt.writeForm("PUT", "/service/"+esc(pt.dst.sid)+"/snippet/"+esc(t.ID), "update DYNAMIC snippet (live)", url.Values{"content": {content}}); err != nil {
					return err
				}
				did = append(did, "live content updated")
			} else {
				skipped = true
				did = append(did, "live content differs, not changed")
			}
		}
		switch {
		case len(did) == 0:
			pt.add("snippet", s.Name, "unchanged", "")
		case skipped && len(did) == 1:
			pt.add("snippet", s.Name, "skipped", did[0])
		default:
			pt.add("snippet", s.Name, "updated", strings.Join(did, ", "))
		}
	}
	return nil
}

// ensure creates a container in the target draft when it is missing and returns its ID.
func (pt *porter) ensure(kind, path string, name string, dst map[string]portContainer, form url.Values) (string, bool, error) {
	if t, ok := dst[name]; ok {
		return t.ID, false, nil
	}
	b, err := pt.writeForm("POST", pt.dstVer()+path, "create "+kind, form)
	if err != nil {
		return "", false, err
	}
	var c portContainer
	if err := json.Unmarshal(b, &c); err != nil || c.ID == "" {
		return "", false, fmt.Errorf("Fastly did not return the new %s's ID", kind)
	}
	return c.ID, true, nil
}

func chunks[T any](ops []T, n int) [][]T {
	var out [][]T
	for len(ops) > n {
		out = append(out, ops[:n])
		ops = ops[n:]
	}
	if len(ops) > 0 {
		out = append(out, ops)
	}
	return out
}

func rawStr(m map[string]json.RawMessage, k string) string {
	var f flex
	if v, ok := m[k]; ok {
		_ = f.UnmarshalJSON(v)
	}
	return string(f)
}

func aclKey(e map[string]json.RawMessage) string {
	k := rawStr(e, "ip")
	if s := rawStr(e, "subnet"); s != "" {
		k += "/" + s
	}
	return k
}

func (pt *porter) copyACL(s portContainer, dst map[string]portContainer, mode string) error {
	id, created, err := pt.ensure("ACL", "/acl", s.Name, dst, url.Values{"name": {s.Name}})
	if err != nil {
		return err
	}
	action := "unchanged"
	if created {
		action = "created"
	}
	if mode == "none" {
		pt.add("acl", s.Name, action, "")
		return nil
	}
	fields := []string{"id", "ip", "subnet", "negated", "comment"}
	srcE, err := pt.p.fetchPaged(pt.src.tok, "/service/"+esc(pt.src.sid)+"/acl/"+esc(s.ID)+"/entries", fields)
	if err != nil {
		return err
	}
	var dstE []map[string]json.RawMessage
	if !created {
		if dstE, err = pt.p.fetchPaged(pt.dst.tok, "/service/"+esc(pt.dst.sid)+"/acl/"+esc(id)+"/entries", fields); err != nil {
			return err
		}
	}
	have, want := map[string]bool{}, map[string]bool{}
	for _, e := range dstE {
		have[aclKey(e)] = true
	}
	var ops []aclBatchOp
	adds, dels := 0, 0
	for _, e := range srcE {
		k := aclKey(e)
		want[k] = true
		if have[k] {
			continue
		}
		ip, subnet, err := parseACLValue(k)
		if err != nil {
			return fmt.Errorf("source entry %q: %v", k, err)
		}
		comment, _ := cleanComment(rawStr(e, "comment"))
		neg := 0
		if flex(rawStr(e, "negated")).bool() {
			neg = 1
		}
		ops = append(ops, aclBatchOp{Op: "create", IP: ip, Subnet: subnet, Negated: &neg, Comment: comment})
		have[k] = true
		adds++
	}
	if mode == "mirror" {
		for _, e := range dstE {
			if id := rawStr(e, "id"); !want[aclKey(e)] && reEntryID.MatchString(id) {
				ops = append(ops, aclBatchOp{Op: "delete", ID: id})
				dels++
			}
		}
	}
	upPath := "/service/" + esc(pt.dst.sid) + "/acl/" + esc(id) + "/entries"
	for _, batch := range chunks(ops, aclMaxOps) {
		body, _ := json.Marshal(map[string]any{"entries": batch})
		if _, err := pt.write("PATCH", upPath, "update ACL entries (live)", fmt.Sprintf("batch of %d", len(batch)), "application/json", body); err != nil {
			return err
		}
	}
	if adds+dels > 0 && action == "unchanged" {
		action = "updated"
	}
	detail := fmt.Sprintf("entries +%d -%d", adds, dels)
	if !created && adds+dels > 0 {
		detail += " (live)"
	}
	pt.add("acl", s.Name, action, detail)
	return nil
}

func (pt *porter) copyDict(s portContainer, dst map[string]portContainer, mode string) error {
	wo := "false"
	if s.WriteOnly.bool() {
		wo = "true"
	}
	id, created, err := pt.ensure("dictionary", "/dictionary", s.Name, dst, url.Values{"name": {s.Name}, "write_only": {wo}})
	if err != nil {
		return err
	}
	action := "unchanged"
	if created {
		action = "created"
	}
	if mode == "none" {
		pt.add("dictionary", s.Name, action, "")
		return nil
	}
	if s.WriteOnly.bool() {
		pt.add("dictionary", s.Name, action, "items skipped: the source is write-only, its values cannot be read")
		return nil
	}
	fields := []string{"item_key", "item_value"}
	srcI, err := pt.p.fetchPaged(pt.src.tok, "/service/"+esc(pt.src.sid)+"/dictionary/"+esc(s.ID)+"/items", fields)
	if err != nil {
		return err
	}
	have := map[string]*string{} // nil value: unknown
	// Fastly refuses to list a write-only dictionary, so an existing write-only
	// target gets every source item and mirror cannot find extra keys in it.
	dstWO := !created && dst[s.Name].WriteOnly.bool()
	if !created && !dstWO {
		dstI, err := pt.p.fetchPaged(pt.dst.tok, "/service/"+esc(pt.dst.sid)+"/dictionary/"+esc(id)+"/items", fields)
		if err != nil {
			return err
		}
		for _, it := range dstI {
			var v *string
			if _, ok := it["item_value"]; ok {
				x := rawStr(it, "item_value")
				v = &x
			}
			have[rawStr(it, "item_key")] = v
		}
	}
	var ops []dictOp
	var set, del []string
	want := map[string]bool{}
	for _, it := range srcI {
		k, v := rawStr(it, "item_key"), rawStr(it, "item_value")
		want[k] = true
		if old, ok := have[k]; ok && old != nil && *old == v {
			continue
		}
		if validDictKey(k) != nil {
			return fmt.Errorf("source item %q has an invalid key", k)
		}
		ops = append(ops, dictOp{Op: "upsert", Key: k, Value: &v})
		set = append(set, k)
	}
	if mode == "mirror" {
		for k := range have {
			if !want[k] {
				ops = append(ops, dictOp{Op: "delete", Key: k})
				del = append(del, k)
			}
		}
	}
	upPath := "/service/" + esc(pt.dst.sid) + "/dictionary/" + esc(id) + "/items"
	for _, batch := range chunks(ops, aclMaxOps) {
		var bs, bd []string
		for _, o := range batch {
			if o.Op == "upsert" {
				bs = append(bs, o.Key)
			} else {
				bd = append(bd, o.Key)
			}
		}
		body, _ := json.Marshal(map[string]any{"items": batch})
		if _, err := pt.write("PATCH", upPath, "update dictionary items (live)", fmt.Sprintf("set=%s del=%s", auditKeys(bs), auditKeys(bd)), "application/json", body); err != nil {
			return err
		}
	}
	if len(ops) > 0 && action == "unchanged" {
		action = "updated"
	}
	detail := fmt.Sprintf("items set %d, deleted %d", len(set), len(del))
	if !created && len(ops) > 0 {
		detail += " (live)"
	}
	if dstWO && mode == "mirror" {
		detail += "; the target is write-only, so keys only it has could not be found or deleted"
	}
	pt.add("dictionary", s.Name, action, detail)
	return nil
}
