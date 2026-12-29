package fakefastly

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Edge dictionaries: the container is versioned, the items are not (they
// live per dictionary id and every version that has the dictionary sees
// them). Write-only dictionaries never return their values.

type dictRef struct {
	ID        string
	Name      string
	WriteOnly bool
	CreatedAt string
}

// DictItem mirrors the fields of a Fastly dictionary item the app reads.
type DictItem struct {
	DictionaryID string `json:"dictionary_id"`
	ServiceID    string `json:"service_id"`
	Key          string `json:"item_key"`
	Value        string `json:"item_value"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// AddDictionary adds a dictionary to a version and returns its id.
func (f *Fake) AddDictionary(sid string, version int, name string, writeOnly bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addDictLocked(f.services[sid].versions[version-1], name, writeOnly)
}

func (f *Fake) addDictLocked(v *Version, name string, writeOnly bool) string {
	f.seq++
	id := fmt.Sprintf("dict%06dMnB", f.seq)
	v.dicts = append(v.dicts, dictRef{ID: id, Name: name, WriteOnly: writeOnly, CreatedAt: now()})
	f.dictItems[id] = []*DictItem{}
	return id
}

// SetDictItem creates or updates an item.
func (f *Fake) SetDictItem(sid, dictID, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upsertItemLocked(sid, dictID, key, value)
}

func (f *Fake) upsertItemLocked(sid, dictID, key, value string) {
	for _, it := range f.dictItems[dictID] {
		if it.Key == key {
			it.Value, it.UpdatedAt = value, now()
			return
		}
	}
	f.dictItems[dictID] = append(f.dictItems[dictID], &DictItem{DictionaryID: dictID, ServiceID: sid, Key: key, Value: value, CreatedAt: now(), UpdatedAt: now()})
}

func dictJSON(sid string, v *Version, d dictRef) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "service_id": sid, "version": v.Number, "write_only": d.WriteOnly, "created_at": d.CreatedAt}
}

func findDict(svc *service, id string) (dictRef, bool) {
	for _, v := range svc.versions {
		for _, d := range v.dicts {
			if d.ID == id {
				return d, true
			}
		}
	}
	return dictRef{}, false
}

// /service/{sid}/version/{v}/dictionary[/{name}]
func (f *Fake) dictHandler(w http.ResponseWriter, r *http.Request, sid string, v *Version, rest []string, locked func() bool) {
	switch {
	case len(rest) == 0 && r.Method == "GET":
		out := []map[string]any{}
		for _, d := range v.dicts {
			out = append(out, dictJSON(sid, v, d))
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
		for _, d := range v.dicts {
			if d.Name == name {
				fail(w, 409, "Duplicate record", "a dictionary with that name already exists")
				return
			}
		}
		wo := r.PostForm.Get("write_only")
		f.addDictLocked(v, name, wo == "1" || wo == "true")
		writeJSON(w, 200, dictJSON(sid, v, v.dicts[len(v.dicts)-1]))
	case len(rest) == 1 && (r.Method == "GET" || r.Method == "DELETE"):
		for i, d := range v.dicts {
			if d.Name != rest[0] {
				continue
			}
			if r.Method == "GET" {
				writeJSON(w, 200, dictJSON(sid, v, d))
				return
			}
			if locked() {
				return
			}
			v.dicts = append(v.dicts[:i], v.dicts[i+1:]...)
			writeJSON(w, 200, map[string]string{"status": "ok"})
			return
		}
		fail(w, 404, "Record not found", "dictionary not found")
	default:
		fail(w, 404, "Record not found", "")
	}
}

// /service/{sid}/dictionary/{id}/items: GET (paged) and PATCH (batch).
func (f *Fake) dictItemsHandler(w http.ResponseWriter, r *http.Request, sid string, svc *service, id string) {
	d, ok := findDict(svc, id)
	if !ok {
		fail(w, 404, "Record not found", "dictionary not found")
		return
	}
	switch r.Method {
	case "GET":
		if d.WriteOnly { // like Fastly: no listing at all, not even keys
			fail(w, 400, "Bad request", "Not allowed to read contents of write_only dictionary")
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if page < 1 {
			page = 1
		}
		if per < 1 || per > 100 {
			per = 100
		}
		all := f.dictItems[id]
		lo, hi := min((page-1)*per, len(all)), min(page*per, len(all))
		out := []map[string]any{}
		for _, it := range all[lo:hi] {
			m := map[string]any{"dictionary_id": it.DictionaryID, "service_id": it.ServiceID, "item_key": it.Key,
				"created_at": it.CreatedAt, "updated_at": it.UpdatedAt}
			m["item_value"] = it.Value
			out = append(out, m)
		}
		writeJSON(w, 200, out)
	case "PATCH":
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			fail(w, 415, "Unsupported Media Type", "batch updates take application/json")
			return
		}
		var in struct {
			Items []struct {
				Op    string  `json:"op"`
				Key   string  `json:"item_key"`
				Value *string `json:"item_value"`
			} `json:"items"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			fail(w, 400, "Bad request", "invalid JSON")
			return
		}
		if len(in.Items) == 0 || len(in.Items) > 1000 {
			fail(w, 400, "Bad request", "between 1 and 1000 items per batch")
			return
		}
		have := map[string]bool{}
		for _, it := range f.dictItems[id] {
			have[it.Key] = true
		}
		for _, it := range in.Items { // all or nothing
			switch it.Op {
			case "upsert":
				if it.Key == "" || it.Value == nil {
					fail(w, 400, "Bad request", "upsert needs item_key and item_value")
					return
				}
			case "delete":
				if !have[it.Key] {
					fail(w, 404, "Record not found", "item "+it.Key+" not found")
					return
				}
			default:
				fail(w, 400, "Bad request", "unsupported op "+it.Op)
				return
			}
		}
		for _, it := range in.Items {
			if it.Op == "upsert" {
				f.upsertItemLocked(sid, id, it.Key, *it.Value)
				continue
			}
			list := f.dictItems[id]
			for i, x := range list {
				if x.Key == it.Key {
					f.dictItems[id] = append(list[:i], list[i+1:]...)
					break
				}
			}
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	default:
		fail(w, 405, "Method not allowed", "")
	}
}

func (f *Fake) dictVCL(d dictRef) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table %s {\n", d.Name)
	for _, it := range f.dictItems[d.ID] {
		if d.WriteOnly {
			fmt.Fprintf(&b, "  %q: \"\", # write-only\n", it.Key)
			continue
		}
		fmt.Fprintf(&b, "  %q: %q,\n", it.Key, it.Value)
	}
	b.WriteString("}\n\n")
	return b.String()
}
