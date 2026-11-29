package backend

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Edge dictionary items are versionless like ACL entries: changing one changes
// live traffic on every version that has the dictionary. The dictionary
// containers are versioned and go through the plain routes in proxy.go.
// Write-only dictionaries can hold secrets, so audit lines carry keys only.

var dictItemFields = []string{"item_key", "item_value", "updated_at"}

const (
	dictMaxKey   = 256
	dictMaxValue = 8000
)

// GET .../services/{sid}/dictionaries/{id}/items: every item, all pages.
func (p *API) listDictItems(w http.ResponseWriter, _ *http.Request, c svcCtx, m []string) {
	p.pagedList(w, c.tok, "/service/"+url.PathEscape(c.sid)+"/dictionary/"+url.PathEscape(m[3])+"/items", dictItemFields)
}

func validDictKey(k string) error {
	switch {
	case k == "":
		return fmt.Errorf("key is empty")
	case utf8.RuneCountInString(k) > dictMaxKey:
		return fmt.Errorf("key is longer than %d characters", dictMaxKey)
	case strings.IndexFunc(k, unicode.IsControl) >= 0:
		return fmt.Errorf("key contains a control character")
	}
	return nil
}

type dictOp struct {
	Op    string  `json:"op"`
	Key   string  `json:"item_key"`
	Value *string `json:"item_value,omitempty"`
}

// PATCH .../services/{sid}/dictionaries/{id}/items with
// {"upsert":[{"key":"BotLimit","value":"30"}],"delete":["OldKey"]}
// becomes one Fastly batch update.
func (p *API) updateDictItems(w http.ResponseWriter, r *http.Request, c svcCtx, m []string) {
	var in struct {
		Upsert []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"upsert"`
		Delete []string `json:"delete"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	n := len(in.Upsert) + len(in.Delete)
	if n == 0 {
		writeErr(w, http.StatusBadRequest, "nothing to set or delete")
		return
	}
	if n > aclMaxOps {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d changes per request (got %d)", aclMaxOps, n))
		return
	}
	ops := make([]dictOp, 0, n)
	var bad, set []string
	for _, u := range in.Upsert {
		if err := validDictKey(u.Key); err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", u.Key, err))
			continue
		}
		if utf8.RuneCountInString(u.Value) > dictMaxValue {
			bad = append(bad, fmt.Sprintf("%q: value is longer than %d characters", u.Key, dictMaxValue))
			continue
		}
		v := u.Value
		ops = append(ops, dictOp{Op: "upsert", Key: u.Key, Value: &v})
		set = append(set, u.Key)
	}
	for _, k := range in.Delete {
		if err := validDictKey(k); err != nil {
			bad = append(bad, fmt.Sprintf("%q: %v", k, err))
			continue
		}
		ops = append(ops, dictOp{Op: "delete", Key: k})
	}
	if len(bad) > 0 {
		writeErr(w, http.StatusBadRequest, "invalid items: "+tooMany(bad))
		return
	}
	body, _ := json.Marshal(map[string]any{"items": ops})
	upPath := "/service/" + url.PathEscape(c.sid) + "/dictionary/" + url.PathEscape(m[3]) + "/items"
	p.batchPatch(w, c, upPath, "update dictionary items (live)", fmt.Sprintf("set=%s del=%s", auditKeys(set), auditKeys(in.Delete)), body)
}

// auditKeys lists keys for the audit log, quoted so odd characters stay on one line.
func auditKeys(keys []string) string {
	if len(keys) == 0 {
		return "-"
	}
	if len(keys) > 20 {
		return fmt.Sprintf("%q…(%d keys)", keys[:20], len(keys))
	}
	return fmt.Sprintf("%q", keys)
}
