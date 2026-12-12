package backend

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"
)

// Account is a named Fastly API token ("Client1", "Client2 Stage", ...).
// The token itself is never part of this struct; it lives in a TokenVault.
type Account struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	ServiceIDs []string `json:"service_ids"` // optional: restrict to / pre-select these services
	ReadOnly   bool     `json:"read_only"`
	Color      string   `json:"color"`      // optional UI tag: red, orange, green, blue, purple
	Client     string   `json:"client"`     // optional grouping: the client this token belongs to
	Env        string   `json:"env"`        // optional: production, staging, development
	TokenHint  string   `json:"token_hint"` // last 4 characters, for recognition
	Managed    bool     `json:"managed"`    // false: defined by environment, not editable in the UI
}

var validColors = map[string]bool{"": true, "red": true, "orange": true, "green": true, "blue": true, "purple": true}

// envOrder lists the valid environments in display order; "" (none) sorts last.
var envOrder = map[string]int{"production": 0, "staging": 1, "development": 2, "": 3}

// TokenVault stores secrets by account ID.
type TokenVault interface {
	Get(id string) (string, error)
	Set(id, token string) error
	Delete(id string) error
	Kind() string // shown in the UI, e.g. "OS keychain"
}

// ---------- OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service) ----------

const keyringService = "fastly-snippet-ui"

type KeyringVault struct{}

func (KeyringVault) Get(id string) (string, error) { return keyring.Get(keyringService, id) }
func (KeyringVault) Set(id, t string) error        { return keyring.Set(keyringService, id, t) }
func (KeyringVault) Delete(id string) error {
	if err := keyring.Delete(keyringService, id); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}
func (KeyringVault) Kind() string { return "OS keychain" }

// ProbeKeyring reports whether the OS keychain is usable on this machine.
func ProbeKeyring() error {
	const probe = "__probe__"
	if err := keyring.Set(keyringService, probe, "ok"); err != nil {
		return err
	}
	_ = keyring.Delete(keyringService, probe)
	return nil
}

// ---------- plain file (0600), used by the server/Docker mode or when no keychain exists ----------

type FileVault struct {
	mu   sync.Mutex
	path string
}

func NewFileVault(dir string) *FileVault { return &FileVault{path: filepath.Join(dir, "tokens.json")} }

func (v *FileVault) load() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

func (v *FileVault) Get(id string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return "", err
	}
	t, ok := m[id]
	if !ok {
		return "", fmt.Errorf("no token stored for account %s", id)
	}
	return t, nil
}

func (v *FileVault) Set(id, token string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return err
	}
	m[id] = token
	return writeJSONFile(v.path, m)
}

func (v *FileVault) Delete(id string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return err
	}
	delete(m, id)
	return writeJSONFile(v.path, m)
}

func (v *FileVault) Kind() string { return "file " + v.path }

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------- store ----------

// Store keeps account metadata in <dir>/accounts.json and tokens in a vault.
type Store struct {
	mu       sync.Mutex
	path     string
	vault    TokenVault
	accounts []Account
	static   map[string]string // env-defined accounts: id -> token (memory only)
	cache    map[string]string // token cache, avoids a keychain lookup per request
	Warning  string            // shown in the UI (e.g. keychain unavailable)
	upsun    upsunState        // Upsun API token and service links, see upsun.go
}

func OpenStore(dir string, vault TokenVault) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "accounts.json"), vault: vault, static: map[string]string{}, cache: map[string]string{}}
	b, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f struct{ Accounts []Account }
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", s.path, err)
		}
		for _, a := range f.Accounts {
			a.Managed = true
			s.accounts = append(s.accounts, a)
		}
	}
	if err := s.loadUpsun(dir); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) VaultKind() string { return s.vault.Kind() }

// AddStatic registers an account that exists only for this process (from env vars).
func (s *Store) AddStatic(a Account, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.Managed = false
	a.TokenHint = hint(token)
	s.static[a.ID] = token
	s.accounts = append([]Account{a}, s.accounts...)
}

func (s *Store) saveLocked() error {
	var managed []Account
	for _, a := range s.accounts {
		if a.Managed {
			managed = append(managed, a)
		}
	}
	return writeJSONFile(s.path, map[string]any{"accounts": managed})
}

func (s *Store) List() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Account(nil), s.accounts...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Managed != out[j].Managed {
			return !out[i].Managed
		}
		ci, cj := strings.ToLower(out[i].Client), strings.ToLower(out[j].Client)
		if ci != cj {
			if ci == "" || cj == "" {
				return cj == ""
			}
			return ci < cj
		}
		if out[i].Env != out[j].Env {
			return envOrder[out[i].Env] < envOrder[out[j].Env]
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (s *Store) Get(id string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.ID == id {
			return a, true
		}
	}
	return Account{}, false
}

func (s *Store) Token(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.static[id]; ok {
		return t, nil
	}
	if t, ok := s.cache[id]; ok {
		return t, nil
	}
	t, err := s.vault.Get(id)
	if err != nil {
		return "", fmt.Errorf("cannot read token from %s: %w", s.vault.Kind(), err)
	}
	s.cache[id] = t
	return t, nil
}

// AccountInput is what the UI sends when creating or editing an account.
type AccountInput struct {
	Name       string   `json:"name"`
	Token      string   `json:"token"` // empty on update = keep the current token
	ServiceIDs []string `json:"service_ids"`
	ReadOnly   bool     `json:"read_only"`
	Color      string   `json:"color"`
	Client     string   `json:"client"`
	Env        string   `json:"env"`
}

func (s *Store) validateLocked(in *AccountInput, selfID string) error {
	in.Name = strings.TrimSpace(in.Name)
	in.Token = strings.TrimSpace(in.Token)
	if in.Name == "" {
		return errors.New("name is required")
	}
	if len(in.Name) > 80 {
		return errors.New("name is too long")
	}
	for _, a := range s.accounts {
		if a.ID != selfID && strings.EqualFold(a.Name, in.Name) {
			return fmt.Errorf("an account named %q already exists", a.Name)
		}
	}
	if !validColors[in.Color] {
		return errors.New("unknown color")
	}
	in.Client = strings.Join(strings.Fields(in.Client), " ")
	if len(in.Client) > 60 {
		return errors.New("client name is too long")
	}
	if _, ok := envOrder[in.Env]; !ok {
		return errors.New("unknown environment")
	}
	var ids []string
	seen := map[string]bool{}
	for _, id := range in.ServiceIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if !reSIDFull.MatchString(id) {
			return fmt.Errorf("%q is not a valid service ID", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	in.ServiceIDs = ids
	return nil
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hint(token string) string {
	if len(token) < 8 {
		return "…"
	}
	return "…" + token[len(token)-4:]
}

func (s *Store) Create(in AccountInput) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateLocked(&in, ""); err != nil {
		return Account{}, err
	}
	if in.Token == "" {
		return Account{}, errors.New("token is required")
	}
	a := Account{ID: newID(), Name: in.Name, ServiceIDs: in.ServiceIDs, ReadOnly: in.ReadOnly, Color: in.Color, Client: in.Client, Env: in.Env, TokenHint: hint(in.Token), Managed: true}
	if err := s.vault.Set(a.ID, in.Token); err != nil {
		return Account{}, fmt.Errorf("cannot store token in %s: %w", s.vault.Kind(), err)
	}
	s.cache[a.ID] = in.Token
	s.accounts = append(s.accounts, a)
	if err := s.saveLocked(); err != nil {
		return Account{}, err
	}
	return a, nil
}

func (s *Store) Update(id string, in AccountInput) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, a := range s.accounts {
		if a.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return Account{}, errors.New("account not found")
	}
	if !s.accounts[idx].Managed {
		return Account{}, errors.New("this account comes from environment variables and cannot be edited here")
	}
	if err := s.validateLocked(&in, id); err != nil {
		return Account{}, err
	}
	a := s.accounts[idx]
	if in.Token != "" {
		if err := s.vault.Set(id, in.Token); err != nil {
			return Account{}, fmt.Errorf("cannot store token in %s: %w", s.vault.Kind(), err)
		}
		s.cache[id] = in.Token
		a.TokenHint = hint(in.Token)
	}
	a.Name, a.ServiceIDs, a.ReadOnly, a.Color, a.Client, a.Env = in.Name, in.ServiceIDs, in.ReadOnly, in.Color, in.Client, in.Env
	s.accounts[idx] = a
	return a, s.saveLocked()
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.accounts {
		if a.ID != id {
			continue
		}
		if !a.Managed {
			return errors.New("this account comes from environment variables and cannot be deleted here")
		}
		if err := s.vault.Delete(id); err != nil {
			return fmt.Errorf("cannot remove token from %s: %w", s.vault.Kind(), err)
		}
		delete(s.cache, id)
		s.accounts = append(s.accounts[:i], s.accounts[i+1:]...)
		return s.saveLocked()
	}
	return errors.New("account not found")
}

// ClientMember puts one account into a client, with its environment.
type ClientMember struct {
	ID  string `json:"id"`
	Env string `json:"env"`
}

// ClientInput creates, edits, renames or dissolves a client in one step.
// The listed accounts get client Name and their env. Accounts that were in
// client From (the old name when editing) and are not listed leave the client.
// From empty creates a client or adds accounts to one. Name empty with no
// accounts dissolves From.
type ClientInput struct {
	From     string         `json:"from"`
	Name     string         `json:"name"`
	Accounts []ClientMember `json:"accounts"`
}

func cleanClient(s string) string { return strings.Join(strings.Fields(s), " ") }

// SetClient applies a ClientInput and saves once. It returns the accounts it changed.
func (s *Store) SetClient(in ClientInput) ([]Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, name := cleanClient(in.From), cleanClient(in.Name)
	if len(name) > 60 {
		return nil, errors.New("client name is too long")
	}
	if name == "" && len(in.Accounts) > 0 {
		return nil, errors.New("client name is required")
	}
	if name == "" && from == "" {
		return nil, errors.New("nothing to change")
	}
	// Keep the spelling of a client that already exists under another case.
	for _, a := range s.accounts {
		if a.Client != "" && strings.EqualFold(a.Client, name) && !strings.EqualFold(a.Client, from) {
			name = a.Client
			break
		}
	}
	listed := map[string]string{}
	for _, m := range in.Accounts {
		if _, dup := listed[m.ID]; dup {
			return nil, fmt.Errorf("account %s is listed twice", m.ID)
		}
		if _, ok := envOrder[m.Env]; !ok {
			return nil, errors.New("unknown environment")
		}
		found := false
		for _, a := range s.accounts {
			if a.ID == m.ID {
				found = true
				if !a.Managed {
					return nil, fmt.Errorf("account %q comes from environment variables and cannot be changed here", a.Name)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("account %s not found", m.ID)
		}
		listed[m.ID] = m.Env
	}
	var changed []Account
	for i, a := range s.accounts {
		if !a.Managed {
			continue
		}
		oldClient, oldEnv := a.Client, a.Env
		if env, ok := listed[a.ID]; ok {
			a.Client, a.Env = name, env
		} else if from != "" && strings.EqualFold(a.Client, from) {
			a.Client = ""
		}
		if a.Client != oldClient || a.Env != oldEnv {
			s.accounts[i] = a
			changed = append(changed, a)
		}
	}
	if len(changed) == 0 {
		return []Account{}, nil
	}
	return changed, s.saveLocked()
}
