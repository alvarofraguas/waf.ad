package center

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

const (
	// DefaultTokenLifetime is how long an enrollment token can be used.
	DefaultTokenLifetime = 24 * time.Hour
	// DefaultSilentAfter is how long a host may go without checking in
	// before its state is silent.
	DefaultSilentAfter = 5 * time.Minute

	maxCasesPerHost = 4096
	maxHistory      = 32
	maxList         = 256
	maxReason       = 512
)

var (
	ErrBadHost      = errors.New("center: host name is not acceptable")
	ErrBadToken     = errors.New("center: enrollment token is unknown, used, or expired")
	ErrUnknownHost  = errors.New("center: host is not enrolled")
	ErrNotThisHost  = errors.New("center: the certificate does not speak for an enrolled host")
	ErrBadReport    = errors.New("center: report is not acceptable")
	ErrCaseConflict = errors.New("center: case report conflicts with the stored case")
	ErrCasesFull    = errors.New("center: the host has too many unresolved cases")
	ErrPackRefused  = errors.New("center: pack refused")
	ErrPackSequence = errors.New("center: pack sequence number is not higher than the stored pack")
)

// hostRE keeps host names usable as file names and as certificate names:
// lower case, no separators, no leading dot.
var (
	hostRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)
	ruleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	unitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,127}$`)
)

// HostInfo is what a host reports about itself.
type HostInfo struct {
	OS           string              `json:"os"`
	Services     []string            `json:"services,omitempty"`
	UnitMap      map[string][]string `json:"unit_map,omitempty"`
	PackSequence uint64              `json:"pack_sequence"`
	// Bypassed is true while the host's front door is out of the request
	// path (SPEC.md section 6.4).
	Bypassed bool `json:"bypassed,omitempty"`
}

// Host is the center's record of one enrolled host.
type Host struct {
	Name string `json:"host"`
	HostInfo
	// CertSHA256 is the fingerprint of the one client certificate that
	// speaks for this host. Empty after a revoke.
	CertSHA256 string    `json:"cert_sha256"`
	EnrolledAt time.Time `json:"enrolled_at"`
	LastSeen   time.Time `json:"last_seen"`
	// BypassCount counts front-door failures since an operator last put
	// the host back. From the second on, bypassed ends only by an operator.
	BypassCount int `json:"bypass_count,omitempty"`
}

// Host states (SPEC.md section 15).
const (
	HostOK       = "ok"
	HostSilent   = "silent"
	HostBypassed = "bypassed"
)

// Step is one transition of a reported case.
type Step struct {
	From  cases.State `json:"from"`
	To    cases.State `json:"to"`
	Cause cases.Cause `json:"cause"`
	At    time.Time   `json:"at"`
}

// CaseRecord is a case as a host reports it: typed fields only. Request
// bodies, log lines and passwords are not part of a case.
type CaseRecord struct {
	ID        uint64       `json:"id"`
	Rule      string       `json:"rule"`
	Unit      string       `json:"unit,omitempty"`
	Action    cases.Action `json:"action"`
	State     cases.State  `json:"state"`
	Reason    string       `json:"reason,omitempty"`
	OpenedAt  time.Time    `json:"opened_at"`
	UpdatedAt time.Time    `json:"updated_at"`
	History   []Step       `json:"history,omitempty"`
}

// PackInfo is what the center reads off a pack to file it. It is routing
// data. The agent trusts none of it and verifies the pack itself.
type PackInfo struct {
	Host     string    `json:"host"`
	Sequence uint64    `json:"sequence"`
	Expires  time.Time `json:"expires"`
	KeyID    string    `json:"key_id"`
}

type tokenRecord struct {
	Host    string    `json:"host"`
	Expires time.Time `json:"expires"`
}

// Store is the center's data directory. Every record is a file, so the
// operator commands and the running server see the same state.
type Store struct {
	mu          sync.Mutex
	dir         string
	SilentAfter time.Duration
}

// OpenStore opens the data directory, creating it when needed.
func OpenStore(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("center: a data directory is required")
	}
	for _, sub := range []string{"", "tokens", "hosts", "cases", "packs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir, SilentAfter: DefaultSilentAfter}, nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(data, '\n'))
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// decodeStrict decodes exactly one JSON value with no unknown fields and no
// trailing bytes.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// plain checks a reported string: bounded, valid text, no control bytes. It
// is stored and shown as plain text and is never interpreted.
func plain(s string, max int) bool {
	if len(s) > max || strings.ToValidUTF8(s, "") != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (i *HostInfo) validate() error {
	if i.OS == "" || !plain(i.OS, 128) {
		return fmt.Errorf("%w: os", ErrBadReport)
	}
	if len(i.Services) > maxList || len(i.UnitMap) > maxList {
		return fmt.Errorf("%w: too many services or units", ErrBadReport)
	}
	for _, s := range i.Services {
		if !unitRE.MatchString(s) {
			return fmt.Errorf("%w: service name", ErrBadReport)
		}
	}
	for site, units := range i.UnitMap {
		if site == "" || !plain(site, 128) || len(units) > maxList {
			return fmt.Errorf("%w: unit map", ErrBadReport)
		}
		for _, u := range units {
			if !unitRE.MatchString(u) {
				return fmt.Errorf("%w: unit name", ErrBadReport)
			}
		}
	}
	return nil
}

// --- enrollment -------------------------------------------------------

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// MintToken creates a one-time enrollment token for host. The token is
// returned once; the center keeps only its hash.
func (s *Store) MintToken(host string, lifetime time.Duration, now time.Time) (string, error) {
	if !hostRE.MatchString(host) {
		return "", ErrBadHost
	}
	if lifetime <= 0 {
		lifetime = DefaultTokenLifetime
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := tokenRecord{Host: host, Expires: now.Add(lifetime).UTC()}
	if err := writeJSON(filepath.Join(s.dir, "tokens", tokenHash(token)+".json"), rec); err != nil {
		return "", err
	}
	return token, nil
}

// Enroll spends an enrollment token and issues the client certificate for
// the host the token was minted for. The token works once. A request whose
// certificate request is bad does not spend it.
func (s *Store) Enroll(ca *CA, token string, csrDER []byte, info HostInfo, now time.Time) (*Host, *x509.Certificate, error) {
	if len(token) == 0 || len(token) > 128 {
		return nil, nil, ErrBadToken
	}
	if err := info.validate(); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "tokens", tokenHash(token)+".json")
	var rec tokenRecord
	if err := readJSON(path, &rec); err != nil {
		return nil, nil, ErrBadToken
	}
	if !now.Before(rec.Expires) {
		os.Remove(path)
		return nil, nil, ErrBadToken
	}
	cert, err := ca.IssueClient(rec.Host, csrDER, now)
	if err != nil {
		return nil, nil, err
	}
	// Spend the token before the certificate leaves. If the file cannot be
	// removed the token could be used twice, so nothing is issued.
	if err := os.Remove(path); err != nil {
		return nil, nil, ErrBadToken
	}
	h := &Host{Name: rec.Host}
	if old, err := s.host(rec.Host); err == nil {
		h.BypassCount = old.BypassCount
	}
	h.HostInfo = info
	h.CertSHA256 = Fingerprint(cert)
	h.EnrolledAt, h.LastSeen = now.UTC(), now.UTC()
	if info.Bypassed && h.BypassCount == 0 {
		h.BypassCount = 1
	}
	if h.BypassCount >= 2 {
		// Enrolling again is not an operator decision to return the host.
		h.Bypassed = true
	}
	if err := writeJSON(s.hostPath(rec.Host), h); err != nil {
		return nil, nil, err
	}
	return h, cert, nil
}

func (s *Store) hostPath(host string) string {
	return filepath.Join(s.dir, "hosts", host+".json")
}

func (s *Store) host(name string) (*Host, error) {
	if !hostRE.MatchString(name) {
		return nil, ErrBadHost
	}
	var h Host
	if err := readJSON(s.hostPath(name), &h); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrUnknownHost
		}
		return nil, err
	}
	if h.Name != name {
		return nil, ErrUnknownHost
	}
	return &h, nil
}

// Authenticate maps a verified client certificate to its host. The
// certificate must be the one issued at that host's last enrollment: an
// older certificate, or one for a revoked host, speaks for no one.
func (s *Store) Authenticate(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", ErrNotThisHost
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.host(cert.Subject.CommonName)
	if err != nil {
		return "", ErrNotThisHost
	}
	got := Fingerprint(cert)
	if h.CertSHA256 == "" || subtle.ConstantTimeCompare([]byte(got), []byte(h.CertSHA256)) != 1 {
		return "", ErrNotThisHost
	}
	return h.Name, nil
}

// Renew makes cert the one client certificate of a host that authenticated
// with its current one. old is the certificate the renewal was asked with:
// if the host's record names another by now (enrolled again, revoked),
// nothing changes.
func (s *Store) Renew(host string, old, cert *x509.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.host(host)
	if err != nil {
		return err
	}
	if h.CertSHA256 == "" || subtle.ConstantTimeCompare([]byte(Fingerprint(old)), []byte(h.CertSHA256)) != 1 {
		return ErrNotThisHost
	}
	h.CertSHA256 = Fingerprint(cert)
	return writeJSON(s.hostPath(host), h)
}

// Revoke stops a host's certificate from speaking for it. The host record
// and its cases stay. The host can enroll again with a new token.
func (s *Store) Revoke(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.host(host)
	if err != nil {
		return err
	}
	h.CertSHA256 = ""
	return writeJSON(s.hostPath(host), h)
}

// --- hosts ------------------------------------------------------------

// CheckIn stores what an enrolled host reports about itself.
func (s *Store) CheckIn(host string, info HostInfo, now time.Time) (*Host, error) {
	if err := info.validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.host(host)
	if err != nil {
		return nil, err
	}
	was := h.Bypassed
	count := h.BypassCount
	h.HostInfo = info
	switch {
	case info.Bypassed && !was:
		count++
	case !info.Bypassed && count >= 2:
		// After a second front-door failure the host stays bypassed
		// until an operator puts it back (SPEC.md section 15). The
		// count is cleared only by that operator decision.
		h.Bypassed = true
	}
	h.BypassCount = count
	h.LastSeen = now.UTC()
	if err := writeJSON(s.hostPath(host), h); err != nil {
		return nil, err
	}
	return h, nil
}

// ReturnHost records the operator decision that puts a bypassed host back
// behind its front door. It is called only for an operator action.
func (s *Store) ReturnHost(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.host(host)
	if err != nil {
		return err
	}
	h.Bypassed, h.BypassCount = false, 0
	return writeJSON(s.hostPath(host), h)
}

// State returns the host's state at now.
func (s *Store) State(h *Host, now time.Time) string {
	switch {
	case h.Bypassed:
		return HostBypassed
	case now.Sub(h.LastSeen) > s.SilentAfter:
		return HostSilent
	}
	return HostOK
}

// Host returns one host record.
func (s *Store) Host(name string) (*Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.host(name)
}

// Hosts returns every host record, by name.
func (s *Store) Hosts() ([]Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(s.dir, "hosts"))
	if err != nil {
		return nil, err
	}
	var out []Host
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		if h, err := s.host(name); err == nil {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// --- cases ------------------------------------------------------------

func initialState(st cases.State) bool {
	switch st {
	case cases.Watching, cases.Open, cases.Containing, cases.NeedsHelp, cases.Patching:
		return true
	}
	return false
}

// validate checks a reported case against the catalog and the transition
// table. The center records cases; it accepts none that the case machine
// could not have produced.
func (c *CaseRecord) validate() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrBadReport, what) }
	if c.ID == 0 {
		return bad("case id")
	}
	if !ruleRE.MatchString(c.Rule) {
		return bad("rule id")
	}
	if c.Unit != "" && !unitRE.MatchString(c.Unit) {
		return bad("unit name")
	}
	if !cases.Usable(c.Action) {
		return bad("action is not in the catalog")
	}
	if !cases.ValidState(c.State) {
		return bad("state")
	}
	if !plain(c.Reason, maxReason) {
		return bad("reason")
	}
	if c.OpenedAt.IsZero() || c.UpdatedAt.Before(c.OpenedAt) {
		return bad("times")
	}
	if len(c.History) > maxHistory {
		return bad("history is too long")
	}
	if len(c.History) == 0 {
		if !initialState(c.State) {
			return bad("a case cannot start in that state")
		}
		return nil
	}
	for i, st := range c.History {
		if !cases.Allowed(st.From, st.To, st.Cause) {
			return bad("a step is not in the transition table")
		}
		if i > 0 && c.History[i-1].To != st.From {
			return bad("history steps do not connect")
		}
	}
	if c.History[len(c.History)-1].To != c.State {
		return bad("history does not end in the reported state")
	}
	return nil
}

func (s *Store) casesPath(host string) string {
	return filepath.Join(s.dir, "cases", host+".json")
}

func (s *Store) loadCases(host string) (map[uint64]CaseRecord, error) {
	m := map[uint64]CaseRecord{}
	err := readJSON(s.casesPath(host), &m)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return m, nil
}

// ReportCase stores a case reported by an enrolled host. A report older than
// the stored one is ignored. A resolved case stays resolved.
func (s *Store) ReportCase(host string, c CaseRecord) error {
	if err := c.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.host(host); err != nil {
		return err
	}
	m, err := s.loadCases(host)
	if err != nil {
		return err
	}
	if old, ok := m[c.ID]; ok {
		if old.Rule != c.Rule || !old.OpenedAt.Equal(c.OpenedAt) {
			return fmt.Errorf("%w: the id belongs to another case", ErrCaseConflict)
		}
		if c.UpdatedAt.Before(old.UpdatedAt) {
			return nil
		}
		if old.State == cases.Resolved && c.State != cases.Resolved {
			return fmt.Errorf("%w: a resolved case does not reopen", ErrCaseConflict)
		}
	} else if len(m) >= maxCasesPerHost && !dropOldestResolved(m) {
		return ErrCasesFull
	}
	c.OpenedAt, c.UpdatedAt = c.OpenedAt.UTC(), c.UpdatedAt.UTC()
	m[c.ID] = c
	return writeJSON(s.casesPath(host), m)
}

func dropOldestResolved(m map[uint64]CaseRecord) bool {
	var victim uint64
	found := false
	for id, c := range m {
		if c.State != cases.Resolved {
			continue
		}
		if !found || c.UpdatedAt.Before(m[victim].UpdatedAt) {
			victim, found = id, true
		}
	}
	if found {
		delete(m, victim)
	}
	return found
}

// Cases returns the cases of one host, by id.
func (s *Store) Cases(host string) ([]CaseRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.host(host); err != nil {
		return nil, err
	}
	m, err := s.loadCases(host)
	if err != nil {
		return nil, err
	}
	out := make([]CaseRecord, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// --- packs ------------------------------------------------------------

// InspectPack reads the routing data off a pack file and checks that the
// file is whole: both parts are signed by the key it carries and the content
// is valid for the host it names. This is verification only, with the same
// reader the agent uses. Whether the signing key is one the operator
// accepted is decided on the host, never here.
func InspectPack(raw []byte) (PackInfo, error) {
	if len(raw) == 0 || len(raw) > pack.MaxSize {
		return PackInfo{}, fmt.Errorf("%w: size", ErrPackRefused)
	}
	var env pack.Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return PackInfo{}, fmt.Errorf("%w: not a pack file", ErrPackRefused)
	}
	var site struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(env.Site.Body, &site); err != nil || !hostRE.MatchString(site.Host) {
		return PackInfo{}, fmt.Errorf("%w: the site part names no usable host", ErrPackRefused)
	}
	// The keyring holds exactly the public key the file carries, so Open
	// checks the file against itself.
	keys, err := pack.NewKeyring(env.Key)
	if err != nil {
		return PackInfo{}, fmt.Errorf("%w: %v", ErrPackRefused, pack.ErrUnsigned)
	}
	p, err := pack.Open(raw, keys, site.Host)
	if err != nil {
		return PackInfo{}, fmt.Errorf("%w: %v", ErrPackRefused, err)
	}
	return PackInfo{Host: p.Site.Host, Sequence: p.Sequence, Expires: p.Expires, KeyID: p.KeyID}, nil
}

func (s *Store) packPath(host string) string {
	return filepath.Join(s.dir, "packs", host+".pack")
}

// AddPack files a signed pack for the host it names. The bytes are stored
// exactly as they arrived. A pack whose sequence number is not higher than
// the stored one is refused, and the stored pack stays.
func (s *Store) AddPack(raw []byte) (PackInfo, error) {
	info, err := InspectPack(raw)
	if err != nil {
		return PackInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, err := os.ReadFile(s.packPath(info.Host)); err == nil {
		if cur, err := InspectPack(old); err == nil && info.Sequence <= cur.Sequence {
			return PackInfo{}, fmt.Errorf("%w: offered %d, stored %d", ErrPackSequence, info.Sequence, cur.Sequence)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PackInfo{}, err
	}
	if err := writeAtomic(s.packPath(info.Host), raw); err != nil {
		return PackInfo{}, err
	}
	return info, nil
}

// Pack returns the stored pack for host when its sequence number is higher
// than after. ok is false when there is nothing newer. A host is only ever
// handed the pack filed under its own name.
func (s *Store) Pack(host string, after uint64) (raw []byte, info PackInfo, ok bool, err error) {
	if !hostRE.MatchString(host) {
		return nil, PackInfo{}, false, ErrBadHost
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err = os.ReadFile(s.packPath(host))
	if errors.Is(err, os.ErrNotExist) {
		return nil, PackInfo{}, false, nil
	}
	if err != nil {
		return nil, PackInfo{}, false, err
	}
	info, err = InspectPack(raw)
	if err != nil || info.Host != host {
		return nil, PackInfo{}, false, fmt.Errorf("%w: the stored pack for %s is damaged", ErrPackRefused, host)
	}
	if info.Sequence <= after {
		return nil, info, false, nil
	}
	return raw, info, true, nil
}
