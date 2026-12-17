// Package pack reads and verifies signed packs (SPEC.md section 5) and keeps
// the pack in force. It only verifies. Nothing in this package can produce a
// signature: signing lives in internal/pack/signer, which only cmd/packsign
// imports, and guard_test.go keeps it that way.
package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
)

// Format names the envelope version. It is part of every signed message.
const Format = "wea-pack/1"

// MaxSize is the largest pack file the reader accepts.
const MaxSize = 1 << 20

// MaxPattern is the largest pattern (SPEC.md section 16).
const MaxPattern = 1024

// maxItems bounds every list and map in a part.
const maxItems = 4096

// Part kinds. The kind is bound into the signature, so a signed rule part can
// never be presented as a site part.
const (
	KindRule = "rule"
	KindSite = "site"
)

// AnyHeader as a pattern's header name matches the value of every request
// header: an indicator that is hostile in whichever header carries it.
const AnyHeader = "*"

var (
	ErrMalformed    = errors.New("pack: malformed")
	ErrUnsigned     = errors.New("pack: unsigned")
	ErrBadSignature = errors.New("pack: signature does not verify")
	ErrUnknownKey   = errors.New("pack: signed by a key the operator has not accepted")
	ErrRetiredKey   = errors.New("pack: signed by a retired key")
	ErrInvalid      = errors.New("pack: invalid content")
	ErrWrongHost    = errors.New("pack: site part is for another host")
	ErrSequence     = errors.New("pack: sequence number is not higher than the pack in force")
	ErrThreshold    = errors.New("pack: rule part has too few signatures by accepted keys")
)

// Envelope is the pack file: two signed parts and the public key that signed
// them. Bodies are carried as bytes and signed as bytes, so verification does
// not depend on how JSON is re-encoded.
//
// Cosigners are further operators' signatures over both parts. They are
// outside both signed bodies, so adding one changes no signed byte.
type Envelope struct {
	Format    string   `json:"format"`
	Key       []byte   `json:"key"`
	Rule      Signed   `json:"rule"`
	Site      Signed   `json:"site"`
	Cosigners []Cosign `json:"cosigners,omitempty"`
}

// Cosign is one more operator's signature: the co-signer's public key, its
// ed25519 signature over Message(KindRule, rule body), and its signature over
// Message(KindSite, site body). A co-signature counts towards the keyring's
// threshold only when it covers both parts; an earlier packsign wrote the
// rule signature alone, and such a co-signature is still checked but adds
// nothing.
type Cosign struct {
	Key     []byte `json:"key"`
	Sig     []byte `json:"sig"`
	SiteSig []byte `json:"site_sig,omitempty"`
}

// Signed is one part: its body and the ed25519 signature over Message.
type Signed struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// Message is the byte string a part's signature covers.
func Message(kind string, body []byte) []byte {
	m := make([]byte, 0, len(Format)+len(kind)+2+len(body))
	m = append(m, Format...)
	m = append(m, ' ')
	m = append(m, kind...)
	m = append(m, '\n')
	return append(m, body...)
}

// RulePart holds patterns, permission profiles, and the version snapshot.
type RulePart struct {
	Sequence uint64         `json:"sequence"`
	Expires  time.Time      `json:"expires"`
	Patterns []Pattern      `json:"patterns,omitempty"`
	Profiles []Profile      `json:"profiles,omitempty"`
	Snapshot []SnapshotLine `json:"snapshot,omitempty"`
}

// Pattern is one signed match. Match is the literal byte string the front
// door looks for in the named part of a request.
type Pattern struct {
	ID     string `json:"id"`
	Where  string `json:"where"`
	Header string `json:"header,omitempty"`
	Match  []byte `json:"match"`
}

// Profile is a permission profile for a unit: its account cannot start a
// shell and can write only in the listed directories.
type Profile struct {
	ID           string   `json:"id"`
	WritableDirs []string `json:"writable_dirs,omitempty"`
}

// SnapshotLine is one typed line of the version snapshot. The pack supplies
// the package name and version only; the command line is never in the pack.
type SnapshotLine struct {
	Product      string `json:"product"`
	FixedVersion string `json:"fixed_version"`
	Package      string `json:"package"`
	Installer    string `json:"installer"`
}

// SitePart holds everything the operator chooses for one host.
type SitePart struct {
	Sequence uint64    `json:"sequence"`
	Expires  time.Time `json:"expires"`
	Host     string    `json:"host"`
	// RuleSHA256 is the hex SHA-256 of the rule part body this site part
	// was signed with. It stops parts of two packs being mixed.
	RuleSHA256      string                  `json:"rule_sha256"`
	Arming          map[string]cases.Action `json:"arming,omitempty"`
	Releases        []cases.Release         `json:"releases,omitempty"`
	Thresholds      map[string]uint64       `json:"thresholds,omitempty"`
	Allowlists      map[string][]string     `json:"allowlists,omitempty"`
	TrustedHops     []netip.Prefix          `json:"trusted_hops,omitempty"`
	TrustedNetworks []netip.Prefix          `json:"trusted_networks,omitempty"`
	PathMarks       map[string][]string     `json:"path_marks,omitempty"`
	Bindings        map[string]string       `json:"bindings,omitempty"`
	UnitMap         map[string][]string     `json:"unit_map,omitempty"`
	FileHashes      map[string]string       `json:"file_hashes,omitempty"`
}

// Pack is a pack whose two signatures verified and whose content is valid.
type Pack struct {
	KeyID string
	// RuleSigners are the ids of the keys whose signatures on both parts
	// counted towards the keyring's threshold, the signing key first.
	RuleSigners []string
	Sequence    uint64
	Expires     time.Time
	Rule        RulePart
	Site        SitePart
}

// Expired reports whether the pack's expiry date has passed. An expired pack
// keeps enforcing; see Store.CheckExpiry.
func (p *Pack) Expired(now time.Time) bool {
	return !now.Before(p.Expires)
}

// RuleHash returns the value a site part must carry in rule_sha256.
func RuleHash(ruleBody []byte) string {
	sum := sha256.Sum256(ruleBody)
	return hex.EncodeToString(sum[:])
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

var (
	idRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,127}$`)
	hashRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

var patternWhere = map[string]bool{
	"method": true, "host": true, "path": true, "query": true, "query-end": true, "header": true, "body": true,
}

// installers is the fixed list inside the agent (SPEC.md section 11).
var installers = map[string]bool{"apt": true, "dnf": true}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// text checks a free string field: non-empty, bounded, no control bytes.
func text(field, s string) error {
	if s == "" || len(s) > 1024 {
		return invalid("%s must be 1 to 1024 bytes", field)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return invalid("%s contains a control byte", field)
		}
	}
	return nil
}

func header(seq uint64, expires time.Time) error {
	if seq == 0 {
		return invalid("sequence must be at least 1")
	}
	if expires.IsZero() {
		return invalid("expires is missing")
	}
	return nil
}

// check says whether a pattern with a well-formed id names a place the
// front door reads and something to look for there.
func (p Pattern) check() error {
	return p.checkFrom(false)
}

// checkFrom is check for a pattern of an automated rules update (auto) or
// of a pack or a release-key update. The id says which of the two a
// pattern is: one that starts with AutoPrefix is an automated pattern and
// no other is, so the two never share an id.
func (p Pattern) checkFrom(auto bool) error {
	if strings.HasPrefix(p.ID, AutoPrefix) != auto {
		if auto {
			return invalid("pattern %s: the id of an automated pattern starts with %q", p.ID, AutoPrefix)
		}
		return invalid("pattern %s: an id that starts with %q is kept for automated patterns", p.ID, AutoPrefix)
	}
	if !patternWhere[p.Where] {
		return invalid("pattern %s: unknown location %q", p.ID, p.Where)
	}
	if (p.Where == "header") != (p.Header != "") || (p.Header != "" && p.Header != AnyHeader && !headerRE.MatchString(p.Header)) {
		return invalid("pattern %s: header name is required for a header pattern and only there", p.ID)
	}
	if len(p.Match) == 0 || len(p.Match) > MaxPattern {
		return invalid("pattern %s: match must be 1 to %d bytes", p.ID, MaxPattern)
	}
	return nil
}

// Validate checks a rule part.
func (r *RulePart) Validate() error {
	if err := header(r.Sequence, r.Expires); err != nil {
		return err
	}
	if len(r.Patterns) > maxItems || len(r.Profiles) > maxItems || len(r.Snapshot) > maxItems {
		return invalid("rule part has too many entries")
	}
	seen := map[string]bool{}
	for _, p := range r.Patterns {
		if !idRE.MatchString(p.ID) || seen["p:"+p.ID] {
			return invalid("pattern id %q is malformed or repeated", p.ID)
		}
		seen["p:"+p.ID] = true
		if err := p.check(); err != nil {
			return err
		}
	}
	for _, p := range r.Profiles {
		if !idRE.MatchString(p.ID) || seen["f:"+p.ID] {
			return invalid("profile id %q is malformed or repeated", p.ID)
		}
		seen["f:"+p.ID] = true
		if len(p.WritableDirs) > maxItems {
			return invalid("profile %s has too many directories", p.ID)
		}
		for _, d := range p.WritableDirs {
			if err := text("profile directory", d); err != nil {
				return err
			}
		}
	}
	for _, s := range r.Snapshot {
		if !nameRE.MatchString(s.Product) || !nameRE.MatchString(s.Package) || !nameRE.MatchString(s.FixedVersion) {
			return invalid("snapshot line for %q: product, package and version must be plain names", s.Product)
		}
		if !installers[s.Installer] {
			return invalid("snapshot line for %q: installer kind %q is not known", s.Product, s.Installer)
		}
	}
	return nil
}

func stringLists(field string, m map[string][]string) error {
	if len(m) > maxItems {
		return invalid("%s has too many entries", field)
	}
	for k, list := range m {
		if err := text(field+" key", k); err != nil {
			return err
		}
		if len(list) > maxItems {
			return invalid("%s[%q] has too many entries", field, k)
		}
		for _, v := range list {
			if err := text(field+" value", v); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate checks a site part.
func (s *SitePart) Validate() error {
	if err := header(s.Sequence, s.Expires); err != nil {
		return err
	}
	if err := text("host", s.Host); err != nil {
		return err
	}
	if !hashRE.MatchString(s.RuleSHA256) {
		return invalid("rule_sha256 must be 64 lowercase hex digits")
	}
	if len(s.Arming) > maxItems || len(s.Thresholds) > maxItems || len(s.Bindings) > maxItems ||
		len(s.FileHashes) > maxItems || len(s.Releases) > maxItems ||
		len(s.TrustedHops) > maxItems || len(s.TrustedNetworks) > maxItems {
		return invalid("site part has too many entries")
	}
	for rule, action := range s.Arming {
		if !idRE.MatchString(rule) {
			return invalid("arming: rule id %q is malformed", rule)
		}
		if !cases.Usable(action) {
			return invalid("arming: %q is not a catalog action in this build", action)
		}
	}
	for _, r := range s.Releases {
		if !cases.ValidRelease(r) {
			return invalid("release %q is not known", r)
		}
	}
	for k := range s.Thresholds {
		if !idRE.MatchString(k) {
			return invalid("threshold name %q is malformed", k)
		}
	}
	for _, list := range [][]netip.Prefix{s.TrustedHops, s.TrustedNetworks} {
		for _, p := range list {
			if !p.IsValid() {
				return invalid("trusted hop or network is not a prefix")
			}
		}
	}
	for field, m := range map[string]map[string][]string{
		"allowlists": s.Allowlists, "path_marks": s.PathMarks, "unit_map": s.UnitMap,
	} {
		if err := stringLists(field, m); err != nil {
			return err
		}
	}
	for k, v := range s.Bindings {
		if err := text("binding key", k); err != nil {
			return err
		}
		if err := text("binding value", v); err != nil {
			return err
		}
	}
	for path, hash := range s.FileHashes {
		if err := text("file hash path", path); err != nil {
			return err
		}
		if !hashRE.MatchString(hash) {
			return invalid("file hash for %q must be 64 lowercase hex digits", path)
		}
	}
	return nil
}
