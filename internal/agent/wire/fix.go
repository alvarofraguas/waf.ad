package wire

import (
	"encoding/base64"
	"strings"
)

// The messages below carry posture plans and code fixes (SPEC.md sections
// 11.1 and 12). The root agent makes no outbound call, so what needs one is
// asked of the notifier:
//
//	draft    agent -> notifier   one file, its secret values already masked
//	                             by the agent, and the typed case fields
//	drafted  notifier -> agent   the model's reply when it is a unified diff
//	                             of that file, or a reason from a closed list
//	fix      agent -> notifier   a case notice with the diff the agent
//	                             validated, for the operator to read
//	probe    agent -> notifier   loopback addresses of the site to request
//	probed   notifier -> agent   the status each one answered with
//
// A drafted diff is data: the agent restores the mask, validates the diff
// against the file it holds and applies nothing the case does not offer. A
// probe names only loopback addresses and both sides check that.
const (
	TypeFix     = "fix"
	TypeDraft   = "draft"
	TypeDrafted = "drafted"
	TypeProbe   = "probe"
	TypeProbed  = "probed"

	// MaxBig is the longest draft, drafted or fix line, with its newline.
	// Every other message keeps MaxLine.
	MaxBig = 512 << 10
	// MaxSource and MaxDiff bound the file of a draft and the diff of a
	// reply, in bytes before encoding (the bounds of internal/codefix).
	MaxSource = 256 << 10
	MaxDiff   = 256 << 10
	// MaxShownDiff bounds the diff of a fix message: what an operator can
	// read in the chat before tapping.
	MaxShownDiff = 24 << 10
	// MaxProbes bounds the addresses of one probe.
	MaxProbes = 16
	maxURL    = 512
)

// Reasons a draft was not made. None of them quotes the reply.
const (
	DraftRefused       = "refused"        // the reply was not a diff of that one file
	DraftUnavailable   = "unavailable"    // the call failed
	DraftNotConfigured = "not_configured" // the notifier has no model or key
)

// Fix is a case notice that carries a diff. The diff is of the masked file:
// no secret value of the file is in it.
type Fix struct {
	Notice
	Diff string `json:"diff"`
}

// Draft asks for a fix of one file. Source is the masked file in base64.
type Draft struct {
	Type    string `json:"type"`
	V       int    `json:"v"`
	ID      uint64 `json:"id"`
	Rule    string `json:"rule"`
	Unit    string `json:"unit"`
	Finding string `json:"finding,omitempty"`
	// Fix is the kind of fix the agent expects.
	Fix    string `json:"fix,omitempty"`
	Name   string `json:"name"`
	Lang   string `json:"lang"`
	Source string `json:"source"`
}

// Drafted answers a Draft. Diff is base64 and set only when OK.
type Drafted struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	ID     uint64 `json:"id"`
	OK     bool   `json:"ok"`
	Diff   string `json:"diff,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Probe asks for one GET of each address. Every address is plain HTTP on
// the loopback interface.
type Probe struct {
	Type string   `json:"type"`
	V    int      `json:"v"`
	ID   uint64   `json:"id"`
	URLs []string `json:"urls"`
}

// Probed answers a Probe: one status per address, 0 for no answer.
type Probed struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	ID     uint64 `json:"id"`
	Status []int  `json:"status"`
}

// LoopbackURL reports whether u is a plain-HTTP address on the loopback
// interface with a port and a path: the only kind of address a probe names.
func LoopbackURL(u string) bool {
	if len(u) > maxURL || !plain(u, maxURL) || strings.ContainsAny(u, " #@\\") {
		return false
	}
	for _, prefix := range []string{"http://127.0.0.1:", "http://[::1]:", "http://localhost:"} {
		rest, ok := strings.CutPrefix(u, prefix)
		if !ok {
			continue
		}
		port, path, found := strings.Cut(rest, "/")
		if !found || len(port) == 0 || len(port) > 5 || strings.Contains("/"+path, "//") {
			return false
		}
		n := 0
		for _, c := range []byte(port) {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		return n > 0 && n < 65536
	}
	return false
}

// diffText reports whether s is printable text: lines of a diff, with tabs.
func diffText(s string) bool {
	for _, c := range s {
		if c < 0x20 && c != '\n' && c != '\t' && c != '\r' || c == 0x7f || c == 0xfffd {
			return false
		}
	}
	return true
}

func (f Fix) check() error {
	n := f.Notice
	n.Type = TypeNotice
	if f.Type != TypeFix {
		return drop("not a fix")
	}
	if err := n.check(); err != nil {
		return err
	}
	if f.Diff == "" || len(f.Diff) > MaxShownDiff || !diffText(f.Diff) {
		return drop("fix without a readable diff")
	}
	return nil
}

func typedField(s string, required bool) bool {
	if s == "" {
		return !required
	}
	if len(s) > maxField {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:@-", c) >= 0) {
			return false
		}
	}
	return true
}

func encoded(s string, max int) bool {
	return s != "" && len(s) <= base64.StdEncoding.EncodedLen(max)
}

func (d Draft) check() error {
	if d.Type != TypeDraft || d.V != Version || d.ID == 0 {
		return drop("not a version %d draft request", Version)
	}
	if !typedField(d.Rule, true) || !typedField(d.Unit, true) || !typedField(d.Finding, false) || !typedField(d.Fix, false) || !typedField(d.Lang, true) {
		return drop("a draft field is not a typed value")
	}
	if d.Name == "" || len(d.Name) > 255 || !plain(d.Name, 255) || strings.ContainsAny(d.Name, `/\`) {
		return drop("the draft names no file")
	}
	if !encoded(d.Source, MaxSource) {
		return drop("draft without a file")
	}
	return nil
}

func (d Drafted) check() error {
	if d.Type != TypeDrafted || d.V != Version || d.ID == 0 {
		return drop("not a version %d draft reply", Version)
	}
	if d.OK {
		if d.Reason != "" || !encoded(d.Diff, MaxDiff) {
			return drop("draft reply without a diff")
		}
		return nil
	}
	if d.Diff != "" || !oneOf(d.Reason, DraftRefused, DraftUnavailable, DraftNotConfigured) {
		return drop("unknown draft reason")
	}
	return nil
}

func (p Probe) check() error {
	if p.Type != TypeProbe || p.V != Version || p.ID == 0 || len(p.URLs) == 0 || len(p.URLs) > MaxProbes {
		return drop("not a version %d probe", Version)
	}
	for _, u := range p.URLs {
		if !LoopbackURL(u) {
			return drop("a probe address is not loopback HTTP")
		}
	}
	return nil
}

func (p Probed) check() error {
	if p.Type != TypeProbed || p.V != Version || p.ID == 0 || len(p.Status) == 0 || len(p.Status) > MaxProbes {
		return drop("not a version %d probe reply", Version)
	}
	for _, s := range p.Status {
		if s != 0 && (s < 100 || s > 599) {
			return drop("a probe status is not an HTTP status")
		}
	}
	return nil
}

func encodeBig(v any) ([]byte, error) {
	line, err := encodeMax(v, MaxBig)
	return line, err
}

// EncodeFix returns the line for a notice that carries a diff.
func EncodeFix(f Fix) ([]byte, error) {
	f.Type, f.V = TypeFix, Version
	if err := f.check(); err != nil {
		return nil, err
	}
	return encodeBig(f)
}

// EncodeDraft returns the line that asks for a fix of one masked file.
func EncodeDraft(d Draft, masked []byte) ([]byte, error) {
	if len(masked) == 0 || len(masked) > MaxSource {
		return nil, drop("the file is empty or too large")
	}
	d.Type, d.V, d.Source = TypeDraft, Version, base64.StdEncoding.EncodeToString(masked)
	if err := d.check(); err != nil {
		return nil, err
	}
	return encodeBig(d)
}

// EncodeDrafted returns the answer to a draft: the diff, or with a nil diff
// the reason there is none.
func EncodeDrafted(id uint64, diff []byte, reason string) ([]byte, error) {
	d := Drafted{Type: TypeDrafted, V: Version, ID: id, Reason: reason}
	if diff != nil {
		if len(diff) > MaxDiff {
			return nil, drop("the diff is too large")
		}
		d.OK, d.Reason, d.Diff = true, "", base64.StdEncoding.EncodeToString(diff)
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return encodeBig(d)
}

// Bytes returns the masked file of a draft.
func (d Draft) Bytes() ([]byte, error) { return decodeBytes(d.Source, MaxSource) }

// Bytes returns the diff of a draft reply.
func (d Drafted) Bytes() ([]byte, error) { return decodeBytes(d.Diff, MaxDiff) }

func decodeBytes(s string, max int) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > max {
		return nil, drop("not base64 within the bound")
	}
	return b, nil
}

// EncodeProbe returns the line that asks for the status of each address.
func EncodeProbe(id uint64, urls []string) ([]byte, error) {
	p := Probe{Type: TypeProbe, V: Version, ID: id, URLs: urls}
	if err := p.check(); err != nil {
		return nil, err
	}
	return encode(p)
}

// EncodeProbed returns the answer to a probe.
func EncodeProbed(id uint64, status []int) ([]byte, error) {
	p := Probed{Type: TypeProbed, V: Version, ID: id, Status: status}
	if err := p.check(); err != nil {
		return nil, err
	}
	return encode(p)
}

func decodeBig[T interface{ check() error }](line []byte, max int) (T, error) {
	var v T
	if err := strictMax(line, &v, max); err != nil {
		return v, err
	}
	return v, v.check()
}
