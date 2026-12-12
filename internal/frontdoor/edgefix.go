package frontdoor

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// An edge fix is a change the operator makes at the front door for the
// posture layer (SPEC.md sections 11.1 and 12): refuse a path, remove a
// response header, or add one of a closed list of response headers. Fixes
// arrive through the operator entry only, are kept in the state file, and
// are bounded in number and size. They are typed values: nothing in a fix is
// executed, and no fix can change what the web server receives.
const (
	FixDenyPath    = "deny-path"
	FixStripHeader = "strip-header"
	FixAddHeader   = "add-header"

	// MaxEdgeFixes bounds the fixes in force, all kinds together.
	MaxEdgeFixes = 64
	// MaxFixTemplate bounds a denied path template, MaxFixHeader a header
	// name.
	MaxFixTemplate = 256
	MaxFixHeader   = 64

	maxHSTSAge = 2 * 365 * 24 * 3600
)

// EdgeFix is one fix. Arg is the path template or the header name; Value is
// the header value of an add-header fix and empty otherwise.
type EdgeFix struct {
	Kind  string `json:"kind"`
	Arg   string `json:"arg"`
	Value string `json:"value,omitempty"`
}

// ErrEdgeFix is returned for a fix that is not on the list.
var ErrEdgeFix = errors.New("frontdoor: not an edge fix")

// addValues is the closed list of add-header values. Strict-Transport-
// Security is not here: its max-age is a number and is checked by hstsValue.
var addValues = map[string][]string{
	"X-Frame-Options":        {"DENY", "SAMEORIGIN"},
	"X-Content-Type-Options": {"nosniff"},
	"Referrer-Policy": {"no-referrer", "origin", "origin-when-cross-origin", "same-origin",
		"strict-origin", "strict-origin-when-cross-origin"},
	"Content-Security-Policy": {"frame-ancestors 'none'", "frame-ancestors 'self'"},
}

const (
	headerHSTS = "Strict-Transport-Security"
	headerCSP  = "Content-Security-Policy"
)

// noStrip are response headers a strip-header fix cannot name: the framing
// headers the front door writes itself, and the ones that say what the body
// is, where the client goes next, or which session it has.
var noStrip = map[string]bool{
	"content-type": true, "content-encoding": true, "content-range": true,
	"location": true, "set-cookie": true,
}

// hstsValue accepts "max-age=<seconds>" with an optional
// "; includeSubDomains" and returns the one spelling the front door sends.
// A max-age of 0 would switch the protection off and is refused, and so is
// preload, which cannot be undone from here.
func hstsValue(v string) (string, bool) {
	age, sub := v, ""
	if a, ok := strings.CutSuffix(v, "; includeSubDomains"); ok {
		age, sub = a, "; includeSubDomains"
	}
	digits, ok := strings.CutPrefix(age, "max-age=")
	if !ok || len(digits) == 0 || len(digits) > 9 {
		return "", false
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	if err != nil || n == 0 || n > maxHSTSAge {
		return "", false
	}
	return "max-age=" + strconv.FormatUint(n, 10) + sub, true
}

// NewEdgeFix checks a fix and returns it in its one spelling: a template in
// lower case without empty segments, a stripped header name in lower case,
// an added header under the name and value of the closed list. value must be
// empty unless kind is add-header; removeOnly accepts an add-header fix
// without a value, to name the header to remove.
func NewEdgeFix(kind, arg, value string) (EdgeFix, error) {
	return newEdgeFix(kind, arg, value, false)
}

func newEdgeFix(kind, arg, value string, removeOnly bool) (EdgeFix, error) {
	switch kind {
	case FixDenyPath:
		if value != "" || len(arg) > MaxFixTemplate {
			return EdgeFix{}, ErrEdgeFix
		}
		for i := 0; i < len(arg); i++ {
			if arg[i] <= ' ' || arg[i] >= 0x7f {
				return EdgeFix{}, ErrEdgeFix
			}
		}
		segs, err := templateSegs(arg)
		if err != nil {
			return EdgeFix{}, ErrEdgeFix
		}
		// A template with no literal segment is the whole site. That is
		// hold_service, not a path fix.
		literal := false
		for _, s := range segs {
			if s != "*" && !isParam(s) {
				literal = true
			}
		}
		if !literal {
			return EdgeFix{}, ErrEdgeFix
		}
		return EdgeFix{Kind: kind, Arg: "/" + strings.Join(segs, "/")}, nil
	case FixStripHeader:
		name := strings.ToLower(arg)
		if value != "" || len(arg) == 0 || len(arg) > MaxFixHeader || !isToken(arg) || responseHop[name] || noStrip[name] {
			return EdgeFix{}, ErrEdgeFix
		}
		return EdgeFix{Kind: kind, Arg: name}, nil
	case FixAddHeader:
		if len(arg) > MaxFixHeader {
			return EdgeFix{}, ErrEdgeFix
		}
		if strings.EqualFold(arg, headerHSTS) {
			if removeOnly && value == "" {
				return EdgeFix{Kind: kind, Arg: headerHSTS}, nil
			}
			v, ok := hstsValue(value)
			if !ok {
				return EdgeFix{}, ErrEdgeFix
			}
			return EdgeFix{Kind: kind, Arg: headerHSTS, Value: v}, nil
		}
		for name, values := range addValues {
			if !strings.EqualFold(arg, name) {
				continue
			}
			if removeOnly && value == "" {
				return EdgeFix{Kind: kind, Arg: name}, nil
			}
			for _, v := range values {
				if v == value {
					return EdgeFix{Kind: kind, Arg: name, Value: v}, nil
				}
			}
		}
	}
	return EdgeFix{}, ErrEdgeFix
}

// NewEdgeFixRemoval checks the name of a fix to remove. For add-header it is
// the header name alone.
func NewEdgeFixRemoval(kind, arg string) (EdgeFix, error) {
	return newEdgeFix(kind, arg, "", true)
}

// edgeSet is the fixes in force in the form a request reads them. It is
// never changed after it is stored.
type edgeSet struct {
	list  []EdgeFix
	deny  [][]string
	strip map[string]bool
	add   []Header
}

func newEdgeSet(list []EdgeFix) *edgeSet {
	e := &edgeSet{list: list, strip: map[string]bool{}}
	for _, f := range list {
		switch f.Kind {
		case FixDenyPath:
			segs, _ := templateSegs(f.Arg)
			e.deny = append(e.deny, segs)
		case FixStripHeader:
			e.strip[f.Arg] = true
		case FixAddHeader:
			e.add = append(e.add, Header{f.Arg, f.Value})
		}
	}
	return e
}

// denied reports whether any candidate form of the path is denied.
func (e *edgeSet) denied(cands [][]string) bool {
	for _, segs := range e.deny {
		for _, cand := range cands {
			if _, ok := matchSegs(segs, cand); ok {
				return true
			}
		}
	}
	return false
}

// headers applies the header fixes to one response: extra are the headers
// the front door adds, strip the names it removes from the web server's
// own. An added header replaces the web server's and any the pack's changes
// added, except a content security policy, which is sent beside the site's
// own so the two are combined by the browser. Strict transport security is
// only sent on an HTTPS site.
func (e *edgeSet) headers(https bool, extra []Header, strip map[string]bool) []Header {
	for name := range e.strip {
		strip[name] = true
	}
	for _, h := range e.add {
		if h.Name == headerHSTS && !https {
			continue
		}
		if looserFrame(h, extra) {
			// The pack's frame-deny change is in force for this
			// response; an edge fix does not loosen it.
			continue
		}
		if h.Name != headerCSP {
			strip[strings.ToLower(h.Name)] = true
			kept := extra[:0]
			for _, x := range extra {
				if !strings.EqualFold(x.Name, h.Name) {
					kept = append(kept, x)
				}
			}
			extra = kept
		}
		extra = append(extra, h)
	}
	return extra
}

// looserFrame reports an X-Frame-Options fix that would replace a DENY the
// front door already added (the frame-deny change). SAMEORIGIN is the value
// the agent's posture scan proposes for a page without the header; on a site
// whose pack denies framing outright it would be a step back.
func looserFrame(h Header, extra []Header) bool {
	if !strings.EqualFold(h.Name, "X-Frame-Options") || strings.EqualFold(h.Value, "DENY") {
		return false
	}
	for _, x := range extra {
		if strings.EqualFold(x.Name, "X-Frame-Options") && strings.EqualFold(x.Value, "DENY") {
			return true
		}
	}
	return false
}

func sameFix(a, b EdgeFix) bool {
	// One value per added header: the name is the identity.
	return a.Kind == b.Kind && a.Arg == b.Arg
}

func sortFixes(list []EdgeFix) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Kind != list[j].Kind {
			return list[i].Kind < list[j].Kind
		}
		return list[i].Arg < list[j].Arg
	})
}

// restoreFixes reads the fixes of a state file. Each is checked as if it had
// just arrived; one that does not pass, a repeat, and any over the bound are
// left out.
func restoreFixes(saved []EdgeFix) []EdgeFix {
	var list []EdgeFix
next:
	for _, f := range saved {
		c, err := NewEdgeFix(f.Kind, f.Arg, f.Value)
		if err != nil || len(list) >= MaxEdgeFixes {
			continue
		}
		for _, have := range list {
			if sameFix(have, c) {
				continue next
			}
		}
		list = append(list, c)
	}
	sortFixes(list)
	return list
}

// EdgeFixes returns the fixes in force, in a fixed order.
func (s *Server) EdgeFixes() []EdgeFix {
	return append([]EdgeFix(nil), s.fixes.Load().list...)
}

// AddEdgeFix puts a fix in force and saves it. Adding a fix that is already
// in force changes nothing; an add-header fix for a header that has one
// replaces its value. A fix that could not be saved is not left in force.
func (s *Server) AddEdgeFix(f EdgeFix) error {
	f, err := NewEdgeFix(f.Kind, f.Arg, f.Value)
	if err != nil {
		return err
	}
	return s.changeFixes(func(list []EdgeFix) ([]EdgeFix, error) {
		for i, have := range list {
			if sameFix(have, f) {
				list[i] = f
				return list, nil
			}
		}
		if len(list) >= MaxEdgeFixes {
			return nil, fmt.Errorf("frontdoor: %d edge fixes are in force, no more are taken", len(list))
		}
		return append(list, f), nil
	})
}

// RemoveEdgeFix takes a fix out of force and saves that. Removing a fix that
// is not in force is an error, so the caller is never told "removed" about
// something that was not there.
func (s *Server) RemoveEdgeFix(f EdgeFix) error {
	f, err := NewEdgeFixRemoval(f.Kind, f.Arg)
	if err != nil {
		return err
	}
	return s.changeFixes(func(list []EdgeFix) ([]EdgeFix, error) {
		for i, have := range list {
			if sameFix(have, f) {
				return append(list[:i], list[i+1:]...), nil
			}
		}
		return nil, fmt.Errorf("frontdoor: that edge fix is not in force")
	})
}

func (s *Server) changeFixes(change func([]EdgeFix) ([]EdgeFix, error)) error {
	s.fixMu.Lock()
	defer s.fixMu.Unlock()
	old := s.fixes.Load()
	list, err := change(append([]EdgeFix(nil), old.list...))
	if err != nil {
		return err
	}
	sortFixes(list)
	s.fixes.Store(newEdgeSet(list))
	if err := s.SaveState(); err != nil {
		s.fixes.Store(old)
		return err
	}
	return nil
}
