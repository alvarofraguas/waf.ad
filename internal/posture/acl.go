package posture

import (
	"fmt"
	"strconv"
	"strings"
)

// broadSIDs are the groups that stand for "any account": Everyone, Users,
// Authenticated Users, Interactive, Anonymous and Guests, as SDDL aliases
// and as SIDs.
var broadSIDs = map[string]bool{
	"WD": true, "BU": true, "AU": true, "IU": true, "AN": true, "BG": true,
	"S-1-1-0": true, "S-1-5-32-545": true, "S-1-5-11": true, "S-1-5-4": true, "S-1-5-7": true, "S-1-5-32-546": true,
}

// File access rights.
const (
	genericAll   = 0x10000000
	genericExec  = 0x20000000
	genericWrite = 0x40000000
	genericRead  = 0x80000000
	fileAll      = 0x1f01ff
	fileRead     = 0x120089
	fileWrite    = 0x120116
	fileExec     = 0x1200a0
	// writeBits are write data, append, write extended attributes, delete
	// child, write attributes, delete, change the ACL, and take ownership.
	writeBits = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
	// grantsWrite are the bits that let an account change a file's contents
	// or its protection.
	grantsWrite = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000
)

var sddlRights = map[string]uint32{
	"GA": genericAll, "GX": genericExec, "GW": genericWrite, "GR": genericRead,
	"RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
	"FA": fileAll, "FR": fileRead, "FW": fileWrite, "FX": fileExec,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
}

type ace struct {
	raw    string // the ACE as written, kept when it is not changed
	fields []string
	mask   uint32
	simple bool // an allow ACE this package can rewrite
}

type dacl struct {
	flags string
	aces  []ace
}

// parseDACL reads the DACL out of an SDDL string.
func parseDACL(sddl string) (dacl, bool) {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return dacl{}, false
	}
	s := sddl[i+2:]
	var d dacl
	j := strings.IndexByte(s, '(')
	if j < 0 {
		j = len(s)
		if k := strings.Index(s, "S:"); k >= 0 {
			j = k
		}
	}
	d.flags, s = s[:j], s[j:]
	for strings.HasPrefix(s, "(") {
		depth, end := 0, -1
		for k := 0; k < len(s); k++ {
			if s[k] == '(' {
				depth++
			} else if s[k] == ')' {
				depth--
				if depth == 0 {
					end = k
					break
				}
			}
		}
		if end < 0 {
			return dacl{}, false
		}
		a := ace{raw: s[1:end]}
		a.fields = strings.Split(a.raw, ";")
		if len(a.fields) < 6 {
			return dacl{}, false
		}
		if m, ok := parseRights(a.fields[2]); ok {
			a.mask = generic(m)
			a.simple = a.fields[0] == "A" && len(a.fields) == 6
		}
		d.aces = append(d.aces, a)
		s = s[end+1:]
	}
	return d, true
}

func parseRights(r string) (uint32, bool) {
	if strings.HasPrefix(r, "0x") || strings.HasPrefix(r, "0X") {
		v, err := strconv.ParseUint(r[2:], 16, 32)
		return uint32(v), err == nil
	}
	if r != "" && strings.Trim(r, "0123456789") == "" {
		v, err := strconv.ParseUint(r, 10, 32)
		return uint32(v), err == nil
	}
	if len(r)%2 != 0 {
		return 0, false
	}
	var m uint32
	for i := 0; i < len(r); i += 2 {
		v, ok := sddlRights[r[i:i+2]]
		if !ok {
			return 0, false
		}
		m |= v
	}
	return m, true
}

// generic turns the generic rights into the file rights they stand for.
func generic(m uint32) uint32 {
	for _, g := range []struct{ bit, to uint32 }{
		{genericAll, fileAll}, {genericWrite, fileWrite}, {genericRead, fileRead}, {genericExec, fileExec},
	} {
		if m&g.bit != 0 {
			m = m&^g.bit | g.to
		}
	}
	return m
}

func aceFlags(f string) []string {
	var out []string
	for i := 0; i+2 <= len(f); i += 2 {
		out = append(out, f[i:i+2])
	}
	return out
}

func hasFlag(f, want string) bool {
	for _, x := range aceFlags(f) {
		if x == want {
			return true
		}
	}
	return false
}

func dropFlag(f, drop string) string {
	var b strings.Builder
	for _, x := range aceFlags(f) {
		if x != drop {
			b.WriteString(x)
		}
	}
	return b.String()
}

func (a ace) String() string {
	if a.fields == nil {
		return "(" + a.raw + ")"
	}
	return "(" + strings.Join(a.fields, ";") + ")"
}

func (d dacl) String() string {
	var b strings.Builder
	b.WriteString("D:" + d.flags)
	for _, a := range d.aces {
		b.WriteString(a.String())
	}
	return b.String()
}

func (d dacl) protected() bool { return strings.HasPrefix(d.flags, "P") }

// norm is the DACL in a form that compares equal when the access it grants
// is the same: rights as numbers, and without the auto-inherit markers the
// system adds by itself.
func (d dacl) norm() string {
	var b strings.Builder
	fmt.Fprintf(&b, "p=%v", d.protected())
	for _, a := range d.aces {
		f := append([]string(nil), a.fields...)
		if _, ok := parseRights(f[2]); ok {
			f[2] = fmt.Sprintf("0x%x", a.mask)
		}
		f[5] = strings.ToUpper(f[5])
		b.WriteString("(" + strings.Join(f, ";") + ")")
	}
	return b.String()
}

// withoutWrite returns the DACL with write access taken from the given
// accounts. Read and execute stay. When a changed entry was inherited, the
// DACL is protected and its inherited entries become its own, which is what
// "disable inheritance, keep entries" does.
func (d dacl) withoutWrite(sids map[string]bool) (dacl, bool) {
	out := dacl{flags: d.flags}
	changed, inherited := false, false
	for _, a := range d.aces {
		if !a.simple || !sids[strings.ToUpper(a.fields[5])] || hasFlag(a.fields[1], "IO") || a.mask&grantsWrite == 0 {
			out.aces = append(out.aces, a)
			continue
		}
		changed = true
		inherited = inherited || hasFlag(a.fields[1], "ID")
		m := a.mask &^ writeBits
		if m == 0 {
			continue
		}
		f := append([]string(nil), a.fields...)
		f[2] = fmt.Sprintf("0x%x", m)
		out.aces = append(out.aces, ace{fields: f, mask: m, simple: true})
	}
	if !changed {
		return d, false
	}
	if inherited {
		if !out.protected() {
			out.flags = "P" + out.flags
		}
		for i, a := range out.aces {
			f := append([]string(nil), a.fields...)
			f[1] = dropFlag(f[1], "ID")
			out.aces[i] = ace{fields: f, mask: a.mask, simple: a.simple}
		}
	}
	return out, true
}

// explicit returns the DACL without its inherited entries. An unprotected
// DACL is written this way; the system adds the inherited entries back from
// the parent.
func (d dacl) explicit() dacl {
	out := dacl{flags: d.flags}
	for _, a := range d.aces {
		if !hasFlag(a.fields[1], "ID") {
			out.aces = append(out.aces, a)
		}
	}
	return out
}
