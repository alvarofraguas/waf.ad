package posture

import (
	"os"
	"path/filepath"
)

// tlsKeys reports each of the site's TLS key files the web account can read:
// as its owner, through one of the account's groups, or because every
// account can. The What of the finding says which. A key every account can
// read comes with a plan that takes that away; a key read through a group
// has none, because who belongs in the group is the operator's to say.
//
// The check needs to know the web account and reads Unix modes: without
// either it is left out. An account that is root reads every file and is
// reported under its own rule.
func (s *scanner) tlsKeys() {
	w := s.t.Web
	if !w.Known || w.UID == 0 || len(w.SIDs) > 0 {
		return
	}
	for _, key := range s.t.TLSKeys {
		p, err := filepath.Abs(key)
		if err != nil {
			continue
		}
		// A key is often a link to the file a certificate client renews.
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() {
			s.unread++
			continue
		}
		ff := statFacts(p, info)
		if !ff.unix {
			continue
		}
		how := reach(w, ff, 0o4)
		if how == "" || !s.reachable(w, filepath.Dir(p)) {
			continue
		}
		var plan *Plan
		if how == "everyone" {
			prior := ff.state()
			next := prior
			next.Mode &^= 0o007
			plan = &Plan{Type: PlanPerm, Risk: RiskApprove, Perm: &PermChange{Path: p, Prior: prior, New: next}}
		}
		s.add(KindTLSKey, p, 0, how, plan)
	}
}

// reach says through which permission bits the account has the right bit (4
// to read, 1 to pass through a directory) on a path: "owner", "group",
// "everyone", or "" for none. The first class the account is in decides, as
// the kernel decides.
func reach(w Account, ff facts, bit Mode) string {
	mode := ff.state().Mode
	if ff.uid == w.UID {
		if mode&(bit<<6) != 0 {
			return "owner"
		}
		return ""
	}
	for _, g := range w.GIDs {
		if g == ff.gid {
			if mode&(bit<<3) != 0 {
				return "group"
			}
			return ""
		}
	}
	if mode&bit != 0 {
		return "everyone"
	}
	return ""
}

// tlsKeyTop is the directory the walk up from a key stops at: the file
// system's root. A test, whose files are under a directory only its own
// account may enter, sets its own.
var tlsKeyTop = string(filepath.Separator)

// reachable reports whether the account can pass through dir and every
// directory above it. A directory that cannot be read about counts as one
// it cannot pass.
func (s *scanner) reachable(w Account, dir string) bool {
	for {
		if dir == tlsKeyTop {
			return true
		}
		info, err := os.Stat(dir)
		if err != nil {
			return false
		}
		ff := statFacts(dir, info)
		if !ff.unix || reach(w, ff, 0o1) == "" {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return true
		}
		dir = parent
	}
}
