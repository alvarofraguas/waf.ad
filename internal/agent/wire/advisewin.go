package wire

import (
	"web-edge-agent/internal/updates"
)

// A question about a Windows host (SPEC.md section 11.4) is the advise
// message with the distribution "windows" and no release. Each entry is one
// pending update of Windows Update:
//
//	name       the KB article of the update, "KB" and its digits
//	installed  the build of Windows the host runs with its revision, such as
//	           "10.0.20348.2113", or the candidate again when the host did
//	           not name its build
//	candidate  the revision number of the update, digits
//
// The answer is the same advised message. The notifier reads the CVE ids of
// a KB article from the documents of the Microsoft Security Response
// Center.

// windowsAdvise reports whether every entry of a question about a Windows
// host is of that form. The CVE ids of an entry are checked with the others.
func windowsAdvise(a Advise) bool {
	for _, p := range a.Packages {
		if !updates.ValidKB(p.Name) || !updates.ValidRevision(p.Candidate) {
			return false
		}
		if p.Installed != p.Candidate && !updates.ValidBuild(p.Installed) {
			return false
		}
	}
	return true
}
