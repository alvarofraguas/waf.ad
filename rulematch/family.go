package rulematch

import "strings"

// AutoPrefix starts the id of every pattern an automated rules update
// brings, and of no other pattern or rule (SPEC.md section 11.6).
const AutoPrefix = "auto."

// Family returns the family of a rule or pattern id: what stands before its
// first "." ("cmdi" of "cmdi.address-chain"). The id of an automated pattern
// names its family after the prefix all such ids have, up to the first "."
// or "-" ("cmdi" of "auto.cmdi-fixture"). The matcher reads the family of a
// pattern here, and so does whatever else reads a family from an id, so an
// automated pattern is treated as its family is.
func Family(rule string) string {
	if rest, ok := strings.CutPrefix(rule, AutoPrefix); ok {
		if i := strings.IndexAny(rest, ".-"); i >= 0 {
			return rest[:i]
		}
		return rest
	}
	family, _, _ := strings.Cut(rule, ".")
	return family
}
