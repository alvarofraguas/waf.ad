package cases

import "web-edge-agent/rulematch"

// AutoRulePrefix starts the id of every pattern an automated rules update
// brings, and of no other pattern or rule (SPEC.md section 11.6).
const AutoRulePrefix = rulematch.AutoPrefix

// Family returns the family of a rule or pattern id: what stands before its
// first "." ("cmdi" of "cmdi.address-chain"). The id of an automated pattern
// names its family after the prefix all such ids have, up to the first "."
// or "-" ("cmdi" of "auto.cmdi-fixture"). Whatever reads a family from an id
// reads it here, so an automated pattern is treated as its family is. The
// reading itself is the matcher's (rulematch.Family): there is one.
func Family(rule string) string { return rulematch.Family(rule) }
