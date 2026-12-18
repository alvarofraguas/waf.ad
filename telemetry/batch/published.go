package batch

import (
	_ "embed"
	"strings"
	"sync"

	"web-edge-agent/rulematch"
)

//go:generate go run ./gen -rules ../../packs/rules/core.json -ids rules.txt -families families.txt

// rules.txt is the ids of the patterns of the rule part published with this
// version of the product (packs/rules/core.json) and families.txt their
// families, each sorted, one to a line. Both are written by "go generate"
// and a test fails when one is not what the rule part gives. They say what
// a message may name: a pattern anybody can read in the public repository,
// and nothing of an operator's own pack.
//
//go:embed rules.txt
var releaseRules string

//go:embed families.txt
var releaseFamilies string

const (
	// Own is what a record names a pattern by when its id is not one the
	// project published: a pattern of the operator's own pack.
	Own = "own"
	// Other is the family a record names when the family of the rule is
	// not one of the published rule part.
	Other = "other"
)

// shapeRules are the rules of the front door that read the shape of a path
// or of a value and are part of every release: they are published with the
// source, so a message names them as it names a published pattern.
var shapeRules = []string{
	"cmdi.address-chain", "request.path-cookieless", "request.path-dots", "request.path-long",
	"request.path-quote", "request.path-separator", "sqli.quote-operator", "traversal.rooted-file",
	"traversal.short-name", "xxe.external-entity",
}

// ShapeRules returns the ids of the shape rules of the front door, sorted.
func ShapeRules() []string { return append([]string(nil), shapeRules...) }

// ReleaseRules returns the ids of the patterns of the rule part published
// with this version, sorted.
func ReleaseRules() []string { return strings.Fields(releaseRules) }

var release = sync.OnceValue(func() (lists struct{ rules, families map[string]bool }) {
	lists.rules, lists.families = map[string]bool{}, map[string]bool{}
	for _, id := range strings.Fields(releaseRules) {
		lists.rules[id] = true
	}
	for _, id := range shapeRules {
		lists.rules[id] = true
	}
	for _, f := range strings.Fields(releaseFamilies) {
		lists.families[f] = true
	}
	return lists
})

// Published is the set of pattern ids a message may name: the ids of the
// rule part of this version, those of a rules update the project published
// (With), and the ids of an automated update (WithAuto). A nil *Published is
// the set of the release alone.
type Published struct {
	update    map[string]bool
	auto      map[string]bool
	autoKnown bool
}

// Release is the ids of the rule part published with this version.
func Release() *Published { return nil }

// With returns the set with the ids of a published rules update added. The
// caller gives the ids of an update it verified.
func (p *Published) With(ids []string) *Published {
	out := p.copy()
	for _, id := range ids {
		if ruleOK(id) && !AutoID(id) && id != Own {
			out.update[id] = true
		}
	}
	return out
}

// WithAuto returns the set with the ids of the automated update in force:
// from then on an id that starts with rulematch.AutoPrefix is in the set
// only when it is one of these. Without it any well-formed id of that kind
// is, since no pack and no other update may hold one.
func (p *Published) WithAuto(ids []string) *Published {
	out := p.copy()
	out.autoKnown = true
	for _, id := range ids {
		if AutoID(id) {
			out.auto[id] = true
		}
	}
	return out
}

func (p *Published) copy() *Published {
	out := &Published{update: map[string]bool{}, auto: map[string]bool{}}
	if p != nil {
		out.autoKnown = p.autoKnown
		for id := range p.update {
			out.update[id] = true
		}
		for id := range p.auto {
			out.auto[id] = true
		}
	}
	return out
}

// AutoID reports a well-formed id of a pattern of an automated update.
func AutoID(id string) bool {
	return ruleOK(id) && strings.HasPrefix(id, rulematch.AutoPrefix) && len(id) > len(rulematch.AutoPrefix)
}

// Has reports whether id is the id of a published pattern.
func (p *Published) Has(id string) bool {
	if AutoID(id) {
		return p == nil || !p.autoKnown || p.auto[id]
	}
	return release().rules[id] || p != nil && p.update[id]
}

// Rule is how a record names the pattern id: the id when it is one of a
// published pattern, and Own for any other, so that no id of an operator's
// own pack is in a message.
func (p *Published) Rule(id string) string {
	if p.Has(id) {
		return id
	}
	return Own
}

// PublishedFamily reports whether family is one of the families of the
// rule part published with this version.
func PublishedFamily(family string) bool { return release().families[family] }

// Families returns the families of the published rule part, sorted.
func Families() []string { return strings.Fields(releaseFamilies) }

// FamilyOf is the family a record names for a rule id: the family of the id
// as every reader of an id reads it (rulematch.Family) when it is one of
// the published rule part, and Other for any other, so that no word of an
// operator's own pack is in a message.
func FamilyOf(rule string) string {
	if f := rulematch.Family(rule); PublishedFamily(f) {
		return f
	}
	return Other
}
