package frontdoor

import (
	"web-edge-agent/internal/pack"
	"web-edge-agent/telemetry/shape"
)

// The shape of a value is what is left of it when everything a visitor
// could have typed about themselves is taken out (SPEC.md section 6.11).
// The reducer is the public package telemetry/shape, so that a shape is made
// here and checked elsewhere by the same code.

// shapeMax is the longest shape kept.
const shapeMax = shape.Max

// vocabulary is the set of words a shape keeps.
type vocabulary = *shape.Vocabulary

// newVocabulary is the words of the patterns in force and the keyword list.
// A word of a pattern is public: the pack that holds it is published.
func newVocabulary(patterns []pack.Pattern) vocabulary {
	lits := make([][]byte, len(patterns))
	for i, p := range patterns {
		lits[i] = p.Match
	}
	return shape.NewVocabulary(lits)
}

// shapeOf appends the shape of value to dst (see shape.Of).
func shapeOf(dst, value []byte, vocab vocabulary) (out []byte, dense, cut bool) {
	return shape.Of(dst, value, vocab)
}
