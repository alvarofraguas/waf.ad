package frontdoor

import "web-edge-agent/telemetry/shape"

// The shape of a value is what is left of it when everything a visitor
// could have typed about themselves is taken out (SPEC.md section 6.11).
// The reducer is the public package telemetry/shape, so that a shape is made
// here and checked elsewhere by the same code.

// shapeMax is the longest shape kept.
const shapeMax = shape.Max

// vocabulary is the set of words a shape keeps.
type vocabulary = *shape.Vocabulary

// productVocabulary is the words a shape keeps: those of this version of
// the product (shape.Product), whatever pack and whatever rules update are
// in force. A shape made here is the shape any other host of this version
// makes of the same value, and a pattern of the operator's own pack adds no
// word to it.
func productVocabulary() vocabulary { return shape.Product() }

// shapeOf appends the shape of value to dst (see shape.Of).
func shapeOf(dst, value []byte, vocab vocabulary) (out []byte, dense, cut bool) {
	return shape.Of(dst, value, vocab)
}
