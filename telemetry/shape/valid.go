package shape

import "bytes"

// Valid reports whether shape is one that Of makes with this vocabulary: at
// most Max bytes, at least one, and its own shape. Reducing a shape changes
// nothing, and reducing anything else does: a letter or a digit that is not
// a class, an escape of a letter kept as it was sent, a keyword where its
// language does not have it, a word of a query in a sentence, more white
// space than a shape keeps. So a valid shape is exactly what Of can give,
// and it holds nothing Of would not have kept.
//
// Every shape Of returns is valid. Valid does not say the shape is dense;
// Check says both.
func Valid(shape []byte, vocab *Vocabulary) bool {
	valid, _ := Check(shape, vocab)
	return valid
}

// Check reports whether shape is valid (Valid) and whether it is dense, as
// Of says of the value it was made from: a value is dense exactly when its
// shape is.
func Check(shape []byte, vocab *Vocabulary) (valid, dense bool) {
	if !InAlphabet(shape) {
		return false, false
	}
	var buf [Max]byte
	out, dense, cut := Of(buf[:0], shape, vocab)
	valid = !cut && bytes.Equal(out, shape)
	return valid, valid && dense
}

// InAlphabet is the part of Valid that needs no vocabulary: at most Max
// bytes, at least one, each of them printable ASCII, a tab, a carriage
// return or a line feed. It is what a reader that does not have the
// vocabulary can check; a reader that has it uses Valid.
func InAlphabet(shape []byte) bool {
	if len(shape) == 0 || len(shape) > Max {
		return false
	}
	for _, b := range shape {
		if b >= 0x7f || b < 0x20 && !space(b) {
			return false
		}
	}
	return true
}

// Worded reports whether shape is valid and dense by a word it keeps (see
// OfWorded): what a reader checks the shape of a path or of a header by.
func Worded(shape []byte, vocab *Vocabulary) bool {
	if !InAlphabet(shape) {
		return false
	}
	var buf [Max]byte
	out, _, worded, cut := reduce(buf[:0], shape, vocab)
	return !cut && bytes.Equal(out, shape) && worded
}
