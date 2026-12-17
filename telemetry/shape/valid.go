package shape

// The kinds of thing a shape is made of, as Valid reads them.
const (
	kindStart = iota
	kindMark  // a punctuation byte, a white space byte or an escape
	kindWord  // Word or a word of the vocabulary
	kindNumber
	kindOther
	kinds
)

// punctuation reports a printable ASCII byte that is not a letter, a digit
// or a space.
func punctuation(b byte) bool {
	return b > ' ' && b < 0x7f && !letter(b) && !digit(b)
}

// Valid reports whether shape is one that Of could have made with this
// vocabulary: at most Max bytes, at least one, and made only of
//
//   - Word, Number and Other, none of them twice in a row;
//   - printable ASCII punctuation;
//   - space, tab, carriage return and line feed, at most Spaces in a row;
//   - the escapes %XX, \xXX, \uXXXX, &#NNN; and &#xHH;
//   - words of the vocabulary, in any case.
//
// Two words are never side by side: between two of them there is always
// something that is not a letter, or Other. Any other letter, any other
// digit and any other byte makes the shape not valid, so a valid shape holds
// no word that is not public.
//
// Every shape Of returns is valid. Valid does not say the shape is dense.
func Valid(shape []byte, vocab *Vocabulary) bool {
	if len(shape) == 0 || len(shape) > Max {
		return false
	}
	spaces := 0
	for _, b := range shape {
		switch {
		case space(b):
			if spaces++; spaces > Spaces {
				return false
			}
			continue
		case b < 0x20 || b >= 0x7f:
			return false
		}
		spaces = 0
	}
	// reach[i][k] is true when shape[:i] can be read as whole tokens, the
	// last of kind k. A byte can belong to more than one reading ("%41" is
	// an escape; "U" is Other and also the first letter of a word), so
	// every reading is followed.
	reach := make([][kinds]bool, len(shape)+1)
	reach[0][kindStart] = true
	longest := 1
	if vocab != nil {
		longest = max(longest, vocab.longest)
	}
	for i := 0; i < len(shape); i++ {
		from := reach[i]
		if from == [kinds]bool{} {
			continue
		}
		b := shape[i]
		if n := escapeAt(shape, i); n > 0 {
			reach[i+n][kindMark] = true
		}
		switch {
		case space(b) || punctuation(b):
			reach[i+1][kindMark] = true
		case b == Number:
			// Two numbers in a row are one number.
			if from[kindStart] || from[kindMark] || from[kindWord] || from[kindOther] {
				reach[i+1][kindNumber] = true
			}
		case letter(b):
			if b == Other && (from[kindStart] || from[kindMark] || from[kindWord] || from[kindNumber]) {
				reach[i+1][kindOther] = true
			}
			// A word follows anything but a word: a run of letters is
			// one word.
			if !(from[kindStart] || from[kindMark] || from[kindNumber] || from[kindOther]) {
				break
			}
			if b == Word {
				reach[i+1][kindWord] = true
			}
			for j := i + 2; j <= len(shape) && j-i <= longest && letter(shape[j-1]); j++ {
				if vocab.has(shape[i:j]) {
					reach[j][kindWord] = true
				}
			}
		}
	}
	return reach[len(shape)] != [kinds]bool{}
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
