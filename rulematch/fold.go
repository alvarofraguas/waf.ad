package rulematch

// foldCommentMax is the longest inline comment, delimiters included, that the
// folder collapses. A longer one, or one that never closes, is kept as
// written. The bound is also the most the folder ever carries between two
// windows.
const foldCommentMax = 64

func foldSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

// folder folds the normalized copy for matching: ASCII letters go to lower
// case, a run of whitespace becomes one space, and an inline SQL-style
// comment "/*...*/" of at most foldCommentMax bytes becomes one space, which
// joins the whitespace run around it. A "/" followed by more "/" or by "./"
// becomes one "/", as a file system reads a path: "/a//b" and "/a/./b" are
// "/a/b". A "^" is dropped, as the Windows command line drops it outside
// quotes. "+" is not handled here: it is already
// a space where the percent-decoding ahead of the folder treats the data as
// a form or a query.
//
// A comment that starts "/*!" is not collapsed. MySQL runs the text inside
// one, so it stays in the copy, folded like any other text.
//
// The folder is a stream: it keeps one flag and leaves an unfinished comment
// of fewer than foldCommentMax bytes unconsumed for the next window, so the
// result does not depend on where the windows are cut. It reads each byte a
// bounded number of times and never writes more bytes than it consumed.
//
// With keep set, a comment is not collapsed: it is folded like any other
// text. To a program that is not a database the comment is text, and a
// pattern has to be found in it as anywhere else. Up to the first "/*" the
// two foldings of a stream are the same bytes.
type folder struct {
	space    bool // the last byte written was the space of a collapsed run
	slash    bool // the last byte written was a "/"
	keep     bool // comments are kept
	unescape bool // decode printable-ASCII \xHH and \ooo string escapes (query/body)
}

// commentOpen is what the two foldings differ on.
var commentOpen = []byte("/*")

// decodeFoldedEscape decodes a single overlong UTF-8 ASCII sequence (RFC 3629
// illegal 2/3/4-byte encodings of 0x00..0x7F) or printable-ASCII string escape
// (\x20..\x7E, \040..\176) starting at src[0]. needMore is true when final is
// false and src holds an incomplete prefix that could still complete a sequence.
func decodeFoldedEscape(src []byte, unescape, final bool) (b byte, step int, needMore bool) {
	c := src[0]
	switch c {
	case 0xC0, 0xC1:
		if len(src) < 2 {
			return 0, 0, !final
		}
		if src[1]&0xC0 == 0x80 {
			return (c&0x01)<<6 | (src[1] & 0x3F), 2, false
		}
	case 0xE0:
		if len(src) < 2 {
			return 0, 0, !final
		}
		if src[1] == 0x80 || src[1] == 0x81 {
			if len(src) < 3 {
				return 0, 0, !final
			}
			if src[2]&0xC0 == 0x80 {
				return (src[1]&0x01)<<6 | (src[2] & 0x3F), 3, false
			}
		}
	case 0xF0:
		if len(src) < 2 {
			return 0, 0, !final
		}
		if src[1] == 0x80 {
			if len(src) < 3 {
				return 0, 0, !final
			}
			if src[2] == 0x80 || src[2] == 0x81 {
				if len(src) < 4 {
					return 0, 0, !final
				}
				if src[3]&0xC0 == 0x80 {
					return (src[2]&0x01)<<6 | (src[3] & 0x3F), 4, false
				}
			}
		}
	case '\\':
		if !unescape {
			return 0, 0, false
		}
		if len(src) < 2 {
			return 0, 0, !final
		}
		switch src[1] {
		case 'x', 'X':
			if len(src) < 3 {
				return 0, 0, !final
			}
			hi, ok1 := Unhex(src[2])
			if !ok1 {
				return 0, 0, false
			}
			if len(src) < 4 {
				return 0, 0, !final
			}
			lo, ok2 := Unhex(src[3])
			if ok2 {
				v := hi<<4 | lo
				if v >= 0x20 && v <= 0x7E {
					return v, 4, false
				}
			}
		case '0', '1':
			if len(src) < 3 {
				return 0, 0, !final
			}
			if !isOctal(src[2]) {
				return 0, 0, false
			}
			if len(src) < 4 {
				return 0, 0, !final
			}
			if isOctal(src[3]) {
				v := (src[1]-'0')<<6 | (src[2]-'0')<<3 | (src[3] - '0')
				if v >= 0x20 && v <= 0x7E {
					return v, 4, false
				}
			}
		}
	}
	return 0, 0, false
}

// fold appends the folding of src to dst and returns the bytes consumed. When
// final is false, a comment that could still close within the bound is left
// unconsumed.
func (f *folder) fold(dst, src []byte, final bool) ([]byte, int) {
	// searched: no "*/" starts in src[i+2:searched] for any comment opener
	// i seen so far, so a later opener does not read those bytes again.
	searched := 0
	i := 0
	for i < len(src) {
		c := src[i]
		step := 1
		if (f.unescape && c == '\\') || c == 0xC0 || c == 0xC1 || c == 0xE0 || c == 0xF0 {
			b, n, more := decodeFoldedEscape(src[i:], f.unescape, final)
			if more {
				return dst, i
			}
			if n > 0 {
				c, step = b, n
			}
		}
		next := i + step
		if foldSpace(c) {
			if !f.space {
				dst = append(dst, ' ')
				f.space = true
			}
			f.slash = false
			i = next
			continue
		}
		if c == '^' {
			// The Windows command line drops a caret outside quotes, so
			// "who^ami" is the command "whoami".
			i = next
			continue
		}
		if c == '.' && f.slash {
			// "/./" names the same file as "/".
			if next >= len(src) && !final {
				return dst, i
			}
			if next < len(src) && src[next] == '/' {
				i = next + 1
				continue
			}
		}
		if c == '/' && f.keep {
			if next >= len(src) && !final {
				// Held back as the other folding holds it, so the
				// two write a "/" in the same window.
				return dst, i
			}
			if f.slash {
				// "//" names the same file as "/".
				i = next
				continue
			}
		} else if c == '/' {
			if next >= len(src) && !final {
				return dst, i
			}
			if step == 1 && next < len(src) && src[next] == '*' {
				if next+1 >= len(src) && !final {
					return dst, i
				}
				if next+1 < len(src) && src[next+1] == '!' {
					dst = append(dst, c)
					f.space, f.slash = false, true
					i = next
					continue
				}
				// The comment closes within the bound when a "*/"
				// ends at or before i+foldCommentMax.
				limit := min(i+foldCommentMax, len(src))
				from := max(i+2, searched)
				end := -1
				for j := from; j+1 < limit; j++ {
					if src[j] == '*' && src[j+1] == '/' {
						end = j + 2
						break
					}
				}
				if end >= 0 {
					if !f.space {
						dst = append(dst, ' ')
						f.space = true
					}
					f.slash = false
					i = end
					continue
				}
				if limit-1 > searched {
					searched = limit - 1
				}
				if len(src)-i < foldCommentMax && !final {
					return dst, i
				}
			} else if f.slash {
				// "//" names the same file as "/".
				i = next
				continue
			}
		} else if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
		f.space, f.slash = false, c == '/'
		i = next
	}
	return dst, i
}

// FoldBytes folds a complete value.
func FoldBytes(dst, src []byte) []byte {
	var f folder
	dst, _ = f.fold(dst, src, true)
	return dst
}

// FoldStringBytes folds a query or body value, also decoding printable-ASCII
// backslash octal (\040..\176) and hex (\x20..\x7E) string escapes.
func FoldStringBytes(dst, src []byte) []byte {
	f := folder{unescape: true}
	dst, _ = f.fold(dst, src, true)
	return dst
}

// FoldKept folds a complete value with its comments kept.
func FoldKept(dst, src []byte) []byte {
	f := folder{keep: true}
	dst, _ = f.fold(dst, src, true)
	return dst
}

func foldKeptString(dst, src []byte) []byte {
	f := folder{keep: true, unescape: true}
	dst, _ = f.fold(dst, src, true)
	return dst
}

// keptPattern is FoldPattern for the copy that keeps comments: a pattern
// that holds "/*" is found there in any case.
func keptPattern(match []byte) []byte {
	out := FoldKept(make([]byte, 0, len(match)), match)
	for _, c := range out {
		if c != ' ' {
			return out
		}
	}
	return nil
}

// FoldPattern folds the bytes of a pattern the way the copy is folded, for
// the normalized pass. A pattern with nothing left but the space of a
// collapsed run (an empty comment, a line break) is not compiled for that
// pass, because there it would match any whitespace; it still matches
// exactly, as sent and decoded.
func FoldPattern(match []byte) []byte {
	out := FoldBytes(make([]byte, 0, len(match)), match)
	for _, c := range out {
		if c != ' ' {
			return out
		}
	}
	return nil
}
