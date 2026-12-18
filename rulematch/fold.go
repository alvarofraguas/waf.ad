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
	space bool // the last byte written was the space of a collapsed run
	slash bool // the last byte written was a "/"
	keep  bool // comments are kept
}

// commentOpen is what the two foldings differ on.
var commentOpen = []byte("/*")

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
		if foldSpace(c) {
			if !f.space {
				dst = append(dst, ' ')
				f.space = true
			}
			f.slash = false
			i++
			continue
		}
		if c == '^' {
			// The Windows command line drops a caret outside quotes, so
			// "who^ami" is the command "whoami".
			i++
			continue
		}
		if c == '.' && f.slash {
			// "/./" names the same file as "/".
			if i+1 >= len(src) && !final {
				return dst, i
			}
			if i+1 < len(src) && src[i+1] == '/' {
				i += 2
				continue
			}
		}
		if c == '/' && f.keep {
			if i+1 >= len(src) && !final {
				// Held back as the other folding holds it, so the
				// two write a "/" in the same window.
				return dst, i
			}
			if f.slash {
				// "//" names the same file as "/".
				i++
				continue
			}
		} else if c == '/' {
			if i+1 >= len(src) && !final {
				return dst, i
			}
			if i+1 < len(src) && src[i+1] == '*' {
				if i+2 >= len(src) && !final {
					return dst, i
				}
				if i+2 < len(src) && src[i+2] == '!' {
					dst = append(dst, c)
					f.space, f.slash = false, true
					i++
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
				i++
				continue
			}
		} else if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
		f.space, f.slash = false, c == '/'
		i++
	}
	return dst, i
}

// FoldBytes folds a complete value.
func FoldBytes(dst, src []byte) []byte {
	var f folder
	dst, _ = f.fold(dst, src, true)
	return dst
}

// FoldKept folds a complete value with its comments kept.
func FoldKept(dst, src []byte) []byte {
	f := folder{keep: true}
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
