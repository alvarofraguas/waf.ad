package pack

import "strings"

// The folding of the normalized copy of a request, and of a pattern for the
// pass over that copy. It is here, beside the patterns, so that whoever
// checks a pattern and whoever matches it read its bytes the same way.

// HeaderKey is the form of a header name a pattern is filed under: lower
// case, with "_" read as "-".
func HeaderKey(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// FoldCommentMax is the longest inline comment, delimiters included, that the
// folder collapses. A longer one, or one that never closes, is kept as
// written. The bound is also the most the folder ever carries between two
// windows.
const FoldCommentMax = 64

func FoldSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

// Folder folds the normalized copy for matching: ASCII letters go to lower
// case, a run of whitespace becomes one space, and an inline SQL-style
// comment "/*...*/" of at most FoldCommentMax bytes becomes one space, which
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
// The Folder is a stream: it keeps one flag and leaves an unfinished comment
// of fewer than FoldCommentMax bytes unconsumed for the next window, so the
// result does not depend on where the windows are cut. It reads each byte a
// bounded number of times and never writes more bytes than it consumed.
type Folder struct {
	space bool // the last byte written was the space of a collapsed run
	slash bool // the last byte written was a "/"
}

// Fold appends the folding of src to dst and returns the bytes consumed. When
// final is false, a comment that could still close within the bound is left
// unconsumed.
func (f *Folder) Fold(dst, src []byte, final bool) ([]byte, int) {
	// searched: no "*/" starts in src[i+2:searched] for any comment opener
	// i seen so far, so a later opener does not read those bytes again.
	searched := 0
	i := 0
	for i < len(src) {
		c := src[i]
		if FoldSpace(c) {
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
		if c == '/' {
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
				// ends at or before i+FoldCommentMax.
				limit := min(i+FoldCommentMax, len(src))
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
				if len(src)-i < FoldCommentMax && !final {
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
	var f Folder
	dst, _ = f.Fold(dst, src, true)
	return dst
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
