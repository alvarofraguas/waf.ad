package frontdoor

import "bytes"

// The shape of a value, judged without a pattern. Two things a request
// value can be have no list of words to look for:
//
//	traversal.short-name   a Windows short file name, "REPORT~1.DOC": the
//	                       second name NTFS keeps for a file, which names
//	                       the file without one letter of its long name
//	xxe.external-entity    an XML entity declared with an external
//	                       identifier, SYSTEM or PUBLIC, whatever the
//	                       identifier is: a URL, a path, a bare name
//
// Both are refused by default and can be armed, excepted on a path or
// observed like a pattern.
const (
	RuleShortName      = "traversal.short-name"
	RuleExternalEntity = "xxe.external-entity"
)

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '$'
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// shortName reports a short file name in v: two or more name characters, a
// tilde and a digit from 1 to 9, and then the end of the name: the end of
// the value, a path separator, or a dot and an extension of one to three
// letters or digits, one a letter at least, that ends there. "~1.5" after
// a word and a version range such as "name~1.2.3" are not that.
func shortName(v []byte) bool {
	for i := 2; i+1 < len(v); i++ {
		if v[i] != '~' || v[i+1] < '1' || v[i+1] > '9' || !nameByte(v[i-1]) || !nameByte(v[i-2]) {
			continue
		}
		rest := v[i+2:]
		if len(rest) == 0 || rest[0] == '/' || rest[0] == '\\' {
			return true
		}
		if rest[0] != '.' {
			continue
		}
		n, letter := 1, false
		for n < len(rest) && n <= 4 && alnum(rest[n]) {
			letter = letter || rest[n] > '9'
			n++
		}
		if n < 2 || n > 4 || !letter {
			continue
		}
		if n == len(rest) || !alnum(rest[n]) && rest[n] != '.' {
			return true
		}
	}
	return false
}

var entityOpen = []byte("<!entity")

// externalEntity reports an entity declaration with an external identifier
// in v: "<!ENTITY", a name with or without the "%" of a parameter entity,
// and SYSTEM or PUBLIC. Case and the white space between the words do not
// matter.
func externalEntity(v []byte) bool {
	if len(v) < len(entityOpen) {
		return false
	}
	f := foldBytes(make([]byte, 0, len(v)), v)
	for {
		i := bytes.Index(f, entityOpen)
		if i < 0 {
			return false
		}
		f = f[i+len(entityOpen):]
		rest := bytes.TrimLeft(f, " ")
		if len(rest) == len(f) {
			continue
		}
		if len(rest) > 0 && rest[0] == '%' {
			rest = bytes.TrimLeft(rest[1:], " ")
		}
		// The name.
		n := 0
		for n < len(rest) && rest[n] != ' ' && rest[n] != '>' && rest[n] != '"' && rest[n] != '\'' {
			n++
		}
		rest = bytes.TrimLeft(rest[n:], " ")
		for _, word := range [][]byte{[]byte("system"), []byte("public")} {
			if bytes.HasPrefix(rest, word) {
				if after := rest[len(word):]; len(after) == 0 || after[0] == ' ' || after[0] == '"' || after[0] == '\'' {
					return true
				}
			}
		}
	}
}

// valueShapes returns the rules of the value shapes found in v, each once.
func valueShapes(found []string, v []byte) []string {
	add := func(rule string) {
		for _, r := range found {
			if r == rule {
				return
			}
		}
		found = append(found, rule)
	}
	if shortName(v) {
		add(RuleShortName)
	}
	if externalEntity(v) {
		add(RuleExternalEntity)
	}
	return found
}
