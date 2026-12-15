package frontdoor

import "bytes"

// The shape of a value, judged without a pattern. Two things a request
// value can be have no list of words to look for:
//
//	traversal.short-name   a Windows short file name, "REPORT~1.DOC": the
//	                       second name NTFS keeps for a file, which names
//	                       the file without one letter of its long name
//	traversal.rooted-file  a value that is a path from the root of the
//	                       file system to a file kept for the server and
//	                       not for a visitor: a log, a key, a database, a
//	                       configuration file. A page takes the name of a
//	                       page or a document from a visitor; it has no
//	                       reason to be handed one of these by full path
//	xxe.external-entity    an XML entity declared with an external
//	                       identifier, SYSTEM or PUBLIC, whatever the
//	                       identifier is: a URL, a path, a bare name
//
// Both are refused by default and can be armed, excepted on a path or
// observed like a pattern.
const (
	RuleShortName      = "traversal.short-name"
	RuleRootedFile     = "traversal.rooted-file"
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

// serverFiles are the extensions of files a server keeps for itself.
var serverFiles = map[string]bool{
	"log": true, "jsonl": true, "ndjson": true, "key": true, "pem": true, "pfx": true, "p12": true, "jks": true, "kdbx": true, "ppk": true,
	"crt": true, "cer": true, "der": true, "db": true, "sqlite": true, "sqlite3": true, "mdb": true, "mdf": true, "ldf": true, "bak": true,
	"sql": true, "dump": true, "dmp": true, "ini": true, "conf": true, "cnf": true, "cfg": true, "config": true, "env": true, "yml": true,
	"yaml": true, "toml": true, "properties": true, "htpasswd": true, "evtx": true, "reg": true, "ps1": true, "bat": true, "cmd": true,
	"sys": true, "so": true, "cs": true, "vb": true, "ascx": true, "asax": true,
	"cshtml": true, "java": true, "class": true, "war": true, "jar": true,
	"inc": true, "old": true, "orig": true, "swp": true, "tmp": true, "history": true,
}

// rootedFile reports a value that is one rooted path to a server file: it
// begins with "/" or "\" and a name, has two segments or more, holds no
// white space, "?", "#", "=" or "&", and ends in a file name with one of
// the extensions above. "//host/…" is a URL without its scheme and is not
// that, and a page address ("/account/index.php", "/default.aspx") has no
// such extension.
func rootedFile(v []byte) bool {
	if len(v) < 4 || len(v) > 1024 || v[0] != '/' && v[0] != '\\' || v[1] == '/' || v[1] == '\\' {
		return false
	}
	segments, dot := 1, -1
	for i := 1; i < len(v); i++ {
		switch c := v[i]; {
		case c == '/' || c == '\\':
			segments++
			dot = -1
		case c == '.':
			dot = i
		case c <= ' ' || c == '?' || c == '#' || c == '=' || c == '&' || c == '<' || c == '>' || c == '"':
			return false
		}
	}
	if segments < 2 || dot < 0 || dot == len(v)-1 {
		return false
	}
	ext := make([]byte, 0, 12)
	for _, c := range v[dot+1:] {
		if len(ext) == 12 {
			return false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		ext = append(ext, c)
	}
	return serverFiles[string(ext)]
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

// fieldShapes is valueShapes for one named value of a query or a body: a
// value on its own can also be a rooted path to a server file.
func fieldShapes(found []string, v []byte) []string {
	found = valueShapes(found, v)
	if rootedFile(v) {
		for _, r := range found {
			if r == RuleRootedFile {
				return found
			}
		}
		found = append(found, RuleRootedFile)
	}
	return found
}
