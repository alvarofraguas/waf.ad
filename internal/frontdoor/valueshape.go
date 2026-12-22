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
//	cmdi.address-chain     a value that is an address or a host name and
//	                       goes on with a command separator and a word,
//	                       "192.0.2.1&name": what a page that hands a
//	                       host to a command is sent, whatever the
//	                       command is
//	sqli.quote-operator    a single quote that opens no string of the
//	                       value's own, followed by || or &&: the value
//	                       closes a string of the page's statement and
//	                       goes on as an expression
//
// All are refused by default and can be armed, excepted on a path or
// observed like a pattern.
const (
	RuleShortName      = "traversal.short-name"
	RuleRootedFile     = "traversal.rooted-file"
	RuleExternalEntity = "xxe.external-entity"
	RuleAddressChain   = "cmdi.address-chain"
	RuleQuoteOperator  = "sqli.quote-operator"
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
	if localURL(v) {
		add(RuleLocalHost)
	}
	if activeMarkup(v) {
		add(RuleActiveMarkup)
	}
	return found
}

// fieldShapes is valueShapes for one named value of a query or a body: a
// value on its own can also be a rooted path to a server file, an address
// with a command after it, or the end of a string and an operator.
func fieldShapes(found []string, v []byte) []string {
	found = valueShapes(found, v)
	add := func(rule string) {
		for _, r := range found {
			if r == rule {
				return
			}
		}
		found = append(found, rule)
	}
	if rootedFile(v) {
		add(RuleRootedFile)
	}
	if addressChain(v) {
		add(RuleAddressChain)
	}
	if quoteOperator(v) {
		add(RuleQuoteOperator)
	}
	// A path to a host (hostshape.go), also as a second decoding reads it.
	if rule := hostPath(bytes.TrimLeft(v, " \t")); rule != "" {
		add(rule)
	}
	if d := again(v); d != nil {
		if rule := hostPath(bytes.TrimLeft(d, " \t")); rule != "" {
			add(rule)
		}
		if localURL(d) {
			add(RuleLocalHost)
		}
		if activeMarkup(d) {
			add(RuleActiveMarkup)
		}
	}
	return found
}

func blank(c byte) bool { return c == ' ' || c == '\t' }

// hostEnd returns the length of the address or host name v starts with, and
// whether it is an IPv4 address or "localhost". A host name has a dot and
// ends in a label of two letters or more; 0 when v starts with neither.
func hostEnd(v []byte) (n int, address bool) {
	dots, digits := 0, true
	for n < len(v) && n < 255 && (alnum(v[n]) || v[n] == '.' || v[n] == '-') {
		if v[n] == '.' {
			dots++
		} else if v[n] < '0' || v[n] > '9' {
			digits = false
		}
		n++
	}
	if n == 0 || v[0] == '.' || v[0] == '-' || v[n-1] == '.' || v[n-1] == '-' {
		return 0, false
	}
	if digits {
		if dots != 3 {
			return 0, false
		}
		return n, true
	}
	if bytes.EqualFold(v[:n], []byte("localhost")) {
		return n, true
	}
	last := v[bytes.LastIndexByte(v[:n], '.')+1 : n]
	if dots == 0 || len(last) < 2 {
		return 0, false
	}
	for _, c := range last {
		if c|0x20 < 'a' || c|0x20 > 'z' {
			return 0, false
		}
	}
	return n, false
}

// addressChain reports a value that starts with an address or a host name
// and goes on with a command separator and a word that is not a name and a
// value: "192.0.2.1&name", "localhost | name -a", "host.example&&name". A
// backquote or "$(" after the address is the same thing. After a host name
// only "&" counts, since ";" and "|" also part a file name from a label; and
// a number after the separator is a list of addresses.
func addressChain(v []byte) bool {
	v = bytes.TrimLeft(v, " \t")
	n, address := hostEnd(v)
	if n == 0 {
		return false
	}
	i := n
	for i < len(v) && blank(v[i]) {
		i++
	}
	if i >= len(v) {
		return false
	}
	if v[i] == '`' || (v[i] == '$' && i+1 < len(v) && v[i+1] == '(') {
		return address
	}
	switch v[i] {
	case '&':
	case '|', ';':
		if !address {
			return false
		}
	default:
		return false
	}
	sep := v[i]
	for i < len(v) && v[i] == sep {
		i++
	}
	for i < len(v) && (blank(v[i]) || v[i] == '^' || v[i] == '"' || v[i] == '\'') {
		i++
	}
	start := i
	for i < len(v) && (alnum(v[i]) || v[i] == '_' || v[i] == '.' || v[i] == '-' || v[i] == '/' || v[i] == '\\' || v[i] == ':' || v[i] == '^' || v[i] == '"' || v[i] == '%' || v[i] == '$') {
		i++
	}
	if i == start {
		return false
	}
	word := v[start:i]
	letter := false
	for _, c := range word {
		if c|0x20 >= 'a' && c|0x20 <= 'z' {
			letter = true
		}
	}
	if !letter {
		return false
	}
	// "a.example&name=value" is a query in a value, not a command.
	return i >= len(v) || v[i] != '='
}

// quoteOperator reports a single quote that opens no string of the value's
// own (the first, the third, ...) followed by:
//   - "||" or "&&",
//   - ";" and a SQL statement verb (stacked query, e.g. admin';SELECT 1--), or
//   - whitespace/comment + AND/OR + identifier/number comparison (boolean blind
//     SQLi, e.g. admin' AND sleep=1-- or admin' OR x=x).
//
// Contractions (don't, O'Brien) and balanced quoted strings ('foo' and x=1)
// never match.
func quoteOperator(v []byte) bool {
	skipWSComment := func(j int) int {
		for j < len(v) {
			if blank(v[j]) || v[j] == '\r' || v[j] == '\n' {
				j++
				continue
			}
			if v[j] == '/' && j+1 < len(v) && v[j+1] == '*' {
				end := bytes.Index(v[j+2:], []byte("*/"))
				if end < 0 || end > 64 {
					break
				}
				j += end + 4
				continue
			}
			break
		}
		return j
	}
	odd := false
	for i := 0; i < len(v); i++ {
		if v[i] != '\'' {
			continue
		}
		if odd = !odd; !odd {
			continue
		}
		j := skipWSComment(i + 1)
		if j >= len(v) {
			continue
		}
		// 1. Concatenation / boolean operator: || or &&
		if j+1 < len(v) && (v[j] == '|' || v[j] == '&') && v[j+1] == v[j] {
			return true
		}
		// 2. Stacked SQL statement after unclosed quote: ';SELECT ...
		if v[j] == ';' {
			k := skipWSComment(j + 1)
			if matchSQLVerb(v[k:]) {
				return true
			}
		}
		// 3. Boolean blind comparison after unclosed quote + separator:
		//    ' AND <ident>=<val>  or  ' OR <ident>><val>
		if j > i+1 {
			if rest, ok := matchSQLConj(v[j:]); ok {
				k := skipWSComment(j + (len(v[j:]) - len(rest)))
				if k > j+2 && matchSQLComparison(v[k:], skipWSComment, k) {
					return true
				}
			}
		}
	}
	return false
}

var sqlStackedVerbs = [][]byte{
	[]byte("select"), []byte("insert"), []byte("update"), []byte("delete"),
	[]byte("drop"), []byte("alter"), []byte("create"), []byte("exec"),
	[]byte("execute"), []byte("union"), []byte("call"), []byte("copy"),
	[]byte("with"), []byte("declare"), []byte("truncate"), []byte("waitfor"),
}

func matchSQLVerb(rest []byte) bool {
	for _, verb := range sqlStackedVerbs {
		n := len(verb)
		if len(rest) <= n || !bytes.EqualFold(rest[:n], verb) {
			continue
		}
		c := rest[n]
		if blank(c) || c == '\r' || c == '\n' || c == '(' || c == '*' || c == '/' || c == ';' {
			return true
		}
	}
	return false
}

func matchSQLConj(rest []byte) ([]byte, bool) {
	for _, conj := range [][]byte{[]byte("and"), []byte("or")} {
		n := len(conj)
		if len(rest) > n && bytes.EqualFold(rest[:n], conj) {
			c := rest[n]
			if blank(c) || c == '\r' || c == '\n' || c == '(' || c == '/' {
				return rest[n:], true
			}
		}
	}
	return nil, false
}

func matchSQLComparison(rest []byte, skipWSComment func(int) int, base int) bool {
	// Skip optional leading '(' or '!' or '~'
	p := 0
	for p < len(rest) && (rest[p] == '(' || rest[p] == '!' || rest[p] == '~') {
		p++
	}
	// Left-hand operand: identifier / number / dotted column (e.g. zzzz, sleep, 1, t.col)
	start := p
	for p < len(rest) && (alnum(rest[p]) || rest[p] == '_' || rest[p] == '.' || rest[p] == '$') {
		p++
	}
	if p == start {
		return false
	}
	// Optional function call parens e.g. length(x)
	if p < len(rest) && rest[p] == '(' {
		closeIdx := bytes.IndexByte(rest[p:], ')')
		if closeIdx < 0 || closeIdx > 64 {
			return false
		}
		p += closeIdx + 1
	}
	p = skipWSComment(base+p) - base
	if p >= len(rest) {
		return false
	}
	// Comparison operator: =, !=, <>, <=, >=, <, >
	opLen := 0
	switch rest[p] {
	case '=':
		opLen = 1
	case '!', '<', '>':
		opLen = 1
		if p+1 < len(rest) && (rest[p+1] == '=' || (rest[p] == '<' && rest[p+1] == '>')) {
			opLen = 2
		}
	default:
		return false
	}
	if rest[p] == '!' && opLen == 1 {
		return false
	}
	p = skipWSComment(base+p+opLen) - base
	if p >= len(rest) {
		return false
	}
	// Right-hand operand must start with an expression token.
	c := rest[p]
	return alnum(c) || c == '\'' || c == '"' || c == '-' || c == '+' || c == '(' || c == '_'
}

// pathShapeRule reports a rule of the front door that reads the shape of a
// path: with the rules of fieldShapes, the shape rules a message of
// telemetry may name (batch.ShapeRules).
func pathShapeRule(rule string) bool {
	switch rule {
	case RulePathDots, RulePathCookieless, RulePathSeparator, RulePathLong, RulePathQuote:
		return true
	}
	return false
}
