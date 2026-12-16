package codefix

import (
	"regexp"
	"strings"
)

// Template is one of the closed set of typed fixes SPEC.md section 11.1
// lets a pack arm for automatic application. A fix is one of them by its
// structure: the lines it removes and the lines it adds. What the model
// said about its own diff is never read.
type Template string

const (
	// TemplateSQL replaces a string-built SQL query by a parameterized one.
	TemplateSQL Template = "parameterize-sql"
	// TemplateEscape wraps an output expression in the framework's own
	// encoder and changes nothing else on the line.
	TemplateEscape Template = "escape-output"
	// TemplatePath inserts a path-canonicalization check before a file
	// open and removes nothing.
	TemplatePath Template = "canonicalize-path"
	// TemplateCommand inserts a check of a value before the process it is
	// handed to and removes nothing.
	TemplateCommand Template = "guard-command"
	// TemplateExpression inserts a check of a value before the call that
	// evaluates it as an expression or as code, and removes nothing.
	TemplateExpression Template = "guard-expression"
	// TemplateDebug turns one debug flag off.
	TemplateDebug Template = "debug-off"
)

// Templates returns the closed set, in spec order.
func Templates() []Template {
	return []Template{TemplateSQL, TemplateEscape, TemplatePath, TemplateCommand, TemplateExpression, TemplateDebug}
}

// ValidTemplate reports whether name is one of the set.
func ValidTemplate(name string) bool {
	for _, t := range Templates() {
		if string(t) == name {
			return true
		}
	}
	return false
}

// Recognize reports which template a validated patch is. It errs toward
// "none": a patch that is not recognized is still a valid diff and goes to
// the operator, so a miss costs a tap and a false match would apply code
// nobody read.
func Recognize(lang Lang, p *Patch) (Template, bool) {
	if p == nil {
		return "", false
	}
	added, removed := meaningful(p.AddedLines), meaningful(p.RemovedLines)
	if len(added) == 0 || len(added) > 24 || len(removed) > 24 {
		return "", false
	}
	switch {
	case debugOff(added, removed):
		return TemplateDebug, true
	case escaped(lang, added, removed):
		return TemplateEscape, true
	case parameterized(lang, added, removed):
		return TemplateSQL, true
	case canonicalized(lang, added, removed, string(p.Result)):
		return TemplatePath, true
	case guarded(lang, added, removed, string(p.Result), runsProcess):
		return TemplateCommand, true
	case guarded(lang, added, removed, string(p.Result), evaluates):
		return TemplateExpression, true
	}
	return "", false
}

// meaningful drops blank lines and trims the rest.
func meaningful(lines []string) []string {
	var out []string
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ---- debug-off ---------------------------------------------------------------

// debugFlag splits a line that sets a debug flag into what stands before the
// value, the value, and what stands after it.
var debugFlag = regexp.MustCompile(`(?i)^((?:[\w$.\[\]'"\->:]*\b|ini_set\(\s*['"])(?:[a-z_]*debug[a-z_]*|display_errors|display_startup_errors)['"\]]*\s*(?:=>|:=|=|:|,)\s*['"]?)(true|on|1|yes)(['"]?\s*\)?\s*[;,]?\s*(?:(?://|#).*)?)$`)

var offFor = map[string]string{"true": "false", "on": "off", "1": "0", "yes": "no"}

// debugOff: one line removed, one added, the same but for the flag's value,
// which goes from on to off in the spelling it had.
func debugOff(added, removed []string) bool {
	if len(added) != 1 || len(removed) != 1 {
		return false
	}
	m := debugFlag.FindStringSubmatch(removed[0])
	if m == nil {
		return false
	}
	want := offFor[strings.ToLower(m[2])]
	if len(added[0]) != len(m[1])+len(want)+len(m[3]) || !strings.HasPrefix(added[0], m[1]) || !strings.HasSuffix(added[0], m[3]) {
		return false
	}
	got := added[0][len(m[1]) : len(added[0])-len(m[3])]
	if !strings.EqualFold(got, want) {
		return false
	}
	// The spelling is kept: True becomes False, not false.
	upper := func(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }
	return upper(got) == upper(m[2])
}

// ---- escape-output -----------------------------------------------------------

// encoders are each language's own output encoders: what they are called,
// and the fixed arguments that may follow the expression.
var encoders = map[Lang][]string{
	PHP:        {"htmlspecialchars", "htmlentities", "esc_html", "esc_attr", "e"},
	Python:     {"html.escape", "escape", "markupsafe.escape", "conditional_escape"},
	JavaScript: {"escapeHtml", "escape", "he.encode", "he.escape", "_.escape", "validator.escape"},
	Java:       {"StringEscapeUtils.escapeHtml4", "HtmlUtils.htmlEscape", "Encode.forHtml", "Encode.forHtmlAttribute", "ESAPI.encoder().encodeForHTML"},
	CSharp:     {"HttpUtility.HtmlEncode", "WebUtility.HtmlEncode", "Server.HtmlEncode", "HttpUtility.HtmlAttributeEncode", "AntiXssEncoder.HtmlEncode"},
	Ruby:       {"h", "html_escape", "ERB::Util.html_escape", "ERB::Util.h", "CGI.escapeHTML", "Rack::Utils.escape_html"},
	Go:         {"html.EscapeString", "template.HTMLEscapeString"},
}

var encoderArgs = map[string]bool{
	"ENT_QUOTES": true, "ENT_QUOTES|ENT_HTML5": true, "ENT_QUOTES|ENT_SUBSTITUTE": true,
	"ENT_QUOTES|ENT_SUBSTITUTE|ENT_HTML5": true, "'UTF-8'": true, `"UTF-8"`: true,
	"quote=True": true, "true": true, "True": true,
}

func wordByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// closing returns the index of the parenthesis that closes the one at open,
// skipping quoted text, or -1.
func closing(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch c := s[i]; c {
		case '\'', '"', '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return -1
			}
			i = j
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// topLevel splits call arguments at the commas that are not inside a
// quote or a nested bracket.
func topLevel(args string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(args); i++ {
		switch c := args[i]; c {
		case '\'', '"', '`':
			for i++; i < len(args) && args[i] != c; i++ {
				if args[i] == '\\' {
					i++
				}
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, args[start:i])
				start = i + 1
			}
		}
	}
	return append(out, args[start:])
}

// unwrap removes every encoder call of lang from line, leaving the
// expression each one wrapped, and says how many it removed. A call whose
// further arguments are not on the fixed list is left alone.
func unwrap(lang Lang, line string) (string, int) {
	n := 0
	for changed := true; changed; {
		changed = false
		for _, name := range encoders[lang] {
			for from := 0; from < len(line); {
				i := strings.Index(line[from:], name+"(")
				if i < 0 {
					break
				}
				i += from
				from = i + 1
				// The name must be the whole callee, not the tail of one.
				if i > 0 && (wordByte(line[i-1]) || line[i-1] == '.' || line[i-1] == '>' || line[i-1] == ':') {
					continue
				}
				open := i + len(name)
				end := closing(line, open)
				if end < 0 {
					continue
				}
				args := topLevel(line[open+1 : end])
				ok := strings.TrimSpace(args[0]) != ""
				for _, a := range args[1:] {
					ok = ok && encoderArgs[strings.Join(strings.Fields(a), "")]
				}
				if !ok {
					continue
				}
				line = line[:i] + strings.TrimSpace(args[0]) + line[end+1:]
				n, changed, from = n+1, true, i
			}
		}
	}
	return line, n
}

func squash(s string) string { return strings.Join(strings.Fields(s), "") }

// escaped: every removed line comes back with one or more expressions
// wrapped in the language's encoder and is otherwise the same. An ASP.NET
// page may instead turn "<%=" into the encoding "<%:".
func escaped(lang Lang, added, removed []string) bool {
	if len(added) != len(removed) {
		return false
	}
	for i := range added {
		plain, n := unwrap(lang, added[i])
		if lang == CSharp && strings.Contains(added[i], "<%:") {
			plain, n = strings.ReplaceAll(plain, "<%:", "<%="), n+1
		}
		if n == 0 || squash(plain) != squash(removed[i]) {
			return false
		}
	}
	return true
}

// ---- parameterize-sql --------------------------------------------------------

var (
	// sqlLiteral finds a quoted SQL statement.
	sqlLiteral = regexp.MustCompile("(?i)[\"'`]\\s*(?:select|insert\\s+into|update|delete\\s+from)\\s[^\"'`]*[\"'`]?")
	// joined says a value is concatenated to a string, or a string is
	// made by a formatting call.
	joined = regexp.MustCompile("[\"'`]\\s*(?:\\.|\\+|%|,\\s*\\$)\\s*[\\w$(\\[{@]|[\\w$)\\]}]\\s*(?:\\.|\\+)\\s*[\"'`]|\\.format\\(|String\\.format\\(|fmt\\.Sprintf\\(|\\bf[\"']")
	// interpolated says a value is written inside the string itself.
	interpolated = regexp.MustCompile(`\$\{?[A-Za-z_]|#\{|\{\w[\w.\[\]]*\}`)
	// placeholder is a parameter marker inside the statement.
	placeholder = regexp.MustCompile(`\?|%s|:\w+|\$\d+|@\w+`)
	// queryCall is a call that runs a statement.
	queryCall = regexp.MustCompile(`(?i)\b(?:\w*query\w*|\w*statement\w*|exec\w*|prepare\w*|cursor|raw|where|find_by_sql|all|get|run)\s*\(`)
	// bare lines are punctuation only.
	bareLine = regexp.MustCompile(`^[{}()\[\];,]*$`)
	// resultTest is a condition on one variable and nothing else.
	resultTest = regexp.MustCompile(`(?i)^(?:if|unless|elif|else\s*if)?\s*\(?\s*(?:!|not\s+)?\s*\$?(\w+)\s*(?:(?:===?|!==?|is(?:\s+not)?)\s*(?:false|null|none|nil))?\s*\)?\s*[{:]?$`)
	assigns    = regexp.MustCompile(`^(?:(?:var|let|const|my|final)\s+)?(?:[\w<>\[\].]+\s+)?\$?(\w+)\s*:?=[^=]`)
)

// statementAPI lists, per language, the calls a parameterized query is made
// of. Every added line must be one of them, or punctuation.
var statementAPI = map[Lang]*regexp.Regexp{
	PHP:        regexp.MustCompile(`->\s*(?:prepare|bind_param|bindParam|bindValue|execute|get_result|fetch\w*|store_result|bind_result|close)\s*\(|\bmysqli_(?:prepare|stmt_\w+)\s*\(|\bpg_(?:query_params|prepare|execute)\s*\(`),
	Python:     regexp.MustCompile(`\.\s*(?:execute|executemany|fetchone|fetchall|fetchmany)\s*\(`),
	JavaScript: regexp.MustCompile(`\.\s*(?:query|execute|prepare|run|get|all|bind)\s*\(`),
	Java:       regexp.MustCompile(`\.\s*(?:prepareStatement|set(?:Int|Long|String|Object|Boolean|Double|Date|Timestamp|BigDecimal)|executeQuery|executeUpdate|execute|setParameter|createQuery|createNativeQuery|getResultList|getSingleResult)\s*\(`),
	CSharp:     regexp.MustCompile(`\.\s*(?:Parameters\s*\.\s*(?:Add|AddWithValue)|ExecuteReader|ExecuteNonQuery|ExecuteScalar|CreateCommand|Prepare)\s*\(|\bnew\s+(?:Sql|MySql|Npgsql|OleDb|Odbc|Sqlite|SQLite)Command\s*\(|\.\s*CommandText\s*=`),
	Ruby:       regexp.MustCompile(`\.\s*(?:exec_params|exec_prepared|prepare|execute|where|find_by_sql|exec_query|bind_param)\b`),
	Go:         regexp.MustCompile(`\.\s*(?:Query|QueryRow|Exec|Prepare)(?:Context)?\s*\(`),
}

// built reports whether the statement lit of line is made from a value.
func built(line, lit string) bool {
	return joined.MatchString(line) || interpolated.MatchString(lit)
}

// parameterized: a removed line builds an SQL statement from a value; the
// added lines carry the statement with placeholders and only the calls that
// bind and run it. Removed lines beyond the built statement must be the
// call that ran it or a test of its result, so the fix cannot take an
// unrelated check away with it.
func parameterized(lang Lang, added, removed []string) bool {
	api := statementAPI[lang]
	if api == nil || len(removed) == 0 {
		return false
	}
	gone := map[string]bool{}
	for _, l := range removed {
		if m := assigns.FindStringSubmatch(l); m != nil {
			gone[m[1]] = true
		}
	}
	wasBuilt := false
	for _, l := range removed {
		lit := sqlLiteral.FindString(l)
		switch m := resultTest.FindStringSubmatch(l); {
		case lit != "" && built(l, lit):
			wasBuilt = true
		case lit != "", queryCall.MatchString(l), bareLine.MatchString(l):
		case m != nil && gone[m[1]]:
		default:
			return false
		}
	}
	if !wasBuilt {
		return false
	}
	marked, bound := false, false
	for _, l := range added {
		lit := sqlLiteral.FindString(l)
		if lit != "" {
			// The statement is whole: nothing is joined into it.
			if built(l, lit) || !placeholder.MatchString(lit) {
				return false
			}
			marked = true
		}
		switch {
		case api.MatchString(l):
			bound = true
		case lit != "" && assigns.MatchString(l), bareLine.MatchString(l):
		default:
			return false
		}
	}
	return marked && bound
}

// ---- canonicalize-path -------------------------------------------------------

var (
	canonical = regexp.MustCompile(`\b(?:realpath|abspath|resolve|normalize|realpathSync|getCanonicalPath|getCanonicalFile|toRealPath|toAbsolutePath|GetFullPath|expand_path|Clean|Abs|EvalSymlinks)\s*\(`)
	prefixed  = regexp.MustCompile(`\b(?:strpos|strncmp|str_starts_with|startswith|startsWith|StartsWith|start_with\?|HasPrefix|Rel|commonpath|is_relative_to|relative)\s*\(?`)
	rejects   = regexp.MustCompile(`^(?:return|exit|die|abort|raise|throw|halt|head|http_response_code|http\.Error|res\.(?:status|sendStatus)|w\.WriteHeader|Response\.StatusCode\s*=|response\.sendError|context\.Response\.StatusCode\s*=)(?:\b|\s)`)
	opens     = regexp.MustCompile(`\b(?:fopen|file_get_contents|readfile|file|open|send_file|send_from_directory|sendFile|readFile|readFileSync|createReadStream|download|FileInputStream|FileReader|newInputStream|readAllBytes|readAllLines|OpenRead|ReadAllText|ReadAllBytes|OpenText|PhysicalFile|TransmitFile|WriteFile|File\.open|File\.read|IO\.read|Open|ReadFile|ServeFile)\s*\(|\bFile\.(?:open|read|binread|new)\b|\b(?:include|require)(?:_once)?\b`)
	keyword   = regexp.MustCompile(`^(?:if|unless|elif|else|end|try|catch|\}\s*else)\b`)
)

// canonicalized: nothing is removed; the added lines resolve a path, test
// that it stays under a prefix, and refuse the request otherwise; and the
// file open they guard follows them in the patched file.
func canonicalized(lang Lang, added, removed []string, result string) bool {
	if _, ok := denyLists[lang]; !ok || len(removed) != 0 {
		return false
	}
	var resolved, tested, refused bool
	for _, l := range added {
		switch {
		case canonical.MatchString(l) && prefixed.MatchString(l):
			resolved, tested = true, true
		case canonical.MatchString(l) && (assigns.MatchString(l) || keyword.MatchString(l)):
			resolved = true
		case prefixed.MatchString(l) && (keyword.MatchString(l) || assigns.MatchString(l)):
			tested = true
		case rejects.MatchString(l):
			refused = true
		case bareLine.MatchString(l), keyword.MatchString(l) && !strings.Contains(l, "("):
		default:
			return false
		}
	}
	if !resolved || !tested || !refused {
		return false
	}
	// The open the check guards: one of the three lines after the added
	// block.
	lines := meaningful(strings.Split(result, "\n"))
	for i := 0; i+len(added) <= len(lines); i++ {
		block := true
		for j := range added {
			block = block && lines[i+j] == added[j]
		}
		if !block {
			continue
		}
		end := i + len(added)
		for _, next := range lines[end:min(end+3, len(lines))] {
			if opens.MatchString(next) {
				return true
			}
		}
	}
	return false
}

// ---- guard-command -----------------------------------------------------------

var (
	// processCall is a call that starts a process or hands a line to a
	// shell, by a name no other call has.
	processCall = regexp.MustCompile(`\b(?:shell_exec|passthru|popen|proc_open|execSync|execFileSync|spawnSync)\s*\(|` +
		`\bos\s*\.\s*(?:system|popen)\s*\(|\bsubprocess\s*\.\s*\w+\s*\(|\b(?:child_process|cp)\s*\.\s*(?:exec|execFile|spawn)\w*\s*\(|` +
		`\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\b|` +
		`\bProcess\s*\.\s*Start\s*\(|\bProcessStartInfo\b|\.\s*Arguments\s*=|` +
		`\bexec\s*\.\s*Command(?:Context)?\s*\(|\bIO\s*\.\s*popen\b|\bOpen3\s*\.\s*\w+|%x[\[{(]`)
	// plainProcessCall is "system(" or "exec(". A method of that name
	// ($pdo->exec, db.exec) is another call.
	plainProcessCall = regexp.MustCompile(`(?:(?:->|::|\.)\s*)?\b(?:system|exec)\s*\(`)
	// shellFlag is Python's request for a shell.
	shellFlag = regexp.MustCompile(`\bshell\s*=\s*True\b`)

	// shellQuoted is a value passed through the language's own shell
	// quoting.
	shellQuoted = regexp.MustCompile(`\b(?:escapeshellarg|escapeshellcmd|shlex\s*\.\s*quote|pipes\s*\.\s*quote|Shellwords\s*\.\s*(?:escape|shellescape))\s*\(|\.\s*shellescape\b`)
	// patternTest is a test of a value against a pattern.
	patternTest = regexp.MustCompile(`\b(?:preg_match|fullmatch|IsMatch|MatchString)\s*\(|\bre\s*\.\s*match\s*\(|\.\s*(?:matches|test|match\?)\s*\(|=~|!~`)
	// classTest is a test that a value is letters and digits only, or one
	// address or number.
	classTest = regexp.MustCompile(`\bctype_(?:alnum|digit|xdigit)\s*\(|\.\s*(?:isalnum|isdigit|isdecimal)\s*\(|\bfilter_var\s*\([^)]*\bFILTER_VALIDATE_(?:IP|INT)\b`)
	// strictPattern is a pattern anchored at both ends that lets through
	// letters, digits, ".", "_", ":" and "-" and nothing else: no blank, no
	// quote and none of the characters a shell reads as its own.
	strictPattern = regexp.MustCompile(`(\^|\\A)(?:(?:\[(?:a-z|A-Z|0-9|a-f|A-F|\\[-.dw]|[A-Za-z0-9_.:])+-?\]|\\[dw]|\\\.|[A-Za-z0-9_:-])(?:[+*?]|\{\d+(?:,\d*)?\})?)+(\$|\\[zZ])([/#~][A-Za-z]*)?`)
	// manyLines makes "^" and "$" match at every line of a value.
	manyLines = regexp.MustCompile(`(?i)\bmultiline\b|\bre\s*\.\s*M\b`)
	// negated says a test is of the value that does not pass.
	negated = regexp.MustCompile(`!\s*[\w\\(@$]|!~|\bnot\s|\bunless\b|===?\s*(?:0|false|null|nil|None|False)\b|\bis\s+None\b`)
)

// runsProcess reports whether a line starts a process or a shell.
func runsProcess(line string) bool {
	if processCall.MatchString(line) || shellFlag.MatchString(line) {
		return true
	}
	for _, m := range plainProcessCall.FindAllString(line, -1) {
		if c := m[0]; c != '-' && c != ':' && c != '.' {
			return true
		}
	}
	return false
}

// processArgs returns what follows the first call of a line that starts a
// process or a shell.
func processArgs(line string) (string, bool) {
	at := -1
	if m := processCall.FindStringIndex(line); m != nil {
		at = m[1]
	}
	for _, m := range plainProcessCall.FindAllStringIndex(line, -1) {
		if c := line[m[0]]; c != '-' && c != ':' && c != '.' && (at < 0 || m[1] < at) {
			at = m[1]
		}
	}
	if at < 0 {
		if !shellFlag.MatchString(line) {
			return "", false
		}
		at = 0
	}
	return line[at-min(at, 1):], true
}

// strictTest reports whether a line tests a value so that only letters,
// digits, ".", "_", ":" and "-" pass. In Ruby "^" and "$" are the ends of a
// line, so the pattern must be anchored with \A and \z there; the same
// holds anywhere a pattern is read line by line.
func strictTest(lang Lang, line string) bool {
	if classTest.MatchString(line) {
		return true
	}
	if !patternTest.MatchString(line) || manyLines.MatchString(line) {
		return false
	}
	for _, m := range strictPattern.FindAllStringSubmatch(line, -1) {
		lineAnchors := m[1] == "^" || m[2] == "$"
		if lang == Ruby && lineAnchors {
			continue
		}
		if len(m[3]) > 1 && strings.ContainsAny(m[3][1:], "mMxX") {
			continue
		}
		return true
	}
	return false
}

// evalCall is a call that reads a value as an expression or as code: the
// expression languages of Java, the script engines, and each language's own
// eval.
var evalCall = regexp.MustCompile(`\beval\s*\(|\b(?:create_function|render_template_string|instance_eval|class_eval|module_eval)\s*\(|` +
	`\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\(|` +
	`\.\s*(?:parseExpression|createValueExpression|createMethodExpression|from_string)\s*\(|` +
	`\b(?:Ognl|MVEL)\s*\.\s*\w+\s*\(|\bnew\s+GroovyShell\b|\bERB\s*\.\s*new\s*\(|\bCSharpScript\s*\.\s*\w+\s*\(`)

// evaluates reports whether a line evaluates an expression or code.
func evaluates(line string) bool { return evalCall.MatchString(line) }

// evaluatesValue reports whether what a line evaluates is a value and not
// fixed text. Only what follows the call is read.
func evaluatesValue(line string) bool {
	m := evalCall.FindStringIndex(line)
	if m == nil {
		return false
	}
	rest := strings.TrimSpace(line[m[1]:])
	if rest == "" || rest[0] == ')' {
		return false
	}
	return !fixedText.MatchString(rest)
}

// fixedText is a first argument that is one quoted string with no value
// written into it or joined to it.
var fixedText = regexp.MustCompile("^(?:'[^'$]*'|\"[^\"$#{]*\"|`[^`$]*`)\\s*[,)]")

// guarded: nothing is removed; the added lines test a value against a
// strict pattern and refuse the request when it does not pass; and the
// call the value is handed to (follows says which kind: a process, or an
// evaluation) comes after them in the patched file.
func guarded(lang Lang, added, removed []string, result string, follows func(string) bool) bool {
	if _, ok := denyLists[lang]; !ok || len(removed) != 0 {
		return false
	}
	var tested, refused bool
	for _, l := range added {
		switch {
		case strictTest(lang, l) && negated.MatchString(l) && keyword.MatchString(l):
			tested = true
			// A test and its refusal on one line.
			if i := strings.IndexAny(l, "{:"); i >= 0 && rejects.MatchString(strings.TrimSpace(strings.TrimLeft(l[i+1:], "{ "))) {
				refused = true
			}
		case rejects.MatchString(l):
			refused = true
		case bareLine.MatchString(l), keyword.MatchString(l) && !strings.Contains(l, "("):
		default:
			return false
		}
	}
	if !tested || !refused {
		return false
	}
	lines := meaningful(strings.Split(result, "\n"))
	for i := 0; i+len(added) <= len(lines); i++ {
		block := true
		for j := range added {
			block = block && lines[i+j] == added[j]
		}
		if !block {
			continue
		}
		end := i + len(added)
		for _, next := range lines[end:min(end+4, len(lines))] {
			if follows(next) {
				return true
			}
		}
	}
	return false
}
