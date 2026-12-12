package codefix

import (
	"regexp"
	"sort"
	"strings"
)

// The deny-list reads the lines a diff adds. A diff can also weaken a page
// by what it takes away: a condition, an early return or throw, a call that
// checks a login, a session, a permission, a token or an input, or one that
// escapes output. RemovedCheck finds those. A fix that removes one is never
// applied without the operator's tap, in auto mode or as an armed template
// (review S-33).

// changeRun is one run of changed lines in a hunk: the lines removed and
// the lines added between two context lines. A line rewritten in place is a
// removal and an addition in the same run.
type changeRun struct {
	removed, added []string
}

// runsOf splits the hunks into their runs of changed lines.
func runsOf(hunks []hunk) []changeRun {
	var out []changeRun
	for _, h := range hunks {
		var cur changeRun
		flush := func() {
			if len(cur.removed)+len(cur.added) > 0 {
				out = append(out, cur)
			}
			cur = changeRun{}
		}
		for _, l := range h.lines {
			switch l.op {
			case '-':
				cur.removed = append(cur.removed, l.text)
			case '+':
				cur.added = append(cur.added, l.text)
			default:
				flush()
			}
		}
		flush()
	}
	return out
}

var (
	// templateLead is markup or a template tag before the code of a line:
	// PHP and JSP tags, ERB, Razor's "@".
	templateLead = regexp.MustCompile(`^(?:<\?(?:php|=)?|<%[=-]?|@\{?|\{[{%]-?)\s*`)
	// commentLine is a line that is only a comment.
	commentLine = regexp.MustCompile(`^(?://|#[^\[!]|#$|/\*|\*|<!--|--\s)`)

	// condition is a line that tests something and decides on it: an if
	// and its kin, a case of a switch, an assertion, and a statement
	// modifier ("return unless ok?", "x or die()").
	condition = regexp.MustCompile(`^(?:\}\s*)?(?:if|elif|elsif|else\s+if|unless|switch|case|when|guard|assert|match)\b|` +
		`\s(?:if|unless)\s|(?:\|\||&&|\bor\b|\band\b)\s*(?:die|exit|return|throw|raise|abort)\b`)
	// exit leaves the request early: a throw or a raise, die, exit, abort,
	// panic, an error answer or a redirect, and a return of nothing, of a
	// failure value, of an error or of an error answer.
	exit = regexp.MustCompile(`^(?:\}\s*)?(?:throw|raise|die|exit|abort|panic|halt|redirect_to|head\s+:|render\s+status:)\b|` +
		`^return\s*(?:;|$|false\b|False\b|null\b|nil\b|None\b|undefined\b|-1\b|0\s*;)|` +
		`^return\b.*(?:\berr\w*\b|Errorf|errors\.New|\bError\(|Exception\b|\babort\b|\bredirect|Redirect|Forbid|Unauthorized|BadRequest|NotFound|Challenge|\.status\(|sendStatus|sendError|HttpResponse\w+)|` +
		`\bhttp\.Error\s*\(|\bhttp_response_code\s*\(\s*[45]|\bheader\s*\(\s*['"]Location|\.(?:sendStatus|sendError|sendRedirect)\s*\(|` +
		`\.status\s*\(\s*[45]\d\d\s*\)|WriteHeader\s*\(\s*http\.Status(?:Forbidden|Unauthorized|BadRequest|NotFound)|AbortWithStatus`)
	// constantTest is a condition on a constant, which decides nothing.
	constantTest = regexp.MustCompile(`^(?:\}\s*)?(?:if|elif|elsif|else\s+if|unless|while)\s*\(?\s*!?\s*(?:true|false|True|False|TRUE|FALSE|1|0|nil|null|NULL|None)\s*\)?\s*(?:\{|:|then|$)`)

	// checkCall names a call, decorator or attribute that checks or
	// protects: logins and sessions, permissions and roles, CSRF tokens and
	// nonces, validation and sanitizing, escaping and prepared queries,
	// signatures and constant-time comparisons.
	checkCall = regexp.MustCompile(`(?i)\b\w*(?:auth|login|logged_?in|session|permission|privilege|role|acl\b|is_?admin|admin_?only|allowed|forbid|access_?control|csrf|xsrf|antiforgery|nonce|referer|verify|validat|sanitiz|escap|htmlspecialchars|htmlentities|strip_tags|esc_|filter_var|filter_input|quote|prepare|bind_?param|bind_?value|password_?verify|hash_equals|compare_digest|timingsafeequal|constanttimecompare|signature|policy|protect_from_forgery|before_action|before_filter|has_?perm|is_?superuser|is_?staff|current_?user|isuserinrole|is_?authenticated|isauthenticated|preauthorize|secured|rolesallowed)\w*`)
)

// codeOf returns the code of a line: trimmed, without a leading template
// tag, and "" for a line that is only a comment.
func codeOf(line string) string {
	s := strings.TrimSpace(line)
	s = strings.TrimSpace(templateLead.ReplaceAllString(s, ""))
	if commentLine.MatchString(s) {
		return ""
	}
	return s
}

// RemovedCheck reports whether a validated patch takes away a check, and
// says which. A condition or an early exit counts as taken away when its
// run of changed lines removes more of them than it adds: a condition
// rewritten in place keeps its place. A condition rewritten into a test of
// a constant is taken away. A call that checks or protects counts as taken
// away when the patch removes more uses of its name than it adds.
func RemovedCheck(p *Patch) (string, bool) {
	for _, r := range p.runs {
		var conds, exits int
		for _, l := range r.removed {
			c := codeOf(l)
			if c == "" {
				continue
			}
			if condition.MatchString(c) {
				conds++
			}
			if exit.MatchString(c) {
				exits++
			}
		}
		for _, l := range r.added {
			c := codeOf(l)
			if c == "" {
				continue
			}
			if constantTest.MatchString(c) {
				return "a condition becomes a test of a constant", true
			}
			if condition.MatchString(c) {
				conds--
			}
			if exit.MatchString(c) {
				exits--
			}
		}
		if conds > 0 {
			return "removes a condition", true
		}
		if exits > 0 {
			return "removes an early return, throw or error answer", true
		}
	}
	names := map[string]int{}
	for _, l := range p.RemovedLines {
		for _, n := range checkCall.FindAllString(codeOf(l), -1) {
			names[strings.ToLower(n)]++
		}
	}
	if len(names) == 0 {
		return "", false
	}
	for _, l := range p.AddedLines {
		for _, n := range checkCall.FindAllString(codeOf(l), -1) {
			names[strings.ToLower(n)]--
		}
	}
	lost := make([]string, 0, len(names))
	for n, k := range names {
		if k > 0 {
			lost = append(lost, n)
		}
	}
	if len(lost) == 0 {
		return "", false
	}
	sort.Strings(lost)
	// A name is letters, digits and "_" only.
	n := lost[0]
	if len(n) > 40 {
		n = n[:40]
	}
	return "removes a check (" + n + ")", true
}
