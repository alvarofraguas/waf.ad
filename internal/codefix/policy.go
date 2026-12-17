package codefix

import (
	"regexp"
	"strings"
	cases "web-edge-agent/internal/case"
)

// What a model-drafted fix may and may not be (SPEC.md section 11.1).
//
// May: one of the closed set of fix kinds (Templates), for the kind of
// mistake the case is about, in a file of the site's own code where that
// mistake is actually written.
//
// May not: a file of somebody else's code or a configuration file
// (ForbiddenFile); a line that decides who a visitor is or what they may do,
// or that does cryptography (Protected); a fix that leaves the mistake in
// the file (StillWeak).
//
// Every check here reads the file and the diff. None reads what the model
// said about them.

// FixFor returns the kind of fix that answers a rule: the rule's family
// names the mistake. ok is false for a rule no kind of fix answers; a page
// such a rule matched is not sent for a fix. A pattern of an automated rules
// update answers none, whatever family it names: a change to the site's own
// code follows only a pattern of the pack or of a release.
func FixFor(rule string) (Template, bool) {
	if strings.HasPrefix(rule, cases.AutoRulePrefix) {
		return "", false
	}
	family := cases.Family(rule)
	t, ok := familyFix[family]
	return t, ok
}

var familyFix = map[string]Template{
	"sqli":      TemplateSQL,
	"xss":       TemplateEscape,
	"traversal": TemplatePath,
	"rfi":       TemplatePath,
	"cmdi":      TemplateCommand,
	"ssti":      TemplateExpression,
}

// forbiddenDirs are directories of code the site did not write. A fix there
// is lost at the next update of that code and changes what its publisher
// tested.
var forbiddenDirs = map[string]string{
	"vendor": "third-party code", "node_modules": "third-party code", "bower_components": "third-party code",
	"site-packages": "third-party code", "dist-packages": "third-party code", "third_party": "third-party code",
	"gems": "third-party code", "packages": "third-party code",
	"wp-admin": "the content system's own code", "wp-includes": "the content system's own code",
	".git": "version control data", ".svn": "version control data", ".hg": "version control data",
}

// forbiddenNames are files that hold settings and credentials.
var forbiddenNames = regexp.MustCompile(`(?i)^(?:wp-config|config|configuration|settings|local_settings|secrets?|credentials?|database|db_config|env|\.env.*)(?:\.[a-z0-9]+)*$`)

// ForbiddenFile reports whether the file at rel, a slash path under the
// site root, is one a fix of kind t may not change, and why. A settings
// file is open to one kind only: the one that turns a debug flag off.
func ForbiddenFile(rel string, t Template) (string, bool) {
	parts := strings.Split(strings.Trim(strings.ReplaceAll(rel, `\`, "/"), "/"), "/")
	for _, dir := range parts[:len(parts)-1] {
		if why, ok := forbiddenDirs[strings.ToLower(dir)]; ok {
			return why, true
		}
	}
	name := parts[len(parts)-1]
	switch lower := strings.ToLower(name); {
	case strings.Contains(lower, ".min."):
		return "a generated file", true
	case t != TemplateDebug && forbiddenNames.MatchString(name):
		return "a settings file", true
	}
	return "", false
}

// protectedCall names the calls that decide who a visitor is or what they
// may do, and the calls that do cryptography. A statement that only reads
// a column named "password" is not one: the name must be called.
var protectedCall = regexp.MustCompile(`(?i)\b(?:` +
	`password_verify|password_hash|password_needs_rehash|hash_equals|hash_hmac|crypt|openssl_\w+|sodium_\w+|random_bytes|` +
	`session_start|session_regenerate_id|session_destroy|session_set_cookie_params|setcookie|` +
	`check_password|check_password_hash|generate_password_hash|make_password|authenticate|login_user|logout_user|` +
	`compare_digest|timingSafeEqual|createHmac|createHash|createCipheriv|createDecipheriv|` +
	`SecretKeySpec|SignInAsync|SignOutAsync|VerifyHashedPassword|HashPassword|ConstantTimeCompare|CompareHashAndPassword|GenerateFromPassword|` +
	`csrf_\w+|wp_verify_nonce|check_admin_referer|current_user_can|is_admin|isAdmin|has_role|hasRole|IsInRole|isUserInRole|authorize` +
	`)\s*\(` +
	// Methods of the libraries that do the same, whatever the method.
	`|\b(?:hmac\.new|bcrypt\.\w+|jwt\.\w+|jsonwebtoken\.\w+|FormsAuthentication\.\w+|` +
	`MessageDigest\.getInstance|Cipher\.getInstance|Mac\.getInstance)\b` +
	// Declarations that are written without a parenthesis.
	`|\b(?:authenticate_user!|authorize!|protect_from_forgery|has_secure_password|verify_authenticity_token)`)

// protectedLine reports whether the code of a line holds such a call.
func protectedLine(line string) bool {
	return protectedCall.MatchString(codeOf(line))
}

// Protected reports whether a patch adds, removes or changes a line that
// decides who a visitor is or what they may do, or that does cryptography.
// Such a fix is never applied, by itself or on a tap: a model's diff is not
// how that code is changed.
func Protected(p *Patch) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, lines := range [][]string{p.RemovedLines, p.AddedLines} {
		for _, l := range lines {
			if protectedLine(l) {
				return "it changes a line that signs a visitor in, checks what they may do, or does cryptography", true
			}
		}
	}
	return "", false
}

// outputs are the statements that write a value into a page, per language.
var outputs = map[Lang]*regexp.Regexp{
	PHP:        regexp.MustCompile(`(?i)(?:\b(?:echo|print|printf)\b|<\?=)`),
	Python:     regexp.MustCompile(`\b(?:Markup|mark_safe|render_template_string|HttpResponse|make_response)\s*\(|\|\s*safe\b`),
	JavaScript: regexp.MustCompile(`\b(?:res|response|ctx)\s*\.\s*(?:send|write|end)\s*\(|\binnerHTML\s*=|\bdocument\.write\s*\(`),
	Java:       regexp.MustCompile(`<%=|\bout\s*\.\s*print(?:ln)?\s*\(|\.getWriter\(\)\s*\.\s*(?:print|println|write)\s*\(`),
	CSharp:     regexp.MustCompile(`<%=|\bResponse\s*\.\s*Write\s*\(|\bHtml\s*\.\s*Raw\s*\(`),
	Ruby:       regexp.MustCompile(`<%==|\braw\s*\(|\.html_safe\b`),
	Go:         regexp.MustCompile(`\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b|\bw\.Write\s*\(|\bio\.WriteString\s*\(\s*w\b|\btemplate\.HTML\s*\(`),
}

// value is a variable or a request value on a line, as opposed to a line
// that writes only fixed text.
var value = regexp.MustCompile(`\$[A-Za-z_]|\b(?:request|req|params|args|form|query|Request|r\.URL|r\.Form)\b|[A-Za-z_]\w*\s*[\[.(]|\+\s*[A-Za-z_]|[A-Za-z_]\w*\s*\+`)

// Weak returns the numbers of the lines of src, from 1, that hold the
// mistake a kind of fix answers:
//
//	parameterize-sql   an SQL statement built from a value
//	escape-output      a value written into a page with no encoder around it
//	canonicalize-path  a file opened by a name that is not fixed text, with
//	                   no canonicalization in the lines before it
//	guard-command      a process started with a value joined into its
//	                   command line, with no test of the value in the
//	                   lines before it and no shell quoting on the line
//	guard-expression   a value evaluated as an expression or as code, with
//	                   no test of the value in the lines before it
//	debug-off          a debug flag that is on
//
// It reads the file as text, line by line, and errs toward finding nothing:
// a file in which it finds nothing is not sent for a fix.
func Weak(lang Lang, t Template, src []byte) []int {
	lines := strings.Split(string(src), "\n")
	var out []int
	for i, raw := range lines {
		line := codeOf(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		found := false
		switch t {
		case TemplateSQL:
			if lit := sqlLiteral.FindString(line); lit != "" {
				found = built(line, lit)
			}
		case TemplateEscape:
			re := outputs[lang]
			if re == nil || !re.MatchString(line) || !value.MatchString(line) {
				break
			}
			_, wrapped := unwrap(lang, line)
			found = wrapped == 0 && !(lang == CSharp && strings.Contains(line, "<%:"))
		case TemplatePath:
			if !opens.MatchString(line) || !opensValue(line) {
				break
			}
			found = true
			// A check in the lines just before the open guards it.
			for j, seen := i-1, 0; j >= 0 && seen < 6; j-- {
				prev := codeOf(lines[j])
				if strings.TrimSpace(prev) == "" {
					continue
				}
				seen++
				if canonical.MatchString(prev) || prefixed.MatchString(prev) {
					found = false
					break
				}
			}
			if canonical.MatchString(line) {
				found = false
			}
		case TemplateCommand:
			if !runsProcess(line) || !commandValue(line) || shellQuoted.MatchString(line) {
				break
			}
			found = true
			// A test or a quoting in the lines just before guards it.
			for j, seen := i-1, 0; j >= 0 && seen < 8; j-- {
				prev := codeOf(lines[j])
				if strings.TrimSpace(prev) == "" {
					continue
				}
				seen++
				if strictTest(lang, prev) || shellQuoted.MatchString(prev) {
					found = false
					break
				}
			}
		case TemplateExpression:
			if !evaluatesValue(line) {
				break
			}
			found = true
			// A test in the lines just before guards it.
			for j, seen := i-1, 0; j >= 0 && seen < 8; j-- {
				prev := codeOf(lines[j])
				if strings.TrimSpace(prev) == "" {
					continue
				}
				seen++
				if strictTest(lang, prev) {
					found = false
					break
				}
			}
		case TemplateDebug:
			found = debugOn.MatchString(line)
		}
		if found {
			out = append(out, i+1)
		}
	}
	return out
}

var (
	// debugOn is a debug flag set to a true value.
	debugOn = regexp.MustCompile(`(?i)\b\w*debug\w*\b['"\])]*\s*(?:=>?|:|,)\s*['"]?(?:true|1|on|yes)\b`)
	// fixedName is an open whose one argument is a quoted string with no
	// value written into it.
	fixedName = regexp.MustCompile("\\(\\s*(?:'[^'$]*'|\"[^\"$#{]*\"|`[^`$]*`)\\s*[,)]|\\b(?:include|require)(?:_once)?\\s*\\(?\\s*(?:'[^'$]*'|\"[^\"$#{]*\")\\s*\\)?\\s*;")
)

// opensValue reports whether the file a line opens is named by a value and
// not by fixed text.
func opensValue(line string) bool {
	return !fixedName.MatchString(line) && value.MatchString(line)
}

// commandValue reports whether a value is written into the command a line
// runs: joined to a string, written inside one, or handed to a shell as a
// name that is not fixed text. Only what follows the call is read, so the
// variable a result is kept in is not taken for one.
func commandValue(line string) bool {
	args, ok := processArgs(line)
	if !ok {
		return false
	}
	return joined.MatchString(args) || interpolated.MatchString(args) || shellFlag.MatchString(args) && !fixedName.MatchString(args)
}

// AnyWeak returns the first kind of fix whose mistake src holds, for a case
// that names a file and not a kind of mistake.
func AnyWeak(lang Lang, src []byte) (Template, []int, bool) {
	for _, t := range Templates() {
		if at := Weak(lang, t, src); len(at) > 0 {
			return t, at, true
		}
	}
	return "", nil, false
}

// StillWeak reports whether a patch leaves the mistake of kind t in the
// file: the patched file must hold fewer such lines than the original.
func StillWeak(lang Lang, t Template, original []byte, p *Patch) bool {
	if p == nil {
		return true
	}
	return len(Weak(lang, t, p.Result)) >= len(Weak(lang, t, original))
}
