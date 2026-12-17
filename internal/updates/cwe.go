package updates

import (
	"regexp"
	"sort"
	"strings"
	cases "web-edge-agent/internal/case"
)

// From what the front door refuses to the known vulnerabilities of what the
// host runs (SPEC.md section 11.3). Two fixed tables stand between them, and
// both are written here and nowhere else: a pack, a request and a reply of a
// service add nothing to either.
//
//   - Classes: the family of a front-door rule names a kind of attack, and a
//     kind of attack is one or more weakness ids (CWE) of the MITRE list.
//   - Products: the name of a package is a product of the NVD product
//     dictionary (a CPE vendor and product).
//
// A family or a package that is in neither table is not asked about.

// Class is one kind of attack the front door refuses.
type Class struct {
	// Name is the rule family that names it.
	Name string
	// Words name it in the text of a case.
	Words string
	// CWEs are the weakness ids a vulnerability of this kind is filed
	// under.
	CWEs []string
}

// classes holds the families with an honest weakness id. A family that
// names a tool, a file or a limit (scanner, webshell, secretfile, cap,
// login and the like) names no weakness of a product and is not here.
var classes = map[string]Class{
	"sqli":      {"sqli", "SQL injection", []string{"CWE-89"}},
	"nosql":     {"nosql", "NoSQL injection", []string{"CWE-943"}},
	"ldap":      {"ldap", "LDAP injection", []string{"CWE-90"}},
	"xpath":     {"xpath", "XPath injection", []string{"CWE-643"}},
	"traversal": {"traversal", "path traversal", []string{"CWE-22", "CWE-23", "CWE-36"}},
	"rfi":       {"rfi", "file inclusion", []string{"CWE-98", "CWE-829"}},
	"cmdi":      {"cmdi", "command injection", []string{"CWE-77", "CWE-78"}},
	"xxe":       {"xxe", "XML external entity", []string{"CWE-611"}},
	"ssrf":      {"ssrf", "server-side request forgery", []string{"CWE-918"}},
	"xss":       {"xss", "cross-site scripting", []string{"CWE-79", "CWE-80"}},
	"ssti":      {"ssti", "template injection", []string{"CWE-94", "CWE-1336"}},
	"ssi":       {"ssi", "server-side include injection", []string{"CWE-97"}},
	"deser":     {"deser", "deserialization", []string{"CWE-502"}},
}

// ruleClasses are single rules whose family names no kind of attack while
// the rule itself does: a request path with dot segments is path traversal.
var ruleClasses = map[string]string{
	"request.path-dots": "traversal",
}

// ClassOf returns the kind of attack a front-door rule names. ok is false
// for a rule that names none.
func ClassOf(rule string) (Class, bool) {
	name, found := ruleClasses[rule]
	if !found {
		name = cases.Family(rule)
	}
	c, ok := classes[name]
	return c, ok
}

// ClassNamed returns the class of a family name.
func ClassNamed(name string) (Class, bool) {
	c, ok := classes[name]
	return c, ok
}

// ClassNames returns the names of all classes, sorted.
func ClassNames() []string {
	names := make([]string, 0, len(classes))
	for name := range classes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Has reports whether the class holds the weakness id.
func (c Class) Has(cwe string) bool { return contains(c.CWEs, cwe) }

var (
	cweRE = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)
	// cpeRE is a vendor or a product of the product dictionary as this
	// package names them: lower case, no character that needs quoting.
	cpeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	// upstreamRE is a version as the publisher of a product writes it:
	// numbers and dots, and at most a short suffix of letters and digits.
	upstreamRE = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,5}[a-z]{0,2}[0-9]{0,3}$`)
)

// ValidCWE reports whether s is one weakness id.
func ValidCWE(s string) bool { return cweRE.MatchString(s) }

// ValidCPE reports whether s is a vendor or product name that may be asked
// about.
func ValidCPE(s string) bool { return cpeRE.MatchString(s) }

// ValidUpstream reports whether s is a publisher's version that may be
// asked about.
func ValidUpstream(s string) bool { return len(s) <= 32 && upstreamRE.MatchString(s) }

// CPE is one product of the NVD product dictionary.
type CPE struct{ Vendor, Product string }

// product is one row of the product table: the package names of a product
// that serves a site, and what the product dictionary calls it. A package
// of a product has the version of the product: a module, a binding or an
// extension with a version of its own is not listed.
type product struct {
	names *regexp.Regexp
	cpes  []CPE
}

// products are the web servers, application servers, language runtimes and
// the database engines and libraries a site's requests reach. The names are
// the Debian and Ubuntu source packages and the AlmaLinux, Rocky Linux and
// RHEL packages; the last column are the ids of the Windows package
// manager. The dictionary names were read from the NVD; nginx has two.
var products = []product{
	{regexp.MustCompile(`^nginx(-core)?$`), []CPE{{"f5", "nginx"}, {"f5", "nginx_open_source"}}},
	{regexp.MustCompile(`^(apache2|httpd(-core)?)$`), []CPE{{"apache", "http_server"}}},
	{regexp.MustCompile(`^(php[0-9]\.[0-9]|php(-common|-fpm|-cli)?|PHP\.PHP(\.[0-9]\.[0-9])?)$`), []CPE{{"php", "php"}}},
	{regexp.MustCompile(`^tomcat(9|10|11)?$`), []CPE{{"apache", "tomcat"}}},
	{regexp.MustCompile(`^(jetty|jetty9|jetty12)$`), []CPE{{"eclipse", "jetty"}}},
	{regexp.MustCompile(`^(nodejs(-libs)?|OpenJS\.NodeJS(\.LTS)?)$`), []CPE{{"nodejs", "node.js"}}},
	{regexp.MustCompile(`^(python3\.[0-9]{1,2}|python3(-libs)?|Python\.Python\.3\.[0-9]{1,2})$`), []CPE{{"python", "python"}}},
	{regexp.MustCompile(`^(ruby[0-9]\.[0-9]|ruby(-libs)?)$`), []CPE{{"ruby-lang", "ruby"}}},
	{regexp.MustCompile(`^(uwsgi)$`), []CPE{{"unbit", "uwsgi"}}},
	{regexp.MustCompile(`^(haproxy)$`), []CPE{{"haproxy", "haproxy"}}},
	{regexp.MustCompile(`^(libxml2)$`), []CPE{{"xmlsoft", "libxml2"}}},
	{regexp.MustCompile(`^(openssl(-libs)?)$`), []CPE{{"openssl", "openssl"}}},
	{regexp.MustCompile(`^(mariadb(-server)?|mariadb-10\.[0-9]{1,2}|MariaDB\.Server)$`), []CPE{{"mariadb", "mariadb"}}},
	{regexp.MustCompile(`^(mysql(-server)?|mysql-[0-9]\.[0-9]|Oracle\.MySQL)$`), []CPE{{"oracle", "mysql"}}},
	{regexp.MustCompile(`^(postgresql(-server)?|postgresql-[0-9]{1,2}|PostgreSQL\.PostgreSQL(\.[0-9]{1,2})?)$`), []CPE{{"postgresql", "postgresql"}}},
}

// CPEs returns what the product dictionary calls the product a package
// belongs to, or nil for a package that is not in the table.
func CPEs(pkg string) []CPE {
	if len(pkg) > 128 {
		return nil
	}
	for _, p := range products {
		if p.names.MatchString(pkg) {
			return append([]CPE(nil), p.cpes...)
		}
	}
	return nil
}

// Upstream returns the publisher's version inside a package version: the
// part between the epoch and the revision, without what a distribution adds
// to it ("1:2.4.57-2+deb12u1" is "2.4.57", "1:1.20.1-14.el9_2.1" is
// "1.20.1", "3.0.11+dfsg-1" is "3.0.11"). It is "" when what is left is not
// a version ValidUpstream takes.
func Upstream(version string) string {
	if i := strings.IndexByte(version, ':'); i >= 0 {
		version = version[i+1:]
	}
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		version = version[:i]
	}
	if i := strings.IndexAny(version, "+~-"); i >= 0 {
		version = version[:i]
	}
	if !ValidUpstream(version) {
		return ""
	}
	return version
}

// early are the words a publisher puts on a version that comes before the
// plain one: "9.0.0-m1" and "1.0-rc1" are older than "9.0.0" and "1.0". One
// letter is such a word only with a number after it: "1.0a1" is an alpha,
// "1.1.1a" is the release after "1.1.1".
var early = map[string]bool{"a": true, "alpha": true, "b": true, "beta": true, "rc": true, "m": true, "pre": true, "dev": true, "snapshot": true, "preview": true}

// versionParts cuts a version into its runs of digits and runs of letters.
func versionParts(v string) []string {
	var parts []string
	start, kind := -1, 0
	flush := func(end int) {
		if start >= 0 {
			parts = append(parts, v[start:end])
			start = -1
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		k := 0
		switch {
		case isDigit(c):
			k = 1
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			k = 2
		}
		if k == 0 || start >= 0 && k != kind {
			flush(i)
		}
		if k != 0 && start < 0 {
			start, kind = i, k
		}
	}
	flush(len(v))
	return parts
}

// partRank orders the part at i against a missing one: a number counts as
// itself, a word that marks an early version is below nothing, any other
// word (the letter of "1.1.1w") is above it.
func partRank(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	part := parts[i]
	switch {
	case isDigit(part[0]):
		if strings.Trim(part, "0") == "" {
			return 0
		}
		return 1
	case early[strings.ToLower(part)] && (len(part) > 1 || i+1 < len(parts)):
		return -1
	}
	return 1
}

// CompareUpstream orders two versions as their publisher writes them: -1,
// 0 or 1. Numbers compare as numbers, "1.2" equals "1.2.0", and a letter
// after a number is a later version unless it marks an early one.
func CompareUpstream(a, b string) int {
	x, y := versionParts(a), versionParts(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q string
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p == "" || q == "" || isDigit(p[0]) != isDigit(q[0]) {
			if r, s := partRank(x, i), partRank(y, i); r != s {
				if r < s {
					return -1
				}
				return 1
			}
			if p == "" || q == "" {
				continue
			}
			// A number against a word of the same rank: the number is the
			// later one.
			if isDigit(p[0]) {
				return 1
			}
			return -1
		}
		if isDigit(p[0]) {
			if c := debNumbers(p, q); c != 0 {
				return c
			}
			continue
		}
		if c := strings.Compare(strings.ToLower(p), strings.ToLower(q)); c != 0 {
			return c
		}
	}
	return 0
}
