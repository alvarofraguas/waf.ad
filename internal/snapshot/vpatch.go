package snapshot

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"web-edge-agent/internal/pack"
)

// ReviewNotice is written into every draft.
const ReviewNotice = "DRAFT. Candidate signatures taken from the advisory text. Not reviewed, not tested against this site's traffic, not signed. packsign refuses this file. An operator must read each pattern, remove any that ordinary requests carry, set draft to false and fill reviewed_by before packsnap merge accepts it."

// Indicator is one string an advisory published: a path, a file name or a
// parameter name. Text is copied from the advisory, never composed.
type Indicator struct {
	Kind string `json:"kind"` // path, file or parameter
	Text string `json:"text"`
}

// Draft is a virtual-patch draft for one CVE. The file is deliberately not a
// rule part: packsign refuses unknown fields, so a draft cannot be signed.
type Draft struct {
	Draft      bool           `json:"draft"`
	Review     string         `json:"review"`
	ReviewedBy string         `json:"reviewed_by"`
	CVE        string         `json:"cve"`
	Vendor     string         `json:"vendor"`
	Product    string         `json:"product"`
	DateAdded  string         `json:"kev_date_added"`
	Indicators []Indicator    `json:"indicators"`
	Patterns   []pack.Pattern `json:"patterns"`
}

// WebProducts are the product words that mark a KEV entry as web-facing.
// They are matched, without case, against the entry's vendor and product.
var WebProducts = []string{
	"nginx", "openresty", "apache http server", "httpd", "tomcat", "jetty", "lighttpd", "caddy",
	"internet information services", "iis", "asp.net", "php", "node.js", "express", "struts", "spring",
	"django", "flask", "rails", "laravel", "wordpress", "drupal", "joomla", "phpmyadmin", "roundcube",
}

// DraftOptions select the KEV entries that get a draft.
type DraftOptions struct {
	// Since, when set (YYYY-MM-DD), keeps entries added on or after it.
	Since string
	// Previous, when not nil, is an earlier catalog; entries in it are not new.
	Previous []KEVEntry
	// Products are extra web-facing product words.
	Products []string
	// Advisory holds the published advisory text for a CVE, when the
	// operator saved it. Indicators are read from it and from the KEV entry.
	Advisory map[string]string
}

// Drafts returns one draft per new KEV entry for a web-facing product. An
// entry whose advisory text carries no indicator still gets a draft, with no
// patterns: the tool does not make one up.
func Drafts(kev []KEVEntry, o DraftOptions) []Draft {
	old := map[string]bool{}
	for _, e := range o.Previous {
		old[e.CVE] = true
	}
	words := append(append([]string{}, WebProducts...), o.Products...)
	var out []Draft
	for _, e := range kev {
		if old[e.CVE] || (o.Since != "" && e.DateAdded < o.Since) || !webFacing(e, words) {
			continue
		}
		text := e.Name + "\n" + e.ShortDescription + "\n" + o.Advisory[e.CVE]
		d := Draft{Draft: true, Review: ReviewNotice, CVE: e.CVE, Vendor: e.Vendor, Product: e.Product,
			DateAdded: e.DateAdded, Indicators: Indicators(text), Patterns: []pack.Pattern{}}
		n := 0
		add := func(where, match string) {
			if len(match) > pack.MaxPattern {
				return
			}
			n++
			d.Patterns = append(d.Patterns, pack.Pattern{ID: "vpatch." + strings.ToLower(e.CVE) + "." + strconv.Itoa(n), Where: where, Match: []byte(match)})
		}
		for _, ind := range d.Indicators {
			if ind.Kind == "parameter" {
				add("query", ind.Text+"=")
				add("body", ind.Text+"=")
			} else {
				add("path", ind.Text)
			}
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}

func webFacing(e KEVEntry, words []string) bool {
	hay := " " + strings.ToLower(e.Vendor+" "+e.Product) + " "
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		// Whole words only: "iis" must not match inside another word.
		for i := strings.Index(hay, w); i >= 0; {
			before, after := hay[i-1], hay[i+len(w)]
			if !isAlpha(before) && !isDigit(before) && !isAlpha(after) && !isDigit(after) {
				return true
			}
			next := strings.Index(hay[i+1:], w)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	return false
}

var (
	urlRE  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+`)
	pathRE = regexp.MustCompile("(?:^|[\\s\"'`(\\[])(/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*)")
	fileRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9._/-])([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.(?:php|phtml|jsp|jspx|asp|aspx|ashx|asmx|cgi|cfm|do|action))(?:[^A-Za-z0-9_/-]|$)`)
	// A parameter name is taken when the advisory quotes it, or when it is
	// written like an identifier (an underscore, a digit, or a capital inside).
	paramQuotedRE = regexp.MustCompile("(?i)[\"'`]([A-Za-z_][A-Za-z0-9_.\\[\\]-]{1,63})[\"'`]\\s+(?:(?:http|get|post|query|request|url|form|cookie)\\s+)?parameter\\b|\\bparameter\\s+(?:named\\s+|called\\s+)?[\"'`]([A-Za-z_][A-Za-z0-9_.\\[\\]-]{1,63})[\"'`]")
	paramPlainRE  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{2,63})\s+(?:(?:HTTP|GET|POST|query|request|URL|form)\s+)?parameter\b`)
	identRE       = regexp.MustCompile(`_|[0-9]|[a-z][A-Z]`)
)

// Indicators extracts the paths, file names and parameter names that appear
// in advisory text: paths, then file names, then parameter names, each in
// order of appearance and without repeats. Links are
// removed first, so the path of a reference URL is not an indicator.
func Indicators(text string) []Indicator {
	text = urlRE.ReplaceAllString(text, " ")
	var out []Indicator
	seen := map[string]bool{}
	add := func(kind, s string) {
		if !seen[kind+" "+s] {
			seen[kind+" "+s] = true
			out = append(out, Indicator{Kind: kind, Text: s})
		}
	}
	var paths []string
	for _, m := range pathRE.FindAllStringSubmatch(text, -1) {
		p := strings.TrimRight(m[1], ".,;:")
		// A bare "/x" is too short to be a signature.
		if len(p) < 5 || !strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			continue
		}
		paths = append(paths, p)
		add("path", p)
	}
	for _, m := range fileRE.FindAllStringSubmatch(text, -1) {
		inPath := false
		for _, p := range paths {
			inPath = inPath || strings.HasSuffix(p, "/"+m[1])
		}
		if !inPath {
			add("file", m[1])
		}
	}
	for _, m := range paramQuotedRE.FindAllStringSubmatch(text, -1) {
		add("parameter", m[1]+m[2])
	}
	for _, m := range paramPlainRE.FindAllStringSubmatch(text, -1) {
		if identRE.MatchString(m[1]) {
			add("parameter", m[1])
		}
	}
	return out
}
