package rulematch

import (
	"bytes"
	"strings"
)

// Automaton finds every one of a set of literal byte strings in a stream
// (Aho-Corasick). Its state is one integer, so a body is matched window by
// window with nothing kept but that state: a pattern that straddles two
// windows is still found, and memory per request is fixed (section 6.6).
type Automaton struct {
	root   [256]int32 // dense row for state 0
	start  []int32    // per state: first edge index
	labels []byte
	target []int32
	fail   []int32
	out    [][]int32 // pattern indexes that end at this state
	count  int
}

func NewAutomaton(patterns [][]byte) *Automaton { return newAutomatonWith(patterns, nil) }

// spelling is one more byte string that is found as the pattern idx.
type spelling struct {
	idx   int32
	bytes []byte
}

// newAutomatonWith is NewAutomaton with more spellings of some patterns.
func newAutomatonWith(patterns [][]byte, more []spelling) *Automaton {
	type node struct {
		next map[byte]int32
		fail int32
		out  []int32
	}
	nodes := []*node{{next: map[byte]int32{}}}
	insert := func(idx int32, p []byte) {
		if len(p) == 0 {
			return
		}
		s := int32(0)
		for _, b := range p {
			t, ok := nodes[s].next[b]
			if !ok {
				t = int32(len(nodes))
				nodes = append(nodes, &node{next: map[byte]int32{}})
				nodes[s].next[b] = t
			}
			s = t
		}
		nodes[s].out = append(nodes[s].out, idx)
	}
	for idx, p := range patterns {
		insert(int32(idx), p)
	}
	for _, sp := range more {
		insert(sp.idx, sp.bytes)
	}
	queue := make([]int32, 0, len(nodes))
	for _, t := range nodes[0].next {
		queue = append(queue, t)
	}
	for head := 0; head < len(queue); head++ {
		s := queue[head]
		for b, t := range nodes[s].next {
			f := nodes[s].fail
			for {
				if u, ok := nodes[f].next[b]; ok && u != t {
					nodes[t].fail = u
					break
				}
				if f == 0 {
					break
				}
				f = nodes[f].fail
			}
			nodes[t].out = append(nodes[t].out, nodes[nodes[t].fail].out...)
			queue = append(queue, t)
		}
	}
	a := &Automaton{count: len(patterns)}
	a.start = make([]int32, len(nodes)+1)
	a.fail = make([]int32, len(nodes))
	a.out = make([][]int32, len(nodes))
	for s, n := range nodes {
		a.start[s] = int32(len(a.labels))
		a.fail[s] = n.fail
		a.out[s] = n.out
		for b := 0; b < 256; b++ {
			if t, ok := n.next[byte(b)]; ok {
				a.labels = append(a.labels, byte(b))
				a.target = append(a.target, t)
				if s == 0 {
					a.root[b] = t
				}
			}
		}
	}
	a.start[len(nodes)] = int32(len(a.labels))
	return a
}

// scan advances state over data and calls found for each pattern index that
// ends inside data. It returns the new state.
func (a *Automaton) Scan(state int32, data []byte, found func(int32)) int32 {
	return a.scanSkipping(state, data, false, found)
}

// shellSkipped reports a byte a command line reads past inside a word: a
// quote of either kind and a backslash. "who""ami", "w'h'oami" and
// "who\ami" all run "whoami".
func shellSkipped(b byte) bool { return b == '"' || b == '\'' || b == '\\' }

// scanSkipping is scan that, with shell set, reads the data as if the bytes
// of shellSkipped were not there. It keeps no copy and no state beyond the
// Automaton's, so it is a stream like scan.
func (a *Automaton) scanSkipping(state int32, data []byte, shell bool, found func(int32)) int32 {
	if a == nil {
		return 0
	}
	s := state
	for _, b := range data {
		if shell && shellSkipped(b) {
			continue
		}
		for {
			if s == 0 {
				s = a.root[b]
				break
			}
			t := int32(-1)
			for e := a.start[s]; e < a.start[s+1]; e++ {
				if a.labels[e] == b {
					t = a.target[e]
					break
				}
			}
			if t >= 0 {
				s = t
				break
			}
			s = a.fail[s]
		}
		if out := a.out[s]; len(out) > 0 {
			for _, idx := range out {
				found(idx)
			}
		}
	}
	return s
}

// Hit is one signed pattern found in a request.
type Hit struct {
	ID string
	// Where is the part of the request the pattern names.
	Where string
	// Normalized is true when the pattern was found only after
	// normalization, not in the bytes as sent.
	Normalized bool
}

// patternSet is the patterns of one place compiled twice: as signed, and
// folded for the normalized pass (case, whitespace and inline comments, see
// folder). Both automatons index the same ids. shell is the folded command
// patterns once more, for the copy read as a command line reads it (see
// shellSkipped); nil when the set has none. markup is the tag patterns
// written for the markup view (markup.go), nil when the set has none, and
// again the tags that view writes again before each attribute.
//
// kept and keptShell are folded and shell for the copy folded with its
// comments kept (folder.keep). They are the same automatons as folded and
// shell unless a pattern of the set holds "/*"; same says which.
type patternSet struct {
	auto      *Automaton
	folded    *Automaton
	shell     *Automaton
	kept      *Automaton
	keptShell *Automaton
	same      bool
	markup    *Automaton
	again     map[string]bool
	bare      map[string]bool
	ids       []string
	// deferred names the patterns of a body set a scan can hold back
	// (place.go).
	deferred map[string]bool
}

// shellFamily is the family whose patterns are matched on the command line
// view. A quote means something else to every other family. The family of a
// pattern is read from its id (Family), so a pattern an automated
// rules update brings for this family is matched the same way.
const shellFamily = "cmdi"

// shellPattern is the folded pattern p for the command line view, or nil
// when the pattern is not a command pattern or itself holds a byte that view
// skips: such a pattern matches as written only.
func shellPattern(p Pattern, folded []byte) []byte {
	if Family(p.ID) != shellFamily || len(folded) == 0 {
		return nil
	}
	for _, b := range folded {
		if shellSkipped(b) {
			return nil
		}
	}
	return folded
}

// noArgument are the commands that do nothing without an argument: "type"
// with no file name prints nothing and reads nothing.
var noArgument = map[string]bool{"type": true}

// needsArgument reports a command pattern that is a separator, one of the
// commands of noArgument and a space: "| type ", "&type ". Such a pattern
// is found when an argument follows it, and not when the next byte is the
// "|" that ends the command: "| type | default |" is a row of a table, and
// the same bytes on a command line run nothing. It is matched on the folded
// copies only, where a run of white space is one space; every exact match
// is also one there, since the pattern holds no byte a decoding changes.
func needsArgument(p Pattern, folded []byte) bool {
	if Family(p.ID) != shellFamily || len(folded) < 3 || folded[len(folded)-1] != ' ' {
		return false
	}
	word := folded[1 : len(folded)-1]
	if folded[0] != '|' && folded[0] != '&' {
		return false
	}
	if len(word) > 0 && word[0] == ' ' {
		word = word[1:]
	}
	return noArgument[string(word)]
}

// withArgument returns the spellings of the pattern idx with each byte that
// can follow it as an argument: any byte but "|".
func withArgument(more []spelling, idx int, folded []byte) []spelling {
	for c := 0; c < 256; c++ {
		if c == '|' {
			continue
		}
		more = append(more, spelling{int32(idx), append(append(make([]byte, 0, len(folded)+1), folded...), byte(c))})
	}
	return more
}

func buildSet(patterns []Pattern) *patternSet {
	if len(patterns) == 0 {
		return nil
	}
	set := &patternSet{}
	var lits, folded, shell, markup, kept, keptShell [][]byte
	var moreFolded, moreShell, moreKept, moreKeptShell []spelling
	any, anyMarkup, anyKeptShell, same := false, false, false, true
	for idx, p := range patterns {
		set.ids = append(set.ids, p.ID)
		f := FoldPattern(p.Match)
		if needsArgument(p, f) {
			// Found one byte later, with its argument; at the end of
			// a value it is an end pattern (NewMatcher).
			lits, folded, kept = append(lits, nil), append(folded, nil), append(kept, nil)
			markup = append(markup, nil)
			moreFolded, moreKept = withArgument(moreFolded, idx, f), withArgument(moreKept, idx, f)
			if sh := shellPattern(p, f); sh != nil {
				any, anyKeptShell = true, true
				moreShell, moreKeptShell = withArgument(moreShell, idx, sh), withArgument(moreKeptShell, idx, sh)
			}
			shell, keptShell = append(shell, nil), append(keptShell, nil)
			continue
		}
		lits = append(lits, p.Match)
		folded = append(folded, f)
		sh := shellPattern(p, f)
		shell = append(shell, sh)
		any = any || sh != nil
		k := keptPattern(p.Match)
		ksh := shellPattern(p, k)
		kept, keptShell = append(kept, k), append(keptShell, ksh)
		anyKeptShell = anyKeptShell || ksh != nil
		same = same && bytes.Equal(k, f)
		mk := markupPattern(p)
		markup = append(markup, mk)
		anyMarkup = anyMarkup || mk != nil
		if name := tagNamed(mk); name != "" {
			if set.again == nil {
				set.again = map[string]bool{}
			}
			set.again[name] = true
		}
		if name := tagBare(mk); name != "" {
			if set.bare == nil {
				set.bare = map[string]bool{}
			}
			set.bare[name] = true
		}
	}
	set.auto = NewAutomaton(lits)
	set.folded = newAutomatonWith(folded, moreFolded)
	if any {
		set.shell = newAutomatonWith(shell, moreShell)
	}
	if anyMarkup {
		set.markup = NewAutomaton(markup)
	}
	set.same = same
	set.kept, set.keptShell = set.folded, set.shell
	if !same {
		set.kept, set.keptShell = newAutomatonWith(kept, moreKept), nil
		if anyKeptShell {
			set.keptShell = newAutomatonWith(keptShell, moreKeptShell)
		}
	}
	return set
}

// Matcher matches a request against the signed patterns of a pack. It makes
// no model call and builds nothing from the request.
type Matcher struct {
	method, host, path, query, body *patternSet
	// queryEnd holds the patterns of place "query-end": they match only
	// at the end of the decoded query, of a held body, or of one of their
	// values. bodyEnd is the same list for a held body: the patterns that
	// need an argument (needsArgument) are also matched at the end of a
	// value, where the page may go on with one, each under its own id.
	queryEnd []endPattern
	bodyEnd  []endPattern
	headers  map[string]*patternSet // lower-case header name
	// anyHeader holds the patterns of header "*": every header value.
	anyHeader *patternSet
	// schemes are the script schemes of the query patterns judged by their
	// place (place.go), and schemeIDs those patterns.
	schemes   [][]byte
	schemeIDs map[string]bool
}

// NewMatcher compiles the patterns of a pack.
func NewMatcher(patterns []Pattern) *Matcher {
	by := map[string][]Pattern{}
	headers := map[string][]Pattern{}
	for _, p := range patterns {
		if p.Where == "header" {
			name := HeaderKey(p.Header)
			headers[name] = append(headers[name], p)
			continue
		}
		by[p.Where] = append(by[p.Where], p)
	}
	m := &Matcher{
		method: buildSet(by["method"]), host: buildSet(by["host"]), path: buildSet(by["path"]),
		query: buildSet(by["query"]), body: buildSet(by["body"]),
		headers: map[string]*patternSet{},
	}
	for _, p := range by["query-end"] {
		f := FoldPattern(p.Match)
		m.queryEnd = append(m.queryEnd, endPattern{id: p.ID, match: p.Match, folded: f, shell: shellPattern(p, f)})
	}
	m.bodyEnd = m.queryEnd[:len(m.queryEnd):len(m.queryEnd)]
	for _, p := range by["query"] {
		if lit := schemePattern(p); lit != nil {
			if m.schemeIDs == nil {
				m.schemeIDs = map[string]bool{}
			}
			if !m.schemeIDs[p.ID] {
				m.schemeIDs[p.ID] = true
				m.schemes = append(m.schemes, lit)
			}
		}
	}
	for _, p := range by["body"] {
		if drivePattern(p) {
			if m.body.deferred == nil {
				m.body.deferred = map[string]bool{}
			}
			m.body.deferred[p.ID] = true
		}
	}
	for _, p := range by["query"] {
		if f := FoldPattern(p.Match); needsArgument(p, f) {
			m.queryEnd = append(m.queryEnd, endPattern{id: p.ID, match: p.Match, folded: f, shell: shellPattern(p, f)})
		}
	}
	for _, p := range by["body"] {
		if f := FoldPattern(p.Match); needsArgument(p, f) {
			m.bodyEnd = append(m.bodyEnd, endPattern{id: p.ID, match: p.Match, folded: f, shell: shellPattern(p, f)})
		}
	}
	for name, list := range headers {
		if name == AnyHeader {
			m.anyHeader = buildSet(list)
			continue
		}
		m.headers[name] = buildSet(list)
	}
	return m
}

// endPattern is one pattern that matches at the end of a value only.
type endPattern struct {
	id            string
	match, folded []byte
	// shell is folded for a command pattern, matched at the end of the
	// value as a command line reads it; nil for any other pattern.
	shell []byte
}

// shellView is value without the bytes a command line reads past, or nil
// when it holds none of them and the view is the value itself.
func shellView(value []byte) []byte {
	i := 0
	for i < len(value) && !shellSkipped(value[i]) {
		i++
	}
	if i == len(value) {
		return nil
	}
	out := append(make([]byte, 0, len(value)), value[:i]...)
	for _, b := range value[i:] {
		if !shellSkipped(b) {
			out = append(out, b)
		}
	}
	return out
}

// endMatch matches the "query-end" patterns at the end of one decoded value,
// as it is and folded. A run of trailing whitespace is not cut: the value
// must end in the pattern.
func endMatch(l *hitList, pats []endPattern, where string, value []byte) {
	if len(value) == 0 || len(pats) == 0 {
		return
	}
	folded := FoldBytes(make([]byte, 0, len(value)), value)
	shell := shellView(folded)
	for _, p := range pats {
		if bytes.HasSuffix(value, p.match) || len(p.folded) > 0 && bytes.HasSuffix(folded, p.folded) ||
			len(p.shell) > 0 && shell != nil && bytes.HasSuffix(shell, p.shell) {
			l.add(p.id, where, true)
		}
	}
}

// endValues matches the "query-end" patterns against form data: the whole
// data decoded twice, each value of FormFields, and each value split on "&"
// only. A web server that does not split on ";" (PHP is one) sees "x;id" as
// one value, so a ";" inside a value must not hide its end.
func endValues(l *hitList, pats []endPattern, where string, data []byte) {
	if len(pats) == 0 || len(data) == 0 {
		return
	}
	endMatch(l, pats, where, DecodeTwice(data, true))
	for _, f := range FormFields(data) {
		endMatch(l, pats, where, f.Value)
	}
	for rest := data; len(rest) > 0; {
		pair := rest
		if i := bytes.IndexByte(rest, '&'); i >= 0 {
			pair, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if i := bytes.IndexByte(pair, '='); i >= 0 {
			v, _ := PercentDecode(nil, pair[i+1:], true, true)
			endMatch(l, pats, where, v)
		}
	}
}

// hitList collects hits without repeating a pattern.
type hitList struct {
	hits []Hit
	seen map[string]bool
	// wait names the patterns held back (place.go); later holds the ones
	// found so far.
	wait  map[string]bool
	later []Hit
}

func (l *hitList) add(id, where string, normalized bool) {
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	if l.seen[id] {
		return
	}
	l.seen[id] = true
	if l.wait[id] {
		l.later = append(l.later, Hit{ID: id, Where: where, Normalized: normalized})
		return
	}
	l.hits = append(l.hits, Hit{ID: id, Where: where, Normalized: normalized})
}

func (s *patternSet) find(l *hitList, where string, data []byte, normalized bool) {
	if s == nil || len(data) == 0 {
		return
	}
	s.auto.Scan(0, data, func(i int32) { l.add(s.ids[i], where, normalized) })
}

// findNormalized matches a decoded copy exactly and then folded.
func (s *patternSet) findNormalized(l *hitList, where string, data []byte) {
	if s == nil || len(data) == 0 {
		return
	}
	s.find(l, where, data, true)
	unescape := where == "query" || where == "body"
	var folded []byte
	if unescape {
		folded = FoldStringBytes(make([]byte, 0, len(data)), data)
	} else {
		folded = FoldBytes(make([]byte, 0, len(data)), data)
	}
	s.folded.Scan(0, folded, func(i int32) { l.add(s.ids[i], where, true) })
	s.shell.scanSkipping(0, folded, true, func(i int32) { l.add(s.ids[i], where, true) })
	if bytes.Contains(data, commentOpen) {
		// The copy with its comments kept; without a comment it is the
		// folded copy.
		if unescape {
			folded = foldKeptString(folded[:0], data)
		} else {
			folded = FoldKept(folded[:0], data)
		}
		s.kept.Scan(0, folded, func(i int32) { l.add(s.ids[i], where, true) })
		s.keptShell.scanSkipping(0, folded, true, func(i int32) { l.add(s.ids[i], where, true) })
	}
	if s.markup != nil {
		// The folded copy is done with; its buffer holds the markup view.
		s.markup.Scan(0, markupBytes(folded[:0], data, s.again, s.bare), func(i int32) { l.add(s.ids[i], where, true) })
	}
}

// DecodeTwice applies percent-decoding twice (section 6.5).
func DecodeTwice(data []byte, plus bool) []byte {
	if bytes.IndexByte(data, '%') < 0 && (!plus || bytes.IndexByte(data, '+') < 0) {
		return data
	}
	once, _ := PercentDecode(nil, data, plus, true)
	if bytes.IndexByte(once, '%') < 0 {
		return once
	}
	twice, _ := PercentDecode(nil, once, false, true)
	return twice
}

// HeadScan matches a request head part by part and collects the hits. It is
// what MatchHead is made of, for a caller that holds the parts of a request
// in its own types, or has one part only.
type HeadScan struct {
	m *Matcher
	l hitList
	// query is the raw query that was matched, for the patterns judged by
	// their place (place.go).
	query string
}

// Head starts the match of one request head.
func (m *Matcher) Head() HeadScan { return HeadScan{m: m} }

// Method matches a method, as sent only.
func (s *HeadScan) Method(method string) {
	s.m.method.find(&s.l, "method", []byte(method), false)
}

// MethodOverride matches a method that a method override header names: the
// method a framework serves the request as.
func (s *HeadScan) MethodOverride(method string) {
	s.m.method.find(&s.l, "method", []byte(method), true)
}

// Host matches a host, as sent only.
func (s *HeadScan) Host(host string) {
	s.m.host.find(&s.l, "host", []byte(host), false)
}

// Path matches a raw path as sent, and decoded twice and then folded.
func (s *HeadScan) Path(path string) {
	if m := s.m; m.path != nil {
		m.path.find(&s.l, "path", []byte(path), false)
		m.path.findNormalized(&s.l, "path", DecodeTwice([]byte(path), false))
	}
}

// Query matches a raw query, without its "?": as sent, decoded twice and
// then folded, each of its values the same way, and the "query-end"
// patterns at the end of the query and of each value.
func (s *HeadScan) Query(rawQuery string) {
	s.query = rawQuery
	if m := s.m; m.query != nil && rawQuery != "" {
		m.query.find(&s.l, "query", []byte(rawQuery), false)
		m.query.findNormalized(&s.l, "query", DecodeTwice([]byte(rawQuery), true))
		for _, f := range FormFields([]byte(rawQuery)) {
			m.query.findNormalized(&s.l, "query", f.Value)
		}
	}
	endValues(&s.l, s.m.queryEnd, "query", []byte(rawQuery))
}

// HasHeaders reports whether any pattern is for a header. When none is,
// Header finds nothing and need not be called.
func (s *HeadScan) HasHeaders() bool { return len(s.m.headers) > 0 || s.m.anyHeader != nil }

// Header matches the value of one header against the patterns for that
// header name and the patterns for every header: as sent, and decoded twice
// and then folded.
func (s *HeadScan) Header(name, value string) {
	m := s.m
	if len(m.headers) == 0 && m.anyHeader == nil {
		return
	}
	// "_" and "-" name one header to a CGI-style server.
	key := HeaderKey(name)
	raw := []byte(value)
	var decoded []byte
	var decodedOK bool
	for _, set := range [2]*patternSet{m.headers[key], m.anyHeader} {
		if set == nil {
			continue
		}
		if !decodedOK {
			decoded = DecodeTwice(raw, false)
			decodedOK = true
		}
		set.find(&s.l, "header", raw, false)
		set.findNormalized(&s.l, "header", decoded)
		if key != "cookie" {
			continue
		}
		// A quoted cookie value, as a parser that reads its
		// escapes hands it to the application.
		for _, pair := range strings.Split(value, ";") {
			_, v, _ := strings.Cut(pair, "=")
			if u, ok := CookieUnquoted(strings.TrimSpace(v)); ok {
				set.findNormalized(&s.l, "header", DecodeTwice([]byte(u), false))
			}
		}
	}
}

// Hits returns every hit so far, each pattern once. A script scheme that
// stands in the query as a word of a sentence, and nowhere else, is no hit
// (place.go).
func (s *HeadScan) Hits() []Hit {
	if len(s.m.schemes) > 0 {
		return s.m.excuseSchemes(s.l.hits, s.query)
	}
	return s.l.hits
}

// MatchHead matches the method, host, path, query, and the headers the pack
// names, on the bytes as sent and on the normalized copy. The normalized copy
// of the path, the query and a header is matched decoded and then folded;
// the method and the host are matched as sent only.
func (m *Matcher) MatchHead(req *Head) []Hit {
	s := m.Head()
	s.Method(req.Method)
	for _, h := range req.Headers {
		if o, ok := MethodOverride(h.Name, h.Value); ok {
			s.MethodOverride(o)
		}
	}
	s.Host(req.Host)
	s.Path(req.Path)
	s.Query(req.RawQuery)
	if s.HasHeaders() {
		for _, h := range req.Headers {
			s.Header(h.Name, h.Value)
		}
	}
	return s.Hits()
}

// Transform is one streaming normalization: bytes go in window by window and
// an escape cut by a window edge is carried to the next window.
type Transform struct {
	Fn   func(dst, src []byte, final bool) ([]byte, int)
	pend []byte
	out  []byte
}

func (t *Transform) Feed(p []byte, final bool) []byte {
	src := p
	if len(t.pend) > 0 {
		t.pend = append(t.pend, p...)
		src = t.pend
	}
	var n int
	t.out, n = t.Fn(t.out[:0], src, final)
	rest := src[n:]
	if len(t.pend) > 0 {
		t.pend = t.pend[:copy(t.pend, rest)]
	} else {
		t.pend = append(t.pend, rest...)
	}
	return t.out
}

// BodyScan is the rolling match over one body. Each window is matched as
// sent, percent-decoded twice, and with JSON string escapes removed; the two
// normalized forms are then matched again folded, and the folded forms once
// more as a command line reads them, and the two normalized forms in the
// markup view (markup.go), and from the first "/*" on folded with comments
// kept (keptScan). The Automaton states, the place in a tag
// and a few carried bytes (an escape or a comment cut by a window edge) are
// all it keeps.
type BodyScan struct {
	set                         *patternSet
	ends                        []endPattern
	raw, decoded, quoted        int32
	decodedFolded, quotedFolded int32
	decodedShell, quotedShell   int32
	decodedMarkup, quotedMarkup int32
	markDecoded, markQuoted     Transform
	markDecodedSt, markQuotedSt tagReader
	keptDecoded, keptQuoted     keptScan
	pct1, pct2, js              Transform
	foldDecoded, foldQuoted     Transform
	foldDecodedSt, foldQuotedSt folder
	list                        hitList
	reported                    int
}

// NewBodyScan starts the match for one body.
func (m *Matcher) NewBodyScan() *BodyScan {
	return newBodyScan(m.body, m.bodyEnd)
}

func newBodyScan(set *patternSet, ends []endPattern) *BodyScan {
	s := &BodyScan{set: set, ends: ends}
	s.pct1.Fn = func(dst, src []byte, final bool) ([]byte, int) { return PercentDecode(dst, src, true, final) }
	s.pct2.Fn = func(dst, src []byte, final bool) ([]byte, int) { return PercentDecode(dst, src, false, final) }
	s.js.Fn = JSONUnescape
	s.foldDecodedSt.unescape, s.foldQuotedSt.unescape = true, true
	s.foldDecoded.Fn = s.foldDecodedSt.fold
	s.foldQuoted.Fn = s.foldQuotedSt.fold
	if set != nil && set.markup != nil {
		s.markDecodedSt.again, s.markQuotedSt.again = set.again, set.again
		s.markDecodedSt.bare, s.markQuotedSt.bare = set.bare, set.bare
		s.markDecoded.Fn = s.markDecodedSt.read
		s.markQuoted.Fn = s.markQuotedSt.read
	}
	return s
}

// keptScan is the match over one normalized form folded with its comments
// kept. Up to the first "/*" that folding is the folded copy, byte for
// byte, so the scan starts there, from the state the folded scan is in: a
// body with no comment costs one search for "/*" and nothing else.
type keptScan struct {
	on           bool
	st           folder
	tr           Transform
	state, shell int32
}

// feed matches the next window d of the form. fold, st, state and shell are
// the folded scan of the same form as they stand before d.
func (k *keptScan) feed(set *patternSet, fold *Transform, st *folder, state, shell int32, d []byte, final bool, add func(int32)) {
	if !k.on {
		// A "/" the folder holds back may open a comment with this
		// window's first byte.
		if set.same && !bytes.Contains(d, commentOpen) && !(len(fold.pend) > 0 && len(d) > 0 && d[0] == '*') {
			return
		}
		k.on = true
		k.st = *st
		k.st.keep = true
		k.tr.Fn = k.st.fold
		k.tr.pend = append(k.tr.pend[:0], fold.pend...)
		if set.same {
			k.state, k.shell = state, shell
		}
	}
	out := k.tr.Feed(d, final)
	k.state = set.kept.Scan(k.state, out, add)
	k.shell = set.keptShell.scanSkipping(k.shell, out, true, add)
}

// ViewScan is the match over one more normalized copy of body content,
// written window by window: a decompressed body or a decoded field. What it
// finds is reported by the body scan it came from, as found after
// normalization. It keeps no more than a BodyScan does.
type ViewScan struct {
	parent *BodyScan
	scan   *BodyScan
}

// NewView starts a view of the body. Finish ends it.
func (s *BodyScan) NewView() *ViewScan {
	v := &ViewScan{parent: s, scan: newBodyScan(s.set, nil)}
	v.scan.list.wait = s.list.wait
	return v
}

// Write matches the next window of the view.
func (v *ViewScan) Write(p []byte) { v.scan.Write(p) }

// Finish matches what a cut-off escape left and reports the hits.
func (v *ViewScan) Finish() {
	v.scan.Finish()
	for _, h := range v.scan.list.hits {
		v.parent.list.add(h.ID, h.Where, true)
	}
	for _, h := range v.scan.list.later {
		v.parent.list.add(h.ID, h.Where, true)
	}
}

// ViewWindow is the size of the windows View feeds a copy through.
const ViewWindow = 32 << 10

// Write matches the next window of the body.
func (s *BodyScan) Write(p []byte) { s.feed(p, false) }

// Finish matches whatever a cut-off escape left behind.
func (s *BodyScan) Finish() { s.feed(nil, true) }

func (s *BodyScan) feed(p []byte, final bool) {
	if s.set == nil {
		return
	}
	a := s.set.auto
	s.raw = a.Scan(s.raw, p, func(i int32) { s.list.add(s.set.ids[i], "body", false) })
	d := s.pct2.Feed(s.pct1.Feed(p, final), final)
	s.decoded = a.Scan(s.decoded, d, func(i int32) { s.list.add(s.set.ids[i], "body", true) })
	q := s.js.Feed(p, final)
	s.quoted = a.Scan(s.quoted, q, func(i int32) { s.list.add(s.set.ids[i], "body", true) })
	f := s.set.folded
	add := func(i int32) { s.list.add(s.set.ids[i], "body", true) }
	s.keptDecoded.feed(s.set, &s.foldDecoded, &s.foldDecodedSt, s.decodedFolded, s.decodedShell, d, final, add)
	s.keptQuoted.feed(s.set, &s.foldQuoted, &s.foldQuotedSt, s.quotedFolded, s.quotedShell, q, final, add)
	df, qf := s.foldDecoded.Feed(d, final), s.foldQuoted.Feed(q, final)
	s.decodedFolded = f.Scan(s.decodedFolded, df, add)
	s.quotedFolded = f.Scan(s.quotedFolded, qf, add)
	sh := s.set.shell
	s.decodedShell = sh.scanSkipping(s.decodedShell, df, true, add)
	s.quotedShell = sh.scanSkipping(s.quotedShell, qf, true, add)
	if mk := s.set.markup; mk != nil {
		s.decodedMarkup = mk.Scan(s.decodedMarkup, s.markDecoded.Feed(d, final), add)
		s.quotedMarkup = mk.Scan(s.quotedMarkup, s.markQuoted.Feed(q, final), add)
	}
}

// View matches one more normalized copy of body content: a decoded base64
// field, or a decoded UTF-16 body. The copy goes through the same forms,
// window by window, so matching it takes no memory beyond a few windows
// whatever its size.
func (s *BodyScan) View(data []byte) {
	if s.set == nil || len(data) == 0 {
		return
	}
	v := s.NewView()
	for len(data) > 0 {
		n := min(len(data), ViewWindow)
		v.Write(data[:n])
		data = data[n:]
	}
	v.Finish()
}

// Value matches one value a body's content type split out, written as the
// value of a form: "=" and the value. A pattern that begins at the start of
// a value then finds it in a multipart part and a JSON string as it does in
// a form.
func (s *BodyScan) Value(value []byte) {
	if s.set == nil || len(value) == 0 {
		return
	}
	v := s.NewView()
	v.Write([]byte{'='})
	for len(value) > 0 {
		n := min(len(value), ViewWindow)
		v.Write(value[:n])
		value = value[n:]
	}
	v.Finish()
}

// Ends matches the "query-end" patterns against a held body: the body as
// form data (see endValues), and each value its content type splits out.
func (s *BodyScan) Ends(body []byte, fields []Field) {
	if len(s.ends) == 0 {
		return
	}
	endValues(&s.list, s.ends, "body", body)
	for _, f := range fields {
		endMatch(&s.list, s.ends, "body", f.Value)
	}
}

// New returns the hits found since the last call.
func (s *BodyScan) New() []Hit {
	out := s.list.hits[s.reported:]
	s.reported = len(s.list.hits)
	return out
}

// Hits returns every hit so far.
func (s *BodyScan) Hits() []Hit { return s.list.hits }
