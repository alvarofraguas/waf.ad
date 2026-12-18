package rulematch

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A pattern judged by its place. Two kinds of pattern are a few bytes that
// ordinary text also holds, and what tells the two apart is where the bytes
// stand and what follows them:
//
//	a script scheme in the query   "javascript:" is a URL where a value
//	                               begins with it, or where it follows a
//	                               quote, "=", "(" or any other byte that
//	                               can come before a URL. After a word and
//	                               a space, and with a space or the end of
//	                               the value after its colon, it is a word
//	                               of a sentence: "I use JavaScript: it is
//	                               everywhere"
//	a drive path in a held body    "=c:\" begins a path on the server's own
//	                               disk. Two paths are what a person's
//	                               browser or a person writes: the path a
//	                               browser gives for a chosen file,
//	                               "C:\fakepath\letter.docx", which names
//	                               no directory that exists, and the path
//	                               of a document in a person's own folders,
//	                               "C:\Users\Mary\Documents\letter.docx"
//
// The pattern is found as every other pattern is, in every copy the matcher
// reads. It is then let go only when every place it stands, in every one of
// those copies, is the ordinary one; one place that is not, or a place this
// reading cannot find again, and it stays found. In the query a drive path
// is always found, and in a body that is not held, or that is read in a
// further copy (a wide character set, a compressed body, a base64 field),
// it is always found too.

// placedSchemes are the script schemes judged by their place.
var placedSchemes = map[string]bool{"javascript:": true, "vbscript:": true}

// schemePattern is the scheme p matches, in lower case, when p is a script
// scheme pattern of the query; nil for any other pattern.
func schemePattern(p Pattern) []byte {
	if p.Where != "query" || Family(p.ID) != markupFamily {
		return nil
	}
	if f := lowerASCII(nil, p.Match); placedSchemes[string(f)] {
		return f
	}
	return nil
}

// drivePattern reports a pattern of the body that is the start of a value
// and a drive: "=", a letter, ":" and a path separator.
func drivePattern(p Pattern) bool {
	m := p.Match
	return p.Where == "body" && Family(p.ID) == "traversal" && len(m) == 4 &&
		m[0] == '=' && asciiLetter(m[1]) && m[2] == ':' && (m[3] == '\\' || m[3] == '/')
}

// wordRune reports a letter or a digit of any script. The full-width forms
// are left out: some servers read them as the ASCII characters they look
// like.
func wordRune(r rune) bool {
	if r == utf8.RuneError || r >= 0xFF00 && r <= 0xFFEF {
		return false
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// proseScheme looks for the scheme lit in v, in any case. found is whether it
// is there at all; prose is whether every place it stands is the place of a
// word in a sentence: a letter, a digit, "," or "." before it, one space or
// more between them, and after its colon a space, the end of v or the "&"
// that ends a value.
func proseScheme(v, lit []byte) (found, prose bool) {
	prose = true
	low := lowerASCII(make([]byte, 0, len(v)), v)
	for from := 0; ; {
		i := bytes.Index(low[from:], lit)
		if i < 0 {
			return found, prose
		}
		i += from
		end := i + len(lit)
		from = i + 1
		found = true
		j := i
		for j > 0 && v[j-1] == ' ' {
			j--
		}
		if j == i || j == 0 {
			return true, false
		}
		if c := v[j-1]; c != ',' && c != '.' {
			if r, _ := utf8.DecodeLastRune(v[:j]); !wordRune(r) {
				return true, false
			}
		}
		if end < len(v) && v[end] != ' ' && v[end] != '&' {
			return true, false
		}
	}
}

// personalFolders are the folders of a person's profile that hold their own
// documents.
var personalFolders = map[string]bool{
	"documents": true, "desktop": true, "downloads": true, "pictures": true, "music": true, "videos": true, "onedrive": true,
}

// sharedProfiles are the profiles that belong to no one person.
var sharedProfiles = map[string]bool{
	"administrator": true, "default": true, "default user": true, "defaultuser0": true, "public": true, "all users": true,
}

// documentFiles are the extensions of files a person keeps: text, sheets,
// slides, pictures, sound and film. A key, a configuration file, a script
// and a program are not among them.
var documentFiles = map[string]bool{
	"doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true, "pdf": true, "txt": true, "rtf": true,
	"odt": true, "ods": true, "odp": true, "csv": true, "md": true, "epub": true,
	"jpg": true, "jpeg": true, "png": true, "gif": true, "bmp": true, "tif": true, "tiff": true, "heic": true, "webp": true,
	"mp3": true, "wav": true, "m4a": true, "flac": true, "mp4": true, "mov": true, "avi": true, "mkv": true,
}

const (
	driveTailMax     = 512
	driveSegmentMax  = 128
	driveSegmentsMax = 16
)

// plainName reports a file or folder name with nothing in it but letters and
// digits of any script and the punctuation people put in names. It is not
// "." or "..", holds no two dots in a row, and neither begins nor ends with
// a dot or a space: Windows drops those at the end of a name, and a name
// that begins with a dot is kept for a program.
func plainName(seg []byte) bool {
	if len(seg) == 0 || len(seg) > driveSegmentMax {
		return false
	}
	if c := seg[0]; c == '.' || c == ' ' {
		return false
	}
	if c := seg[len(seg)-1]; c == '.' || c == ' ' {
		return false
	}
	for i := 0; i < len(seg); {
		c := seg[i]
		if c < utf8.RuneSelf {
			switch {
			case alnum(c):
			case c == '.':
				if seg[i+1] == '.' { // the last byte is not a dot
					return false
				}
			case c == ' ' || c == '_' || c == '-' || c == ',' || c == '(' || c == ')' || c == '\'' || c == '!' || c == '@' || c == '#' || c == '+' || c == '[' || c == ']':
			default:
				return false
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(seg[i:])
		if size == 1 || !wordRune(r) && !unicode.IsMark(r) {
			return false
		}
		i += size
	}
	return true
}

// personalPath reports what follows a drive and its separator as one of the
// two ordinary paths: on drive C, "fakepath" and one file name; or "users",
// the profile of a person, one of personalFolders, any folders below it,
// and a file with one of the extensions of documentFiles.
func personalPath(drive byte, tail []byte) bool {
	if len(tail) == 0 || len(tail) > driveTailMax {
		return false
	}
	var segs [][]byte
	for start, i := 0, 0; i <= len(tail); i++ {
		if i < len(tail) && tail[i] != '\\' && tail[i] != '/' {
			continue
		}
		seg := tail[start:i]
		if len(segs) == driveSegmentsMax || !plainName(seg) {
			return false
		}
		segs = append(segs, seg)
		start = i + 1
	}
	name := func(i int) string { return string(lowerASCII(nil, segs[i])) }
	if drive == 'c' && len(segs) == 2 && name(0) == "fakepath" {
		return true
	}
	if len(segs) < 4 || name(0) != "users" || sharedProfiles[name(1)] || !personalFolders[name(2)] {
		return false
	}
	file := name(len(segs) - 1)
	dot := strings.LastIndexByte(file, '.')
	return dot > 0 && documentFiles[file[dot+1:]]
}

// personalDrives looks for the start of a value and a drive in v. found is
// whether one is there; personal is whether every one of them goes on as a
// personalPath to the end of its value: the end of v, or in a whole body the
// "&" that ends a value of a form.
func personalDrives(v []byte, whole bool) (found, personal bool) {
	for i := 0; i+3 < len(v); i++ {
		if v[i] != '=' || v[i+2] != ':' || v[i+3] != '\\' && v[i+3] != '/' || !asciiLetter(v[i+1]) {
			continue
		}
		tail := v[i+4:]
		if whole {
			if k := bytes.IndexByte(tail, '&'); k >= 0 {
				tail = tail[:k]
			}
		}
		if !personalPath(v[i+1]|0x20, tail) {
			return true, false
		}
		found = true
	}
	return found, true
}

// readings calls each with every copy of a normalized value the matcher
// reads: the value, the value folded, folded with its comments kept, and in
// the markup view.
func (s *patternSet) readings(data []byte, each func([]byte)) {
	each(data)
	each(FoldBytes(nil, data))
	if bytes.Contains(data, commentOpen) {
		each(FoldKept(nil, data))
	}
	if s.markup != nil {
		each(markupBytes(nil, data, s.again, s.bare))
	}
}

// bodyReadings is readings for body content as sent: the content, and the
// readings of it percent-decoded twice and with its JSON escapes removed.
//
// In the last of those a path separator and the letter after it can read as
// an escape: "\notes.txt" becomes a line break and "otes.txt". The five
// control bytes such an escape makes are written back as the escape, so the
// path is judged as the path it is; a control byte that was sent as one is
// still there in the content as sent, and is judged there.
func (s *patternSet) bodyReadings(data []byte, each func([]byte)) {
	each(data)
	s.readings(DecodeTwice(data, true), each)
	q, _ := JSONUnescape(nil, data, true)
	if bytes.IndexAny(q, "\b\f\n\r\t") >= 0 {
		back := make([]byte, 0, len(q)+8)
		for _, c := range q {
			switch c {
			case '\b':
				back = append(back, '\\', 'b')
			case '\f':
				back = append(back, '\\', 'f')
			case '\n':
				back = append(back, '\\', 'n')
			case '\r':
				back = append(back, '\\', 'r')
			case '\t':
				back = append(back, '\\', 't')
			default:
				back = append(back, c)
			}
		}
		q = back
	}
	s.readings(q, each)
}

// proseSchemes reports whether the script schemes of the query patterns
// stand in rawQuery, and nowhere in it but as a word of a sentence, in every
// copy MatchHead reads.
func (m *Matcher) proseSchemes(rawQuery string) bool {
	found, prose := false, true
	each := func(v []byte) {
		for _, lit := range m.schemes {
			f, p := proseScheme(v, lit)
			found, prose = found || f, prose && p
		}
	}
	// What is matched as sent is read here decoded once: a scheme written
	// out stands in both, and what comes before it is read as the page
	// reads it.
	once, _ := PercentDecode(nil, []byte(rawQuery), true, true)
	each(once)
	m.query.readings(DecodeTwice([]byte(rawQuery), true), each)
	for _, f := range FormFields([]byte(rawQuery)) {
		if !prose {
			break
		}
		m.query.readings(f.Value, each)
	}
	return found && prose
}

// excuseSchemes takes the script scheme patterns out of hits when the scheme
// stands in the query as a word of a sentence and nowhere else.
func (m *Matcher) excuseSchemes(hits []Hit, rawQuery string) []Hit {
	any := false
	for _, h := range hits {
		any = any || m.schemeIDs[h.ID]
	}
	if !any || !m.proseSchemes(rawQuery) {
		return hits
	}
	out := hits[:0]
	for _, h := range hits {
		if !m.schemeIDs[h.ID] {
			out = append(out, h)
		}
	}
	return out
}

// Defer holds back the drive patterns found from here on: they are reported
// when Release is called and never when Excuse lets them go. A body that
// arrives is scanned before it is known whether it will be held.
func (s *BodyScan) Defer() {
	if s.set != nil {
		s.list.wait = s.set.deferred
	}
}

// Release reports the patterns held back, and every one found later as it
// is found.
func (s *BodyScan) Release() {
	s.list.wait = nil
	s.list.hits = append(s.list.hits, s.list.later...)
	s.list.later = nil
}

// Excuse lets the drive patterns held back go when every drive path in the
// held body is a personal one, in the body and in each of its fields, in
// every copy the scan reads. It reports whether it did; when it did not, the
// caller releases them.
func (s *BodyScan) Excuse(held []byte, fields []Field) bool {
	if len(s.list.later) == 0 {
		return true
	}
	found, personal := false, true
	check := func(whole bool) func([]byte) {
		return func(v []byte) {
			f, p := personalDrives(v, whole)
			found, personal = found || f, personal && p
		}
	}
	s.set.bodyReadings(held, check(true))
	var value []byte
	for _, f := range fields {
		if !personal {
			break
		}
		if bytes.IndexAny(f.Value, ":%\\") < 0 {
			continue
		}
		value = append(append(value[:0], '='), f.Value...)
		s.set.bodyReadings(value, check(false))
	}
	if !found || !personal {
		return false
	}
	s.list.later = nil
	return true
}

// lowerASCII appends src to dst with its ASCII letters in lower case.
func lowerASCII(dst, src []byte) []byte {
	n := len(dst)
	dst = append(dst, src...)
	for i, c := range dst[n:] {
		if c >= 'A' && c <= 'Z' {
			dst[n+i] = c + 'a' - 'A'
		}
	}
	return dst
}

func asciiLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func alnum(c byte) bool { return asciiLetter(c) || c >= '0' && c <= '9' }
