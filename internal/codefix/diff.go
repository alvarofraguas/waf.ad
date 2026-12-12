package codefix

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// hunkLine is one line of a hunk body. op is ' ', '+' or '-'.
type hunkLine struct {
	op    byte
	text  string
	noEOL bool
}

type hunk struct {
	oldStart int
	lines    []hunkLine
}

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@`)

// parseDiff reads a unified diff of the one file called name. Every line
// must belong to the diff: a header that names that file, a hunk header, or
// a hunk line. Anything else, a second file section, a creation, a deletion
// or a rename is refused.
//
// The line counts in a hunk header are not trusted. applyHunks places each
// hunk by its content.
func parseDiff(name string, diff []byte) ([]hunk, error) {
	if len(diff) > MaxDiff {
		return nil, refuse(NotADiff, "too large")
	}
	if !utf8.Valid(diff) || bytes.IndexByte(diff, 0) >= 0 {
		return nil, refuse(NotADiff, "not text")
	}
	lines := strings.Split(string(diff), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	i := 0
	if i < len(lines) && strings.HasPrefix(lines[i], "diff --git ") {
		if lines[i] != "diff --git a/"+name+" b/"+name {
			return nil, refuse(OtherFile, "the diff names another path")
		}
		i++
		if i < len(lines) && strings.HasPrefix(lines[i], "index ") {
			i++
		}
	}
	if i+1 >= len(lines) || !strings.HasPrefix(lines[i], "--- ") || !strings.HasPrefix(lines[i+1], "+++ ") {
		return nil, refuse(NotADiff, "no file header")
	}
	for _, h := range lines[i : i+2] {
		if !namesFile(h[4:], name) {
			return nil, refuse(OtherFile, "the diff names another path")
		}
	}
	i += 2

	var hunks []hunk
	changed := false
	for i < len(lines) {
		m := hunkHeader.FindStringSubmatch(lines[i])
		if m == nil {
			return nil, strayLine(lines, i, name)
		}
		start, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, refuse(NotADiff, "hunk header")
		}
		h := hunk{oldStart: start}
		for i++; i < len(lines) && !strings.HasPrefix(lines[i], "@@ "); i++ {
			l := lines[i]
			switch {
			case l == "":
				// A blank context line whose leading space was lost.
				h.lines = append(h.lines, hunkLine{op: ' '})
			case l[0] == '\\':
				if len(h.lines) == 0 {
					return nil, refuse(NotADiff, "misplaced end-of-file marker")
				}
				h.lines[len(h.lines)-1].noEOL = true
			case strings.HasPrefix(l, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ "):
				return nil, strayLine(lines, i, name)
			case l[0] == ' ' || l[0] == '+' || l[0] == '-':
				h.lines = append(h.lines, hunkLine{op: l[0], text: l[1:]})
				changed = changed || l[0] != ' '
			default:
				return nil, strayLine(lines, i, name)
			}
		}
		if len(h.lines) == 0 {
			return nil, refuse(NotADiff, "empty hunk")
		}
		hunks = append(hunks, h)
	}
	if !changed {
		return nil, refuse(NotADiff, "no changed line")
	}
	return hunks, nil
}

// namesFile reports whether a "---" or "+++" header value is the one file.
func namesFile(header, name string) bool {
	if t := strings.IndexByte(header, '\t'); t >= 0 {
		header = header[:t]
	}
	header = strings.TrimRight(header, " ")
	for _, p := range []string{"", "a/", "b/", "./"} {
		if header == p+name {
			return true
		}
	}
	return false
}

// strayLine classifies a line that is not part of the one file's diff.
func strayLine(lines []string, i int, name string) error {
	l := lines[i]
	switch {
	case strings.HasPrefix(l, "diff --git "), strings.HasPrefix(l, "Index: "), strings.HasPrefix(l, "--- "),
		strings.HasPrefix(l, "rename "), strings.HasPrefix(l, "copy "):
		return refuse(OtherFile, "more than one file section")
	case strings.HasPrefix(l, "new file mode"), strings.HasPrefix(l, "deleted file mode"),
		strings.HasPrefix(l, "old mode"), strings.HasPrefix(l, "new mode"), strings.HasPrefix(l, "Binary files "),
		strings.HasPrefix(l, "GIT binary patch"):
		return refuse(OtherFile, "creates, deletes or changes the mode of a file")
	}
	return refuse(NotADiff, "a line that is not part of a diff")
}

// applyHunks applies the hunks to the original and returns the result, the
// added lines, and the number of removed lines.
//
// A hunk is placed where its header says if its context and removed lines
// match there. Otherwise it is placed at the single later position where
// they match. No match, or more than one, is refused: the agent does not
// guess where a change goes. Context lines are copied from the original, so
// bytes the diff did not change stay exactly as they were. Added lines take
// the file's line ending.
func applyHunks(original []byte, hunks []hunk) (result []byte, added []string, removed int, err error) {
	orig := strings.SplitAfter(string(original), "\n")
	if n := len(orig); n > 0 && orig[n-1] == "" {
		orig = orig[:n-1]
	}
	eol := "\n"
	if len(orig) > 0 && strings.HasSuffix(orig[0], "\r\n") {
		eol = "\r\n"
	}
	bare := func(s string) string { return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r") }

	var out []string
	pos := 0
	for _, h := range hunks {
		var old []string
		for _, l := range h.lines {
			if l.op != '+' {
				old = append(old, l.text)
			}
		}
		matches := func(at int) bool {
			if at < pos || at+len(old) > len(orig) {
				return false
			}
			for j, want := range old {
				if bare(orig[at+j]) != want {
					return false
				}
			}
			return true
		}
		at := h.oldStart - 1
		switch {
		case len(old) == 0:
			// A pure insertion goes after the line the header names.
			if at = h.oldStart; at < pos || at > len(orig) {
				return nil, nil, 0, refuse(NoApply, "insertion point outside the file")
			}
		case !matches(at):
			found := -1
			for c := pos; c+len(old) <= len(orig); c++ {
				if !matches(c) {
					continue
				}
				if found >= 0 {
					return nil, nil, 0, refuse(NoApply, "a hunk matches more than one place")
				}
				found = c
			}
			if found < 0 {
				return nil, nil, 0, refuse(NoApply, "a hunk does not match the file")
			}
			at = found
		}
		out = append(out, orig[pos:at]...)
		pos = at
		for _, l := range h.lines {
			switch l.op {
			case ' ':
				out = append(out, orig[pos])
				pos++
			case '-':
				pos++
				removed++
			case '+':
				added = append(added, l.text)
				if l.noEOL {
					out = append(out, l.text)
				} else {
					out = append(out, l.text+eol)
				}
			}
		}
	}
	out = append(out, orig[pos:]...)
	// Only the last line may lack a line ending.
	for i := 0; i+1 < len(out); i++ {
		if !strings.HasSuffix(out[i], "\n") {
			out[i] += eol
		}
	}
	result = []byte(strings.Join(out, ""))
	if bytes.Equal(result, original) {
		return nil, nil, 0, refuse(NotADiff, "changes nothing")
	}
	if len(result) > 2*MaxSource {
		return nil, nil, 0, refuse(NotADiff, "result too large")
	}
	return result, added, removed, nil
}
