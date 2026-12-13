package frontdoor

import (
	"bytes"
	"strings"
)

// The ring keeps the first bytes of a request's query and body so a case can
// show what was sent. Those bytes may hold what a visitor typed in a form:
// a password on a page nobody marked as a login, a reset token, a card
// number. redactRecord takes the values of such fields out before the bytes
// are written, so the record shows that the field was sent and not what it
// held. What the rules judge is the request itself, never the record, so
// nothing is judged differently.

// redactMark stands for a value that was taken out.
const redactMark = '*'

// secretNameParts mark a field as secret when its name contains one of them;
// secretNames when the name is exactly one. Names are compared in lower case.
var secretNameParts = []string{
	"pass", "pwd", "secret", "token", "credential", "session", "cookie", "apikey", "api_key", "api-key",
	"private", "signature", "card", "cvv", "cvc", "cvn", "ccnum", "iban", "ssn", "otp", "mfa", "csrf", "xsrf",
	"saml", "bearer", "jwt",
}

var secretNames = map[string]bool{
	"key": true, "pin": true, "code": true, "sig": true, "pw": true, "sid": true, "auth": true,
	"authorization": true, "assertion": true,
}

// secretName reports whether a field of this name holds a secret.
func secretName(name []byte) bool {
	n := strings.ToLower(strings.Trim(string(name), " \t\r\n\"'[]"))
	if n == "" || len(n) > 128 {
		return false
	}
	if secretNames[n] {
		return true
	}
	for _, p := range secretNameParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	// "auth" inside a longer name ("oauth_verifier", "x-auth"), but not the
	// author of a comment.
	return strings.Contains(n, "auth") && !strings.Contains(n, "author")
}

// redactRecord returns b with the values of secret fields and card numbers
// taken out. b is read as a form (name=value pairs), as JSON ("name": value)
// and as a multipart body, whatever it is: a record is a few bytes of one of
// them, often cut short. The result is never longer than b. b is not
// changed.
func redactRecord(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	out := redactPairs(b)
	out = redactJSON(out)
	out = redactParts(out)
	return redactCards(out)
}

// redactPairs reads name=value pairs separated by "&", ";" or a line end.
func redactPairs(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		end := bytes.IndexAny(b, "&;\n")
		pair, sep := b, []byte(nil)
		if end >= 0 {
			pair, sep = b[:end], b[end:end+1]
		}
		if eq := bytes.IndexByte(pair, '='); eq > 0 && eq < len(pair)-1 && secretName(pair[:eq]) {
			out = append(out, pair[:eq+1]...)
			out = append(out, redactMark)
		} else {
			out = append(out, pair...)
		}
		out = append(out, sep...)
		if end < 0 {
			break
		}
		b = b[end+1:]
	}
	return out
}

// stringEnd returns the index after the closing quote of the JSON string
// that opens at b[0], or len(b) when the string is cut short.
func stringEnd(b []byte) int {
	for i := 1; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(b)
}

// redactJSON reads "name": value.
func redactJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] != '"' {
			out = append(out, b[i])
			i++
			continue
		}
		end := i + stringEnd(b[i:])
		name := b[i:end]
		out = append(out, name...)
		i = end
		j := i
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
			j++
		}
		if j >= len(b) || b[j] != ':' || len(name) < 2 || !secretName(name) {
			continue
		}
		j++
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
			j++
		}
		out = append(out, b[i:j]...)
		i = j
		if i >= len(b) {
			break
		}
		switch b[i] {
		case '"':
			end := i + stringEnd(b[i:])
			if end-i > 2 {
				out = append(out, '"', redactMark)
				if b[end-1] == '"' && end-i > 2 {
					out = append(out, '"')
				}
			} else {
				out = append(out, b[i:end]...)
			}
			i = end
		case '{', '[':
			// An object or a list under a secret name is left as it is: its
			// own fields are read in turn.
		default:
			end := i
			for end < len(b) && !bytes.ContainsRune([]byte(",}] \t\r\n"), rune(b[end])) {
				end++
			}
			if end > i {
				out = append(out, '0')
			}
			i = end
		}
	}
	return out
}

// redactParts reads the parts of a multipart body: the value under a part
// whose name is secret.
func redactParts(b []byte) []byte {
	marker := []byte(`name="`)
	if !bytes.Contains(b, marker) {
		return b
	}
	out := make([]byte, 0, len(b))
	rest := b
	for {
		at := bytes.Index(rest, marker)
		if at < 0 {
			break
		}
		nameStart := at + len(marker)
		nameEnd := bytes.IndexByte(rest[nameStart:], '"')
		if nameEnd < 0 {
			break
		}
		nameEnd += nameStart
		head, skip := bytes.Index(rest[nameEnd:], []byte("\r\n\r\n")), 4
		if alt := bytes.Index(rest[nameEnd:], []byte("\n\n")); alt >= 0 && (head < 0 || alt < head) {
			head, skip = alt, 2
		}
		if head < 0 {
			break
		}
		valueStart := nameEnd + head + skip
		valueEnd := len(rest)
		for _, edge := range []string{"\r\n--", "\n--"} {
			if e := bytes.Index(rest[valueStart:], []byte(edge)); e >= 0 && valueStart+e < valueEnd {
				valueEnd = valueStart + e
			}
		}
		if secretName(rest[nameStart:nameEnd]) && valueEnd > valueStart {
			out = append(out, rest[:valueStart]...)
			out = append(out, redactMark)
		} else {
			out = append(out, rest[:valueEnd]...)
		}
		rest = rest[valueEnd:]
	}
	return append(out, rest...)
}

// redactCards takes out a run of 13 to 19 digits, single spaces or dashes
// between them allowed, that passes the check a payment card number passes.
func redactCards(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		if b[i] < '0' || b[i] > '9' || (i > 0 && b[i-1] >= '0' && b[i-1] <= '9') {
			i++
			continue
		}
		digits := make([]byte, 0, 19)
		end := i
		for j := i; j < len(b) && len(digits) <= 19; j++ {
			c := b[j]
			if c >= '0' && c <= '9' {
				digits = append(digits, c-'0')
				end = j + 1
				continue
			}
			if (c == ' ' || c == '-') && j+1 < len(b) && b[j+1] >= '0' && b[j+1] <= '9' && j > i && b[j-1] >= '0' && b[j-1] <= '9' {
				continue
			}
			break
		}
		if len(digits) >= 13 && len(digits) <= 19 && luhn(digits) {
			if out == nil {
				out = append(make([]byte, 0, len(b)), b...)
			}
			for k := i; k < end; k++ {
				if out[k] >= '0' && out[k] <= '9' {
					out[k] = redactMark
				}
			}
		}
		i = end
		if i == 0 {
			i = 1
		}
	}
	if out == nil {
		return b
	}
	return out
}

func luhn(digits []byte) bool {
	sum := 0
	for i := range digits {
		d := int(digits[len(digits)-1-i])
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}
