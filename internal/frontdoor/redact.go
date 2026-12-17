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

// A field holds a secret when its name says so. The name is read in lower
// case and three ways:
//
//   - whole: the name is exactly one of secretNames ("key", "code");
//   - anywhere: the name, or the name with its separators taken out, holds
//     one of secretNameParts ("user_password", "apiKey", "access-key",
//     "X-Auth-Token"). These are words long or odd enough that no ordinary
//     name holds one by chance;
//   - as a part: one of the parts of the name is exactly one of
//     secretNameWords. The parts are what stands between separators (any
//     byte that is not a letter or a digit), between a lower-case and an
//     upper-case letter, and between a letter and the digit after it: "card_pin",
//     "pinCode" and "pin2" each have the part "pin", and "shipping",
//     "opinion" and "spinner" do not. The short words are here, so none
//     is found inside another word.
//
// The words are those of English and of the languages most forms are
// written in: for a password, a key, a code that signs somebody in, the
// number of a card or of an account, and the number of an identity
// document.

// secretNameParts mark a field as secret when its name holds one of them
// anywhere.
var secretNameParts = []string{
	"pass", "pwd", "secret", "token", "credential", "session", "cookie", "apikey", "api_key", "api-key",
	"private", "signature", "card", "cvv", "cvc", "cvn", "ccnum", "iban", "ssn", "otp", "mfa", "csrf", "xsrf",
	"saml", "bearer", "jwt",
	// English, more of it.
	"accesskey", "licen", "mnemonic", "securitycode", "verificationcode", "recoverycode", "backupcode",
	"twofactor", "accountnumber", "routingnumber", "socialsecurity", "nationalid", "taxid",
	// Spanish, Portuguese, German, French, Polish, Turkish, Dutch.
	"contrasena", "contrase\u00f1a", "senha", "kennwort", "passwort", "motdepasse", "haslo", "has\u0142o",
	"sifre", "\u015fifre", "wachtwoord", "geheim", "tarjeta",
}

// secretNameWords mark a field as secret when one part of its name is
// exactly one of them.
var secretNameWords = map[string]bool{
	"pin": true, "cvv": true, "cvc": true, "ssn": true, "pw": true, "seed": true, "phrase": true,
	"clave": true, "parola": true, "mdp": true, "dni": true, "nif": true, "nie": true, "cpf": true,
	"2fa": true,
}

var secretNames = map[string]bool{
	"key": true, "pin": true, "code": true, "sig": true, "pw": true, "sid": true, "auth": true,
	"authorization": true, "assertion": true,
}

// nameParts calls yield with each part of name, in lower case: what stands
// between bytes that are no letter and no digit, between a lower-case and
// an upper-case letter, and between a letter and the digit after it. A byte outside
// ASCII is a letter. It stops when yield returns true and reports that.
func nameParts(name string, yield func(part string) bool) bool {
	kind := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 1
		case c >= 'a' && c <= 'z', c >= 0x80:
			return 2
		case c >= 'A' && c <= 'Z':
			return 3
		}
		return 0
	}
	start := 0
	for i := 0; i <= len(name); i++ {
		cut := i == len(name)
		if !cut && i > start {
			was, is := kind(name[i-1]), kind(name[i])
			// "pinCode" parts before "C"; "PIN" and "Pin" are one part.
			cut = is == 0 || was != is && !(was == 3 && is == 2) && was != 1
		}
		if !cut {
			continue
		}
		if i > start && kind(name[start]) != 0 {
			if yield(strings.ToLower(name[start:i])) {
				return true
			}
		}
		start = i
		if i < len(name) && kind(name[i]) == 0 {
			start = i + 1
		}
	}
	return false
}

// secretName reports whether a field of this name holds a secret.
func secretName(name []byte) bool {
	raw := strings.Trim(string(name), " \t\r\n\"'[]")
	n := strings.ToLower(raw)
	if n == "" || len(n) > 128 {
		return false
	}
	if secretNames[n] {
		return true
	}
	// "two-factor" and "two_factor" hold "twofactor".
	flat := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			return -1
		}
		return r
	}, n)
	for _, p := range secretNameParts {
		if strings.Contains(n, p) || strings.Contains(flat, p) {
			return true
		}
	}
	if nameParts(raw, func(part string) bool { return secretNameWords[part] }) {
		return true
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
