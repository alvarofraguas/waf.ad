package frontdoor

import (
	"bytes"
	"slices"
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
// case, a leading part "x" of a header's name aside, and in these ways:
//
//   - whole: the name is exactly one of secretNames ("key", "code", "pin",
//     "answer", "session");
//   - anywhere: the name, or the name with its separators taken out, holds
//     one of secretNameParts ("user_password", "apiKey", "access-key",
//     "X-Auth-Token"). These are words long or odd enough that no ordinary
//     name holds one by chance;
//   - as a part: one of the parts of the name is exactly one of
//     secretNameWords. The parts are what stands between separators (any
//     byte that is not a letter or a digit), between a lower-case and an
//     upper-case letter, and between a letter and the digit after it:
//     "user_pass", "passNew" and "pass2" each have the part "pass", and
//     "passenger", "compass", "bypass" and "passage" do not. The short
//     words are here, so none is found inside another word;
//   - as a part with a companion: a part that says nothing by itself and
//     names a secret beside a part that says what it is of
//     (secretNamePairs): "pin" beside a card, a code or an account
//     ("card_pin", "pinCode", not "pin_color"), "pan" and "routing" beside
//     a card, a bank or a number ("card_pan", "routing_no", not "pan_size"
//     or "routing_table"), "session" beside what names one ("session_id",
//     not "session_length"), "code" beside the word of a message, a reset
//     or a check ("sms_code"), "answer" beside "security". A part of
//     digits is a companion of each ("pin2");
//   - "key" beside another part, unless every other part is one an
//     ordinary key is named with (ordinaryKeyParts): "ssh_key",
//     "x-vault-key" and "key_id" are secret, "sort_key", "primary_key",
//     "public_key", "Idempotency-Key" and "Sec-WebSocket-Key" are not, and
//     neither are "keyword" or "monkey", which are one part.
//
// The words are those of English and of the languages most forms are
// written in: for a password, a key, a code that signs somebody in, the
// number of a card or of an account, and the number of an identity
// document.
//
// This is the rule for what telemetry never reads (secretName). The record
// of a request is redacted by a wider one (recordSecret): everything this
// rule names, and every name the rule before it named, so a record never
// shows a value it did not show before.

// secretNameParts mark a field as secret when its name holds one of them
// anywhere.
var secretNameParts = []string{
	"password", "passwd", "passphrase", "passcode", "passkey", "passord", "passport",
	"pwd", "secret", "token", "credential", "cookie", "apikey", "api_key", "api-key",
	"private", "signature", "card", "cvv", "cvc", "cvn", "ccnum", "iban", "mfa", "csrf", "xsrf",
	"saml", "bearer", "jwt", "sessionid", "sessionkey", "onetimecode", "onetimepin", "onetimekey", "otpcode",
	"maiden",
	// English, more of it.
	"accesskey", "licen", "mnemonic", "securitycode", "verificationcode", "recoverycode", "backupcode",
	"twofactor", "accountnumber", "routingnumber", "socialsecurity", "nationalid", "taxid",
	// Spanish, Portuguese, German, French, Polish, Turkish, Dutch.
	"contrasena", "contrase\u00f1a", "senha", "kennwort", "passwort", "motdepasse", "haslo", "has\u0142o",
	"sifre", "\u015fifre", "wachtwoord", "geheim", "tarjeta",
	// Czech, Hungarian, Finnish, Swedish, Danish, Indonesian, and a card
	// or an account in German and Portuguese.
	"heslo", "jelszo", "jelsz\u00f3", "salasana", "losenord", "l\u00f6senord", "adgangskode", "katasandi",
	"kreditkarte", "kartennummer", "kontonummer", "cartao", "cart\u00e3o", "bankaccount", "sessid",
	// Russian, Chinese, Japanese, Korean, Arabic, Hebrew.
	"\u043f\u0430\u0440\u043e\u043b\u044c", "\u5bc6\u7801", "\u5bc6\u78bc", "\u30d1\u30b9\u30ef\u30fc\u30c9",
	"\ube44\ubc00\ubc88\ud638", "\u0643\u0644\u0645\u0629", "\u05e1\u05d9\u05e1\u05de\u05d4",
	// A secret and a token in Russian, a password in Chinese, Japanese
	// and Korean.
	"\u0441\u0435\u043a\u0440\u0435\u0442", "\u0442\u043e\u043a\u0435\u043d", "\u53e3\u4ee4", "\u6697\u8a3c\u756a\u53f7", "\uc554\ud638",
	// A password in Croatian, Lithuanian, Estonian, Greek, Vietnamese,
	// Thai, Malay and Hindi.
	"lozinka", "slapta\u017eodis", "slaptazodis", "parool", "\u03ba\u03c9\u03b4\u03b9\u03ba",
	"m\u1eadtkh\u1ea9u", "matkhau", "\u0e23\u0e2b\u0e31\u0e2a\u0e1c\u0e48\u0e32\u0e19", "katalaluan",
	"\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
}

// secretNameWords mark a field as secret when one part of its name is
// exactly one of them.
var secretNameWords = map[string]bool{
	"pass": true, "userpass": true, "loginpass": true, "newpass": true, "oldpass": true, "dbpass": true,
	"adminpass": true, "rootpass": true, "mypass": true, "passw": true, "pswd": true, "psw": true, "passe": true,
	"cvv": true, "cvc": true, "ssn": true, "otp": true, "totp": true, "hotp": true, "pw": true, "seed": true, "phrase": true,
	"clave": true, "parola": true, "mdp": true, "dni": true, "nif": true, "nie": true, "cpf": true,
	"2fa":   true,
	"sandi": true, "carte": true, "ccn": true, "konto": true, "cuenta": true,
	"sid": true, "recovery": true, "nonce": true, "salt": true,
	// A key in Russian: a whole part, because the word stands inside
	// ordinary ones.
	"\u043a\u043b\u044e\u0447": true,
}

// secretNamePairs mark a field as secret when one part of its name is the
// word and another part is one of its companions, or is digits only.
var secretNamePairs = map[string][]string{
	"pin": {"card", "code", "number", "num", "no", "nr", "user", "account", "acct", "bank", "atm", "sim", "credit", "debit",
		"new", "old", "current", "confirm", "confirmation", "verify", "security", "login", "auth", "customer", "client"},
	"pan":     {"card", "number", "num", "no", "nr", "primary", "account", "acct", "credit", "debit", "customer", "full"},
	"routing": {"number", "num", "no", "nr", "bank", "account", "acct", "aba", "transit", "wire"},
	"session": {"id", "token", "key", "cookie", "hash", "ticket", "secret", "auth", "php", "asp", "aspnet", "user"},
	"code":    {"sms", "reset", "otp", "verification", "verify", "security", "auth", "confirmation", "access"},
	"codigo":  {"sms", "reset", "otp", "verificacion", "seguridad", "acceso", "confirmacion"},
	"answer":  {"security"},
}

// ordinaryKeyParts are the parts an ordinary key is named with: the key of
// a table, of a cache or of a message, the public half of a pair, a key of
// the keyboard. "key" beside these alone names no secret.
var ordinaryKeyParts = map[string]bool{
	"sort": true, "primary": true, "foreign": true, "cache": true, "public": true, "partition": true,
	"idempotency": true, "sec": true, "web": true, "socket": true, "websocket": true, "row": true, "index": true,
	"map": true, "hot": true, "shortcut": true, "routing": true,
}

var secretNames = map[string]bool{
	"key": true, "pin": true, "code": true, "sig": true, "pw": true, "sid": true, "auth": true,
	"authorization": true, "assertion": true, "codigo": true, "c\u00f3digo": true,
	"pan": true, "routing": true, "session": true, "answer": true,
}

// The rule before this one, for the record of a request (recordSecret): a
// name that holds one of widerNameParts anywhere, has one of widerNameWords
// as a part, or has the part "key" beside any other.
var (
	widerNameParts = []string{"pass", "session", "ssn", "otp"}
	widerNameWords = map[string]bool{"pin": true, "pan": true, "routing": true}
)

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

// secretName reports whether a field of this name holds a secret: its value
// is never read for telemetry.
func secretName(name []byte) bool {
	raw, n, flat, ok := readName(name)
	if !ok {
		return false
	}
	if secretNames[n] {
		return true
	}
	for _, p := range secretNameParts {
		if strings.Contains(n, p) || strings.Contains(flat, p) {
			return true
		}
	}
	var buf [8]string
	parts := partsOf(raw, buf[:0])
	if len(parts) > 1 && parts[0] == "x" {
		// "X-Pin" is the header "pin".
		parts = parts[1:]
	}
	if len(parts) == 1 && secretNames[parts[0]] {
		return true
	}
	key, others := false, 0
	for i, word := range parts {
		if secretNameWords[word] {
			return true
		}
		if word == "key" {
			key = true
		} else if !ordinaryKeyParts[word] {
			others++
		}
		with, ok := secretNamePairs[word]
		if !ok {
			continue
		}
		for j, other := range parts {
			if i != j && (slices.Contains(with, other) || digits(other)) {
				return true
			}
		}
	}
	if key && others > 0 {
		return true
	}
	// "auth" inside a longer name ("oauth_verifier", "x-auth"), but not the
	// author of a comment.
	return strings.Contains(n, "auth") && !strings.Contains(n, "author")
}

// recordSecret reports whether the value of a field of this name is taken
// out of the record of a request: a name secretName names, and a name the
// rule before it named.
func recordSecret(name []byte) bool {
	if secretName(name) {
		return true
	}
	raw, n, flat, ok := readName(name)
	if !ok {
		return false
	}
	for _, p := range widerNameParts {
		if strings.Contains(n, p) || strings.Contains(flat, p) {
			return true
		}
	}
	var buf [8]string
	parts := partsOf(raw, buf[:0])
	for _, word := range parts {
		if widerNameWords[word] || word == "key" && len(parts) > 1 {
			return true
		}
	}
	return false
}

// readName is a name as it is read: trimmed, in lower case, and in lower
// case with its separators taken out ("two-factor" and "two_factor" hold
// "twofactor"). ok is false for no name and for one too long to be one.
func readName(name []byte) (raw, lower, flat string, ok bool) {
	raw = strings.Trim(string(name), " \t\r\n\"'[]")
	lower = strings.ToLower(raw)
	if lower == "" || len(lower) > 128 {
		return "", "", "", false
	}
	flat = strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			return -1
		}
		return r
	}, lower)
	return raw, lower, flat, true
}

// partsOf appends the first parts of name to dst, as many as it has room
// for.
func partsOf(name string, dst []string) []string {
	nameParts(name, func(part string) bool {
		if len(dst) < cap(dst) {
			dst = append(dst, part)
		}
		return false
	})
	return dst
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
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
		if eq := bytes.IndexByte(pair, '='); eq > 0 && eq < len(pair)-1 && recordSecret(pair[:eq]) {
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
		if j >= len(b) || b[j] != ':' || len(name) < 2 || !recordSecret(name) {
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
		if recordSecret(rest[nameStart:nameEnd]) && valueEnd > valueStart {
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
