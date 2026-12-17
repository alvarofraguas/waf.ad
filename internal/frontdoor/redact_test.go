package frontdoor

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func TestRedactRecord(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"nothing secret", "q=shoes&page=2\n", "q=shoes&page=2\n"},
		{"empty", "", ""},
		{"form", "user=alice&password=hunter2&next=/home", "user=alice&password=*&next=/home"},
		{"query and body", "reset_token=abc123\nnew_pwd=x&confirm=y", "reset_token=*\nnew_pwd=*&confirm=y"},
		{"exact names", "code=4411&key=k1&pin=0000&zipcode=08001&keyword=boots", "code=*&key=*&pin=*&zipcode=08001&keyword=boots"},
		{"nested name", "user%5Bpassword%5D=x&user[api_key]=y", "user%5Bpassword%5D=*&user[api_key]=*"},
		{"author is not auth", "author=bob&oauth_verifier=v&auth=a", "author=bob&oauth_verifier=*&auth=*"},
		{"empty value", "password=&a=1", "password=&a=1"},
		{"json", `{"user":"alice","password":"hunter2","n":1}`, `{"user":"alice","password":"*","n":1}`},
		{"json spaced", "{ \"Token\" : \"abc\" ,\n \"pin\": 1234 }", "{ \"Token\" : \"*\" ,\n \"pin\": 0 }"},
		{"json escaped quote", `{"secret":"a\"b","x":"y"}`, `{"secret":"*","x":"y"}`},
		{"json cut short", `{"user":"alice","password":"hunt`, `{"user":"alice","password":"*`},
		{"json object under a secret name", `{"credentials":{"user":"a","pass":"b"}}`, `{"credentials":{"user":"a","pass":"*"}}`},
		{"json value named like a field", `{"field":"password","value":"x"}`, `{"field":"password","value":"x"}`},
		{"multipart", "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n",
			"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n*\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n"},
		{"multipart cut short", "--b\r\nContent-Disposition: form-data; name=\"card\"\r\n\r\n4111 11", "--b\r\nContent-Disposition: form-data; name=\"card\"\r\n\r\n*"},
		{"card number", "n=4111111111111111&order=1234567890123456", "n=****************&order=1234567890123456"},
		{"card number spaced", `{"n":"4111 1111 1111 1111"}`, `{"n":"**** **** **** ****"}`},
		{"a long number", "id=41111111111111111111111", "id=41111111111111111111111"},
	} {
		got := string(redactRecord([]byte(c.in)))
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		if len(got) > len(c.in) {
			t.Errorf("%s: longer than what was sent", c.name)
		}
	}
}

// The record of a request keeps its fields and not the values of the secret
// ones; the web server still gets the request as sent.
func TestRingRecordIsRedacted(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/account", canned("200 OK", "ok", "Content-Type: text/plain"))
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcA, post("/account?reset_token=tok-123", form, []byte("name=alice&new_password=hunter2"))), 200)
	var rec string
	for _, r := range s.srv.ring.Records() {
		rec += string(r.Capped)
	}
	if strings.Contains(rec, "hunter2") || strings.Contains(rec, "tok-123") {
		t.Fatalf("the record holds a secret value: %q", rec)
	}
	if !strings.Contains(rec, "name=alice") || !strings.Contains(rec, "new_password=*") || !strings.Contains(rec, "reset_token=*") {
		t.Fatalf("the record: %q", rec)
	}
	last := s.web.got()[len(s.web.got())-1]
	if !strings.Contains(string(last.Body), "hunter2") || !strings.Contains(last.Target, "tok-123") {
		t.Fatal("the web server did not get the request as sent")
	}
}

// The names that say a field holds a secret, in English and in the
// languages most forms are written in, and the names that only look like
// one: a short word marks a name when it is a whole part of it, never when
// it is inside another word.
func TestSecretNames(t *testing.T) {
	for _, name := range []string{
		"password", "Password", "user[password]", "passwd", "pwd", "new_password_confirm", "pw", "user_pw",
		"clave", "Clave", "clave_acceso", "claveUsuario", "contrasena", "contraseña", "CONTRASEÑA", "nueva_contrasena",
		"senha", "senha_atual", "kennwort", "Kennwort", "passwort", "mdp", "mdp_actuel", "motdepasse", "mot_de_passe", "mot-de-passe",
		"haslo", "hasło", "sifre", "şifre", "yeni_sifre", "parola", "parola_noua", "wachtwoord", "geheim", "geheimnis",
		"tarjeta", "numero_tarjeta", "dni", "DNI", "dni_titular", "nif", "nifCliente", "nie", "cpf", "iban", "IBAN", "iban_cuenta",
		"license_key", "licence", "licencia", "licenseKey", "recovery_phrase", "seedPhrase", "seed", "wallet_seed", "passphrase", "mnemonic",
		"access-key", "access_key", "accesskey", "AccessKey", "aws_access_key_id", "pin", "PIN", "card_pin", "pinCode", "pin_code", "pin2",
		"cvv", "cvv2", "card-cvc", "cvc", "ssn", "user_ssn", "SSN", "2fa", "2fa_code", "two_factor", "security_code", "securityCode",
		"verification-code", "backup_code", "account_number", "routingNumber", "tax_id", "national_id",
		"key", "code", "token", "api_key", "x-api-key", "x-auth-token", "authorization", "session_id", "csrf", "otp", "secret",
		// More languages.
		"пароль", "Пароль", "новый_пароль", "密码", "新密码", "密碼", "パスワード", "비밀번호", "كلمة", "كلمة_المرور", "סיסמה",
		"heslo", "nove_heslo", "jelszo", "jelszó", "salasana", "lösenord", "losenord", "adgangskode", "passord", "kata_sandi", "kataSandi", "sandi",
		// A card and an account.
		"carte", "numero_carte", "kreditkarte", "kartennummer", "cartao", "cartão", "numero_cartao", "ccn", "card_ccn", "pan", "card_pan", "PAN",
		"konto", "kontonummer", "konto_nr", "cuenta", "numero_cuenta", "account_number", "bank_account", "bankAccount", "routing", "routing_no",
		// A key beside another part.
		"encryption_key", "ssh_key", "master_key", "signing_key", "x-vault-key", "x-upload-key", "sshKey", "key_id", "private-key", "X-Key",
		// A code or an answer beside what it is for.
		"sms_code", "smsCode", "reset_code", "otp_code", "verification_code", "security_code", "auth_code", "code_sms", "codigo",
		"código", "codigo_sms", "codigo_verificacion", "security_answer", "securityAnswer", "answer_security",
		// What names a session.
		"sessid", "PHPSESSID", "phpsessid", "JSESSIONID", "jsessionid", "sid", "connect.sid", "user_sid",
		"session", "Session", "session_id", "sessionId", "session-token", "php_session", "user_session", "X-Session-Id",
		// A password by its short name, as a whole part.
		"pass", "Pass", "user_pass", "userPass", "pass2", "pass_confirm", "new-pass", "passwd", "password", "passphrase",
		"passcode", "userpass", "old_passwd", "db_pass", "PASS", "passport", "passport_no", "mot_passe",
		// A short name beside what it is of.
		"pin_number", "bank_pin", "newPin", "pan_number", "primary_pan", "PAN", "bank_routing", "routing_num", "aba_routing",
		// A code for one use, what recovers an account, and what a hash is
		// made with.
		"one_time_code", "oneTimeCode", "one-time-code", "otp", "totp", "otp_token", "recovery", "recovery_email",
		"answer", "Answer", "maiden", "maiden_name", "mothers_maiden_name", "nonce", "cnonce_nonce", "salt", "password_salt",
		// More languages.
		"секрет", "Секрет", "токен", "ТОКЕН", "ключ", "ключ_api", "Ключ", "口令", "暗証番号", "암호", "새_암호",
		"lozinka", "nova_lozinka", "slaptažodis", "slaptazodis", "Slaptažodis", "parool", "uus_parool", "κωδικός", "Κωδικός",
		"κωδικος", "mật khẩu", "mật_khẩu", "matkhau", "mat_khau", "รหัสผ่าน", "kata laluan", "kata_laluan", "katalaluan",
		"पासवर्ड",
	} {
		if !secretName([]byte(name)) {
			t.Errorf("%q is not read as the name of a secret", name)
		}
	}
	for _, name := range []string{
		"shipping", "shipping_address", "opinion", "opinions", "spinner", "pinned", "mapping", "shopping", "pinterest", "typing",
		"enclave", "autoclave", "seeded", "proceed", "rephrased", "paraphrased", "phrases", "nifty", "definition", "administration",
		"dnis", "mdpi", "niece", "curse", "name", "email", "q", "page", "title", "comment", "author", "author_name", "city",
		"country", "quantity", "product", "description", "keyword", "keywords", "monkey", "sort", "order", "codes_list", "color",
		"postcode", "zip", "language", "search", "message", "subject", "first_name", "last_name", "phone", "address", "",
		// One part, or a word inside another, is no key, no code and no
		// short word.
		"keyboard", "hotkey", "turkey", "keys", "keynote", "company", "panel", "japan", "span", "expand", "pandas", "side", "sidebar",
		"inside", "consider", "cartel", "carter", "descuento", "account", "accounts", "kontor", "routine", "sandia", "sandiego",
		"postal_code", "zip_code", "country_code", "codigo_postal", "area_code", "color_code", "answers", "answer_text",
		"encode", "decode", "barcode", "unicode", "slovo",
		// "pass" inside a word is no password.
		"passenger", "passengers", "compass", "bypass", "passage", "passive", "surpass", "trespass",
		"overpass", "passenger_count", "encompass", "passed", "passing",
		// An ordinary key.
		"sort_key", "sortKey", "primary_key", "foreign_key", "cache_key", "cache-key", "public_key", "public-key", "publicKey",
		"partition_key", "Idempotency-Key", "idempotency_key", "Sec-WebSocket-Key", "row_key", "index_key", "map_key",
		"hot_key", "shortcut_key", "routing_key", "primary_sort_key",
		// A short name beside what is no secret.
		"pan_size", "pan_x", "routing_table", "routing_rules", "session_length", "session_timeout", "session_count",
		"pin_color", "pin_position", "map_pin", "pinned_at",
		// A word inside another.
		"className", "class_name", "business_name", "hotplate", "footprint", "salty", "basalt", "salted",
		"включить", "исключение", "recoveries", "announcement",
	} {
		if secretName([]byte(name)) {
			t.Errorf("%q is read as the name of a secret", name)
		}
	}
	// A header of such a name is never read for a shape, and the ones that
	// sign a visitor in never are.
	for name, want := range map[string]bool{
		"Cookie": true, "Set-Cookie": true, "Authorization": true, "Proxy-Authorization": true,
		"X-Api-Key": true, "X-Auth-Token": true, "X-Clave": true, "X-Access-Key": true, "X-Pin": true, "X_License_Key": true,
		"X-Contrasena": true, "X-Shipping": false, "X-Opinion": false, "User-Agent": false, "Referer": false, "X-Note": false,
	} {
		if neverShaped(name) != want {
			t.Errorf("neverShaped(%q) = %v", name, !want)
		}
	}
	// A key is a secret beside any part that is not an ordinary
	// companion of one.
	for name, want := range map[string]bool{
		"sort_key": false, "sort_key_secret": true, "primary_key_id": true, "ssh_public_key": true, "public_key_pem": true,
		"sec_key": false, "api_sort_key": true, "key": true, "keys": false,
	} {
		if secretName([]byte(name)) != want {
			t.Errorf("secretName(%q) = %v", name, !want)
		}
	}
	for name, want := range map[string]bool{
		"X-Session-Id": true, "X-Pin": true, "Idempotency-Key": false, "Sec-WebSocket-Key": false, "X-Passenger": false,
		"X-Sort-Key": false, "X-Nonce": true,
	} {
		if neverShaped(name) != want {
			t.Errorf("neverShaped(%q) = %v", name, !want)
		}
	}
	// The parts of a name.
	for name, want := range map[string]string{
		"card_pin": "card pin", "pinCode": "pin code", "PIN": "pin", "Pin2": "pin 2", "2fa_code": "2fa code",
		"user[pass-word].x": "user pass word x", "HTTPServer": "httpserver", "contraseñaNueva": "contraseña nueva", "": "",
	} {
		var got []string
		nameParts(name, func(part string) bool { got = append(got, part); return false })
		if strings.Join(got, " ") != want {
			t.Errorf("the parts of %q: %q, want %q", name, strings.Join(got, " "), want)
		}
	}
}

// secretNameBefore is the rule the record of a request was redacted by
// before the names were read by their parts: the name holds one of these
// words anywhere, or is one of a few names.
func secretNameBefore(name []byte) bool {
	n := strings.ToLower(strings.Trim(string(name), " \t\r\n\"'[]"))
	if n == "" || len(n) > 128 {
		return false
	}
	switch n {
	case "key", "pin", "code", "sig", "pw", "sid", "auth", "authorization", "assertion":
		return true
	}
	for _, p := range []string{
		"pass", "pwd", "secret", "token", "credential", "session", "cookie", "apikey", "api_key", "api-key",
		"private", "signature", "card", "cvv", "cvc", "cvn", "ccnum", "iban", "ssn", "otp", "mfa", "csrf", "xsrf",
		"saml", "bearer", "jwt",
	} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return strings.Contains(n, "auth") && !strings.Contains(n, "author")
}

// The record of a request is redacted by a wider rule than the one that
// says what telemetry never reads: every name that rule names, every name
// the rule before it named, and so never less than before.
func TestRecordIsRedactedAsBefore(t *testing.T) {
	// Names telemetry reads and a record still hides.
	for _, name := range []string{
		"passenger", "compass", "bypass", "passage", "sort_key", "primary_key", "public_key", "Idempotency-Key",
		"Sec-WebSocket-Key", "pan_size", "routing_table", "session_length", "pin_color", "className", "hotplate",
	} {
		if secretName([]byte(name)) {
			t.Errorf("%q is read as the name of a secret", name)
		}
		if !recordSecret([]byte(name)) {
			t.Errorf("the record no longer hides the value of %q", name)
		}
		for _, form := range []string{name + "=fixture-value&q=1", `{"` + name + `": "fixture-value", "q": 1}`} {
			if out := redactRecord([]byte(form)); bytes.Contains(out, []byte("fixture-value")) {
				t.Errorf("the record of %q shows the value: %q", form, out)
			}
		}
	}
	// Every name either rule names is hidden: the words of both, alone,
	// inside a name, and beside other parts.
	var words []string
	words = append(words, secretNameParts...)
	words = append(words, widerNameParts...)
	for _, set := range []map[string]bool{secretNameWords, secretNames, widerNameWords} {
		for w := range set {
			words = append(words, w)
		}
	}
	for w := range secretNamePairs {
		words = append(words, w)
	}
	words = append(words, "pass", "pwd", "secret", "token", "credential", "session", "cookie", "apikey", "api_key", "api-key",
		"private", "signature", "card", "cvv", "cvc", "cvn", "ccnum", "iban", "ssn", "otp", "mfa", "csrf", "xsrf", "saml",
		"bearer", "jwt", "key", "pin", "code", "sig", "pw", "sid", "auth", "authorization", "assertion", "oauth", "x-auth")
	fills := []string{"", "user", "x", "id", "sort", "color", "enger", "2", "table", "public", "com"}
	seps := []string{"", "_", "-", "["}
	rng := rand.New(rand.NewSource(20261217))
	check := func(name string) {
		t.Helper()
		before, strict, record := secretNameBefore([]byte(name)), secretName([]byte(name)), recordSecret([]byte(name))
		if (before || strict) && !record {
			t.Fatalf("the record does not hide the value of %q (before %v, now %v)", name, before, strict)
		}
	}
	for _, w := range words {
		for _, a := range fills {
			for _, b := range fills {
				for _, sa := range seps {
					for _, sb := range seps {
						check(a + sa + w + sb + b)
						check(a + sa + strings.ToUpper(w[:1]) + w[1:] + sb + b)
						check(strings.ToUpper(a + sa + w + sb + b))
					}
				}
			}
		}
	}
	for range 100000 {
		var b strings.Builder
		for n := 1 + rng.Intn(4); n > 0; n-- {
			if rng.Intn(2) == 0 {
				b.WriteString(words[rng.Intn(len(words))])
			} else {
				b.WriteString(fills[rng.Intn(len(fills))])
			}
			b.WriteString(seps[rng.Intn(len(seps))])
		}
		check(b.String())
	}
}
