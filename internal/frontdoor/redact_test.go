package frontdoor

import (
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
		"encryption_key", "ssh_key", "master_key", "signing_key", "x-vault-key", "x-upload-key", "sshKey", "key_id", "public-key",
		// A code or an answer beside what it is for.
		"sms_code", "smsCode", "reset_code", "otp_code", "verification_code", "security_code", "auth_code", "code_sms", "codigo",
		"código", "codigo_sms", "codigo_verificacion", "security_answer", "securityAnswer", "answer_security",
		// What names a session.
		"sessid", "PHPSESSID", "phpsessid", "JSESSIONID", "jsessionid", "sid", "connect.sid", "user_sid",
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
		"postal_code", "zip_code", "country_code", "codigo_postal", "area_code", "color_code", "answer", "answers", "answer_text",
		"encode", "decode", "barcode", "unicode", "slovo",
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
