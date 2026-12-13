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
