package frontdoor

import (
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// The sign-in checks read a field name exactly as it was sent: a name that
// only looks like the password field does not stand in for it.
func TestSignInReadsThePasswordFieldNameAsSent(t *testing.T) {
	const formType = "application/x-www-form-urlencoded"
	form := func(body string) []byte { return post("/login", formType, []byte(body)) }
	part := func(name, value string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	multi := func(parts ...string) []byte {
		body := ""
		for _, p := range parts {
			body += p
		}
		return post("/login", "multipart/form-data; boundary=b", []byte(body+"--b--\r\n"))
	}
	jsonBody := func(body string) []byte { return post("/login", "application/json", []byte(body)) }
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleLoginEmpty] = cases.Reject
		p.Site.Arming[RuleLoginNoPassword] = cases.Reject
	})
	refused := map[string][]byte{
		// The password under a name with white space or a control byte at
		// an end, and no field of the name itself.
		"space after":    form("username=alice&Password%20=fixture-pass"),
		"plus after":     form("username=alice&password+=fixture-pass"),
		"space before":   form("username=alice&%20password=fixture-pass"),
		"tab after":      form("username=alice&password%09=fixture-pass"),
		"NUL after":      form("username=alice&password%00=fixture-pass"),
		"NUL inside":     form("username=alice&pass%00word=fixture-pass"),
		"no-break space": form("username=alice&password%C2%A0=fixture-pass"),
		"encoded twice":  form("username=alice&password%2520=fixture-pass"),
		"framework name": form("ctl00%24Main%24UserName=alice&ctl00%24Main%24Password%20=fixture-pass"),
		"multipart":      multi(part("username", "alice"), part("password ", "fixture-pass")),
		"JSON":           jsonBody(`{"username":"alice","password ":"fixture-pass"}`),
		"JSON escape":    jsonBody(`{"username":"alice","password\u0000":"fixture-pass"}`),
		// The field itself empty, the value under the other name.
		"empty and spaced": form("username=alice&password=&password%20=fixture-pass"),
		"spaced and empty": form("username=alice&password%20=fixture-pass&password="),
		"multipart empty":  multi(part("username", "alice"), part("password", ""), part("password ", "fixture-pass")),
		"JSON empty":       jsonBody(`{"username":"alice","password":"","password ":"fixture-pass"}`),
		"JSON null":        jsonBody(`{"username":"alice","password":null}`),
		"JSON no value":    jsonBody(`{"username":"alice","password":[]}`),
		// The field sent twice, once empty: web servers do not agree on
		// which of the two is the password.
		"empty then filled": form("username=alice&password=&password=fixture-pass"),
		"filled then empty": form("username=alice&password=fixture-pass&password="),
		"two cases":         form("username=alice&PASSWORD=fixture-pass&password="),
		"multipart twice":   multi(part("username", "alice"), part("password", ""), part("password", "fixture-pass")),
		"JSON twice":        jsonBody(`{"username":"alice","password":"","password":"fixture-pass"}`),
		"query and spaced":  post("/login?password%20=fixture-pass", formType, []byte("username=alice")),
	}
	for name, req := range refused {
		if r := a.do(srcA, req); r.Status != 403 {
			t.Errorf("%s: status %d, want 403", name, r.Status)
		}
	}
	if n := len(a.web.got()); n != 0 {
		t.Fatalf("%d sign-ins without the password field reached the web server", n)
	}
	empty, none := a.count(RuleLoginEmpty), a.count(RuleLoginNoPassword)
	relayed := map[string][]byte{
		"plain":          form("username=alice&password=fixture-pass"),
		"upper case":     form("USERNAME=alice&PASSWORD=fixture-pass"),
		"framework":      form("ctl00%24Main%24UserName=alice&ctl00%24Main%24Password=fixture-pass"),
		"bracket":        form("user%5Bname%5D=alice&username=alice&user%5Bpassword%5D=fixture-pass"),
		"inner space":    form("username=alice&user+password=fixture-pass"),
		"confirm":        form("username=alice&password=fixture-pass&password_confirm=fixture-pass"),
		"two fields":     form("username=alice&password=fixture-pass&new_password="),
		"same twice":     form("username=alice&password=fixture-pass&password=fixture-pass"),
		"spaces in it":   form("username=alice&password=+fixture+pass+"),
		"percent in it":  form("username=alice&password=100%2525"),
		"null as text":   form("username=alice&password=null"),
		"multipart":      multi(part("username", "alice"), part("password", "fixture-pass")),
		"JSON":           jsonBody(`{"username":"alice","password":"fixture-pass"}`),
		"JSON null text": jsonBody(`{"username":"alice","password":"null"}`),
		"JSON nested":    jsonBody(`{"user":{"username":"alice","password":"fixture-pass"},"remember":true}`),
	}
	for name, req := range relayed {
		if r := a.do(srcB, req); r.Status != 200 {
			t.Errorf("%s: status %d, want 200", name, r.Status)
		}
	}
	if a.count(RuleLoginEmpty) != empty || a.count(RuleLoginNoPassword) != none {
		t.Fatal("an ordinary sign-in was reported")
	}
}

func TestOddFieldName(t *testing.T) {
	for _, name := range []string{
		"password ", " password", "password\t", "\tpassword", "password\x00", "pass\x00word", "pass\tword", "a\rb", "a\nb", "a\x7fb", "a\x1b",
		"password ", " password", "password　", "password ", "password\u0085", " ", "\t",
	} {
		if !oddFieldName(name) {
			t.Errorf("name %q is read as an ordinary field name", name)
		}
	}
	for _, name := range []string{
		"", "password", "first name", "first  name", "a[b]", "a[b][]", "a[]", "ctl00$Main$Password", "ctl00:Main:Password", "user.name", "a-b_c",
		"__VIEWSTATE", "naïve", "名前", "a%20", "a+b", "q", "a b c", "data[0][first name]", "x​", string(make([]byte, 0)), longName(),
	} {
		if oddFieldName(name) {
			t.Errorf("name %q is read as an odd field name", name)
		}
	}
}

func longName() string {
	b := make([]byte, 4096)
	for i := range b {
		b[i] = 'a' + byte(i%26)
	}
	return string(b)
}

// A field name with white space at an end or a control byte in it is
// refused, and reported only when the pack arms the rule alert_only.
func TestFieldNameRule(t *testing.T) {
	const formType = "application/x-www-form-urlencoded"
	s := newSite(t, func(p *pack.Pack) { p.Site.Arming[RuleFieldName] = cases.AlertOnly })
	want(t, s.do(srcA, get("/search?q%20=shoes")), 200)
	if ev, ok := s.event(RuleFieldName); !ok || ev.Action != cases.AlertOnly || ev.Detail != "query" {
		t.Fatalf("request.field-name = %+v, %v", ev, ok)
	}
	a := newSite(t, nil)
	multi := func(name string) []byte {
		return post("/form", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\""+name+"\"\r\n\r\nvalue\r\n--b--\r\n"))
	}
	for name, req := range map[string][]byte{
		"query, space after":  get("/search?q%20=shoes"),
		"query, plus after":   get("/search?q+=shoes"),
		"query, space before": get("/search?a=1&%20q=shoes"),
		"query, tab":          get("/search?q%09=shoes"),
		"query, NUL":          get("/search?q%00=shoes"),
		"query, NUL inside":   get("/search?a%00b=shoes"),
		"query, no value":     get("/search?q%20"),
		"form, space after":   post("/form", formType, []byte("a=1&name%20=value")),
		"form, space before":  post("/form", formType, []byte("+name=value")),
		"form, NUL":           post("/form", formType, []byte("name%00=value")),
		"form, no-break":      post("/form", formType, []byte("name%C2%A0=value")),
		"multipart, space":    multi("name "),
		"multipart, tab":      multi("\tname"),
	} {
		if r := a.do(srcA, req); r.Status != 403 {
			t.Errorf("%s: status %d, want 403", name, r.Status)
		}
	}
	if ev, ok := a.event(RuleFieldName); !ok || ev.Action != cases.Reject {
		t.Fatalf("request.field-name = %+v, %v", ev, ok)
	}
	n := a.count(RuleFieldName)
	for name, req := range map[string][]byte{
		"inner space":   get("/search?first+name=a&last%20name=b"),
		"bracket":       get("/search?a%5Bb%5D=1&c%5B%5D=2&d%5Be+f%5D=3"),
		"framework":     post("/form", formType, []byte("ctl00%24Main%24Name=a&ctl00%3AMain%3AOther=b&__VIEWSTATE=c")),
		"empty name":    get("/search?=a&b=&&c"),
		"no name":       get("/search?shoes"),
		"value spaces":  get("/search?q=+shoes+&r=%09a"),
		"long name":     post("/form", formType, []byte(longName()+"=a")),
		"encoded twice": get("/search?q%2520=shoes"),
		"multipart":     multi("first name"),
		"JSON key":      post("/form", "application/json", []byte(`{"a key ":"value","b\tc":1}`)),
		"text":          post("/form", "text/plain", []byte("line one\nline two\n")),
		"text, spaces":  post("/form", "text/plain", []byte(" one line ")),
		"XML":           post("/form", "application/xml", []byte("<a>\n <b>1</b>\n</a>\n")),
		"CSV":           post("/form", "text/csv", []byte("a,b\n1,2\n")),
		"a file":        post("/form", "application/octet-stream", []byte("\x00\x01\x02 abc\n")),
		"no type":       post("/form", "", []byte("line one\nline two\n")),
	} {
		if r := a.do(srcB, req); r.Status != 200 {
			t.Errorf("%s: status %d, want 200", name, r.Status)
		}
	}
	if a.count(RuleFieldName) != n {
		t.Fatal("an ordinary field name was reported")
	}
}
