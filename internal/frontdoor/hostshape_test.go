package frontdoor

import (
	"net/url"
	"testing"

	cases "web-edge-agent/internal/case"
)

func TestLocalHostInEverySpelling(t *testing.T) {
	for _, host := range []string{
		"127.0.0.1", "127.0.0.1:8080", "127.1", "127.0.1", "127.255.255.254", "127.0.0.1.", "2130706433", "0x7f000001", "0x7f.0.0.1", "0X7F.1",
		"0177.0.0.1", "017700000001", "0177.1", "0", "0.0.0.0", "0.0", "0x0", "0x", "00.0.0.0", "0:80",
		"169.254.169.254", "169.254.1.1", "169.254.170.2", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.169.254.",
		"localhost", "LOCALHOST", "localhost.", "localhost:3000", "app.localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
		"[::1]", "[::1]:8080", "[0:0:0:0:0:0:0:1]", "[0000::1]", "[::]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]",
		"[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]", "[fe80::1]", "[fe80::1%25eth0]", "[64:ff9b::7f00:1]", "[2002:7f00:1::]",
		"１２７.0.0.1", "127。0。0。1", "①②⑦.0.0.1", "ⓛocalhost", "ｌｏｃａｌｈｏｓｔ",
	} {
		if !localHost(host) {
			t.Errorf("host %q is not read as local", host)
		}
	}
	for _, host := range []string{
		"www.fixture.example", "localhost.fixture.example", "localhostess", "notlocalhost", "127.fixture.example", "192.0.2.1", "198.51.100.7:8080",
		"10.0.0.5", "172.16.0.1", "192.168.1.10", "100.64.0.1", "1.2.3.4", "128.0.0.1", "126.255.255.255", "169.253.0.1", "170.254.0.1",
		"12345", "0123456", "1", "0.1", "0.0.0.1", "8.8", "999.1.1.1", "1.2.3.4.5", "0xg", "", ".", "..", "a b", "127.0.0.1x", "127.0.0.1:x",
		"[2001:db8::1]", "[fd00::1]", "[::ffff:192.0.2.1]", "[2002:c000:201::]", "[::2]", "[", "[]", "[::1", "version-1.2",
	} {
		if localHost(host) {
			t.Errorf("host %q is read as local", host)
		}
	}
}

func TestLocalURLAndHostPath(t *testing.T) {
	local := map[string]string{
		// A URL, anywhere in a value.
		"http://127.1/":                         RuleLocalHost,
		"see https://2130706433/a for it":       RuleLocalHost,
		"http://0x7f.1:8080/a":                  RuleLocalHost,
		"http://0177.0.0.1/":                    RuleLocalHost,
		"http://[::ffff:7f00:1]/":               RuleLocalHost,
		"http://[::]/":                          RuleLocalHost,
		"http://localhost./":                    RuleLocalHost,
		"HTTP://LocalHost":                      RuleLocalHost,
		"http://a@127.0.0.1/":                   RuleLocalHost,
		"http://a:b@localhost/":                 RuleLocalHost,
		"http://www.fixture.example@127.0.0.1/": RuleLocalHost,
		"http://127.0.0.1@www.fixture.example/": RuleLocalHost,
		"http://www.fixture.example#@127.1/":    RuleLocalHost,
		"http:127.0.0.1/":                       RuleLocalHost,
		"http:/127.0.0.1/":                      RuleLocalHost,
		`http:\\127.0.0.1/`:                     RuleLocalHost,
		"https:///169.254.169.254/latest":       RuleLocalHost,
		"http://0xa9fea9fe/":                    RuleLocalHost,
		"ftp://0/":                              RuleLocalHost,
		"app://127.1/":                          RuleLocalHost,
		"u=a&next=http://127.1/":                RuleLocalHost,
		"http://%31%32%37.1/":                   RuleLocalHost,
		"http%3A%2F%2F127.1%2F":                 RuleLocalHost,
		// A URL without its scheme.
		"//127.0.0.1/a":   RuleLocalHost,
		"//localhost":     RuleLocalHost,
		"///0x7f.1/a":     RuleLocalHost,
		"  //127.1:80/a":  RuleLocalHost,
		"//a@127.0.0.1/":  RuleLocalHost,
		"//127.1?a":       RuleLocalHost,
		"%2F%2F127.1%2Fa": RuleLocalHost,
		// A UNC path.
		`\\127.0.0.1\c$\name`:          RuleUNCLocal,
		`\\127.0.0.1\share\name`:       RuleUNCLocal,
		`\\localhost\share`:            RuleUNCLocal,
		`\\LOCALHOST\Share\Name`:       RuleUNCLocal,
		`\\2130706433\share`:           RuleUNCLocal,
		`\\0.0.0.0\share`:              RuleUNCLocal,
		`\\169.254.1.1\share`:          RuleUNCLocal,
		`\\[::1]\share`:                RuleUNCLocal,
		`\/127.0.0.1/share`:            RuleUNCLocal,
		`/\localhost\share`:            RuleUNCLocal,
		`\\\127.0.0.1\share`:           RuleUNCLocal,
		`\\?\C:\name`:                  RuleUNCLocal,
		`\\.\C:\name`:                  RuleUNCLocal,
		`\\?\UNC\files\share`:          RuleUNCLocal,
		`\\.\pipe\name`:                RuleUNCLocal,
		`//./C:/name`:                  RuleUNCLocal,
		`//?/C:/name`:                  RuleUNCLocal,
		`\??\C:\name`:                  RuleUNCLocal,
		`\\files\c$\name`:              RuleUNCLocal,
		`\\files\C$`:                   RuleUNCLocal,
		`\\files.fixture.example\d$\a`: RuleUNCLocal,
		`\\192.0.2.1\admin$\a`:         RuleUNCLocal,
		`\\files\ADMIN$`:               RuleUNCLocal,
		`\\files\ipc$`:                 RuleUNCLocal,
		`//files/c$/name`:              RuleUNCLocal,
		`%5C%5C127.0.0.1%5Cshare`:      RuleUNCLocal,
		`%5C%5Cfiles%5Cc%24%5Cname`:    RuleUNCLocal,
	}
	for value, want := range local {
		found := false
		for _, rule := range fieldShapes(nil, []byte(value)) {
			found = found || rule == want
		}
		if !found {
			t.Errorf("%q: no %s, got %v", value, want, fieldShapes(nil, []byte(value)))
		}
	}
	for _, value := range []string{
		// URLs of other hosts, private networks among them.
		"https://www.fixture.example/a", "http://www.fixture.example:8080/a?next=/b", "https://a@www.fixture.example/", "http://10.0.0.5/hook",
		"http://192.168.1.10:8080/", "http://172.16.0.1/", "https://[2001:db8::1]/a", "http://192.0.2.1/", "https://localhost.fixture.example/",
		"https://www.fixture.example/?host=127.0.0.1", "https://www.fixture.example/#@127.0.0.1", "https://www.fixture.example/a@127.0.0.1",
		"//cdn.fixture.example/a.js", "//www.fixture.example/a?next=//127.0.0.1", "app://open/12345", "app://12345", "tel://0123456",
		// UNC paths people type.
		`\\files\public\report.doc`, `\\files.fixture.example\team\a.txt`, `\\10.0.0.5\share\a`, `\\192.0.2.1\share`, `\\files\dept$\a`,
		`\\files\print$\drivers`, `\\files\cc$\a`, `\\files\c$name\a`, `\\files`, `\\`, `\\files\`, `//files/share/a`,
		// Text.
		"127.0.0.1", "localhost", "localhost:3000", "ping 127.0.0.1", "at 12:30 see //0 items", "// a comment", "//0 items", "// 127.0.0.1",
		"a // b", `C:\Users\name\a.txt`, `c:\127.0.0.1`, "ratio 1:0", "note: 127.0.0.1 is the loopback address", "x:127.0.0.1", "http:", "http://",
		"mailto:root@localhost", "root@localhost", "a.b:0/x", "", "/", "//", "/a/b", `\a\b`, "$1.50 /c$/ s/a$/b/", "/files/c$/name", "x//files/c$",
	} {
		if got := fieldShapes(nil, []byte(value)); len(got) != 0 {
			t.Errorf("%q: %v", value, got)
		}
	}
}

// The shapes are judged on a value of the query and of every kind of body.
func TestLocalHostAndUNCRules(t *testing.T) {
	s := newSite(t, nil)
	const form = "application/x-www-form-urlencoded"
	part := func(v string) []byte {
		return []byte("--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n" + v + "\r\n--b--\r\n")
	}
	for _, value := range []string{`\\127.0.0.1\c$\name`, `\\files\c$\name`, `\\?\C:\name`, `//localhost/share`} {
		want(t, s.do(srcA, post("/import", form, []byte("file="+url.QueryEscape(value)))), 403)
		want(t, s.do(srcA, post("/import", form, []byte("file="+url.QueryEscape(url.QueryEscape(value))))), 403)
		want(t, s.do(srcA, post("/import", "multipart/form-data; boundary=b", part(value))), 403)
		want(t, s.do(srcA, get("/import?file="+url.QueryEscape(value))), 403)
	}
	want(t, s.do(srcA, post("/import", "application/json", []byte(`{"file":"\\\\127.0.0.1\\c$\\name"}`))), 403)
	if ev, ok := s.event(RuleUNCLocal); !ok || ev.Action != cases.Reject {
		t.Fatalf("traversal.unc-local = %+v, %v", ev, ok)
	}
	for _, value := range []string{"http://127.1/a", "http://2130706433/", "http://a@0x7f.1/", "http://[::ffff:7f00:1]/", "https://169.254.1.1/"} {
		want(t, s.do(srcA, post("/fetch", form, []byte("url="+url.QueryEscape(value)))), 403)
		want(t, s.do(srcA, post("/fetch", "application/json", []byte(`{"url":"`+value+`"}`))), 403)
		want(t, s.do(srcA, post("/fetch", "text/xml", []byte(`<r><url>`+value+`</url></r>`))), 403)
		want(t, s.do(srcA, get("/fetch?url="+url.QueryEscape(value))), 403)
	}
	if ev, ok := s.event(RuleLocalHost); !ok || ev.Action != cases.Reject {
		t.Fatalf("ssrf.local-host = %+v, %v", ev, ok)
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests reached the web server", n)
	}
	for _, value := range []string{
		`\\files\public\report.doc`, `\\10.0.0.5\share\a`, `\\files\dept$\a`, "https://www.fixture.example/a", "http://10.0.0.5/hook",
		"//cdn.fixture.example/a.js", `C:\Users\name\a.txt`, "see 127.0.0.1",
	} {
		want(t, s.do(srcB, post("/import", form, []byte("file="+url.QueryEscape(value)))), 200)
		want(t, s.do(srcB, post("/import", "multipart/form-data; boundary=b", part(value))), 200)
	}
}
