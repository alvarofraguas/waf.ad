package frontdoor

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// The values that are never read are emptied where they stand, and
// everything else of the place is as it was sent.
func TestNeverReadValuesAreEmptied(t *testing.T) {
	for in, want := range map[string]string{
		"note=a&password=b&c=d":          "note=a&password=&c=d",
		"password=b":                     "password=",
		"pass%77ord=b;x=1":               "pass%77ord=;x=1",
		"password&note=password":         "password&note=password",
		"a=1&&token=x&":                  "a=1&&token=&",
		"":                               "",
		"note=fixt;acts&password=fixt%3": "note=fixt;acts&password=",
	} {
		if got, ok := emptiedForm([]byte(in), nil); !ok || string(got) != want {
			t.Errorf("form %q: %q %v, want %q", in, got, ok, want)
		}
	}
	for in, want := range map[string]string{
		`{"note":"a","password":"b"}`:                  `{"note":"a","password":""}`,
		`{"password":{"inner":"b","n":12},"note":"a"}`: `{"password":{"":"","":},"note":"a"}`,
		`{"password":["b",{"k":"v"}],"note":1}`:        `{"password":["",{"":""}],"note":1}`,
		`{"note":{"password":123,"x":"y"}}`:            `{"note":{"password":,"x":"y"}}`,
		`{"a":"b\"c","token":"d\"e"}`:                  `{"a":"b\"c","token":""}`,
		`["a","b"]`:                                    `["a","b"]`,
	} {
		if got, ok := emptiedJSON([]byte(in), nil); !ok || string(got) != want {
			t.Errorf("JSON %s: %s %v, want %s", in, got, ok, want)
		}
	}
	part := func(disposition, content string) string {
		return "--fixture\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\n" + content + "\r\n"
	}
	body := part(`name="note"`, "kept") + part(`name="doc"; filename="a.txt"`, "file content") +
		part(`name="password"`, "secret") + part(`name="last"`, "kept too") + "--fixture--\r\n"
	wantBody := part(`name="note"`, "kept") + part(`name="doc"; filename="a.txt"`, "") +
		"--fixture\r\n" + part(`name="last"`, "kept too") + "--fixture--\r\n"
	if got, ok := emptiedMultipart([]byte(body), "fixture", nil); !ok || string(got) != wantBody {
		t.Errorf("multipart:\n%q\nwant\n%q (%v)", got, wantBody, ok)
	}

	// Nothing that is not to be read is left in what is matched again, in
	// any of the three, and the fields that are read are the same.
	for _, c := range []struct{ contentType, body string }{
		{"application/x-www-form-urlencoded", "note=a&password=b&c=d&secret=e"},
		{"application/json", `{"note":"a","password":{"inner":["b",{"k":"v"}]},"list":[{"api_key":"c"},"d"]}`},
		{"multipart/form-data; boundary=fixture", body},
		{"text/plain", "word&password=b"},
	} {
		emptied, ok := emptiedBody([]byte(c.body), c.contentType, nil)
		if !ok {
			t.Fatalf("%s: not emptied", c.contentType)
		}
		var up, upBefore []int32
		before := bodyFieldsUp([]byte(c.body), c.contentType, &upBefore)
		var read []string
		for i, f := range before {
			if !f.Key && !fieldUnread(before, upBefore, i) {
				read = append(read, string(f.Value))
			}
		}
		fields := bodyFieldsUp(emptied, c.contentType, &up)
		var left []string
		for i, f := range fields {
			if f.Key {
				continue
			}
			if fieldUnread(fields, up, i) {
				if len(f.Value) != 0 {
					t.Errorf("%s: a value that is never read is left: %q in %s", c.contentType, f.Value, emptied)
				}
				continue
			}
			if len(f.Value) != 0 || strings.HasPrefix(c.contentType, "multipart/") == false {
				left = append(left, string(f.Value))
			}
		}
		keep := func(list []string) string {
			var out []string
			for _, v := range list {
				if v != "" {
					out = append(out, v)
				}
			}
			return strings.Join(out, "|")
		}
		if keep(left) != keep(read) {
			t.Errorf("%s: the values that are read are %q, were %q", c.contentType, keep(left), keep(read))
		}
	}

	// More fields than are split: what stands past them is not known.
	many := strings.Repeat("a=1&", maxFields)
	if _, ok := emptiedForm([]byte(many+"password=b"), nil); ok {
		t.Error("a form with more fields than are split was emptied")
	}
	if _, ok := emptiedForm([]byte(strings.TrimSuffix(many, "&")), nil); !ok {
		t.Error("a form with as many fields as are split was not emptied")
	}
	if _, ok := emptiedJSON([]byte("["+strings.Repeat("1,", maxFields)+`{"password":"b"}]`), nil); ok {
		t.Error("a JSON document with more fields than are split was emptied")
	}
	if _, ok := emptiedMultipart([]byte(strings.Repeat(part(`name="a"`, "1"), maxFields)+part(`name="password"`, "b")+"--fixture--\r\n"), "fixture", nil); ok {
		t.Error("a multipart body with more parts than are split was emptied")
	}
}

// A match is counted only when it is known that what is read holds it. The
// rule acts the same in every one of these requests; what differs is
// whether the request is counted, for a pattern of the pack and for an
// automated one alike.
func TestMatchIsCountedOnlyWhereItIsKnownToBeRead(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	file := func(mark string) []byte {
		return []byte("--fixture\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n\r\n" + mark + "\r\n--fixture--\r\n")
	}
	field := func(mark string) []byte {
		return []byte("--fixture\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + mark + "\r\n--fixture--\r\n")
	}
	type probe struct {
		what    string
		raw     func(mark string) [][]byte
		counted bool
	}
	one := func(raw []byte) [][]byte { return [][]byte{raw} }
	probes := []probe{
		{"a value that is read", func(m string) [][]byte { return one(post("/search", form, []byte("note="+m+"&password=x"))) }, true},
		{"a value that is read and one that is not", func(m string) [][]byte { return one(post("/search", form, []byte("note="+m+"&password="+m))) }, true},
		{"the name of a field", func(m string) [][]byte { return one(post("/search", form, []byte(m+"=1&password=x"))) }, true},
		{"a JSON value that is read", func(m string) [][]byte {
			return one(post("/search", "application/json", []byte(`{"note":"`+m+`","password":"x"}`)))
		}, true},
		{"a part of a multipart body", func(m string) [][]byte {
			return one(post("/search", "multipart/form-data; boundary=fixture", field(m)))
		}, true},
		{"plain text", func(m string) [][]byte { return one(post("/search", "text/plain", []byte("some "+m+" text"))) }, true},

		{"a field never read", func(m string) [][]byte { return one(post("/search", form, []byte("note=1&password="+m))) }, false},
		{"a JSON value under a key never read", func(m string) [][]byte {
			return one(post("/search", "application/json", []byte(`{"note":1,"password":{"inner":["`+m+`"]}}`)))
		}, false},
		{"a JSON key under a key never read", func(m string) [][]byte {
			return one(post("/search", "application/json", []byte(`{"note":1,"password":{"`+m+`":1}}`)))
		}, false},
		{"the content of an uploaded file", func(m string) [][]byte { return one(post("/search", "multipart/form-data; boundary=fixture", file(m))) }, false},
		{"a compressed form", func(m string) [][]byte {
			return one(post("/search", form, []byte(gzipped(t, "note=1&password="+m)), "Content-Encoding: gzip"))
		}, false},
		{"a compressed form, in a value that is read", func(m string) [][]byte {
			return one(post("/search", form, []byte(gzipped(t, "note="+m)), "Content-Encoding: gzip"))
		}, false},
		{"compressed JSON", func(m string) [][]byte {
			return one(post("/search", "application/json", []byte(gzipped(t, `{"password":"`+m+`"}`)), "Content-Encoding: gzip"))
		}, false},
		{"past the fields that are split", func(m string) [][]byte {
			return one(post("/search", form, []byte(strings.Repeat("a=1&", maxFields)+"password="+m)))
		}, false},
		{"past the fields that are split, in a value that would be read", func(m string) [][]byte {
			return one(post("/search", form, []byte(strings.Repeat("a=1&", maxFields)+"note="+m)))
		}, false},
		{"a complete value of a form with more to come", func(m string) [][]byte {
			raw := post("/search", form, []byte("note="+m+"&more=1"))
			return [][]byte{raw[:len(raw)-4], raw[len(raw)-4:]}
		}, true},
		{"a value that is still arriving when the pattern refuses", func(m string) [][]byte {
			raw := post("/search", form, []byte("note="+m+"more"))
			return [][]byte{raw[:len(raw)-4], raw[len(raw)-4:]}
		}, false},
		{"a document that is still arriving when the pattern refuses", func(m string) [][]byte {
			raw := post("/search", "application/json", []byte(`{"note":"`+m+`","more":1}`))
			return [][]byte{raw[:len(raw)-4], raw[len(raw)-4:]}
		}, false},
		{"what is no document", func(m string) [][]byte {
			return one(post("/search", "application/json", []byte(`{"note":"`+m+`","token":VAL1}`)))
		}, false},
		{"a body that is passed on as it arrives", func(m string) [][]byte {
			return one(post("/search", form, []byte("pad="+strings.Repeat("a", 70000)+"&note="+m)))
		}, false},
	}
	s := verdictSite(t, TelemetrySend)
	n := 0
	for _, p := range probes {
		for _, rule := range [][2]string{{verdictPackID, verdictPackMark}, {verdictBodyID, verdictBodyMark}} {
			n++
			var before uint64
			if rule[0] == verdictPackID {
				before = s.ruleCount(rule[0]).N
			} else {
				_, before = s.matched(rule[0])
			}
			localBefore, _ := s.matched(rule[0])
			parts := p.raw(rule[1])
			conn := s.connect("203.0.113." + strconv.Itoa(1+n%250))
			for _, part := range parts[:len(parts)-1] {
				go conn.conn.Write(part)
				time.Sleep(20 * time.Millisecond)
			}
			got := conn.send(parts[len(parts)-1])
			conn.close()
			if got.Status != 403 {
				t.Errorf("%s, %s: status %d, want 403", p.what, rule[0], got.Status)
			}
			var after uint64
			if rule[0] == verdictPackID {
				after = s.ruleCount(rule[0]).N
			} else {
				_, after = s.matched(rule[0])
			}
			localAfter, _ := s.matched(rule[0])
			if counted := after == before+1; counted != p.counted || after != before && !counted {
				t.Errorf("%s, %s: counted %d times, want counted %v", p.what, rule[0], after-before, p.counted)
			}
			// On the host every match is a match of the pattern.
			if rule[0] != verdictPackID && localAfter != localBefore+1 {
				t.Errorf("%s, %s: %d matches on the host, want 1", p.what, rule[0], localAfter-localBefore)
			}
		}
	}
}
