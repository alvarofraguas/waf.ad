package batch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"web-edge-agent/rulematch"
	"web-edge-agent/telemetry/shape"
)

func fixtureVocabulary() *shape.Vocabulary {
	return shape.NewVocabulary([][]byte{[]byte("fixture_marker("), []byte("/etc/passwd")})
}

func fixtureBatch() *Batch {
	return &Batch{Product: "1.0.0-beta.12", Pack: "u12", Records: []Record{
		Miss("near", "sqli", "query", "W' OR TRUE OR W='W", 3),
		MissIn("proven", "xss", "body", "form", "<script>W(9)</script>&amp;", 1),
		Wrong("sqli.union-select-query", "header", "9 UNION SELECT W,\r\nW\tFROM W"),
		Hits("auto.sqli-union-query", "observe", 12, 0),
		Hits("auto.xss-fixture-body", "held", 0, 0),
		Hits("auto.cmdi-fixture-query", "waiting", 2, 0),
		Hits("auto.sqli-fixture-body", "refuse", 40, 0),
	}}
}

func TestBatchRoundTrip(t *testing.T) {
	v := fixtureVocabulary()
	b := fixtureBatch()
	plain, err := b.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != Small || plain[len(plain)-1] != ' ' {
		t.Fatalf("%d bytes, last %q; want %d padded with spaces", len(plain), plain[len(plain)-1], Small)
	}
	want := `{"v":2,"product":"1.0.0-beta.12","pack":"u12","records":[` +
		`{"k":"miss","tier":"near","family":"sqli","where":"query","shape":"W' OR TRUE OR W='W","n":3},` +
		`{"k":"miss","tier":"proven","family":"xss","where":"body","body":"form","shape":"<script>W(9)</script>&amp;","n":1},` +
		`{"k":"wrong","tier":"marked","rule":"sqli.union-select-query","where":"header","shape":"9 UNION SELECT W,\r\nW\tFROM W"},` +
		`{"k":"hits","state":"observe","seen":"10-99","wrong":"0","rules":["auto.sqli-union-query"]},` +
		`{"k":"hits","state":"held","seen":"0","wrong":"0","rules":["auto.xss-fixture-body"]},` +
		`{"k":"hits","state":"waiting","seen":"1-9","wrong":"0","rules":["auto.cmdi-fixture-query"]},` +
		`{"k":"hits","state":"refuse","seen":"10-99","wrong":"0","rules":["auto.sqli-fixture-body"]}]}`
	if got := strings.TrimRight(string(plain), " "); got != want {
		t.Fatalf("plain text:\n%s\nwant:\n%s", got, want)
	}
	for name, vocab := range map[string]*shape.Vocabulary{"with the vocabulary": v, "with none": nil} {
		got, err := Decode(plain, vocab)
		if err != nil || !reflect.DeepEqual(got, b) {
			t.Fatalf("%s: %v\n%+v", name, err, got)
		}
		// Unpadded is read the same.
		if got, err := Decode([]byte(want), vocab); err != nil || !reflect.DeepEqual(got, b) {
			t.Fatalf("%s, unpadded: %v", name, err)
		}
	}
	if _, err := DecodeUsage(plain); err == nil {
		t.Fatal("a batch was read as a usage record")
	}
	// A batch with no record is a batch.
	empty := &Batch{Product: "dev", Pack: "u0"}
	plain, err = empty.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(plain, v); err != nil || got.Product != "dev" || got.Pack != "u0" || len(got.Records) != 0 {
		t.Fatalf("no records: %v", err)
	}
}

func TestUsageRoundTrip(t *testing.T) {
	u := &Usage{OS: "linux", Product: "1.0.0-beta.12", Rules: "update", Server: "nginx", Age: "30"}
	plain, err := u.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":2,"k":"usage","os":"linux","product":"1.0.0-beta.12","rules":"update","server":"nginx","age":"30"}`
	if len(plain) != Small || strings.TrimRight(string(plain), " ") != want {
		t.Fatalf("%d bytes: %s", len(plain), strings.TrimRight(string(plain), " "))
	}
	got, err := DecodeUsage(plain)
	if err != nil || *got != *u {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := Decode(plain, nil); err == nil {
		t.Fatal("a usage record was read as a batch")
	}
	if b, u2, err := Parse(plain, nil); err != nil || b != nil || u2 == nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, os := range []string{"linux", "windows"} {
		for _, server := range []string{"nginx", "apache", "caddy", "iis", "tomcat", "other"} {
			for _, age := range []string{"7", "30", "90", "more"} {
				if _, err := (&Usage{OS: os, Product: "1.0.0", Rules: "update", Server: server, Age: age}).Encode(); err != nil {
					t.Error(err)
				}
			}
		}
	}
	for name, bad := range map[string]Usage{
		"os":      {OS: "darwin", Product: "1.0.0", Rules: "update", Server: "nginx", Age: "7"},
		"server":  {OS: "linux", Product: "1.0.0", Rules: "update", Server: "nginx/1.24", Age: "7"},
		"age":     {OS: "linux", Product: "1.0.0", Rules: "update", Server: "nginx", Age: "12"},
		"product": {OS: "linux", Product: "1.0.0 (www.fixture.example)", Rules: "update", Server: "nginx", Age: "7"},
		"rules":   {OS: "linux", Product: "1.0.0", Rules: "", Server: "nginx", Age: "7"},
		// Which update a host is on would tell it from the others.
		"update": {OS: "linux", Product: "1.0.0", Rules: "u12", Server: "nginx", Age: "7"},
	} {
		if _, err := bad.Encode(); err == nil {
			t.Errorf("a usage record with a wrong %s was written", name)
		}
	}
}

func TestPadding(t *testing.T) {
	for n, want := range map[int]int{0: Small, 1: Small, Small: Small, Small + 1: Medium, Medium: Medium, Medium + 1: Large, Large: Large} {
		if size, ok := PaddedSize(n); !ok || size != want {
			t.Errorf("PaddedSize(%d) = %d, %v", n, size, ok)
		}
		padded, err := Pad(bytes.Repeat([]byte("x"), n))
		if err != nil || len(padded) != want || strings.TrimRight(string(padded), " ") != strings.Repeat("x", n) {
			t.Errorf("Pad of %d bytes: %d bytes, %v", n, len(padded), err)
		}
	}
	if _, ok := PaddedSize(Large + 1); ok {
		t.Error("a size for more than 16 KiB")
	}
	if _, err := Pad(make([]byte, Large+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Pad of more than 16 KiB: %v", err)
	}

	// A batch grows through the three sizes and then is refused.
	v := fixtureVocabulary()
	b := &Batch{Product: "1.0.0", Pack: "u12"}
	sizes := map[int]bool{}
	for i := 0; ; i++ {
		b.Records = append(b.Records, Miss("near", "sqli", "query", "W' OR W='W"+strings.Repeat("(", i%200), i+1))
		plain, err := b.Encode(v)
		if errors.Is(err, ErrTooLarge) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		sizes[len(plain)] = true
		if got, err := Decode(plain, v); err != nil || len(got.Records) != len(b.Records) {
			t.Fatalf("%d records: %v", len(b.Records), err)
		}
	}
	if len(sizes) != 3 || !sizes[Small] || !sizes[Medium] || !sizes[Large] {
		t.Fatalf("sizes %v", sizes)
	}
	if _, _, err := Parse(make([]byte, Large+1), v); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Parse of more than 16 KiB: %v", err)
	}
}

func TestEncodeRefuses(t *testing.T) {
	v := fixtureVocabulary()
	for name, change := range map[string]func(b *Batch){
		"product":                     func(b *Batch) { b.Product = "" },
		"product with a space":        func(b *Batch) { b.Product = "1.0 beta" },
		"pack too long":               func(b *Batch) { b.Pack = "u" + strings.Repeat("9", 21) },
		"pack that is not an update":  func(b *Batch) { b.Pack = "12" },
		"pack with a pack sequence":   func(b *Batch) { b.Pack = "12+3" },
		"pack with a zero in front":   func(b *Batch) { b.Pack = "u03" },
		"pack with no number":         func(b *Batch) { b.Pack = "u" },
		"kind":                        func(b *Batch) { b.Records[0].Kind = "request" },
		"tier":                        func(b *Batch) { b.Records[0].Tier = "sure" },
		"family":                      func(b *Batch) { b.Records[0].Family = "SQL injection" },
		"where of a miss":             func(b *Batch) { b.Records[0].Where = "cookie" },
		"count of a miss":             func(b *Batch) { b.Records[0].N = 0 },
		"count too large":             func(b *Batch) { b.Records[0].N = MaxCount + 1 },
		"shape with a private word":   func(b *Batch) { b.Records[0].Shape = "alice' OR W='W" },
		"shape with a number":         func(b *Batch) { b.Records[0].Shape = "W' OR 1=1" },
		"shape too long":              func(b *Batch) { b.Records[0].Shape = strings.Repeat("'", shape.Max+1) },
		"no shape":                    func(b *Batch) { b.Records[0].Shape = "" },
		"shape outside ASCII":         func(b *Batch) { b.Records[1].Shape = "caf\xc3\xa9'" },
		"rule on a miss":              func(b *Batch) { b.Records[0].Rule = "sqli.union-select-query" },
		"rule of a wrong refusal":     func(b *Batch) { b.Records[2].Rule = "Sqli.Union" },
		"where of a wrong refusal":    func(b *Batch) { b.Records[2].Where = "cookie" },
		"shape of a wrong refusal":    func(b *Batch) { b.Records[2].Shape = "root" },
		"count on a wrong refusal":    func(b *Batch) { b.Records[2].N = 1 },
		"state":                       func(b *Batch) { b.Records[3].State = "off" },
		"a number on a count of hits": func(b *Batch) { b.Records[3].N = 12 },
		"no range":                    func(b *Batch) { b.Records[3].Seen = "" },
		"a number as the range":       func(b *Batch) { b.Records[3].Seen = "12" },
		"a range of another kind":     func(b *Batch) { b.Records[3].Seen = "1-99" },
		"a range on a miss":           func(b *Batch) { b.Records[0].Seen = SeenFew },
		"a range on a wrong refusal":  func(b *Batch) { b.Records[2].Seen = SeenFew },
		"shape on a count of hits":    func(b *Batch) { b.Records[3].Shape = "W" },
		"where on a count of hits":    func(b *Batch) { b.Records[3].Where = "query" },
		"family on a count of hits":   func(b *Batch) { b.Records[3].Family = "sqli" },
		"rule too long":               func(b *Batch) { b.Records[3].Rule = strings.Repeat("a", 65) },
		"rule that starts with a dot": func(b *Batch) { b.Records[3].Rule = ".a" },
	} {
		b := fixtureBatch()
		change(b)
		if _, err := b.Encode(v); err == nil {
			t.Errorf("%s: the batch was written", name)
		}
	}
	// With no vocabulary a shape is held to the alphabet only.
	b := fixtureBatch()
	b.Records[0].Shape = "fixture' OR W='W"
	if _, err := b.Encode(nil); err != nil {
		t.Errorf("with no vocabulary: %v", err)
	}
	if _, err := b.Encode(v); err == nil {
		t.Error("a word outside the vocabulary was written")
	}
}

func TestDecodeRefuses(t *testing.T) {
	v := fixtureVocabulary()
	miss := `{"k":"miss","tier":"near","family":"sqli","where":"query","shape":"W' OR W='W","n":3}`
	head := `{"v":2,"product":"1.0.0","pack":"u12","records":[`
	good := head + miss + `]}`
	if _, err := Decode([]byte(good), v); err != nil {
		t.Fatal(err)
	}
	usage := `{"v":2,"k":"usage","os":"linux","product":"1.0.0","rules":"update","server":"nginx","age":"30"}`
	if _, err := DecodeUsage([]byte(usage)); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"nothing":                            "",
		"spaces only":                        strings.Repeat(" ", Small),
		"not JSON":                           "WAT1",
		"a list":                             `[` + good + `]`,
		"cut short":                          good[:len(good)-1],
		"space in front":                     " " + good,
		"a second object":                    good + good,
		"a line feed after":                  good + "\n",
		"a tab in the padding":               good + " \t ",
		"text after the padding":             good + "   x",
		"no version":                         `{"product":"1.0.0","pack":"u12","records":[]}`,
		"version 1":                          strings.Replace(good, `"v":2`, `"v":1`, 1),
		"version 3":                          strings.Replace(good, `"v":2`, `"v":3`, 1),
		"version as text":                    strings.Replace(good, `"v":2`, `"v":"1"`, 1),
		"version as a fraction":              strings.Replace(good, `"v":2`, `"v":2.0`, 1),
		"version with an exponent":           strings.Replace(good, `"v":2`, `"v":2e0`, 1),
		"an unknown field":                   strings.Replace(good, `"pack"`, `"host":"www.fixture.example","pack"`, 1),
		"a field twice":                      strings.Replace(good, `"pack":"u12"`, `"pack":"u12","pack":"u12"`, 1),
		"a field in another case":            strings.Replace(good, `"pack"`, `"Pack"`, 1),
		"no product":                         `{"v":2,"pack":"u12","records":[]}`,
		"no records":                         `{"v":2,"product":"1.0.0","pack":"u12"}`,
		"records null":                       `{"v":2,"product":"1.0.0","pack":"u12","records":null}`,
		"records an object":                  `{"v":2,"product":"1.0.0","pack":"u12","records":{}}`,
		"product a number":                   strings.Replace(good, `"product":"1.0.0"`, `"product":1`, 1),
		"product null":                       strings.Replace(good, `"product":"1.0.0"`, `"product":null`, 1),
		"a record that is a string":          head + `"miss"]}`,
		"a record of no kind":                head + `{"tier":"near"}]}`,
		"a record of an unknown kind":        head + `{"k":"request","path":"/a"}]}`,
		"a record kind in upper case":        head + strings.Replace(miss, `"miss"`, `"MISS"`, 1) + `]}`,
		"a miss with a path":                 head + strings.Replace(miss, `"n":3`, `"n":3,"path":"/a"`, 1) + `]}`,
		"a miss with a source":               head + strings.Replace(miss, `"n":3`, `"n":3,"source":"192.0.2.7"`, 1) + `]}`,
		"a miss with a rule":                 head + strings.Replace(miss, `"n":3`, `"n":3,"rule":"sqli.a-query"`, 1) + `]}`,
		"a miss with no count":               head + strings.Replace(miss, `,"n":3`, ``, 1) + `]}`,
		"a miss with no shape":               head + strings.Replace(miss, `"shape":"W' OR W='W",`, ``, 1) + `]}`,
		"count zero":                         head + strings.Replace(miss, `"n":3`, `"n":0`, 1) + `]}`,
		"count negative":                     head + strings.Replace(miss, `"n":3`, `"n":-3`, 1) + `]}`,
		"count as text":                      head + strings.Replace(miss, `"n":3`, `"n":"3"`, 1) + `]}`,
		"count with a zero in front":         head + strings.Replace(miss, `"n":3`, `"n":03`, 1) + `]}`,
		"count too large":                    head + strings.Replace(miss, `"n":3`, `"n":99999999999`, 1) + `]}`,
		"tier":                               head + strings.Replace(miss, `"near"`, `"maybe"`, 1) + `]}`,
		"where":                              head + strings.Replace(miss, `"query"`, `"header"`, 1) + `]}`,
		"family":                             head + strings.Replace(miss, `"sqli"`, `"sqli.union"`, 1) + `]}`,
		"a shape with a private word":        head + strings.Replace(miss, `W' OR`, `alice' OR`, 1) + `]}`,
		"a shape with a number":              head + strings.Replace(miss, `W' OR`, `42' OR`, 1) + `]}`,
		"a shape outside ASCII":              head + strings.Replace(miss, `W' OR`, `é' OR`, 1) + `]}`,
		"a shape with a zero byte":           head + strings.Replace(miss, `W' OR`, `\u0000' OR`, 1) + `]}`,
		"a shape too long":                   head + strings.Replace(miss, `W' OR`, strings.Repeat("(", shape.Max)+`' OR`, 1) + `]}`,
		"an empty shape":                     head + strings.Replace(miss, `W' OR W='W`, ``, 1) + `]}`,
		"a wrong refusal with a count":       head + `{"k":"wrong","tier":"marked","rule":"sqli.a-query","where":"query","shape":"W'","n":1}]}`,
		"hits with a shape":                  head + `{"k":"hits","state":"observe","seen":"1-9","shape":"W'","rules":["sqli.a-query"]}]}`,
		"hits in an unknown state":           head + `{"k":"hits","state":"on","seen":"1-9","wrong":"0","rules":["sqli.a-query"]}]}`,
		"hits in a state in upper case":      head + `{"k":"hits","state":"Waiting","seen":"1-9","wrong":"0","rules":["auto.a-query"]}]}`,
		"hits with no state":                 head + `{"k":"hits","seen":"1-9","rules":["auto.a-query"]}]}`,
		"hits with an empty state":           head + `{"k":"hits","state":"","seen":"1-9","wrong":"0","rules":["auto.a-query"]}]}`,
		"hits in two states":                 head + `{"k":"hits","state":"waiting","state":"refuse","seen":"1-9","rules":["auto.a-query"]}]}`,
		"hits with a state as a list":        head + `{"k":"hits","state":["waiting"],"seen":"1-9","rules":["auto.a-query"]}]}`,
		"hits with a number":                 head + `{"k":"hits","state":"waiting","n":12,"rules":["auto.a-query"]}]}`,
		"hits with no range":                 head + `{"k":"hits","state":"waiting","rules":["auto.a-query"]}]}`,
		"hits with a family":                 head + `{"k":"hits","state":"waiting","seen":"1-9","family":"sqli","rules":["auto.a-query"]}]}`,
		"hits with a place":                  head + `{"k":"hits","state":"waiting","seen":"1-9","where":"query","rules":["auto.a-query"]}]}`,
		"hits with a range that is a number": head + `{"k":"hits","state":"waiting","seen":7,"rules":["auto.a-query"]}]}`,
		"hits with a range and a number":     head + `{"k":"hits","state":"waiting","seen":"1-9","n":7,"rules":["auto.a-query"]}]}`,
		"hits with an unknown range":         head + `{"k":"hits","state":"waiting","seen":"7","wrong":"0","rules":["auto.a-query"]}]}`,
		"hits with a day":                    head + `{"k":"hits","state":"waiting","seen":"1-9","day":"2026-12-06","rules":["auto.a-query"]}]}`,
		"a miss with a state":                head + strings.Replace(miss, `"n":3`, `"n":3,"state":"waiting"`, 1) + `]}`,
		"a usage record in the list":         head + usage + `]}`,
		"something after the list":           head + miss + `],"more":1}`,
		"usage with records":                 strings.Replace(usage, `}`, `,"records":[]}`, 1),
		"usage with a host":                  strings.Replace(usage, `}`, `,"host":"www.fixture.example"}`, 1),
		"usage with no age":                  strings.Replace(usage, `,"age":"30"`, ``, 1),
		"usage of another os":                strings.Replace(usage, `linux`, `plan9`, 1),
		"usage with a server version":        strings.Replace(usage, `nginx`, `nginx/1.24.0`, 1),
		"usage with an age in days":          strings.Replace(usage, `"30"`, `"31"`, 1),
		"usage age as a number":              strings.Replace(usage, `"30"`, `30`, 1),
		"another message kind":               strings.Replace(usage, `"usage"`, `"miss"`, 1),
		"message kind a number":              strings.Replace(usage, `"usage"`, `1`, 1),
	} {
		if b, u, err := Parse([]byte(text), v); err == nil {
			t.Errorf("%s: read as %+v %+v", name, b, u)
		}
		// Padded, it is refused the same.
		if padded, err := Pad([]byte(text)); err == nil {
			if _, _, err := Parse(padded, v); err == nil {
				t.Errorf("%s, padded: read", name)
			}
		}
	}
	// A word outside the vocabulary is refused only by a reader that has
	// the vocabulary.
	other := head + strings.Replace(miss, `W' OR`, `fixture' OR`, 1) + `]}`
	if _, err := Decode([]byte(other), v); err == nil {
		t.Error("a word outside the vocabulary was read")
	}
	if _, err := Decode([]byte(other), nil); err != nil {
		t.Errorf("with no vocabulary: %v", err)
	}
}

// FuzzDecode: the reader never panics on any bytes, and what it reads it
// writes back to the same message.
func FuzzDecode(f *testing.F) {
	v := fixtureVocabulary()
	plain, err := fixtureBatch().Encode(v)
	if err != nil {
		f.Fatal(err)
	}
	usage, err := (&Usage{OS: "windows", Product: "1.0.0", Rules: "update", Server: "iis", Age: "more"}).Encode()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range [][]byte{
		nil, plain, usage, bytes.TrimRight(plain, " "), []byte("{"), []byte(`{"v":2`), []byte(`{"v":2,"records":[{`), []byte(`{"v":2,"k":"usage"}`),
		[]byte(`{"v":2,"product":"1","pack":"u1","records":[[[[[[[[`), []byte(`{"v":2,"product":"\ud800","pack":"u1","records":[]}`),
		[]byte(`{"v":2,"product":"1","pack":"u1","records":[{"k":"hits","state":"held","seen":"1e9","wrong":"0","rules":["a"]}]}`),
		[]byte(`{"v":2,"product":"1","pack":"u1","records":[{"k":"hits","state":"waiting","seen":"0","wrong":"0","rules":["auto.a-query"]}]}`),
		[]byte(`{"v":2,"product":"1","pack":"u1","records":[{"k":"hits","state":"waiting","seen":"1-9","wrong":"0","rules":["auto.a-query"]},{"k":"hits","state":"WAITING","seen":"1-9","wrong":"0","rules":["auto.a-query"]}]}`),
		[]byte(`{"v":2,"product":"1","pack":"u1","records":[{"k":"hits","state":"waiting\u0000","seen":"1-9","wrong":"0","rules":["auto.a-query"]}]}`),
		[]byte("{\"v\":1,\"product\":\"1\",\"pack\":\"1\",\"records\":[{\"k\":\"wrong\",\"rule\":\"a\",\"where\":\"path\",\"shape\":\"\xff\"}]}"),
		bytes.Repeat([]byte("["), 4096), bytes.Repeat([]byte(`{"v":`), 2000), make([]byte, Large+1),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, vocab := range []*shape.Vocabulary{v, nil} {
			b, u, err := Parse(data, vocab)
			if err != nil {
				if b != nil || u != nil {
					t.Fatal("a message and an error")
				}
				continue
			}
			if (b == nil) == (u == nil) || len(data) > Large {
				t.Fatalf("read %d bytes as %v %v", len(data), b, u)
			}
			var again []byte
			if b != nil {
				again, err = b.Encode(vocab)
			} else {
				again, err = u.Encode()
			}
			if err != nil {
				t.Fatalf("what was read is not written: %v", err)
			}
			b2, u2, err := Parse(again, vocab)
			if err != nil || !reflect.DeepEqual(b, b2) || !reflect.DeepEqual(u, u2) {
				t.Fatalf("written and read again: %v", err)
			}
		}
	})
}

// The "pack" of a message is the published rules update and nothing else.
func TestPackName(t *testing.T) {
	for n, want := range map[uint64]string{0: "u0", 7: "u7", 1<<64 - 1: "u18446744073709551615"} {
		if got := PackName(n); got != want || !packOK(got) {
			t.Fatalf("PackName(%d) = %q", n, got)
		}
	}
}

// Records chosen by Size and Room make a batch that fits, to the last byte
// of room and no further.
func TestRoom(t *testing.T) {
	v := fixtureVocabulary()
	b := &Batch{Product: "1.0.0-beta.12", Pack: "u12"}
	room := Room(b.Product, b.Pack)
	used := 0
	for i := 0; ; i++ {
		r := Miss("near", "sqli", "query", strings.Repeat("'", 3+i%200)+"W", i+1)
		if used+r.Size()+1 > room {
			break
		}
		used += r.Size() + 1
		b.Records = append(b.Records, r)
	}
	if len(b.Records) < 50 {
		t.Fatalf("only %d records fit", len(b.Records))
	}
	plain, err := b.Encode(v)
	if err != nil || len(plain) != Large {
		t.Fatalf("a batch filled to its room: %d bytes, %v", len(plain), err)
	}
	// With what is left of the room filled and one byte more, it does not.
	last := &b.Records[len(b.Records)-1]
	last.Shape += strings.Repeat("'", room-used+2)
	if len(last.Shape) <= shape.Max {
		if _, err := b.Encode(v); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("a batch past its room: %v", err)
		}
	}
}

// Every state the host can be in on the hits of a pattern is one a record
// may name, written and read, and no other word is.
func TestHitsStates(t *testing.T) {
	head := `{"v":2,"product":"1.0.0","pack":"u12","records":[`
	for _, state := range []string{StateObserve, StateWaiting, StateRefuse, StateHeld} {
		for _, n := range []uint64{0, 1, 9, 10, 99, 100, MaxCount, 1 << 62} {
			r := Hits("auto.sqli-fixture-query", state, n, 0)
			if err := r.Check(nil); err != nil {
				t.Fatalf("%s, %d: %v", state, n, err)
			}
			b := &Batch{Product: "1.0.0", Pack: "u12", Records: []Record{r}}
			plain, err := b.Encode(nil)
			if err != nil {
				t.Fatalf("%s, %d: %v", state, n, err)
			}
			got, err := Decode(plain, nil)
			if err != nil || !reflect.DeepEqual(got, b) {
				t.Fatalf("%s, %d: read back as %+v, %v", state, n, got, err)
			}
		}
		text := head + `{"k":"hits","state":"` + state + `","seen":"1-9","wrong":"0","rules":["auto.sqli-fixture-query"]}]}`
		if b, err := Decode([]byte(text), nil); err != nil || len(b.Records) != 1 || b.Records[0] != Hits("auto.sqli-fixture-query", state, 7, 0) {
			t.Fatalf("%s: %+v, %v", state, b, err)
		}
	}
	for _, state := range []string{"", "on", "Waiting", "waiting ", " waiting", "wait", "observed", "refused", "hold", "observe,waiting"} {
		if err := Hits("auto.sqli-fixture-query", state, 7, 0).Check(nil); err == nil {
			t.Errorf("state %q passed the check", state)
		}
		text := head + `{"k":"hits","state":"` + state + `","seen":"1-9","wrong":"0","rules":["auto.sqli-fixture-query"]}]}`
		if _, err := Decode([]byte(text), nil); err == nil {
			t.Errorf("state %q was read", state)
		}
	}
	// Only a hits record has a state.
	if err := (Record{Kind: KindWrong, Rule: "sqli.a-query", Where: "query", Shape: "W'", State: StateWaiting}).Check(nil); err == nil {
		t.Error("a wrong refusal with a state passed the check")
	}
}

// A message names only what the project published. A family is one of the
// rule part of the version or "other"; the rule of a refusal marked as
// wrong is the id of a published pattern, of the release or of a rules
// update the reader knows, or "own"; the rule of a count is the id of an
// automated pattern. Anything else is refused, written or read.
func TestOnlyPublishedNames(t *testing.T) {
	v := fixtureVocabulary()
	for _, f := range Families() {
		if err := Miss("near", f, "query", "W'--", 1).Check(v); err != nil {
			t.Errorf("family %q: %v", f, err)
		}
	}
	if len(Families()) < 10 || !PublishedFamily("sqli") || PublishedFamily("other") || PublishedFamily("") {
		t.Fatalf("the families of the release: %v", Families())
	}
	for rec, want := range map[Record]bool{
		Miss("near", Other, "query", "W'--", 1):             true,
		Miss("near", "acme", "query", "W'--", 1):            false,
		Miss("near", "billing-export", "query", "W'--", 1):  false,
		Miss("near", "auto", "query", "W'--", 1):            false,
		Wrong("sqli.union-select-query", "query", "W'--"):   true,
		Wrong(Own, "query", "W'--"):                         true,
		Wrong("auto.sqli-fixture-query", "query", "W'--"):   true,
		Wrong("acme.billing-export", "query", "W'--"):       false,
		Wrong("sqli.acme-internal-query", "query", "W'--"):  false,
		Wrong("sqli", "query", "W'--"):                      false,
		Wrong("auto.", "query", "W'--"):                     false,
		Hits("auto.sqli-fixture-query", StateObserve, 1, 0): true,
		Hits("sqli.union-select-query", StateObserve, 1, 0): true,
		Hits(Own, StateObserve, 1, 0):                       true,
		Hits("acme.billing-export", StateObserve, 1, 0):     false,
		Hits("auto.UPPER", StateObserve, 1, 0):              false,
	} {
		if err := rec.Check(v); (err == nil) != want {
			t.Errorf("%+v: %v", rec, err)
		}
		b := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{rec}}
		plain, err := b.Encode(v)
		if (err == nil) != want {
			t.Errorf("%+v: written: %v", rec, err)
		}
		if err == nil {
			if _, err := Decode(plain, v); err != nil {
				t.Errorf("%+v: read: %v", rec, err)
			}
		}
	}
	// What a reader is handed is refused the same way.
	for _, plain := range []string{
		`{"v":2,"product":"1.0.0","pack":"u1","records":[{"k":"miss","tier":"near","family":"acme","where":"query","shape":"W'--","n":1}]}`,
		`{"v":2,"product":"1.0.0","pack":"u1","records":[{"k":"wrong","tier":"marked","rule":"acme.billing-export","where":"query","shape":"W'--"}]}`,
		`{"v":2,"product":"1.0.0","pack":"u1","records":[{"k":"hits","state":"observe","seen":"1-9","wrong":"0","rules":["acme.billing-export"]}]}`,
	} {
		if _, err := Decode([]byte(plain), v); err == nil {
			t.Errorf("read: %s", plain)
		}
	}

	// The names of a rules update the project published, and the ids of
	// the automated update in force.
	names := Release().With([]string{"sqli.new-in-update-query", "auto.not-here", Own, "Bad Id"})
	if !names.Has("sqli.new-in-update-query") || !names.Has("sqli.union-select-query") || names.Has("acme.x") || names.Has(Own) || names.Has("Bad Id") {
		t.Fatal("the names with an update")
	}
	if names.Rule("sqli.new-in-update-query") != "sqli.new-in-update-query" || names.Rule("acme.billing-export") != Own || Release().Rule("sqli.new-in-update-query") != Own {
		t.Fatal("a rule is named by its id only when it is published")
	}
	if err := Wrong("sqli.new-in-update-query", "query", "W'--").CheckNames(v, names); err != nil {
		t.Fatal(err)
	}
	if err := Wrong("sqli.new-in-update-query", "query", "W'--").Check(v); err == nil {
		t.Fatal("an id of no release is accepted with no update")
	}
	b := &Batch{Product: "1.0.0", Pack: "u2", Names: names, Records: []Record{Wrong("sqli.new-in-update-query", "query", "W'--")}}
	plain, err := b.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseNames(plain, v, names); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(plain, v); err == nil {
		t.Fatal("a reader with no update accepts its id")
	}
	// With the automated update known, only its ids are automated ids.
	auto := names.WithAuto([]string{"auto.sqli-fixture-query", "sqli.not-auto"})
	if !auto.Has("auto.sqli-fixture-query") || auto.Has("auto.sqli-other-query") || auto.Has("sqli.not-auto") || !names.Has("auto.sqli-other-query") {
		t.Fatal("the ids of the automated update")
	}
	if auto.Rule("auto.sqli-other-query") != Own || Wrong("auto.sqli-other-query", "query", "W'--").CheckNames(v, auto) == nil {
		t.Fatal("an automated id of no update in force is named")
	}
	// The family a record names for a rule id.
	for rule, want := range map[string]string{
		"sqli.union-select-query": "sqli", "auto.xss-fixture-body": "xss", "acme.billing-export": Other,
		"auto.acme-thing": Other, "": Other, "sqli": "sqli",
	} {
		if got := FamilyOf(rule); got != want {
			t.Errorf("FamilyOf(%q) = %q, want %q", rule, got, want)
		}
	}
}

// The two lists are what the published rule part gives. When this fails
// the rule part changed: run "go generate ./telemetry/batch".
func TestPublishedListsAreCurrent(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	var part struct {
		Patterns []struct {
			ID string `json:"id"`
		} `json:"patterns"`
	}
	if err := json.Unmarshal(raw, &part); err != nil {
		t.Fatal(err)
	}
	ids, families := map[string]bool{}, map[string]bool{}
	for _, p := range part.Patterns {
		ids[p.ID] = true
		families[rulematch.Family(p.ID)] = true
		if !Release().Has(p.ID) || !PublishedFamily(rulematch.Family(p.ID)) {
			t.Fatalf("%q is not in the lists: run \"go generate ./telemetry/batch\"", p.ID)
		}
	}
	if len(ids) != len(strings.Fields(releaseRules)) || len(families) != len(Families()) || len(ids) < 100 {
		t.Fatalf("%d ids and %d families in the rule part, %d and %d in the lists: run \"go generate ./telemetry/batch\"",
			len(ids), len(families), len(strings.Fields(releaseRules)), len(Families()))
	}
}

// The count of a pattern leaves as the range it lies in, one of four, and
// never as the number.
func TestHitsRanges(t *testing.T) {
	for n, want := range map[uint64]string{
		0: "0", 1: "1-9", 9: "1-9", 10: "10-99", 99: "10-99", 100: "100+", 12345: "100+", 1 << 63: "100+",
	} {
		r := Hits("auto.sqli-fixture-query", StateObserve, n, 0)
		if r.Seen != want || r.N != 0 || Seen(n) != want {
			t.Errorf("%d: %+v, want the range %q and no number", n, r, want)
		}
		b := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{r}}
		plain, err := b.Encode(nil)
		if err != nil {
			t.Fatal(err)
		}
		text := string(bytes.TrimRight(plain, " "))
		if !strings.Contains(text, `"seen":"`+want+`"`) || strings.Contains(text, `"n"`) {
			t.Errorf("%d: written as %s", n, text)
		}
	}
	for seen, floor := range map[string]int{SeenNone: 0, SeenFew: 1, SeenTens: 10, SeenHundreds: 100, "": -1, "7": -1, "1-99": -1, "100": -1} {
		if SeenFloor(seen) != floor {
			t.Errorf("SeenFloor(%q) = %d", seen, SeenFloor(seen))
		}
	}
}

// The shape of a miss is dense: only such a value is recorded, so a reader
// refuses a miss whose shape is valid and is not. The shape of a refusal
// marked as wrong is that of what was refused, dense or not.
func TestMissShapeIsDense(t *testing.T) {
	v := fixtureVocabulary()
	for sh, dense := range map[string]bool{"W' OR W='W": true, "W W W": false, "W": false, "W.W@W.W": false, "9-9-9": false} {
		err := Miss("near", "sqli", "query", sh, 1).Check(v)
		if dense && err != nil || !dense && err == nil {
			t.Errorf("a miss of the shape %q: %v", sh, err)
		}
		if !dense && !strings.Contains(fmt.Sprint(err), "not dense") {
			t.Errorf("a miss of the shape %q: %v", sh, err)
		}
		// With no vocabulary a reader cannot tell, and checks the alphabet.
		if err := Miss("near", "sqli", "query", sh, 1).Check(nil); err != nil {
			t.Errorf("a miss of the shape %q with no vocabulary: %v", sh, err)
		}
	}
	b := &Batch{Product: "1.0.0", Pack: "u12", Records: []Record{Miss("near", "sqli", "query", "W W W", 1)}}
	if _, err := b.Encode(v); err == nil {
		t.Error("a batch with a miss that is not dense was encoded")
	}
	// One limit: the largest count is a count a record holds.
	if err := Miss("near", "sqli", "query", "W' OR W='W", MaxCount).Check(v); err != nil {
		t.Errorf("a miss with the largest count: %v", err)
	}
}

// A miss names its place, and beside it only what the format has for that
// place: the type of a body, the kind of a header. In the path and in a
// header only a shape that a kept word makes dense is a miss: those values
// are full of marks in normal use.
func TestMissPlaces(t *testing.T) {
	v := shape.Product()
	const worded, marks = "/etc/passwd", "W/W,W/W;W=9.9,*/*;W=9.9"
	for _, c := range []struct {
		rec  Record
		ok   bool
		text string
	}{
		{Miss("near", "sqli", "query", worded, 1), true, `"where":"query","shape"`},
		{Miss("near", "traversal", "path", worded, 1), true, `"where":"path","shape"`},
		{Miss("near", "traversal", "path", marks, 1), false, ""},
		{MissIn("near", "sqli", "body", "json", marks, 1), true, `"where":"body","body":"json","shape"`},
		{MissIn("near", "sqli", "body", "pdf", marks, 1), false, ""},
		{Miss("near", "sqli", "body", marks, 1), false, ""},
		{MissIn("proven", "scanner", "header", "user-agent", "sqlmap/9.9", 2), true, `"where":"header","header":"user-agent","shape"`},
		{MissIn("near", "scanner", "header", "cookie", worded, 2), true, `"header":"cookie"`},
		{MissIn("near", "scanner", "header", "x-forwarded-for", worded, 2), false, ""},
		{MissIn("near", "scanner", "header", "other", marks, 2), false, ""},
		{Miss("near", "scanner", "header", worded, 2), false, ""},
		{Record{Kind: KindMiss, Tier: "near", Family: "sqli", Where: "query", Body: "json", Shape: worded, N: 1}, false, ""},
		{Record{Kind: KindMiss, Tier: "near", Family: "sqli", Where: "body", Body: "json", Header: "cookie", Shape: worded, N: 1}, false, ""},
	} {
		err := c.rec.Check(v)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.rec, err)
			continue
		}
		if !c.ok {
			continue
		}
		b := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{c.rec}}
		plain, err := b.Encode(v)
		if err != nil || !strings.Contains(string(plain), c.text) {
			t.Errorf("%+v: written as %s, %v", c.rec, bytes.TrimRight(plain, " "), err)
			continue
		}
		back, err := Decode(plain, v)
		if err != nil || len(back.Records) != 1 || back.Records[0] != c.rec {
			t.Errorf("%+v: read back as %+v, %v", c.rec, back, err)
		}
	}
	head := `{"v":2,"product":"1.0.0","pack":"u1","records":[`
	for name, rec := range map[string]string{
		"a body type on a miss in the query":   `{"k":"miss","tier":"near","family":"sqli","where":"query","body":"json","shape":"/etc/passwd","n":1}`,
		"no body type on a miss in a body":     `{"k":"miss","tier":"near","family":"sqli","where":"body","shape":"/etc/passwd","n":1}`,
		"a header name on a miss in a header":  `{"k":"miss","tier":"near","family":"sqli","where":"header","header":"x-note","shape":"/etc/passwd","n":1}`,
		"a header kind on a miss in the path":  `{"k":"miss","tier":"near","family":"sqli","where":"path","header":"other","shape":"/etc/passwd","n":1}`,
		"a wrong refusal with no tier":         `{"k":"wrong","rule":"own","where":"query","shape":"W'--"}`,
		"a wrong refusal of another tier":      `{"k":"wrong","tier":"sure","rule":"own","where":"query","shape":"W'--"}`,
		"a likely wrong refusal in a header":   `{"k":"wrong","tier":"likely","rule":"own","where":"header","shape":"W'--"}`,
		"a wrong refusal with a count":         `{"k":"wrong","tier":"likely","rule":"own","where":"query","shape":"W'--","n":2}`,
		"hits with no range of wrong refusals": `{"k":"hits","state":"refuse","seen":"1-9","rules":["own"]}`,
		"hits of a rule that matched nothing":  `{"k":"hits","state":"refuse","seen":"0","wrong":"0","rules":["own"]}`,
		"hits of a rule that waits":            `{"k":"hits","state":"waiting","seen":"1-9","wrong":"0","rules":["sqli.union-select-query"]}`,
		"hits with a number":                   `{"k":"hits","state":"refuse","seen":"1-9","wrong":"3","rules":["own"]}`,
	} {
		if b, err := Decode([]byte(head+rec+`]}`), v); err == nil {
			t.Errorf("%s: read as %+v", name, b)
		}
	}
	for media, want := range map[string]string{
		"application/x-www-form-urlencoded": "form", "application/json": "json", "application/ld+json": "json",
		"text/xml": "xml", "application/soap+xml": "xml", "multipart/form-data": "multipart", "text/plain": "text",
		"application/octet-stream": "other", "": "other", "text/html": "other",
	} {
		if got := BodyType(media); got != want || !oneOf(got, BodyTypes...) {
			t.Errorf("BodyType(%q) = %q", media, got)
		}
	}
	for name, want := range map[string]string{"cookie": "cookie", "user-agent": "user-agent", "referer": "referer", "x-note": "other", "": "other",
		// A header name is the same in any case of its ASCII letters, and
		// in those only.
		"User-Agent": "user-agent", "COOKIE": "cookie", "Referer": "referer", "ReFeReR": "referer", "user_agent": "other", "cooKie": "cookie", "cooKie ": "other",
		"\u212aookie": "other", "user-agent\u017f": "other"} {
		if got := HeaderKind(name); got != want || !oneOf(got, HeaderKinds...) {
			t.Errorf("HeaderKind(%q) = %q", name, got)
		}
	}
}

// The two tiers of a wrong refusal, and the day's record of a rule: any
// published rule or "own", what the host does on it, and two ranges.
func TestWrongTiersAndRuleRecords(t *testing.T) {
	v := shape.Product()
	for rec, ok := range map[Record]bool{
		Wrong("sqli.union-select-query", "header", "W'--"):           true,
		Likely("sqli.union-select-query", "body", "W'--"):            true,
		Likely(Own, "query", "W'--"):                                 true,
		Likely(Own, "path", "W'--"):                                  false,
		Likely("acme.billing-export", "query", "W'--"):               false,
		Wrong("sqli.quote-operator", "query", "W'--"):                true,
		Hits("sqli.union-select-query", StateRefuse, 120, 3):         true,
		Hits("traversal.rooted-file", StateObserve, 5, 0):            true,
		Hits(Own, StateRefuse, 5, 12):                                true,
		Hits("sqli.union-select-query", StateRefuse, 0, 0):           false,
		Hits("sqli.union-select-query", StateHeld, 3, 0):             false,
		Hits("acme.billing-export", StateRefuse, 3, 0):               false,
		Hits("auto.sqli-fixture-query", StateHeld, 0, 0):             true,
		Hits("auto.sqli-fixture-query", StateWaiting, 2, 1):          true,
		{Kind: KindHits, Rule: Own, State: StateRefuse, Seen: "1-9"}: false,
	} {
		if err := rec.Check(v); (err == nil) != ok {
			t.Errorf("%+v: %v", rec, err)
		}
	}
	b := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{Likely(Own, "body", "W'--"), Hits(Own, StateRefuse, 5, 12)}}
	plain, err := b.Encode(v)
	want := `{"v":2,"product":"1.0.0","pack":"u1","records":[{"k":"wrong","tier":"likely","rule":"own","where":"body","shape":"W'--"},{"k":"hits","state":"refuse","seen":"1-9","wrong":"10-99","rules":["own"]}]}`
	if err != nil || string(bytes.TrimRight(plain, " ")) != want {
		t.Fatalf("written as\n%s\n%v, want\n%s", bytes.TrimRight(plain, " "), err, want)
	}
}

// The day's records of the rules fit in the messages they are given room
// in, with room to grow. They are counted the way that takes the most
// room: under the longest product version and update number a message can
// name, and spread evenly over every state and pair of ranges a rule can
// have, so that each message names every one of them. The rules of the
// release, the shape rules and "own" take at most four fifths of the room
// of RuleBatches messages: the test fails when a fifth is no longer free.
// RuleRecords records with ids of the longest length a record may have fit
// in them, and it is the most that are sure to.
func TestRuleRecordsFitWithRoomToGrow(t *testing.T) {
	room := Room(strings.Repeat("v", 64), "u"+strings.Repeat("9", 20))
	var published, all [][3]string
	heads := 0
	for _, state := range []string{StateObserve, StateWaiting, StateRefuse, StateHeld} {
		for _, seen := range []string{SeenNone, SeenFew, SeenTens, SeenHundreds} {
			for _, wrong := range []string{SeenNone, SeenFew, SeenTens, SeenHundreds} {
				all = append(all, [3]string{state, seen, wrong})
				heads += len(marshalHits(Record{Kind: KindHits, State: state, Seen: seen, Wrong: wrong}, []string{}))
				if seen != SeenNone && (state == StateObserve || state == StateRefuse) {
					published = append(published, [3]string{state, seen, wrong})
				}
			}
		}
	}
	// messages is how many messages the records of ids take, and used the
	// bytes of records in them.
	messages := func(ids []string, groups [][3]string) (n, used int) {
		fit := FitIn(room)
		n = 1
		for i, id := range ids {
			g := groups[i%len(groups)]
			r := Record{Kind: KindHits, Rule: id, State: g[0], Seen: g[1], Wrong: g[2]}
			if err := r.Check(nil); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			if !fit.Add(r) {
				used += room - fit.Left()
				fit, n = FitIn(room), n+1
				if !fit.Add(r) {
					t.Fatalf("%s fits in no message", id)
				}
			}
		}
		return n, used + room - fit.Left()
	}
	ids := append(append(ReleaseRules(), ShapeRules()...), Own)
	if len(ids) < 1000 {
		t.Fatalf("%d published rules", len(ids))
	}
	n, used := messages(ids, published)
	if n > RuleBatches {
		t.Fatalf("the records of %d rules take %d messages, and the bound is %d", len(ids), n, RuleBatches)
	}
	if most := RuleBatches * room * 4 / 5; used > most {
		t.Fatalf("the records of %d rules take %d bytes: less than a fifth of the %d bytes of %d messages is free", len(ids), used, RuleBatches*room, RuleBatches)
	}
	// The longest id a record may have, of a pattern an automated update
	// brought: such a pattern has every state and range.
	const longest = 64
	long := func(count int) (ids []string) {
		for i := 0; i < count; i++ {
			n := strconv.Itoa(i)
			ids = append(ids, "auto.sqli-"+strings.Repeat("a", longest-len("auto.sqli-")-len(n))+n)
		}
		return ids
	}
	if !ruleOK(long(1)[0]) || ruleOK(long(1)[0]+"a") {
		t.Fatalf("%d bytes is not the longest id", longest)
	}
	// In a message that names every state and pair of ranges, each id
	// takes its bytes, two quotes and a comma.
	if sure := RuleBatches * ((room - heads) / (longest + 3)); sure != RuleRecords {
		t.Fatalf("%d records with the longest ids are sure to fit in %d messages, and RuleRecords is %d", sure, RuleBatches, RuleRecords)
	}
	if n, _ := messages(long(RuleRecords), all); n > RuleBatches {
		t.Fatalf("%d rule records take %d messages, and the bound is %d", RuleRecords, n, RuleBatches)
	}
	// As many again do not: the bound on the messages is what holds, and
	// the sender keeps it (internal/agent).
	if n, _ := messages(long(2*RuleRecords), all); n <= RuleBatches {
		t.Fatalf("%d rule records take %d messages", 2*RuleRecords, n)
	}
	t.Logf("%d rules: %d messages, %d of %d bytes (%d%% free); %d records with the longest ids: %d messages",
		len(ids), n, used, RuleBatches*room, 100-100*used/(RuleBatches*room), RuleRecords, func() int { n, _ := messages(long(RuleRecords), all); return n }())
}

// A message is written and counted the same way: what Fit says fits is at
// most Large bytes, and what it says does not fit would not.
func TestFitCountsWhatIsWritten(t *testing.T) {
	product, pack := "1.0.0", "u12"
	fit := FitIn(Room(product, pack))
	b := &Batch{Product: product, Pack: pack, Names: Release()}
	ids := append(ReleaseRules(), ShapeRules()...)
	states := []string{StateObserve, StateRefuse}
	ranges := []string{SeenFew, SeenTens, SeenHundreds}
	var last Record
	for i := 0; ; i++ {
		r := Record{Kind: KindHits, Rule: ids[i], State: states[i%2], Seen: ranges[i%3], Wrong: ranges[i/3%3]}
		if i%50 == 0 {
			r = Likely(Own, WhereQuery, "W' OR 9=9")
		}
		if !fit.Add(r) {
			last = r
			break
		}
		b.Records = append(b.Records, r)
	}
	plain, err := b.Encode(nil)
	if err != nil || len(plain) != Large {
		t.Fatalf("what fits: %d bytes, %v", len(plain), err)
	}
	// Each record is counted with the comma after it, which the last one
	// does not have.
	if text := bytes.TrimRight(plain, " "); Large-len(text) != fit.Left()+1 {
		t.Fatalf("%d bytes are free, and %d were counted as left", Large-len(text), fit.Left())
	}
	back, err := Decode(plain, nil)
	if err != nil || len(back.Records) != len(b.Records) {
		t.Fatalf("read back %v", err)
	}
	// Each rule comes back with its own state and ranges.
	got := map[string]Record{}
	for _, r := range back.Records {
		if r.Kind == KindHits {
			got[r.Rule] = r
		}
	}
	for _, r := range b.Records {
		if r.Kind == KindHits && got[r.Rule] != r {
			t.Fatalf("%s: read back %+v, written %+v", r.Rule, got[r.Rule], r)
		}
	}
	b.Records = append(b.Records, last)
	if _, err := b.Encode(nil); err != ErrTooLarge {
		t.Fatalf("with the record that did not fit: %v", err)
	}
}

// A list of rules is read strictly.
func TestHitsListIsReadStrictly(t *testing.T) {
	head := `{"v":2,"product":"1","pack":"u1","records":[`
	for what, rec := range map[string]string{
		"no list":             `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0"}`,
		"an empty list":       `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":[]}`,
		"a rule and a list":   `{"k":"hits","rule":"own","state":"refuse","seen":"1-9","wrong":"0","rules":["own"]}`,
		"a string":            `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":"own"}`,
		"a number in it":      `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["own",7]}`,
		"a list in it":        `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":[["own"]]}`,
		"a rule twice":        `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["own","own"]}`,
		"an unpublished rule": `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["own","acme.billing-export"]}`,
		"something after it":  `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["own"]"x"}`,
	} {
		if _, err := Decode([]byte(head+rec+`]}`), nil); err == nil {
			t.Errorf("%s: read", what)
		}
	}
	b, err := Decode([]byte(head+`{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["own","sqli.quote-operator"]}]}`), nil)
	if err != nil || len(b.Records) != 2 || b.Records[1] != (Record{Kind: KindHits, Rule: "sqli.quote-operator", State: StateRefuse, Seen: SeenFew, Wrong: SeenNone}) {
		t.Fatalf("two rules: %+v, %v", b, err)
	}
}
