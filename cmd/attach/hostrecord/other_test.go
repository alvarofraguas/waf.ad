package hostrecord

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"web-edge-agent/internal/attach"
)

func otherFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestListenLine(t *testing.T) {
	for _, c := range []struct {
		line         string
		public, loop uint16
		moved        string
		recorded, lo string
	}{
		{"Listen 80", 80, 8080, "Listen 127.0.0.1:8080", "0.0.0.0:80", "127.0.0.1:8080"},
		{"listen 0.0.0.0:443 https", 443, 8443, "listen 127.0.0.1:8443 https", "0.0.0.0:443", "127.0.0.1:8443"},
		{"Listen 192.0.2.10:80", 80, 8080, "Listen 127.0.0.1:8080", "192.0.2.10:80", "127.0.0.1:8080"},
		{"\tlisten       80;", 80, 8080, "\tlisten       127.0.0.1:8080;", "0.0.0.0:80", "127.0.0.1:8080"},
		{"    listen *:80 default_server; # site", 80, 8080, "    listen 127.0.0.1:8080 default_server; # site", "0.0.0.0:80", "127.0.0.1:8080"},
		{"listen [::]:443 ssl;", 443, 8443, "listen [::1]:8443 ssl;", "[::]:443", "[::1]:8443"},
		{`    <Connector port="8080" protocol="HTTP/1.1" redirectPort="8443" />`, 8080, 18080,
			`    <Connector port="18080" address="127.0.0.1" protocol="HTTP/1.1" redirectPort="8443" />`, "0.0.0.0:8080", "127.0.0.1:18080"},
		{`<Connector address="192.0.2.10" port='8080' proxyPort="80"/>`, 8080, 18080,
			`<Connector address="127.0.0.1" port='18080' proxyPort="80"/>`, "192.0.2.10:8080", "127.0.0.1:18080"},
		{`<Connector port="8080" address="0.0.0.0"/>`, 8080, 18080,
			`<Connector port="18080" address="127.0.0.1"/>`, "0.0.0.0:8080", "127.0.0.1:18080"},
	} {
		moved, move, err := ListenLine(c.line, c.public, "svc", c.loop)
		if err != nil || moved != c.moved || move.Recorded.String() != c.recorded || move.Loopback.String() != c.lo {
			t.Errorf("%q: %q, %+v, %v", c.line, moved, move, err)
		}
	}
	for _, line := range []string{
		"Listen 127.0.0.1:80",              // already on loopback
		"Listen 81",                        // another port
		"Listen www.example.test:80",       // a name, not an address
		"listen unix:/var/run/nginx.sock;", // not a port
		"ServerName www.example.test:80",   // not a listen line
		"# Listen 80",                      // a comment
		`<Connector port="80" address="127.0.0.1"/>`,
		`<Connector port="80" port="80"/>`,
		`<Connector redirectPort="80"/>`,
		"",
		"Listen 80\nListen 81",
	} {
		if moved, _, err := ListenLine(line, 80, "svc", 8080); !errors.Is(err, attach.ErrNotAttachable) {
			t.Errorf("%q was accepted as %q (%v)", line, moved, err)
		}
	}
	// The loopback port is not the public one.
	if _, _, err := ListenLine("Listen 80", 80, "svc", 80); !errors.Is(err, attach.ErrNotAttachable) {
		t.Errorf("loopback port 80 for public port 80: %v", err)
	}
}

func reader(files map[string][]byte) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return data, nil
	}
}

func utf16le(text []byte) []byte {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(string(text))) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// For each recorded configuration: only the named line changes, the line
// endings and the encoding stay, and the way back is byte for byte.
func TestOtherEditIsOneLineAndReversible(t *testing.T) {
	httpd, nginx, tomcat := otherFixture(t, "other-httpd.conf"), otherFixture(t, "other-nginx.conf"), otherFixture(t, "other-tomcat-server.xml")
	if !bytes.Contains(httpd, []byte("\r\n")) || bytes.Contains(nginx, []byte("\r")) || bytes.HasSuffix(tomcat, []byte("\n")) {
		t.Fatal("the fixtures lost their line endings")
	}
	const tomcatLine = `<Connector port="8080" protocol="HTTP/1.1" connectionTimeout="20000" redirectPort="8443" />`
	for name, c := range map[string]struct {
		data            []byte
		entry           []string
		public, loop    uint16
		held, wantMoved string
	}{
		"httpd CRLF": {httpd, []string{`C:\Apache24\conf\httpd.conf`, "Listen 80", "Apache2.4"}, 80, 8080, "Listen 80", "Listen 127.0.0.1:8080"},
		"httpd LF":   {bytes.ReplaceAll(httpd, []byte("\r\n"), []byte("\n")), []string{`C:\Apache24\conf\httpd.conf`, "Listen 80", "Apache2.4"}, 80, 8080, "Listen 80", "Listen 127.0.0.1:8080"},
		"httpd UTF-8 BOM": {append([]byte{0xef, 0xbb, 0xbf}, httpd...),
			[]string{`C:\Apache24\conf\httpd.conf`, "Listen 80", "Apache2.4"}, 80, 8080, "Listen 80", "Listen 127.0.0.1:8080"},
		"httpd UTF-16":  {utf16le(httpd), []string{`C:\Apache24\conf\httpd.conf`, "Listen 80", "Apache2.4"}, 80, 8080, "Listen 80", "Listen 127.0.0.1:8080"},
		"nginx LF, tab": {nginx, []string{`C:\nginx\conf\nginx.conf`, "listen       80;", "nginx"}, 80, 8080, "\tlisten       80;", "\tlisten       127.0.0.1:8080;"},
		"nginx CRLF":    {bytes.ReplaceAll(nginx, []byte("\n"), []byte("\r\n")), []string{`C:\nginx\conf\nginx.conf`, "listen       80;", "nginx"}, 80, 8080, "\tlisten       80;", "\tlisten       127.0.0.1:8080;"},
		"tomcat": {tomcat, []string{`C:\Program Files\Apache Software Foundation\Tomcat 10.1\conf\server.xml`, tomcatLine, "Tomcat10"}, 8080, 18080,
			"    " + tomcatLine, `    <Connector port="18080" address="127.0.0.1" protocol="HTTP/1.1" connectionTimeout="20000" redirectPort="8443" />`},
	} {
		t.Run(name, func(t *testing.T) {
			lists := map[string][]string{ListenLinePrefix + itoa(c.public): c.entry}
			rec, err := BuildOther("web-01", lists, []PortPair{{c.public, c.loop}}, reader(map[string][]byte{c.entry[0]: c.data}))
			if err != nil {
				t.Fatal(err)
			}
			p := rec.Ports[0]
			if p.Line != c.held || p.SHA256 != SumHex(c.data) || p.Service != c.entry[2] || p.File != c.entry[0] || p.Loopback != "127.0.0.1:"+itoa(c.loop) {
				t.Fatalf("record %+v", p)
			}
			f := rec.Files()[0]
			moved, err := f.ToLoopback(c.data)
			if err != nil {
				t.Fatal(err)
			}
			enc := detect(c.data)
			if detect(moved) != enc {
				t.Fatal("the encoding changed")
			}
			// Every byte outside the one line is where it was.
			at := bytes.Index(c.data, enc.encode(c.held))
			oldLen, newLen := len(enc.encode(c.held)), len(enc.encode(c.wantMoved))
			if at < 0 || !bytes.Equal(moved[:at], c.data[:at]) || !bytes.Equal(moved[at+newLen:], c.data[at+oldLen:]) ||
				!bytes.Equal(moved[at:at+newLen], enc.encode(c.wantMoved)) {
				t.Fatalf("the edit is not the one line:\n%q", moved)
			}
			if is, err := f.Moved(c.data); err != nil || is {
				t.Fatalf("the recorded file: moved %v, %v", is, err)
			}
			if is, err := f.Moved(moved); err != nil || !is {
				t.Fatalf("the edited file: moved %v, %v", is, err)
			}
			back, err := f.ToRecorded(moved)
			if err != nil || !bytes.Equal(back, c.data) || SumHex(back) != p.SHA256 {
				t.Fatalf("the restore is not byte-identical: %v", err)
			}

			// A change outside the agent's own edit, in either state.
			for _, changed := range [][]byte{append(bytes.Clone(c.data), enc.encode("# x\n")...), append(bytes.Clone(moved), enc.encode("# x\n")...)} {
				if _, err := f.Moved(changed); !errors.Is(err, ErrFileDrift) {
					t.Fatalf("a changed file: %v", err)
				}
				if _, err := f.ToLoopback(changed); !errors.Is(err, ErrFileDrift) {
					t.Fatalf("a changed file was edited: %v", err)
				}
				if _, err := f.ToRecorded(changed); !errors.Is(err, ErrFileDrift) {
					t.Fatalf("a changed file was restored: %v", err)
				}
			}
		})
	}
}

func itoa(n uint16) string {
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestBuildOtherRefuses(t *testing.T) {
	httpd := otherFixture(t, "other-httpd.conf")
	const path = `C:\Apache24\conf\httpd.conf`
	entry := []string{path, "Listen 80", "Apache2.4"}
	build := func(data []byte, lists map[string][]string, pairs ...PortPair) error {
		_, err := BuildOther("web-01", lists, pairs, reader(map[string][]byte{path: data}))
		return err
	}
	lists := map[string][]string{"listen-line:80": entry}
	if err := build(httpd, lists, PortPair{80, 8080}); err != nil {
		t.Fatal(err)
	}
	twice := append(bytes.Clone(httpd), "Listen 80\r\n"...)
	absent := bytes.Replace(httpd, []byte("\r\nListen 80\r\n"), []byte("\r\nListen 8000\r\n"), 1)
	for name, err := range map[string]error{
		"the line twice":             build(twice, lists, PortPair{80, 8080}),
		"the line absent":            build(absent, lists, PortPair{80, 8080}),
		"the loopback line is there": build(append(bytes.Clone(httpd), "Listen 127.0.0.1:8080\r\n"...), lists, PortPair{80, 8080}),
	} {
		if !errors.Is(err, attach.ErrNotAttachable) || !errors.Is(err, ErrLineCount) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"no listen line in the pack":  build(httpd, map[string][]string{}, PortPair{80, 8080}),
		"another port's line":         build(httpd, lists, PortPair{443, 8443}),
		"two values":                  build(httpd, map[string][]string{"listen-line:80": entry[:2]}, PortPair{80, 8080}),
		"a relative path":             build(httpd, map[string][]string{"listen-line:80": {`conf\httpd.conf`, "Listen 80", "Apache2.4"}}, PortPair{80, 8080}),
		"a network path":              build(httpd, map[string][]string{"listen-line:80": {`\\fs\share\httpd.conf`, "Listen 80", "Apache2.4"}}, PortPair{80, 8080}),
		"a service name with a quote": build(httpd, map[string][]string{"listen-line:80": {path, "Listen 80", `Apache" & x`}}, PortPair{80, 8080}),
		"a file that is missing":      build(httpd, map[string][]string{"listen-line:80": {`C:\other.conf`, "Listen 80", "Apache2.4"}}, PortPair{80, 8080}),
		"not a listen line":           build(httpd, map[string][]string{"listen-line:80": {path, "ServerName www.example.test:80", "Apache2.4"}}, PortPair{80, 8080}),
	} {
		if !errors.Is(err, attach.ErrNotAttachable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Two ports of one server in one file: one hash, one edit, one way back.
func TestOtherTwoPortsOneFile(t *testing.T) {
	const path = `C:\Apache24\conf\httpd.conf`
	data := bytes.Replace(otherFixture(t, "other-httpd.conf"), []byte("Listen 80\r\n"), []byte("Listen 80\r\nListen 443 https\r\n"), 1)
	lists := map[string][]string{
		"listen-line:80":  {path, "Listen 80", "Apache2.4"},
		"listen-line:443": {path, "Listen 443 https", "Apache2.4"},
	}
	rec, err := BuildOther("web-01", lists, []PortPair{{80, 8080}, {443, 8443}}, reader(map[string][]byte{path: data}))
	if err != nil {
		t.Fatal(err)
	}
	files := rec.Files()
	if len(files) != 1 || len(files[0].Ports) != 2 {
		t.Fatalf("files %+v", files)
	}
	moved, err := files[0].ToLoopback(data)
	if err != nil || !strings.Contains(string(moved), "\r\nListen 127.0.0.1:8080\r\nListen 127.0.0.1:8443 https\r\n") {
		t.Fatalf("%q, %v", moved, err)
	}
	// Half of the agent's edit is not a state the agent leaves.
	half := bytes.Replace(moved, []byte("Listen 127.0.0.1:8443 https"), []byte("Listen 443 https"), 1)
	if _, err := files[0].Moved(half); !errors.Is(err, ErrFileDrift) {
		t.Fatalf("a half-moved file: %v", err)
	}
	if back, err := files[0].ToRecorded(moved); err != nil || !bytes.Equal(back, data) {
		t.Fatalf("restore: %v", err)
	}
	if got := rec.PortMap(); len(got) != 2 || got[80] != 8080 || got[443] != 8443 {
		t.Fatalf("port map %v", got)
	}
}

func TestOtherRecordFile(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "httpd.conf")
	data := otherFixture(t, "other-httpd.conf")
	if err := os.WriteFile(conf, data, 0o640); err != nil {
		t.Fatal(err)
	}
	rec := OtherRecord{Kind: KindOther, Host: "web-01", Ports: []OtherPort{
		{Public: 80, File: conf, SHA256: SumHex(data), Line: "Listen 80", Service: "Apache2.4", Loopback: "127.0.0.1:8080"}}}
	if err := rec.Check(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*OtherRecord){
		"kind":            func(r *OtherRecord) { r.Kind = "" },
		"no port":         func(r *OtherRecord) { r.Ports = nil },
		"hash":            func(r *OtherRecord) { r.Ports[0].SHA256 = strings.ToUpper(r.Ports[0].SHA256) },
		"public loopback": func(r *OtherRecord) { r.Ports[0].Loopback = "192.0.2.1:8080" },
		"line":            func(r *OtherRecord) { r.Ports[0].Line = "Listen 81" },
		"service":         func(r *OtherRecord) { r.Ports[0].Service = "a\"b" },
		"path":            func(r *OtherRecord) { r.Ports[0].File = "httpd.conf" },
		"port twice":      func(r *OtherRecord) { r.Ports = append(r.Ports, r.Ports[0]) },
	} {
		bad := OtherRecord{Kind: rec.Kind, Host: rec.Host, Ports: append([]OtherPort(nil), rec.Ports...)}
		edit(&bad)
		if err := bad.Check(); !errors.Is(err, attach.ErrNotAttachable) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The file is replaced atomically and keeps its mode; nothing is left
	// beside it.
	f := rec.Files()[0]
	moved, err := f.ToLoopback(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteConfig(conf, moved); err != nil {
		t.Fatal(err)
	}
	got, _ := ReadConfig(conf)
	info, _ := os.Stat(conf)
	entries, _ := os.ReadDir(dir)
	if !bytes.Equal(got, moved) || !permIs(info.Mode(), 0o640) || len(entries) != 1 {
		t.Fatalf("after the write: mode %v, %d entries", info.Mode(), len(entries))
	}

	// What the scheduled check compares.
	for _, c := range []struct {
		attached bool
		content  []byte
		drift    bool
	}{
		{true, moved, false}, {false, data, false},
		{true, data, true}, {false, moved, true},
		{true, append(bytes.Clone(moved), '#'), true}, {false, append(bytes.Clone(data), '#'), true},
	} {
		os.WriteFile(conf, c.content, 0o640)
		expected, found, file := OtherStates(rec, c.attached, ReadConfig)
		if (expected != found) != c.drift || (file == conf) != c.drift || !strings.Contains(expected, conf) {
			t.Errorf("attached %v: expected %q, found %q, file %q", c.attached, expected, found, file)
		}
	}
	os.Remove(conf)
	if expected, found, file := OtherStates(rec, true, ReadConfig); expected == found || file != conf || !strings.Contains(found, "missing") {
		t.Errorf("a missing file: %q", found)
	}
}
