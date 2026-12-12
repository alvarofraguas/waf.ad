package frontdoor

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// The pages were recorded through the front door of the lab IIS host:
// IIS 10 with its default errorMode (DetailedLocalOnly) and an ASP.NET 4.8
// site with customErrors RemoteOnly.
func errorFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "errorpages", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestErrorDetail(t *testing.T) {
	for name, kind := range map[string]string{
		"iis-detailed-404.html":    detailIIS,
		"aspnet-detailed-404.html": detailASPNET,
		"aspnet-detailed-500.html": detailASPNET,
	} {
		if got := errorDetail([]byte(errorFixture(t, name))); got != kind {
			t.Errorf("%s: errorDetail = %q, want %q", name, got, kind)
		}
	}
	for _, body := range []string{
		"", `{"error":"not found"}`, "<html><body><h1>Page not found</h1></body></html>",
		"<p>Detailed Error Information: is a heading we use in our docs</p>",
		"<p>A Server Error in our shop</p>",
	} {
		if got := errorDetail([]byte(body)); got != "" {
			t.Errorf("errorDetail(%q) = %q, want none", body, got)
		}
	}
}

func gzipped(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func chunkedResponse(status, body string, headers ...string) []byte {
	var b strings.Builder
	b.WriteString("HTTP/1.1 " + status + "\r\nTransfer-Encoding: chunked\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	for len(body) > 0 {
		n := min(len(body), 1000)
		fmt.Fprintf(&b, "%x\r\n%s\r\n", n, body[:n])
		body = body[n:]
	}
	b.WriteString("0\r\n\r\n")
	return []byte(b.String())
}

// leaks reports what of the web server's detail a page still shows.
func leaks(body string) []string {
	var out []string
	for _, s := range []string{"8443", `inetpub`, "Physical Path", "Stack Trace", "Version Information", "Server Error in"} {
		if strings.Contains(body, s) {
			out = append(out, s)
		}
	}
	return out
}

// F-09: through the front door every request is local to IIS, so its
// detailed error pages reach every client. The front door reports them once
// per kind; error-generic sends a page of its own with the same status.
func TestErrorGenericChange(t *testing.T) {
	iis := errorFixture(t, "iis-detailed-404.html")
	asp404 := errorFixture(t, "aspnet-detailed-404.html")
	asp500 := errorFixture(t, "aspnet-detailed-500.html")
	html := "Content-Type: text/html; charset=utf-8"
	routes := func(s *site) {
		s.web.route("/iis", canned("404 Not Found", iis, html, "Server: Microsoft-IIS/10.0"))
		s.web.route("/asp404", canned("404 Not Found", asp404, html))
		s.web.route("/asp500", canned("500 Internal Server Error", asp500, html, "Set-Cookie: k=v; Path=/"))
		s.web.route("/gz", canned("500 Internal Server Error", gzipped(t, asp500), html, "Content-Encoding: gzip", "Vary: Accept-Encoding"))
		s.web.route("/chunked", chunkedResponse("404 Not Found", iis, html))
		s.web.route("/app404", canned("404 Not Found", `{"error":"no such order"}`, "Content-Type: application/json"))
		s.web.route("/mine", canned("404 Not Found", "<html><body><h1>Lost? Try the shop.</h1></body></html>", html))
		s.web.route("/ok", canned("200 OK", asp404, html))
		big := iis + strings.Repeat(" ", maxErrorPage)
		s.web.route("/big", canned("404 Not Found", big, html))
	}

	off := newSite(t, nil)
	routes(off)
	for i := 0; i < 2; i++ {
		r := off.do(srcA, get("/iis"))
		want(t, r, 404)
		if r.Body != iis {
			t.Fatalf("unarmed: the page changed (%d bytes, want %d)", len(r.Body), len(iis))
		}
	}
	if ev, ok := off.event(RuleErrorDetail); !ok || ev.Action != cases.AlertOnly || ev.Detail != detailIIS {
		t.Fatalf("response.error-detail = %+v, %v", ev, ok)
	}
	if n := off.count(RuleErrorDetail); n != 1 {
		t.Fatalf("reported %d times, want once per kind", n)
	}
	want(t, off.do(srcA, get("/asp500")), 500)
	if n := off.count(RuleErrorDetail); n != 2 {
		t.Fatalf("the ASP.NET page is another kind: %d reports, want 2", n)
	}

	a := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeErrorGeneric}
	})
	routes(a)
	for path, status := range map[string]int{"/iis": 404, "/asp404": 404, "/asp500": 500, "/gz": 500, "/chunked": 404} {
		r := a.do(srcA, get(path, "Accept-Encoding: gzip"))
		want(t, r, status)
		if l := leaks(r.Body); len(l) != 0 {
			t.Fatalf("%s: the page still shows %v", path, l)
		}
		if !strings.Contains(r.Body, fmt.Sprintf("<h1>%d ", status)) {
			t.Fatalf("%s: body %q", path, r.Body)
		}
		if ct := r.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("%s: Content-Type %q", path, ct)
		}
		if ce := r.Header.Get("Content-Encoding"); ce != "" {
			t.Fatalf("%s: Content-Encoding %q kept on the front door's page", path, ce)
		}
	}
	r := a.do(srcA, get("/asp500"))
	if r.Header.Get("Set-Cookie") == "" {
		t.Fatalf("the web server's other headers were dropped: %v", r.Header)
	}
	if r.Body != string(genericErrorPage(500, "Internal Server Error")) {
		t.Fatalf("body %q", r.Body)
	}
	// The site's own error pages, a success page, and a page too large to
	// hold pass as the web server sent them.
	for path, body := range map[string]string{
		"/app404": `{"error":"no such order"}`,
		"/mine":   "<html><body><h1>Lost? Try the shop.</h1></body></html>",
		"/ok":     asp404,
	} {
		r := a.do(srcA, get(path))
		if r.Body != body {
			t.Fatalf("%s: changed to %q", path, r.Body)
		}
	}
	r = a.do(srcA, get("/big"))
	want(t, r, 404)
	if len(r.Body) != len(iis)+maxErrorPage {
		t.Fatalf("/big: %d bytes relayed, want %d", len(r.Body), len(iis)+maxErrorPage)
	}
}

func TestGenericErrorPage(t *testing.T) {
	if got := string(genericErrorPage(404, "Not Found")); !strings.Contains(got, "<title>404 Not Found</title>") {
		t.Fatalf("page %q", got)
	}
	// A reason phrase that is not plain words is left out.
	for _, reason := range []string{"<script>x</script>", "Not Found\r\nX: y", strings.Repeat("a", 65)} {
		got := string(genericErrorPage(404, reason))
		if strings.Contains(got, "script") || strings.Contains(got, "X: y") || strings.Contains(got, "aaaa") {
			t.Fatalf("reason %q went into the page: %q", reason, got)
		}
	}
	if strings.Contains(string(genericErrorPage(500, "")), "style") {
		t.Fatal("inline style in the page; csp-strict would block it")
	}
}

// With error-generic armed the web server is asked only for codings the front
// door reads, so a detailed page cannot pass in one it does not (brotli).
func TestErrorGenericAsksForReadableCodings(t *testing.T) {
	for _, c := range []struct {
		armed      bool
		sent, want string
	}{
		{false, "gzip, deflate, br, zstd", "gzip, deflate, br, zstd"},
		{true, "gzip, deflate, br, zstd", "gzip, deflate"},
		{true, "br;q=1.0, gzip;q=0.8, *;q=0.1", "gzip;q=0.8"},
		{true, "br", ""},
		{true, "identity", "identity"},
	} {
		s := newSite(t, func(p *pack.Pack) {
			if c.armed {
				p.Site.Allowlists["front-door-changes"] = []string{ChangeErrorGeneric}
			}
		})
		want(t, s.do(srcA, get("/", "Accept-Encoding: "+c.sent)), 200)
		got := s.web.got()
		if len(got) != 1 || got[0].Header.Get("Accept-Encoding") != c.want {
			t.Errorf("armed=%v, %q: the web server got %q, want %q", c.armed, c.sent, got[0].Header.Get("Accept-Encoding"), c.want)
		}
	}
}
