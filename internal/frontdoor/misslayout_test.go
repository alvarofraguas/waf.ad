package frontdoor

import (
	"sort"
	"strings"
	"testing"
)

// The path of a forwarded request, and an address of the web in a header,
// are recorded for a word that names more than where a site keeps its
// files: a directory of a system at the start of a path, the extension of
// a file and the host of an ordinary address give nothing by themselves.
func TestMissNotForTheLayoutOfASite(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/alice/fixture-marker-path/42")), 403)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	for _, path := range []string{
		"/lib/jquery/jquery.min.js", "/private/reports/2024/q3.pdf", "/dev/docs/api", "/root/index.html",
		"/downloads/report.old", "/tmp/a", "/opt/a", "/run/a", "/srv/a", "/sys/a", "/bin/a", "/usr/local/lib/site.js",
	} {
		want(t, s.do(srcA, get(path)), 200)
		if recs := s.records(); len(recs) != 0 {
			t.Fatalf("%s gave %+v", path, recs)
		}
	}
	for _, h := range []string{
		"Referer: http://localhost:3000/lib/app.js", "Origin: http://localhost:3000",
		"Referer: https://www.fixture.example/private/reports/q3.old",
		// An address by number is the host of an address like any other.
		"Referer: http://192.168.1.1/admin", "Origin: http://127.0.0.1:8080", "Referer: http://127.0.0.1:8080/",
	} {
		want(t, s.do(srcA, get("/search?q=1", h)), 200)
		if recs := s.records(); len(recs) != 0 {
			t.Fatalf("%s gave %+v", h, recs)
		}
	}
	// A file of the lists, and a file or a shell under a directory of a
	// system, named by its whole path, are still recorded: with or without
	// a separator after it.
	var shapes []string
	for _, path := range []string{"/files/boot.ini", "/etc/passwd", "/etc/passwd/", "/bin/sh", "/bin/bash"} {
		want(t, s.do(srcA, get(path)), 200)
	}
	for _, r := range s.records() {
		shapes = append(shapes, r.Shape)
	}
	sort.Strings(shapes)
	if strings.Join(shapes, " ") != "/W/boot.ini /bin/bash /bin/sh /etc/passwd /etc/passwd/" {
		t.Fatalf("records = %v", shapes)
	}
}
