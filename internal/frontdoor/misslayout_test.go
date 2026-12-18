package frontdoor

import "testing"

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
	} {
		want(t, s.do(srcA, get("/search?q=1", h)), 200)
		if recs := s.records(); len(recs) != 0 {
			t.Fatalf("%s gave %+v", h, recs)
		}
	}
	// A file of the lists, and a file under a directory of a system, are
	// still recorded.
	want(t, s.do(srcA, get("/files/boot.ini")), 200)
	want(t, s.do(srcA, get("/etc/passwd")), 200)
	recs := s.records()
	if len(recs) != 2 || recs[0].Shape != "/W/boot.ini" || recs[1].Shape != "/etc/passwd" {
		t.Fatalf("records = %+v", recs)
	}
}
