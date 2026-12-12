package frontdoor

import (
	"testing"

	"web-edge-agent/internal/pack"
)

// Review S-07: IIS and ASP.NET serve one page under several spellings of its
// path. A mark applies when any of them is the marked path.
func TestPathMarksCoverServerEquivalentForms(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/members/report.aspx"] = []string{MarkSession}
		p.Site.PathMarks["/members/view.php"] = []string{MarkSession}
	})
	for _, path := range []string{
		"/members/report.aspx",
		"/members/report.aspx/extra",                         // PATH_INFO after the page
		"/members/report.aspx/a/b.css",                       // PATH_INFO that looks like a file
		"/members/view.php/x",                                // the same on PHP
		"/(S(abcdefghijklmnopqrstuvwx))/members/report.aspx", // cookieless session segment
		"/members/(A(token))/report.aspx",                    // cookieless segment further in
		"/members/report.aspx.",                              // trailing dot
		"/members/report.aspx...",                            // trailing dots
		"/members/report.aspx%20",                            // encoded trailing space
		"/members/report.aspx%2520",                          // encoded twice
		"/members/report.aspx.%20.",                          // dots and spaces
		"/members/report.aspx::$DATA",                        // the NTFS data stream
		"/members./report.aspx",                              // a directory with a trailing dot
		"/(S(x))/members/report.aspx./more",                  // all at once
	} {
		r := s.do(srcA, get(path))
		if r.Err != nil || r.Status != 403 {
			t.Errorf("%s: status %d (%v), want 403: the page needs a session", path, r.Status, r.Err)
		}
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests with no session reached a page that requires one", n)
	}
	// Paths that are other pages stay unmarked.
	for _, path := range []string{"/members/report.aspxs", "/members/report", "/members/other.aspx/report.aspx", "/members/v1.2/report"} {
		want(t, s.do(srcA, get(path)), 200)
	}
}

// Review S-07: an exception is a gap in a rule, so it applies only when every
// form of the path is excepted; a mark applies when any form is marked.
func TestExceptionNeedsEveryCandidate(t *testing.T) {
	p := fixturePack(t)
	p.Site.Allowlists["except:fixture.body-marker"] = []string{"/api/*"}
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.excepted("fixture.body-marker", candidatePaths("/api/a/b")) {
		t.Fatal("a plain path under the exception is not excepted")
	}
	// Decoded once this is under /api; decoded twice it is /admin.
	if cfg.excepted("fixture.body-marker", candidatePaths("/api/x%252f..%252f..%252fadmin")) {
		t.Fatal("a path that is /admin decoded twice was excepted")
	}
	// The cookieless form is a second path: excepted only when listed too.
	if cfg.excepted("fixture.body-marker", candidatePaths("/(S(abc))/api/a")) {
		t.Fatal("a cookieless form outside the exception was excepted")
	}
	p.Site.Allowlists["except:fixture.body-marker"] = []string{"/api/*", "/{session}/api/*"}
	if cfg, err = FromPack(p); err != nil {
		t.Fatal(err)
	}
	if !cfg.excepted("fixture.body-marker", candidatePaths("/(S(abc))/api/a")) {
		t.Fatal("a cookieless form listed with its own template was not excepted")
	}
}

// candidatePaths is bounded on a path built to have many forms.
func TestCandidatePathsBounded(t *testing.T) {
	path := ""
	for i := 0; i < 2000; i++ {
		path += "/a.aspx."
	}
	if n := len(candidatePaths(path)); n > maxCandidates {
		t.Fatalf("%d candidates", n)
	}
}
