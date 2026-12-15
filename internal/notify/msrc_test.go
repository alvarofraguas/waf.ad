package notify

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// The monthly documents below are written by hand in the JSON form of a
// CVRF document of the Microsoft Security Response Center, cut down to the
// fields the notifier reads. The KB numbers and the builds are made up, and
// so are the CVE ids but for the two the fixture catalogue of exploited
// vulnerabilities holds. None was downloaded.

// msrcFix is one remediation of a fixture document.
type msrcFix struct {
	cve, kb, build, replaces string
}

func msrcDocument(id string, fixes ...msrcFix) string {
	var b strings.Builder
	b.WriteString(`{"DocumentTracking":{"Identification":{"ID":{"Value":"` + id + `"}}},`)
	b.WriteString(`"ProductTree":{"FullProductName":[{"ProductID":"11923","Value":"Windows Server 2022"}]},"Vulnerability":[`)
	for i, f := range fixes {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"CVE":%q,"Remediations":[{"Description":{"Value":%q},"ProductID":["11923"],"Type":2,"SubType":"Security Update","FixedBuild":%q,"Supercedence":%q}]}`,
			f.cve, strings.TrimPrefix(f.kb, "KB"), f.build, strings.TrimPrefix(f.replaces, "KB"))
	}
	b.WriteString("]}")
	return b.String()
}

const (
	kbDec    = "KB9900301" // Windows, December: build .3001, replaces November's
	kbNov    = "KB9900201" // Windows, November: build .2901, replaces October's
	kbOct    = "KB9900101" // Windows, October: build .2801
	kbDotNet = "KB9900350" // not an update of Windows itself
)

// msrcSources adds three monthly documents to the fixture server and
// returns a notifier that reads them. The clock is in December 2026.
func msrcSources(t *testing.T) (*sources, *Notifier, *time.Time) {
	t.Helper()
	s := newSources(t)
	s.body["/msrc/2026-Dec"] = msrcDocument("2026-Dec",
		msrcFix{"CVE-2026-30001", kbDec, "10.0.20348.3001", kbNov},
		msrcFix{"CVE-2026-30002", kbDec, "10.0.20348.3001", kbNov},
		msrcFix{"CVE-2026-30003", kbDotNet, "4.8.4772.0", "KB9900250"})
	s.body["/msrc/2026-Nov"] = msrcDocument("2026-Nov",
		msrcFix{"CVE-2026-20001", kbNov, "10.0.20348.2901", kbOct},
		msrcFix{"CVE-2026-1111", kbNov, "10.0.20348.2901", kbOct})
	s.body["/msrc/2026-Oct"] = msrcDocument("2026-Oct",
		msrcFix{"CVE-2026-10001", kbOct, "10.0.20348.2801", ""})
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	n, _ := adviser(t, s, &now)
	n.advice.msrc.address = s.srv.URL + "/msrc/"
	return s, n, &now
}

func windowsQuestion(installed string, kbs ...string) wire.Advise {
	m := wire.Advise{ID: 31, Distro: "windows"}
	for _, kb := range kbs {
		m.Packages = append(m.Packages, wire.AdvisePackage{Name: kb, Installed: installed, Candidate: "201"})
	}
	return m
}

func msrcAsked(s *sources) []string {
	var months []string
	for _, r := range s.requests() {
		if strings.HasPrefix(r, "/msrc/") {
			months = append(months, strings.TrimPrefix(r, "/msrc/"))
		}
	}
	return months
}

// A host one month behind: the update fixes what the document of its month
// names for its KB article. The month before is read to learn that the
// host has the update this one replaces, and no further.
func TestAdviseWindowsOneMonthBehind(t *testing.T) {
	s, n, _ := msrcSources(t)
	reply := ask(t, n, windowsQuestion("10.0.20348.2901", kbDec, kbDotNet))
	want := []wire.AdvisedPackage{
		{Looked: true, CVEs: []string{"CVE-2026-30001", "CVE-2026-30002"}},
		{Looked: true, CVEs: []string{"CVE-2026-30003"}},
	}
	if !reply.KEV || !reflect.DeepEqual(reply.Packages, want) {
		t.Fatalf("answer: %+v", reply)
	}
	if got := msrcAsked(s); !reflect.DeepEqual(got, []string{"2026-Dec", "2026-Nov"}) {
		t.Fatalf("documents read: %v", got)
	}
	// Nothing about the host is in a request: a document is named by its
	// month.
	for _, r := range s.requests() {
		if strings.Contains(r, "KB") || strings.Contains(r, "20348") || strings.Contains(r, "?") {
			t.Fatalf("a request that names the host's updates: %s", r)
		}
	}
	// The documents are kept: the same question reads nothing again.
	before := len(s.requests())
	ask(t, n, windowsQuestion("10.0.20348.2901", kbDec))
	if len(s.requests()) != before {
		t.Fatalf("read again: %v", s.requests()[before:])
	}
}

// A host three months behind: this month's update of Windows carries the
// fixes of the months the host missed, and the known exploited one among
// them counts.
func TestAdviseWindowsCumulative(t *testing.T) {
	s, n, _ := msrcSources(t)
	reply := ask(t, n, windowsQuestion("10.0.20348.2700", kbDec))
	p := reply.Packages[0]
	want := []string{"CVE-2026-10001", "CVE-2026-1111", "CVE-2026-20001", "CVE-2026-30001", "CVE-2026-30002"}
	if !p.Looked || !reflect.DeepEqual(p.CVEs, want) || !reflect.DeepEqual(p.Exploited, []string{"CVE-2026-10001", "CVE-2026-1111"}) {
		t.Fatalf("answer: %+v", p)
	}
	if got := msrcAsked(s); !reflect.DeepEqual(got, []string{"2026-Dec", "2026-Nov", "2026-Oct"}) {
		t.Fatalf("documents read: %v", got)
	}

	// A host that did not name its build: only what the document names for
	// the KB article itself.
	_, n, _ = msrcSources(t)
	p = ask(t, n, windowsQuestion("201", kbDec)).Packages[0]
	if !p.Looked || !reflect.DeepEqual(p.CVEs, []string{"CVE-2026-30001", "CVE-2026-30002"}) || len(p.Exploited) != 0 {
		t.Fatalf("with no build: %+v", p)
	}
	// A host of another Windows is not given this one's history.
	_, n, _ = msrcSources(t)
	p = ask(t, n, windowsQuestion("10.0.26100.1", kbDec)).Packages[0]
	if !reflect.DeepEqual(p.CVEs, []string{"CVE-2026-30001", "CVE-2026-30002"}) {
		t.Fatalf("another Windows: %+v", p)
	}
}

// A KB article no document names is answered as not looked up, a document
// that cannot be read ends the reading, and the document of a month that
// is not published yet is passed over.
func TestAdviseWindowsNotFound(t *testing.T) {
	s, n, now := msrcSources(t)
	reply := ask(t, n, windowsQuestion("10.0.20348.2901", "KB9909999", kbDotNet))
	if reply.Packages[0].Looked || len(reply.Packages[0].CVEs) != 0 || !reply.Packages[1].Looked {
		t.Fatalf("answer: %+v", reply.Packages)
	}
	// September is not on the fixture server: the reading stopped there.
	if got := msrcAsked(s); !reflect.DeepEqual(got, []string{"2026-Dec", "2026-Nov", "2026-Oct", "2026-Sep"}) {
		t.Fatalf("documents read: %v", got)
	}

	// January, before its document is there.
	s, n, now = msrcSources(t)
	*now = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	p := ask(t, n, windowsQuestion("10.0.20348.2901", kbDec)).Packages[0]
	if !p.Looked || len(p.CVEs) != 2 {
		t.Fatalf("in the next month: %+v", p)
	}
	if got := msrcAsked(s); !reflect.DeepEqual(got, []string{"2027-Jan", "2026-Dec", "2026-Nov"}) {
		t.Fatalf("documents read: %v", got)
	}

	// A document that is not the one of its month is not used.
	s, n, _ = msrcSources(t)
	s.body["/msrc/2026-Dec"] = s.body["/msrc/2026-Nov"]
	if p := ask(t, n, windowsQuestion("10.0.20348.2801", kbNov)).Packages[0]; !p.Looked || len(p.CVEs) != 2 {
		t.Fatalf("with a wrong document for the month at hand: %+v", p)
	}
	s, n, _ = msrcSources(t)
	s.body["/msrc/2026-Nov"] = `{"not":"a document"}`
	reply = ask(t, n, windowsQuestion("10.0.20348.2700", kbDec, kbNov))
	if p := reply.Packages[0]; !p.Looked || len(p.CVEs) != 2 || reply.Packages[1].Looked {
		t.Fatalf("with a document that is not one: %+v", reply.Packages)
	}

	// With the catalogue of exploited vulnerabilities down the ids are
	// still read, and none is marked.
	s, n, _ = msrcSources(t)
	s.down["/kev.json"] = true
	reply = ask(t, n, windowsQuestion("10.0.20348.2700", kbDec))
	if reply.KEV || len(reply.Packages[0].CVEs) != 5 || len(reply.Packages[0].Exploited) != 0 {
		t.Fatalf("with no catalogue: %+v", reply)
	}
}

// One entry carries at most the ids the wire allows, and an exploited id is
// never the one left out.
func TestAdviseWindowsBound(t *testing.T) {
	s, n, _ := msrcSources(t)
	fixes := []msrcFix{{"CVE-2026-1111", kbDec, "10.0.20348.3001", ""}}
	for i := 0; i < 2*wire.MaxAdviseCVEs; i++ {
		fixes = append(fixes, msrcFix{fmt.Sprintf("CVE-2026-0%04d", i), kbDec, "10.0.20348.3001", ""})
	}
	s.body["/msrc/2026-Dec"] = msrcDocument("2026-Dec", fixes...)
	p := ask(t, n, windowsQuestion("10.0.20348.2901", kbDec)).Packages[0]
	if len(p.CVEs) != wire.MaxAdviseCVEs || p.CVEs[0] != "CVE-2026-1111" || !reflect.DeepEqual(p.Exploited, []string{"CVE-2026-1111"}) {
		t.Fatalf("answer: %d ids, exploited %v", len(p.CVEs), p.Exploited)
	}
}

func TestMonthIDs(t *testing.T) {
	got := monthIDs(time.Date(2027, 2, 28, 23, 0, 0, 0, time.UTC), 4)
	if want := []string{"2027-Feb", "2027-Jan", "2026-Dec", "2026-Nov"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("months: %v", got)
	}
}
