package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// answerDiff hands the agent a drafted diff written in the test.
func (w *wired) answerDiff(t *testing.T, id uint64, diff string, now time.Time) {
	t.Helper()
	line, err := wire.EncodeDrafted(id, []byte(diff), "")
	if err != nil {
		t.Fatal(err)
	}
	w.a.HandleLine(context.Background(), bytes.TrimSpace(line), now)
}

// A file is sent for a fix only when the rule names a mistake a fix answers,
// the mistake is written in the file, and the file is the site's own code.
func TestOnlyWeakCodeOfAFixableKindIsSent(t *testing.T) {
	elsewhere := func(rel string) func(string, *Site) {
		return func(root string, site *Site) {
			ordersSite(root, site)
			data, err := os.ReadFile(filepath.Join(root, "orders.php"))
			if err != nil {
				panic(err)
			}
			put(nil, filepath.Join(root, filepath.FromSlash(rel)), string(data), 0o644)
		}
	}
	for name, c := range map[string]struct {
		prepare    func(string, *Site)
		rule, path string
	}{
		"a rule no fix answers":     {ordersSite, "scanner.fixture-marker", "/orders.php"},
		"another kind of mistake":   {ordersSite, "traversal.fixture-marker", "/orders.php"},
		"third-party code":          {elsewhere("vendor/orders.php"), "sqli.fixture-marker", "/vendor/orders.php"},
		"a settings file":           {elsewhere("config.php"), "sqli.fixture-marker", "/config.php"},
		"the content system's code": {elsewhere("wp-includes/orders.php"), "sqli.fixture-marker", "/wp-includes/orders.php"},
	} {
		w := newWired(t, "linux", c.prepare, fixSites())
		w.hitRule(t, c.rule, c.path, 1)
		w.a.Flush(t0.Add(2 * time.Second))
		if n := len(sentOf[wire.Draft](t, w)); n != 0 || len(w.a.st.Drafts) != 0 {
			t.Errorf("%s: %d draft request(s) sent", name, n)
		}
	}
	// The same page, the rule whose mistake it holds: sent, with the kind
	// of fix the agent expects.
	w := newWired(t, "linux", ordersSite, fixSites())
	w.hit(t, "/orders.php", 1)
	if d := w.draft(t, t0.Add(2*time.Second)); d.Fix != "parameterize-sql" {
		t.Fatalf("fix kind sent: %q", d.Fix)
	}
}

const (
	// stillWeakDiff changes the page and leaves the statement as it was.
	stillWeakDiff = "--- a/orders.php\n+++ b/orders.php\n@@ -14,3 +14,4 @@\n $audit_token = \"__WEA_MASKED_4__\";\n $id = $_GET['id'];\n+$id = trim($id);\n $result = $db->query(\"SELECT id, item, total FROM orders WHERE id = \" . $id);\n"
	// castDiff repairs the statement in a way that is none of the templates.
	castDiff = "--- a/orders.php\n+++ b/orders.php\n@@ -14,3 +14,3 @@\n $audit_token = \"__WEA_MASKED_4__\";\n $id = $_GET['id'];\n-$result = $db->query(\"SELECT id, item, total FROM orders WHERE id = \" . $id);\n+$result = $db->query('SELECT id, item, total FROM orders WHERE live = 1');\n"
)

// What no fix may be, in every mode: one that leaves the mistake in the
// file, and one that touches a line that signs a visitor in.
func TestFixThatLeavesTheMistakeOrTouchesSignInIsDropped(t *testing.T) {
	param, err := os.ReadFile(filepath.Join("testdata", "codefix", "param.masked.diff"))
	if err != nil {
		t.Fatal(err)
	}
	signIn := strings.Replace(string(param), "+$result = $stmt->get_result();\n", "+$result = $stmt->get_result();\n+session_start();\n", 1)
	signIn = strings.Replace(signIn, "@@ -13,9 +13,11 @@", "@@ -13,9 +13,12 @@", 1)
	for name, diff := range map[string]string{"the mistake stays": stillWeakDiff, "a sign-in line": signIn} {
		w := newWired(t, "linux", ordersSite, fixSites(autoMode))
		path := filepath.Join(w.root, "orders.php")
		original := read(t, path)
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		w.healthy(t)
		w.answerDiff(t, d.ID, diff, t0.Add(3*time.Second))
		if len(w.rule(RuleFix)) != 0 || len(w.writes) != 0 || read(t, path) != original {
			t.Errorf("%s: %d fix case(s), %d write(s)", name, len(w.rule(RuleFix)), len(w.writes))
		}
	}
}

// Auto mode applies by itself only the kind of fix the case called for. A
// checked diff of no known kind waits for the operator and says why, and so
// does any fix of a site that did not answer before it.
func TestAutoModeWaitsForAnUnknownKindAndAnUnansweredSite(t *testing.T) {
	for name, c := range map[string]struct {
		diff   string
		before []int
		say    string
	}{
		"unknown kind":        {castDiff, []int{200, 200}, "not the kind of fix the case called for"},
		"site failing before": {"", []int{503, 200}, "did not answer every probe before the fix"},
		"no answer before":    {"", nil, "did not answer every probe before the fix"},
	} {
		w := newWired(t, "linux", ordersSite, fixSites(autoMode))
		path := filepath.Join(w.root, "orders.php")
		original := read(t, path)
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		if c.before != nil {
			w.probed(t, sentOf[wire.Probe](t, w)[0].ID, c.before...)
		}
		if c.diff == "" {
			w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
		} else {
			w.answerDiff(t, d.ID, c.diff, t0.Add(3*time.Second))
		}
		list := w.rule(RuleFix)
		if len(list) != 1 {
			t.Errorf("%s: %d fix case(s)", name, len(list))
			continue
		}
		detail := w.a.extras[list[0].ID].Detail
		if list[0].State != cases.NeedsHelp || offers(w.a, list[0]) != "apply_fix,discard_fix" || len(w.writes) != 0 || read(t, path) != original {
			t.Errorf("%s: %s, offers %s, %d write(s)", name, list[0].State, offers(w.a, list[0]), len(w.writes))
		}
		if !strings.Contains(detail, c.say) || !strings.Contains(detail, "Checks: the file is the approved one; parameterize-sql code found on 1 line(s), 0 left after the fix") {
			t.Errorf("%s: detail %q", name, detail)
		}
	}
}

// The patched page is asked with the site's probes, by a plain GET. A page
// that fails after the fix and did not before restores the original, and
// the case names the page.
func TestPatchedPageIsCheckedAfterTheFix(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites(autoMode))
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.healthy(t)
	w.host.now = t0.Add(3 * time.Second)
	w.answer(t, d.ID, "param.masked.diff", w.host.now)
	c := w.one(t, RuleFix)
	rec := w.a.extras[c.ID].Fix
	if rec.Stage != fixApplied || !strings.Contains(w.a.extras[c.ID].Detail, "auto mode") {
		t.Fatalf("stage %s", rec.Stage)
	}
	probes := sentOf[wire.Probe](t, w)
	if last := probes[len(probes)-1]; last.URLs[len(last.URLs)-1] != "http://127.0.0.1:8080/orders.php" {
		t.Fatalf("addresses asked after the fix: %v", last.URLs)
	}
	w.fails(t, rec, 500, 200, 200)
	if rec.Stage != fixRolledBack || read(t, path) != original {
		t.Fatalf("a page that fails after the fix: stage %s", rec.Stage)
	}
	told := w.one(t, RuleFixRolledBack)
	if detail := w.a.extras[told.ID].Detail; told.State != cases.Open || !strings.Contains(detail, "the patched page answered 500") ||
		!strings.Contains(detail, "Nothing is asked of you") {
		t.Fatalf("rollback case: %s %q", told.State, detail)
	}
}
