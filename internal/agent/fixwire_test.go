package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// fixtureSecrets are the made-up credentials in testdata/codefix/orders.php.
// None of them may leave the agent in a draft request or a notice.
var fixtureSecrets = []string{"fixture-Pa55-not-real", "fixture-Rep0rt-pw", "db.internal.test", "fixturetoken0123456789abcdef"}

type edgeAsk struct {
	verb             operator.Verb
	kind, arg, value string
}

type ownerWrite struct {
	path     string
	uid, gid int
}

// wired is an agent on the fixture host whose site has files on disk, a
// recorder in place of the front door's entry, and a writer that records
// which account each fix was written as.
type wired struct {
	*containFixture
	edges    []edgeAsk
	edgeFail bool
	writes   []ownerWrite
	probes   []string
	// writeFail, when set, runs before each write and fails it when it
	// returns an error.
	writeFail func(root, path string, data []byte) error
}

const probeHealth, probeReplay = "http://127.0.0.1:8080/healthz", "http://127.0.0.1:8080/orders.php?id=1"

// newWired builds the fixture. prepare writes the site before the agent
// first starts, so the first-start baseline holds those files.
func newWired(t *testing.T, goos string, prepare func(root string, site *Site), change func(*pack.RulePart, *pack.SitePart)) *wired {
	t.Helper()
	w := &wired{containFixture: &containFixture{fixture: newFixture(t)}}
	w.root = filepath.Join(t.TempDir(), "site")
	if err := os.MkdirAll(w.root, 0o755); err != nil {
		t.Fatal(err)
	}
	w.cfg.Sites[0].Root = w.root
	if prepare != nil {
		prepare(w.root, &w.cfg.Sites[0])
	}
	if err := w.cfg.check(); err != nil {
		t.Fatal(err)
	}
	w.addPack(5, change)
	env := w.host.env()
	env.GOOS, env.PID, env.Root, env.Runner = goos, 900, t.TempDir(), w.containFixture
	env.EdgeFix = func(_ context.Context, _ Site, verb operator.Verb, kind, arg, value string) error {
		w.edges = append(w.edges, edgeAsk{verb, kind, arg, value})
		if w.edgeFail {
			return os.ErrDeadlineExceeded
		}
		return nil
	}
	env.WriteAs = func(_ context.Context, root, path string, uid, gid int, data []byte) error {
		w.writes = append(w.writes, ownerWrite{path, uid, gid})
		if w.writeFail != nil {
			if err := w.writeFail(root, path, data); err != nil {
				return err
			}
		}
		return codefix.Replace(root, path, data)
	}
	a, err := Open(w.dir, w.cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	w.a = a
	w.link = &captured{}
	connect(t, a, w.link, t0)
	return w
}

// put writes one fixture file with exactly that mode. A nil t panics on an
// error: the site is prepared before the test has an agent.
func put(t *testing.T, path, content string, mode os.FileMode) {
	err := os.MkdirAll(filepath.Dir(path), 0o755)
	if err == nil {
		err = os.WriteFile(path, []byte(content), mode)
	}
	if err == nil {
		err = os.Chmod(path, mode)
	}
	switch {
	case err == nil:
	case t == nil:
		panic(err)
	default:
		t.Helper()
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ordersSite is a site with the fixture page, listed for code fixes.
func ordersSite(root string, site *Site) {
	data, err := os.ReadFile(filepath.Join("testdata", "codefix", "orders.php"))
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(root, "orders.php"), data, 0o644); err != nil {
		panic(err)
	}
	site.Probes = []string{probeHealth, probeReplay}
}

func fixSites(more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyFixSites] = []string{"fixture-site"}
		for _, m := range more {
			m(s)
		}
	}
}

func armTemplate(name string, lines uint64) func(*pack.SitePart) {
	return func(s *pack.SitePart) {
		s.Allowlists[KeyFixTemplates] = []string{name}
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[thresholdFixLines] = lines
	}
}

// sent returns the messages of one type the agent wrote to the notifier.
func sentOf[T any](t *testing.T, w *wired) []T {
	t.Helper()
	var out []T
	for _, m := range w.link.messages(t) {
		if v, ok := m.(T); ok {
			out = append(out, v)
		}
	}
	return out
}

// hit files one rejected request for the page, as the front door reports it.
func (w *wired) hit(t *testing.T, path string, at int) {
	t.Helper()
	w.hitRule(t, "sqli.fixture-marker", path, at)
}

// hitRule is hit for a rule of another family.
func (w *wired) hitRule(t *testing.T, rule, path string, at int) {
	t.Helper()
	writeQueue(t, w.cfg.Sites[0].HitQueue, 8, []hitLine{{At: at, Source: "203.0.113.9", Rule: rule,
		Action: "reject", Flags: frontdoor.FlagHit, Path: path}})
	w.a.PollHits(t0.Add(time.Duration(at) * time.Second))
}

// draft runs the candidate through to the request the notifier receives.
func (w *wired) draft(t *testing.T, now time.Time) wire.Draft {
	t.Helper()
	w.a.Flush(now)
	drafts := sentOf[wire.Draft](t, w)
	if len(drafts) == 0 {
		t.Fatal("no draft request was sent")
	}
	return drafts[len(drafts)-1]
}

// answer hands the agent the notifier's reply to a draft.
func (w *wired) answer(t *testing.T, id uint64, fixture string, now time.Time) {
	t.Helper()
	diff, err := os.ReadFile(filepath.Join("testdata", "codefix", fixture))
	if err != nil {
		t.Fatal(err)
	}
	line, err := wire.EncodeDrafted(id, diff, "")
	if err != nil {
		t.Fatal(err)
	}
	w.a.HandleLine(context.Background(), bytes.TrimSpace(line), now)
}

// probed answers a probe. The statuses are those of the site's own probes;
// the patched page, which is asked after them, answers 200.
func (w *wired) probed(t *testing.T, id uint64, status ...int) {
	t.Helper()
	w.probedPage(t, id, 200, status...)
}

// healthy answers the probe that went out with the draft: every address
// answers 200.
func (w *wired) healthy(t *testing.T) {
	t.Helper()
	probes := sentOf[wire.Probe](t, w)
	if len(probes) == 0 {
		t.Fatal("no probe went out with the draft")
	}
	last := probes[len(probes)-1]
	w.probedPage(t, last.ID, 200, make200(len(last.URLs)-1)...)
}

func make200(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = 200
	}
	return out
}

// fails answers failedChecks checks in a row with the same statuses.
func (w *wired) fails(t *testing.T, rec *fixRecord, page int, status ...int) {
	t.Helper()
	for i := 0; i < failedChecks; i++ {
		if rec.ProbeID == 0 {
			w.a.watchFixes(context.Background(), w.host.now)
		}
		if rec.ProbeID == 0 {
			t.Fatalf("no probe after %d failed check(s)", i)
		}
		if i > 0 && rec.Stage != fixApplied {
			t.Fatalf("the original came back after %d failed check(s)", i)
		}
		w.probedPage(t, rec.ProbeID, page, status...)
	}
}

func (w *wired) probedPage(t *testing.T, id uint64, page int, status ...int) {
	t.Helper()
	status = append(append([]int(nil), status...), page)
	line, err := wire.EncodeProbed(id, status)
	if err != nil {
		t.Fatal(err)
	}
	w.a.HandleLine(context.Background(), bytes.TrimSpace(line), w.host.now)
}

func (w *wired) rule(rule string) []cases.Case { return casesByRule(w.a)[rule] }

func (w *wired) one(t *testing.T, rule string) cases.Case {
	t.Helper()
	list := w.rule(rule)
	if len(list) != 1 {
		t.Fatalf("cases of %s: %d", rule, len(list))
	}
	return list[0]
}

func offers(a *Agent, c cases.Case) string {
	var out []string
	for _, k := range a.pending(c) {
		out = append(out, string(k))
	}
	return strings.Join(out, ",")
}

// The whole default path: the page a signed pattern matched is sent with
// its secret values masked, the notifier's reply is validated by the agent,
// the diff goes to the operator with Apply and Discard, and nothing is
// written before the tap. The fix is written as the file's owner, the
// original is kept, and Undo restores it byte for byte.
func TestCodeFixWaitsForTheOperatorByDefault(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)

	w.hit(t, "/orders.php?id=1%20or%201", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	masked, err := d.Bytes()
	if err != nil || d.Name != "orders.php" || d.Lang != "php" || d.Rule != "sqli.fixture-marker" || d.Unit != "fixture-site" {
		t.Fatalf("draft request: %+v, %v", d, err)
	}
	for _, line := range w.link.lines {
		for _, secret := range fixtureSecrets {
			if bytes.Contains(line, []byte(secret)) || bytes.Contains(masked, []byte(secret)) {
				t.Fatalf("a secret value left the agent: %s", secret)
			}
		}
		if bytes.Contains(line, []byte(w.root)) && bytes.Contains(line, []byte(`"type":"draft"`)) {
			t.Fatal("the draft request names the directory of the file")
		}
	}
	if !bytes.Contains(masked, []byte(codefix.PlaceholderStem)) {
		t.Fatal("the file was sent unmasked")
	}
	// The before-probe went out with the draft, to loopback only.
	probes := sentOf[wire.Probe](t, w)
	if len(probes) != 1 || len(probes[0].URLs) != 3 || probes[0].URLs[0] != probeHealth || probes[0].URLs[2] != "http://127.0.0.1:8080/orders.php" {
		t.Fatalf("probes: %+v", probes)
	}
	w.probed(t, probes[0].ID, 200, 200)

	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	if c.State != cases.NeedsHelp || offers(w.a, c) != "apply_fix,discard_fix" {
		t.Fatalf("case: %s, offers %s", c.State, offers(w.a, c))
	}
	if read(t, path) != original || len(w.writes) != 0 {
		t.Fatal("the file was written before the operator's tap")
	}
	// The syntax check ran on a copy in the agent's directory.
	check := "php -l " + filepath.Join(w.dir, DirFixes, "check", "orders.php")
	if got := w.host.argvs(); len(got) == 0 || got[len(got)-1] != check {
		t.Fatalf("syntax check: %v", got)
	}
	// The operator reads the diff: the masked one, with the buttons.
	w.a.Flush(t0.Add(4 * time.Second))
	fixes := sentOf[wire.Fix](t, w)
	if len(fixes) != 1 || fixes[0].CaseID != c.ID || strings.Join(fixes[0].Offer, ",") != "apply_fix,discard_fix" {
		t.Fatalf("fix notices: %+v", fixes)
	}
	if !strings.Contains(fixes[0].Diff, "->prepare(") || !strings.Contains(fixes[0].Diff, codefix.PlaceholderStem) ||
		fixes[0].Path != path || !strings.Contains(fixes[0].Detail, "template parameterize-sql") {
		t.Fatalf("fix notice: %+v", fixes[0])
	}
	if err := w.a.Save(); err != nil {
		t.Fatal(err)
	}
	for _, secret := range fixtureSecrets {
		if strings.Contains(fixes[0].Diff, secret) || strings.Contains(read(t, filepath.Join(w.dir, FileCases)), secret) ||
			strings.Contains(read(t, filepath.Join(w.dir, FileOutbox)), secret) {
			t.Fatalf("a secret value is in the notice or the cases file: %s", secret)
		}
	}

	if err := w.tap(c.ID, "undo_fix", t0.Add(5*time.Second)); err == nil {
		t.Fatal("Undo was accepted before the fix was applied")
	}
	if err := w.tap(c.ID, "apply_fix", t0.Add(6*time.Second)); err != nil {
		t.Fatal(err)
	}
	patched := read(t, path)
	if patched == original || !strings.Contains(patched, `$db->prepare("SELECT id, item, total FROM orders WHERE id = ?")`) {
		t.Fatal("the fix is not in the file")
	}
	for _, secret := range fixtureSecrets {
		if !strings.Contains(patched, secret) {
			t.Fatalf("the masked value %s did not come back in the patched file", secret)
		}
	}
	if len(w.writes) != 1 || w.writes[0].path != path || w.writes[0].uid != os.Getuid() {
		t.Fatalf("written as: %+v, the file's owner is uid %d", w.writes, os.Getuid())
	}
	c, _ = w.a.book.Get(c.ID)
	rec := w.a.extras[c.ID].Fix
	if c.State != cases.Contained || offers(w.a, c) != "undo_fix,acknowledge" || rec.Applied == nil {
		t.Fatalf("after apply: %s, offers %s", c.State, offers(w.a, c))
	}
	if kept := read(t, rec.Applied.Kept); kept != original || !strings.HasPrefix(rec.Applied.Kept, filepath.Join(w.dir, DirFixes)) {
		t.Fatal("the original was not kept in the agent's directory")
	}
	// An applied fix satisfies code_fixed for that file, and the script
	// check does not report the agent's own fix as a changed script.
	if w.a.fixedHash(path) != rec.Applied.Patched {
		t.Fatal("the applied fix does not count for code_fixed")
	}
	if w.a.baseline.Scripts["fixture-site"].Files["orders.php"] != rec.Applied.Patched {
		t.Fatal("the baseline does not hold the patched hash")
	}
	if len(sentOf[wire.Probe](t, w)) != 2 {
		t.Fatal("no probe followed the fix")
	}

	if err := w.tap(c.ID, "undo_fix", t0.Add(7*time.Second)); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != original || len(w.writes) != 2 {
		t.Fatal("Undo did not restore the original byte for byte")
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Resolved || w.a.fixedHash(path) != "" {
		t.Fatalf("after undo: %s", c.State)
	}
	// The same content is not drafted for again.
	w.hit(t, "/orders.php", 200)
	w.a.Flush(t0.Add(201 * time.Second))
	if len(sentOf[wire.Draft](t, w)) != 1 {
		t.Fatal("the same content was sent a second time")
	}
}

// Discard drops the diff. A site the pack does not list sends nothing.
func TestCodeFixDiscardAndSitesNotListed(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	if err := w.tap(c.ID, "discard_fix", t0.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Resolved || read(t, path) != original || len(w.writes) != 0 {
		t.Fatalf("after discard: %s", c.State)
	}
	if err := w.tap(c.ID, "apply_fix", t0.Add(5*time.Second)); err == nil {
		t.Fatal("a discarded fix was applied")
	}

	off := newWired(t, "linux", ordersSite, nil)
	off.hit(t, "/orders.php", 1)
	off.a.Flush(t0.Add(2 * time.Second))
	if n := len(sentOf[wire.Draft](t, off)); n != 0 || len(off.a.st.Drafts) != 0 {
		t.Fatalf("a site the pack does not list sent %d drafts", n)
	}
}

// A file whose hash is not the baseline's or an approved deploy's is not
// sent and not patched. Its case offers Quarantine, and after it Restore.
func TestChangedFileIsRefusedAndOfferedForQuarantine(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	tampered := read(t, path) + "<?php /* written after the baseline */ ?>\n"
	put(t, path, tampered, 0o644)
	// A script that was never in the baseline is refused the same way.
	put(t, filepath.Join(w.root, "new.php"), "<?php echo 1;\n", 0o644)

	w.hit(t, "/orders.php", 1)
	w.hit(t, "/new.php", 200)
	w.a.Flush(t0.Add(201 * time.Second))
	if len(sentOf[wire.Draft](t, w)) != 0 || len(w.a.st.Drafts) != 0 {
		t.Fatal("a file that differs from the baseline was sent")
	}
	refused := w.rule(RuleFixRefused)
	if len(refused) != 2 {
		t.Fatalf("refusal cases: %d", len(refused))
	}
	c := refused[0]
	if c.State != cases.NeedsHelp || c.Action != cases.Quarantine || offers(w.a, c) != "quarantine_file,acknowledge" {
		t.Fatalf("case: %s %s, offers %s", c.State, c.Action, offers(w.a, c))
	}
	if read(t, path) != tampered {
		t.Fatal("the refused file was changed")
	}
	if err := w.tap(c.ID, "quarantine_file", t0.Add(202*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("the file is still under the site")
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Contained || offers(w.a, c) != "restore_file,acknowledge" {
		t.Fatalf("after quarantine: %s, offers %s", c.State, offers(w.a, c))
	}
	if err := w.tap(c.ID, "restore_file", t0.Add(203*time.Second)); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != tampered {
		t.Fatal("Restore did not put the file back byte for byte")
	}

	// A hash the pack publishes is an approved deploy: that content is sent.
	ok := newWired(t, "linux", func(root string, site *Site) {
		ordersSite(root, site)
	}, nil)
	deployed := read(t, filepath.Join(ok.root, "orders.php")) + "// deployed\n"
	put(t, filepath.Join(ok.root, "orders.php"), deployed, 0o644)
	ok.addPack(6, fixSites(func(s *pack.SitePart) {
		s.FileHashes = map[string]string{"orders.php": sumOf([]byte(deployed))}
	}))
	ok.a.SyncPack(context.Background(), t0, false)
	ok.hit(t, "/orders.php", 1)
	ok.a.Flush(t0.Add(2 * time.Second))
	if len(sentOf[wire.Draft](t, ok)) != 1 {
		t.Fatal("content with a published hash was not sent")
	}

	// A hash the pack publishes for another file approves nothing here: the
	// same content at this path is still a change, and it is not sent.
	other := newWired(t, "linux", func(root string, site *Site) {
		ordersSite(root, site)
	}, nil)
	changed := read(t, filepath.Join(other.root, "orders.php")) + "// deployed\n"
	put(t, filepath.Join(other.root, "orders.php"), changed, 0o644)
	other.addPack(6, fixSites(func(s *pack.SitePart) {
		s.FileHashes = map[string]string{"lib/other.php": sumOf([]byte(changed)),
			filepath.Join(filepath.Dir(other.root), "elsewhere", "orders.php"): sumOf([]byte(changed))}
	}))
	other.a.SyncPack(context.Background(), t0, false)
	other.hit(t, "/orders.php", 1)
	other.a.Flush(t0.Add(2 * time.Second))
	if len(sentOf[wire.Draft](t, other)) != 0 {
		t.Fatal("a hash published for another file approved this one")
	}
}

// Only a fix the agent recognizes as a template the pack arms, inside the
// cap, applies without a tap. A failed probe inside the window restores the
// original byte for byte and opens one needs_help case.
func TestArmedTemplateAppliesAndRollsBackOnAFailedProbe(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 10)))
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	before := sentOf[wire.Probe](t, w)[0]
	w.probed(t, before.ID, 200, 404)
	w.host.now = t0.Add(3 * time.Second)
	w.answer(t, d.ID, "param.masked.diff", w.host.now)

	c := w.one(t, RuleFix)
	if c.State != cases.Open || offers(w.a, c) != "undo_fix,acknowledge" || read(t, path) == original {
		t.Fatalf("armed template: %s, offers %s", c.State, offers(w.a, c))
	}
	if len(w.writes) != 1 || w.writes[0].uid != os.Getuid() {
		t.Fatalf("written as: %+v", w.writes)
	}
	rec := w.a.extras[c.ID].Fix
	if !rec.Auto || rec.Template != "parameterize-sql" || rec.Stage != fixApplied || !rec.Until.Equal(w.host.now.Add(defaultFixWindow)) {
		t.Fatalf("record: %+v", rec)
	}
	// A probe that already failed before the fix is not a rise in errors.
	w.probed(t, rec.ProbeID, 200, 404)
	if rec.Stage != fixApplied || rec.Probed != 1 {
		t.Fatalf("after a healthy probe: %s", rec.Stage)
	}
	// The next probe goes out after the interval, and this one fails.
	w.host.now = t0.Add(40 * time.Second)
	w.a.watchFixes(context.Background(), w.host.now)
	if rec.ProbeID == 0 {
		t.Fatal("no probe inside the window")
	}
	w.probed(t, rec.ProbeID, 500, 404)
	if read(t, path) == original || rec.Stage != fixApplied || rec.Failed != 1 {
		t.Fatalf("one failed check restored the original: %s", rec.Stage)
	}
	// A check that passes again clears it.
	w.a.watchFixes(context.Background(), w.host.now)
	w.probed(t, rec.ProbeID, 200, 404)
	if rec.Failed != 0 || rec.Stage != fixApplied {
		t.Fatalf("after a check that passed: %s, %d failed", rec.Stage, rec.Failed)
	}
	w.host.now = t0.Add(80 * time.Second)
	w.fails(t, rec, 200, 500, 404)
	if read(t, path) != original || rec.Stage != fixRolledBack {
		t.Fatalf("a failed health probe did not restore the original: %s", rec.Stage)
	}
	help := w.one(t, RuleFixRolledBack)
	if help.State != cases.Open || !strings.Contains(w.a.extras[help.ID].Detail, "probe 1 of the site answered 500 in 3 checks in a row") {
		t.Fatalf("rollback case: %s %q", help.State, w.a.extras[help.ID].Detail)
	}
	if c, _ = w.a.book.Get(c.ID); offers(w.a, c) != "acknowledge" || w.a.fixedHash(path) != "" {
		t.Fatalf("after rollback the fix case offers %s", offers(w.a, c))
	}
	if w.a.baseline.Scripts["fixture-site"].Files["orders.php"] != sumOf([]byte(original)) {
		t.Fatal("the baseline does not hold the original hash again")
	}
}

// What keeps a fix from applying by itself: a template the pack does not
// arm, a diff over the cap, a site with no probe. Each waits for the tap.
func TestOnlyArmedTemplatesInsideTheCapApplyByThemselves(t *testing.T) {
	noProbe := func(root string, site *Site) {
		ordersSite(root, site)
		site.Probes = nil
	}
	for name, w := range map[string]*wired{
		"another template armed": newWired(t, "linux", ordersSite, fixSites(armTemplate("debug-off", 10))),
		"over the cap":           newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 5))),
		"no template armed":      newWired(t, "linux", ordersSite, fixSites()),
		"no probe":               newWired(t, "linux", noProbe, fixSites(armTemplate("parameterize-sql", 10))),
	} {
		original := read(t, filepath.Join(w.root, "orders.php"))
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
		c := w.one(t, RuleFix)
		if c.State != cases.NeedsHelp || offers(w.a, c) != "apply_fix,discard_fix" || len(w.writes) != 0 ||
			read(t, filepath.Join(w.root, "orders.php")) != original {
			t.Errorf("%s: %s, offers %s, %d writes", name, c.State, offers(w.a, c), len(w.writes))
		}
	}
}

// A reply that fails the agent's checks opens no case and changes nothing:
// a diff that adds process execution, one that moves a masked value, one
// that is not for the content on disk, one whose syntax check fails, and an
// answer nobody asked for.
func TestDraftsThatFailTheChecksAreDropped(t *testing.T) {
	for _, reply := range []string{"system.masked.diff", "moves_masked.masked.diff"} {
		w := newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 50)))
		path := filepath.Join(w.root, "orders.php")
		original := read(t, path)
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		w.answer(t, d.ID, reply, t0.Add(3*time.Second))
		if len(w.rule(RuleFix)) != 0 || read(t, path) != original || len(w.writes) != 0 || len(w.a.st.Drafts) != 0 {
			t.Errorf("%s: a refused diff left a case or a write", reply)
		}
		if strings.Contains(w.host.log.String(), "system(") {
			t.Errorf("%s: the log quotes the reply", reply)
		}
	}

	w := newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 50)))
	path := filepath.Join(w.root, "orders.php")
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	// An answer with an id the agent did not hand out.
	w.answer(t, d.ID+100, "param.masked.diff", t0.Add(3*time.Second))
	if len(w.rule(RuleFix)) != 0 || w.a.Dropped != 1 || len(w.a.st.Drafts) != 1 {
		t.Fatal("an answer to no request was taken")
	}
	// The file changed while the model was asked.
	changed := read(t, path) + "// edited\n"
	put(t, path, changed, 0o644)
	w.answer(t, d.ID, "param.masked.diff", t0.Add(4*time.Second))
	if len(w.rule(RuleFix)) != 0 || read(t, path) != changed {
		t.Fatal("a diff for other content was accepted")
	}

	bad := newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 50)))
	bad.refuse = "php -l"
	bad.hit(t, "/orders.php", 1)
	d = bad.draft(t, t0.Add(2*time.Second))
	bad.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	if len(bad.rule(RuleFix)) != 0 || len(bad.writes) != 0 {
		t.Fatal("a fix that fails the syntax check was kept")
	}

	// The notifier says the model refused or is off: nothing is opened.
	off := newWired(t, "linux", ordersSite, fixSites())
	off.hit(t, "/orders.php", 1)
	d = off.draft(t, t0.Add(2*time.Second))
	line, _ := wire.EncodeDrafted(d.ID, nil, wire.DraftNotConfigured)
	off.a.HandleLine(context.Background(), bytes.TrimSpace(line), t0.Add(3*time.Second))
	if len(off.rule(RuleFix)) != 0 || len(off.a.st.Drafts) != 0 {
		t.Fatal("a draft that was not made left state behind")
	}
}

// The rollback window: a failed unit or a window in which no probe was
// answered restores the original; a window with answered, healthy probes
// keeps the fix and Undo still works after it.
func TestRollbackWindow(t *testing.T) {
	apply := func(t *testing.T) (*wired, cases.Case, *fixRecord, string) {
		w := newWired(t, "linux", ordersSite, fixSites())
		path := filepath.Join(w.root, "orders.php")
		original := read(t, path)
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
		c := w.one(t, RuleFix)
		if err := w.tap(c.ID, "apply_fix", t0.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		return w, c, w.a.extras[c.ID].Fix, original
	}
	ctx := context.Background()

	t.Run("unit failed", func(t *testing.T) {
		w, _, rec, original := apply(t)
		w.host.outputs["systemctl is-active fixture.service"] = "active\n"
		w.host.outputs["systemctl is-active fixture-db.service"] = "failed\n"
		w.a.watchFixes(ctx, t0.Add(20*time.Second))
		if rec.Stage != fixRolledBack || read(t, filepath.Join(w.root, "orders.php")) != original {
			t.Fatalf("stage %s", rec.Stage)
		}
		if !strings.Contains(w.a.extras[w.one(t, RuleFixRolledBack).ID].Detail, "unit fixture-db.service failed") {
			t.Fatal("the needs_help case does not name the failed unit")
		}
	})
	t.Run("no probe answered", func(t *testing.T) {
		w, _, rec, original := apply(t)
		w.a.watchFixes(ctx, t0.Add(4*time.Second).Add(probeWait))
		if rec.Stage != fixRolledBack || read(t, filepath.Join(w.root, "orders.php")) != original {
			t.Fatalf("stage %s", rec.Stage)
		}
		if len(w.rule(RuleFixRolledBack)) != 1 {
			t.Fatal("no needs_help case")
		}
	})
	t.Run("kept", func(t *testing.T) {
		w, c, rec, original := apply(t)
		w.probed(t, rec.ProbeID, 200, 200)
		w.a.watchFixes(ctx, rec.Until.Add(time.Second))
		path := filepath.Join(w.root, "orders.php")
		if rec.Stage != fixKept || read(t, path) == original || len(w.rule(RuleFixRolledBack)) != 0 {
			t.Fatalf("stage %s", rec.Stage)
		}
		if err := w.tap(c.ID, "undo_fix", rec.Until.Add(time.Hour)); err != nil || read(t, path) != original {
			t.Fatalf("Undo after the window: %v", err)
		}
	})
	t.Run("the agent holds a unit of the site", func(t *testing.T) {
		w, _, rec, original := apply(t)
		path := filepath.Join(w.root, "orders.php")
		until := rec.Until
		held, err := w.a.Book().Open(cases.Spec{Rule: RuleShell, Unit: "fixture.service", Action: cases.HoldService, State: cases.Containing,
			Reason: "fixture hold"}, t0.Add(5*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		k := &containment{HoldUnit: "fixture.service", HeldAt: t0.Add(5 * time.Second)}
		w.a.extra(held.ID).Contain = k
		// The site answers nothing while it is held: no probe is waited
		// for, a failed answer is not the fix's, and the window does not
		// run out.
		probe := rec.ProbeID
		w.a.watchFixes(ctx, t0.Add(6*time.Second))
		w.probed(t, probe, 503, 503)
		w.a.watchFixes(ctx, t0.Add(6*time.Second).Add(probeWait))
		w.a.watchFixes(ctx, until.Add(time.Hour))
		if rec.Stage != fixApplied || read(t, path) == original || len(w.rule(RuleFixRolledBack)) != 0 {
			t.Fatalf("during the hold: stage %s", rec.Stage)
		}
		// The hold ends: the window goes on for the time it had left.
		k.Released = "operator"
		resumed := until.Add(2 * time.Hour)
		w.a.watchFixes(ctx, resumed)
		if rec.Stage != fixApplied || !rec.PausedAt.IsZero() || !rec.Until.After(resumed) || rec.ProbeID != 0 {
			t.Fatalf("after the hold: stage %s, until %v, paused %v, probe %d", rec.Stage, rec.Until, rec.PausedAt, rec.ProbeID)
		}
		w.a.watchFixes(ctx, resumed.Add(probeEvery))
		if rec.ProbeID == 0 {
			t.Fatal("no probe after the hold")
		}
		// A check that fails now is the fix's again.
		w.host.now = resumed.Add(probeEvery)
		w.fails(t, rec, 500, 500, 500)
		if rec.Stage != fixRolledBack || read(t, path) != original {
			t.Fatalf("a failed probe after the hold: stage %s", rec.Stage)
		}
	})
	t.Run("a fix is not kept without a check after the hold", func(t *testing.T) {
		w, _, rec, original := apply(t)
		path := filepath.Join(w.root, "orders.php")
		// Probed and healthy before the hold, with almost no window left.
		w.probed(t, rec.ProbeID, 200, 200)
		held, err := w.a.Book().Open(cases.Spec{Rule: RuleShell, Unit: "fixture.service", Action: cases.HoldService, State: cases.Containing,
			Reason: "fixture hold"}, t0.Add(5*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		k := &containment{HoldUnit: "fixture.service", HeldAt: t0.Add(5 * time.Second)}
		w.a.extra(held.ID).Contain = k
		pause := rec.Until.Add(-time.Second)
		w.a.watchFixes(ctx, pause)
		k.Released = "operator"
		resumed := pause.Add(time.Hour)
		w.a.watchFixes(ctx, resumed)
		if rec.Stage != fixApplied || rec.Until.Before(resumed.Add(probeEvery+probeWait)) || rec.Probed != 0 {
			t.Fatalf("after the hold: stage %s, until %v, probed %d", rec.Stage, rec.Until.Sub(resumed), rec.Probed)
		}
		// The site never answers again: the fix is not kept on the
		// strength of the probe from before the hold.
		w.a.watchFixes(ctx, resumed.Add(probeEvery))
		if rec.ProbeID == 0 {
			t.Fatal("no probe after the hold")
		}
		w.a.watchFixes(ctx, resumed.Add(probeEvery).Add(probeWait))
		if rec.Stage != fixRolledBack || read(t, path) != original {
			t.Fatalf("no answer after the hold: stage %s", rec.Stage)
		}
	})
	t.Run("changed by someone else", func(t *testing.T) {
		w, c, rec, _ := apply(t)
		path := filepath.Join(w.root, "orders.php")
		other := read(t, path) + "// a deploy\n"
		put(t, path, other, 0o644)
		w.a.watchFixes(ctx, t0.Add(20*time.Second))
		if err := w.tap(c.ID, "undo_fix", t0.Add(30*time.Second)); err == nil || read(t, path) != other {
			t.Fatal("Undo overwrote a change made after the fix")
		}
		if rec.Stage != fixKept {
			t.Fatalf("stage %s", rec.Stage)
		}
	})
	t.Run("survives a restart", func(t *testing.T) {
		w, c, _, original := apply(t)
		if err := w.a.Close(); err != nil {
			t.Fatal(err)
		}
		again := w.open()
		again.env.WriteAs = w.a.env.WriteAs
		if err := again.HandleTap(ctx, wire.Tap{CaseID: c.ID, Button: "undo_fix"}, t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if read(t, filepath.Join(w.root, "orders.php")) != original {
			t.Fatal("Undo after a restart did not restore the original")
		}
	})
}

// A request path selects only a file of the site, by name.
func TestPageOf(t *testing.T) {
	site := Site{Root: filepath.FromSlash("/srv/app"), DocRoot: "public", URLBase: "/shop"}
	for path, want := range map[string]string{
		"/shop/orders.php?id=1":       "/srv/app/public/orders.php",
		"/shop/a/../b/view.php#x":     "/srv/app/public/b/view.php",
		"/shop/../../etc/passwd.php":  "/srv/app/public/etc/passwd.php",
		"/shop/..%2f..%2fsecret.php":  "/srv/app/public/..%2f..%2fsecret.php",
		"/shopping/orders.php":        "",
		"/other/orders.php":           "",
		"/shop/":                      "",
		"/shop/style.css":             "",
		"/shop/orders":                "",
		"":                            "",
		"/shop/orders.php/../../x.py": "/srv/app/public/x.py",
		// A doubled slash is a network share to filepath.Clean on Windows.
		"/shop//../../etc/passwd.php": "/srv/app/public/etc/passwd.php",
		"/shop/..//..//etc/x.php":     "/srv/app/public/etc/x.php",
		// Backslashes and drive colons are separators on Windows.
		`/shop/..\..\x.php`:  "",
		"/shop/c:/x.php":     "",
		"/shop/x.php:stream": "",
	} {
		got, ok := pageOf(site, path)
		if ok != (want != "") || ok && got != filepath.FromSlash(want) {
			t.Errorf("%q: got %q %v, want %q", path, got, ok, want)
		}
		if ok && !within(site.Root, got) {
			t.Errorf("%q leaves the site: %q", path, got)
		}
	}
}

// A page is named the way its directory stores it, whatever spelling the
// request used, so the baseline and an approved deploy know it by one name.
func TestPageOfUsesTheStoredSpelling(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Staff"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Staff", "Download.aspx"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	site := Site{Root: root}
	want := filepath.Join(root, "Staff", "Download.aspx")
	if got, ok := pageOf(site, "/Staff/Download.aspx"); !ok || got != want {
		t.Fatalf("exact spelling: got %q %v, want %q", got, ok, want)
	}
	if got, ok := pageOf(site, "/Staff/Missing.aspx"); !ok || got != filepath.Join(root, "Staff", "Missing.aspx") {
		t.Fatalf("a missing page keeps the request's spelling: got %q %v", got, ok)
	}
	if _, err := os.Lstat(filepath.Join(root, "staff", "download.aspx")); err != nil {
		t.Skip("this file system tells upper case from lower")
	}
	for _, path := range []string{"/staff/download.aspx", "/STAFF/DOWNLOAD.ASPX", "/Staff/./download.aspx"} {
		if got, ok := pageOf(site, path); !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", path, got, ok, want)
		}
	}
}

// A request for a page another site of the host serves, and a request for a
// route an application declares, each lead to the file that answers.
func TestPageForFindsTheFileThatAnswers(t *testing.T) {
	front, app := t.TempDir(), t.TempDir()
	write := func(dir, name, body string) string {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	page := write(front, "shop/orders.php", "<?php\n")
	routed := write(front, "expenses/app.py", "@app.route('/expenses/report')\ndef report():\n    pass\n")
	write(front, "expenses/other.py", "@app.route('/expenses/list')\n@app.route(\"/twice\")\n")
	write(front, "expenses/twice.py", "@app.route('/twice')\n")
	proxied := write(app, "eval.jsp", "<% %>\n")
	a := &Agent{cfg: &Config{}}
	a.cfg.Sites = []Site{{Name: "front", Root: front}, {Name: "app", Root: app, URLBase: "/ci"}}
	a.baseline = &baseline{Scripts: map[string]checks.Baseline{"front": {Files: map[string]string{
		"shop/orders.php": "x", "expenses/app.py": "x", "expenses/other.py": "x", "expenses/twice.py": "x"}}}}
	for _, c := range []struct{ path, site, file string }{
		{"/shop/orders.php?id=1", "front", page},
		{"/ci/eval.jsp?expr=1", "app", proxied},
		{"/expenses/report?file=a", "front", routed},
		{"/expenses/report/", "front", routed},
		// A file the path names but that is not there stays the candidate.
		{"/shop/gone.php", "front", filepath.Join(front, "shop", "gone.php")},
		// No file declares it, two files declare it, or it is not plain text.
		{"/expenses/none", "", ""},
		{"/twice", "", ""},
		{"/expenses/re'port", "", ""},
		{"/x", "", ""},
	} {
		at, got, ok := a.pageFor(a.cfg.Sites[0], c.path)
		if ok != (c.file != "") || ok && (got != c.file || at.Name != c.site) {
			t.Errorf("%q: got %q in %q %v, want %q in %q", c.path, got, at.Name, ok, c.file, c.site)
		}
	}
}

// The host's writer writes as the file's owner. In a test the agent is not
// root, so the owner is the test's own account and the write is made in
// place; a file of another account is refused, never written with the
// agent's own identity.
func TestHostWriterWritesAsTheOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows has no uid to write as: the fix is written in place and
		// keeps the file's owner and access list (write_other.go,
		// codefix.Replace, tested in internal/codefix).
		t.Skip("writing as the owner's uid is the Unix path")
	}
	if os.Getuid() == 0 {
		t.Skip("the test's account must not be root")
	}
	root := t.TempDir()
	path := filepath.Join(root, "page.php")
	put(t, path, "<?php echo 1;\n", 0o640)
	ctx := context.Background()
	if err := hostWriteAs(ctx, root, path, os.Getuid(), os.Getgid(), []byte("<?php echo 2;\n")); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != "<?php echo 2;\n" || !permIs(mode(t, path), 0o640) {
		t.Fatalf("content %q, mode %v", read(t, path), mode(t, path))
	}
	for _, uid := range []int{0, os.Getuid() + 1, -1} {
		if err := hostWriteAs(ctx, root, path, uid, os.Getgid(), []byte("as someone else")); err == nil || read(t, path) != "<?php echo 2;\n" {
			t.Fatalf("uid %d: the file was written with the agent's own identity", uid)
		}
	}
	// "agent writefix" is that write, in the child process.
	if err := WriteFix(root, path, []byte("<?php echo 3;\n")); err != nil || read(t, path) != "<?php echo 3;\n" {
		t.Fatalf("writefix: %v", err)
	}
	link := filepath.Join(filepath.Dir(path), "link.php")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFix(root, link, []byte("through a link")); err == nil || read(t, path) != "<?php echo 3;\n" {
		t.Fatal("a symbolic link was written through")
	}
}

// With no writer for the file's owner, an armed template is not applied by
// itself and Apply changes nothing.
func TestNoOwnerWriterMeansNoWrite(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites(armTemplate("parameterize-sql", 10)))
	w.a.env.WriteAs = nil
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	if c.State != cases.NeedsHelp || read(t, path) != original {
		t.Fatalf("case: %s", c.State)
	}
	if err := w.tap(c.ID, "apply_fix", t0.Add(4*time.Second)); err == nil || read(t, path) != original {
		t.Fatal("a fix was written with no writer for the owner")
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.NeedsHelp || offers(w.a, c) != "apply_fix,discard_fix" {
		t.Fatalf("after a failed Apply: %s, offers %s", c.State, offers(w.a, c))
	}
}

func autoMode(s *pack.SitePart) { s.Allowlists[KeyAutoSites] = []string{"fixture-site"} }

func capLines(n uint64) func(*pack.SitePart) {
	return func(s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[thresholdFixLines] = n
	}
}

// Auto mode: a checked fix of the kind the case called for applies without
// a tap even when the pack arms no template, says so, and offers its undo.
func TestAutoSiteAppliesACheckedFixWithoutATemplate(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites(autoMode))
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.healthy(t)
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	if c.State != cases.Open || offers(w.a, c) != "undo_fix,acknowledge" || read(t, path) == original {
		t.Fatalf("auto mode: %s, offers %s", c.State, offers(w.a, c))
	}
	if x := w.a.extras[c.ID]; !strings.Contains(x.Detail, "auto mode") || !w.a.isAutoApplied(x) {
		t.Fatalf("auto notice: %q", x.Detail)
	}
}

// Auto mode lifts only the template requirement: a diff over the pack's
// changed-line cap, or in a site with no probe, still waits for the tap.
func TestAutoSiteKeepsTheChecks(t *testing.T) {
	noProbe := func(root string, site *Site) {
		ordersSite(root, site)
		site.Probes = nil
	}
	for name, w := range map[string]*wired{
		"over the cap": newWired(t, "linux", ordersSite, fixSites(autoMode, capLines(1))),
		"no probe":     newWired(t, "linux", noProbe, fixSites(autoMode)),
		"not listed":   newWired(t, "linux", ordersSite, fixSites()),
	} {
		original := read(t, filepath.Join(w.root, "orders.php"))
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		if len(w.cfg.Sites[0].Probes) > 0 {
			w.healthy(t)
		}
		w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
		c := w.one(t, RuleFix)
		if c.State != cases.NeedsHelp || offers(w.a, c) != "apply_fix,discard_fix" || len(w.writes) != 0 ||
			read(t, filepath.Join(w.root, "orders.php")) != original {
			t.Errorf("%s: %s, offers %s, %d writes", name, c.State, offers(w.a, c), len(w.writes))
		}
	}
}

// Auto mode applies a validated fix even when no local single-file syntax
// checker exists (e.g. standalone ASP.NET .aspx files), relying on health
// probes and automatic rollback, and offers Undo instead of Apply.
func TestAutoSiteAppliesNoSyntaxFixWithinCap(t *testing.T) {
	aspxSite := func(root string, site *Site) {
		put(nil, filepath.Join(root, "Search.aspx"), "<%@ Page Language=\"C#\" %>\n<div><%= Request[\"q\"] %></div>\n", 0o644)
		site.Probes = []string{probeHealth}
	}
	diff := "--- a/Search.aspx\n+++ b/Search.aspx\n@@ -1,2 +1,2 @@\n <%@ Page Language=\"C#\" %>\n-<div><%= Request[\"q\"] %></div>\n+<div><%: Request[\"q\"] %></div>\n"

	w := newWired(t, "windows", aspxSite, fixSites(autoMode))
	path := filepath.Join(w.root, "Search.aspx")
	original := read(t, path)
	w.hitRule(t, "xss.fixture-marker", "/Search.aspx", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.healthy(t)
	line, err := wire.EncodeDrafted(d.ID, []byte(diff), "")
	if err != nil {
		t.Fatal(err)
	}
	w.a.HandleLine(context.Background(), bytes.TrimSpace(line), t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	if c.State != cases.Open || offers(w.a, c) != "undo_fix,acknowledge" || read(t, path) == original {
		t.Fatalf("auto mode without syntax check: state=%s offers=%s", c.State, offers(w.a, c))
	}
	if x := w.a.extras[c.ID]; !x.Fix.NoSyntax || !x.Fix.Auto {
		t.Fatalf("expected NoSyntax=true Auto=true, got %+v", x.Fix)
	}
}

// When two configured sites (e.g. HTTP and HTTPS) share the same web root,
// applying or rolling back a fix on one site rebases both sites' baselines so
// the sibling site never flags or quarantines the agent's own patch.
func TestCodefixRebasesSiblingSitesSharingRoot(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites(autoMode))
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)

	// Add a sibling site sharing the exact same root directory and baseline.
	sibling := Site{Name: "fixture-site-tls", Port: 443, HitQueue: filepath.Join(w.dir, "hits-tls"), Root: w.root, Probes: []string{probeHealth}}
	w.a.cfg.Sites = append(w.a.cfg.Sites, sibling)
	origSum := sumOf([]byte(original))
	w.a.baseline.Scripts[sibling.Name] = w.a.baseline.Scripts["fixture-site"]
	// Make an independent Files map copy for the sibling site.
	sibFiles := map[string]string{}
	for k, v := range w.a.baseline.Scripts["fixture-site"].Files {
		sibFiles[k] = v
	}
	sibBase := w.a.baseline.Scripts[sibling.Name]
	sibBase.Files = sibFiles
	w.a.baseline.Scripts[sibling.Name] = sibBase

	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.healthy(t)
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)
	patchedSum := sumOf([]byte(read(t, path)))
	if patchedSum == origSum {
		t.Fatal("fix was not written")
	}
	if got := w.a.baseline.Scripts["fixture-site"].Files["orders.php"]; got != patchedSum {
		t.Fatalf("primary baseline hash = %s, want %s", got, patchedSum)
	}
	if got := w.a.baseline.Scripts[sibling.Name].Files["orders.php"]; got != patchedSum {
		t.Fatalf("sibling baseline hash = %s, want %s (would trigger false script_hash_changed quarantine!)", got, patchedSum)
	}

	// Undoing the fix must rebase both sites back to the original hash.
	if err := w.a.undoFix(context.Background(), c, t0.Add(4*time.Second)); err != nil {
		t.Fatalf("undoFix: %v", err)
	}
	if got := w.a.baseline.Scripts[sibling.Name].Files["orders.php"]; got != origSum {
		t.Fatalf("sibling baseline hash after undo = %s, want %s", got, origSum)
	}
}

// A drafted fix that takes a check away is never applied without the
// operator's tap, even in auto mode. It waits like a fix in approve mode,
// and the tap still applies it (S-33).
func TestFixThatRemovesACheckWaitsForTheTap(t *testing.T) {
	for name, w := range map[string]*wired{
		"auto mode": newWired(t, "linux", ordersSite, fixSites(autoMode)),
	} {
		path := filepath.Join(w.root, "orders.php")
		original := read(t, path)
		w.hit(t, "/orders.php", 1)
		d := w.draft(t, t0.Add(2*time.Second))
		w.healthy(t)
		w.answer(t, d.ID, "uncheck.masked.diff", t0.Add(3*time.Second))
		c := w.one(t, RuleFix)
		if c.State != cases.NeedsHelp || offers(w.a, c) != "apply_fix,discard_fix" || len(w.writes) != 0 || read(t, path) != original {
			t.Errorf("%s: %s, offers %s, %d writes", name, c.State, offers(w.a, c), len(w.writes))
			continue
		}
		rec := w.a.extras[c.ID].Fix
		if rec.Auto || rec.Weakens == "" || !strings.Contains(w.a.extras[c.ID].Detail, "removes a condition") {
			t.Errorf("%s: record %+v, detail %q", name, rec, w.a.extras[c.ID].Detail)
		}
		if err := w.tap(c.ID, "apply_fix", t0.Add(4*time.Second)); err != nil || read(t, path) == original {
			t.Errorf("%s: the operator's tap did not apply the fix: %v", name, err)
		}
	}
}

// A page that holds code a fix answers and gets no draft is one case for the
// operator: the file is unchanged, and the same content is not asked again.
func TestNoDraftIsACaseForTheOperator(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	refuse := func(id uint64) {
		line, err := wire.EncodeDrafted(id, nil, wire.DraftRefused)
		if err != nil {
			t.Fatal(err)
		}
		w.a.HandleLine(context.Background(), bytes.TrimSpace(line), t0.Add(3*time.Second))
	}
	refuse(d.ID)
	var found []cases.Case
	for _, c := range w.a.Book().List() {
		if c.Rule == RuleFixNoDraft {
			found = append(found, c)
		}
	}
	if len(found) != 1 || found[0].State != cases.NeedsHelp || w.a.extras[found[0].ID].Path != path {
		t.Fatalf("no-draft cases: %+v", found)
	}
	if read(t, path) != original {
		t.Fatal("the file changed")
	}
	// More hits on the same content ask nothing more and open nothing more.
	before := len(sentOf[wire.Draft](t, w))
	w.hit(t, "/orders.php", 5)
	w.a.Flush(t0.Add(6 * time.Second))
	n := 0
	for _, c := range w.a.Book().List() {
		if c.Rule == RuleFixNoDraft {
			n++
		}
	}
	if n != 1 || len(sentOf[wire.Draft](t, w)) != before {
		t.Fatalf("%d cases, %d drafts after %d", n, len(sentOf[wire.Draft](t, w)), before)
	}
}
