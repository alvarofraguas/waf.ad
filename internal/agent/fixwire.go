package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/codefix/syntax"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/sitefs"
)

// Code fixes, SPEC.md section 11.1 as revised. The steps and who does them:
//
//	candidate  the agent: a file a case points at (the page a signed
//	           pattern matched, the script under a held service, a file a
//	           posture finding names), on a site the pack lists under
//	           "codefix-sites".
//	gate       the agent: the file's hash must be the first-start
//	           baseline's or one the pack publishes. Any other file is not
//	           sent and not patched; its case offers Quarantine.
//	mask       the agent: secret values become placeholders before the
//	           file leaves this process.
//	draft      the notifier: the one model call. The agent links no HTTP
//	           client.
//	validate   the agent: mask restored, one-file diff, deny-list, syntax
//	           check, template recognized by structure.
//	apply      by default on the operator's Apply tap; by itself only for
//	           a template the pack arms under "codefix-templates", inside
//	           the pack's changed-line cap, with a syntax check and a probe.
//	write      as the file's owner, never as root; the original is kept in
//	           the agent's directory.
//	watch      the site's probes and its units for the rollback window. A
//	           failed check restores the original byte for byte and opens
//	           one needs_help case. Undo does the same on a tap.
const (
	RuleFix           = "codefix.fix"
	RuleFixRefused    = "codefix.file-not-approved"
	RuleFixRolledBack = "codefix.rolled-back"
	// RuleFixNoDraft: a file holds code a fix answers and no fix could be
	// drafted for it. The page stays as it is, and the operator is told.
	RuleFixNoDraft = "codefix.no-draft"

	// KeyFixSites and KeyFixTemplates are the allowlists of the pack's site
	// part that turn code fixes on for a site and arm a template.
	KeyFixSites     = "codefix-sites"
	KeyFixTemplates = "codefix-templates"
	// KeyAutoSites is the allowlist key that lists site names in auto mode.
	// A site in this list applies fixes, posture plans and installs without
	// waiting for an operator tap. A site not listed is in approve mode.
	KeyAutoSites = "auto-sites"
	// defaultAutoFixLines is the changed-line cap for a fix in an auto-mode
	// site when the pack sets no codefix-max-lines.
	defaultAutoFixLines = 40
	// The thresholds of the pack: the changed-line cap under which an armed
	// template applies by itself, and the rollback window.
	thresholdFixLines  = "codefix-max-lines"
	thresholdFixWindow = "codefix-rollback-seconds"

	// DirFixes holds the kept originals, for root only.
	DirFixes = "codefix"

	defaultFixWindow = 10 * time.Minute
	// draftRetry is how long an unanswered draft waits before it is asked
	// again; after maxDraftTries it is given up.
	draftRetry    = 5 * time.Minute
	maxDraftTries = 3
	// probeEvery is the interval of the probes inside the rollback window.
	probeEvery = 30 * time.Second
	// probeWait is how long a probe may stay unanswered before it counts
	// as a failed check.
	probeWait = 2 * time.Minute
	// failedChecks is how many checks in a row must fail before the
	// original is restored.
	failedChecks = 3
)

// Stages of a fix.
const (
	fixDrafting   = "drafting"
	fixOffered    = "offered"
	fixApplied    = "applied"     // written, inside the rollback window
	fixKept       = "kept"        // the window ended with no failed check
	fixRolledBack = "rolled_back" // a check failed, the original is back
	fixUndone     = "undone"
	fixDiscarded  = "discarded"
	fixRefused    = "refused" // the file is not the baseline's: not sent
)

// fixRecord is one code fix: the file, the diff and what was applied.
type fixRecord struct {
	Key  string `json:"key"`
	Site string `json:"site"`
	Path string `json:"path"`
	Lang string `json:"lang"`
	// SHA256 is the hash of the file as it was read for the draft. The fix
	// is validated and applied against exactly that content.
	SHA256  string `json:"sha256"`
	Rule    string `json:"rule"`
	Unit    string `json:"unit"`
	Finding string `json:"finding,omitempty"`
	Stage   string `json:"stage"`
	// Want is the kind of fix the case calls for, and Weak the number of
	// lines of the file that hold its mistake. Left is how many the drafted
	// fix leaves.
	Want string `json:"want,omitempty"`
	Weak int    `json:"weak,omitempty"`
	Left int    `json:"left,omitempty"`

	Request     uint64    `json:"request,omitempty"`
	RequestedAt time.Time `json:"requested_at,omitzero"`
	Tries       int       `json:"tries,omitempty"`

	// Diff is the validated diff of the masked file. The real diff is made
	// from it again, with the mask of the file on disk, when it is applied.
	Diff     string `json:"diff,omitempty"`
	Template string `json:"template,omitempty"`
	Added    int    `json:"added,omitempty"`
	Removed  int    `json:"removed,omitempty"`
	NoSyntax bool   `json:"no_syntax,omitempty"`
	Auto     bool   `json:"auto,omitempty"`
	// Weakens says which check the diff takes away, or is "". Such a fix
	// is never applied without the operator's tap.
	Weakens string `json:"weakens,omitempty"`

	Applied   *codefix.Applied `json:"applied,omitempty"`
	AppliedAt time.Time        `json:"applied_at,omitzero"`
	Until     time.Time        `json:"until,omitzero"`
	// Before are the probe statuses from before the fix; BeforeID is the
	// probe that asks for them.
	Before   []int  `json:"before,omitempty"`
	BeforeID uint64 `json:"before_id,omitempty"`
	// ProbeID is the probe in flight inside the window.
	ProbeID uint64    `json:"probe_id,omitempty"`
	ProbeAt time.Time `json:"probe_at,omitzero"`
	// Probed counts the probes answered inside the window.
	Probed int `json:"probed,omitempty"`
	// Failed counts the checks in a row that failed. A failed check is
	// asked again on the next pass; failedChecks in a row restore the
	// original.
	Failed int `json:"failed,omitempty"`
	// PausedAt is when the agent's own hold of a unit of the site began to
	// keep the window from being checked. Zero when it is running.
	PausedAt time.Time `json:"paused_at,omitzero"`

	// link numbers the notifier connection the draft was written to.
	link uint64
}

// isAutoSite reports whether the site is in auto mode: listed under
// "auto-sites" in the pack in force. A site not listed is in approve mode.
func (a *Agent) isAutoSite(site string) bool {
	p := a.store.Current()
	return p != nil && listed(p.Site.Allowlists[KeyAutoSites], site)
}

// allSitesAuto reports whether every site in the pack is in auto mode.
func (a *Agent) allSitesAuto() bool {
	p := a.store.Current()
	if p == nil || len(p.Site.UnitMap) == 0 {
		return false
	}
	for name := range p.Site.UnitMap {
		if !listed(p.Site.Allowlists[KeyAutoSites], name) {
			return false
		}
	}
	return true
}

// unitSitesAuto reports whether every site whose unit_map contains the
// named unit is in auto mode. When no site contains the unit (or the unit
// is empty), every site in the pack must be in auto mode.
func (a *Agent) unitSitesAuto(unit string) bool {
	p := a.store.Current()
	if p == nil {
		return false
	}
	found := false
	for site, units := range p.Site.UnitMap {
		for _, u := range units {
			if u == unit {
				if !listed(p.Site.Allowlists[KeyAutoSites], site) {
					return false
				}
				found = true
			}
		}
	}
	if !found {
		return a.allSitesAuto()
	}
	return true
}

func listed(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// approved reports whether content with this hash is the site's own: the
// hash the first-start baseline holds for the file, or one the pack
// publishes for this file (an approved deploy), or the result of a fix the
// agent applied. A hash the pack publishes for another file approves
// nothing here, as in the script-hash check.
func (a *Agent) approved(p *pack.Pack, site Site, path, sum string) bool {
	if rel, err := filepath.Rel(site.Root, path); err == nil {
		name := filepath.ToSlash(rel)
		if a.baseline != nil && a.baseline.Scripts[site.Name].Files[name] == sum {
			return true
		}
		if deployFor(p, site, a.env.GOOS).Approves(name, sum) {
			return true
		}
	}
	return sum == a.fixedHash(path)
}

// fixedHash returns the hash an applied fix left the file at path with, or
// "" when no fix is in force for it.
func (a *Agent) fixedHash(path string) string {
	for _, x := range a.extras {
		if f := x.Fix; f != nil && f.Applied != nil && f.Applied.Path == path && (f.Stage == fixApplied || f.Stage == fixKept) {
			return f.Applied.Patched
		}
	}
	return ""
}

// fixInFlight reports whether a case already stands for a fix of that file.
func (a *Agent) fixInFlight(key string) bool {
	for id, x := range a.extras {
		if x.Fix == nil || x.Fix.Key != key {
			continue
		}
		if c, ok := a.book.Get(id); ok && c.State != cases.Resolved {
			return true
		}
		if x.Fix.Stage == fixApplied {
			return true
		}
	}
	return false
}

// typedName turns a rule id or a unit name into the typed value the request
// template takes: letters, digits and "._:@-".
func typedName(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:@-", c) >= 0) {
			b[i] = '-'
		}
	}
	return string(b)
}

// fixCandidate takes a file a case points at. Nothing is sent from here:
// an eligible file is queued as a draft for the notifier, and a file that
// is not the baseline's opens the case that offers Quarantine.
//
// want is the kind of fix the case calls for, or "" for a case that names
// a file and not a kind of mistake. A file is eligible only when the
// mistake is written in it (codefix.Weak) and the file is one a fix may
// change (codefix.ForbiddenFile).
func (a *Agent) fixCandidate(site Site, path, rule, unit, finding string, want codefix.Template, now time.Time) {
	p := a.store.Current()
	if p == nil || site.Root == "" || !listed(p.Site.Allowlists[KeyFixSites], site.Name) {
		return
	}
	path = filepath.Clean(path)
	lang, ok := codefix.LangFor(path)
	if !ok || !filepath.IsAbs(path) || !within(site.Root, path) {
		return
	}
	key := hashKey("codefix", site.Name+"\x00"+path)
	if a.st.Drafts[key] != nil || a.fixInFlight(key) {
		return
	}
	// The site's account can swap the page for a link to a file only root
	// reads, and what is read here goes to the notifier and the model. The
	// page is opened through the site root, without following a link, and
	// the bytes come from the descriptor that was seen to be a regular file.
	swap("fix-candidate", path)
	src, err := readSite(site.Root, path)
	if err != nil || len(src) == 0 {
		return
	}
	sum := sumOf(src)
	if a.st.FixSeen[key] == sum {
		return
	}
	rec := &fixRecord{Key: key, Site: site.Name, Path: path, Lang: string(lang), SHA256: sum,
		Rule: typedName(rule), Unit: typedName(unit), Finding: typedName(finding)}
	file := codefix.File{Name: filepath.Base(path), Lang: lang, Source: src}
	if file.Check() != nil || (codefix.Fields{Rule: rec.Rule, Unit: rec.Unit, Finding: rec.Finding}).Check() != nil {
		return
	}
	a.st.FixSeen[key], a.dirty = sum, true
	if !a.approved(p, site, path, sum) {
		if !checks.IsScript(filepath.Base(path)) {
			// The baseline does not record this type of file, so there is
			// nothing to say it changed. It is not sent either.
			a.logf("site %s: %s is not in the first-start baseline; publish its hash in the pack to allow a fix", site.Name, path)
			return
		}
		// An attacker may have written this file, and its content could
		// steer the fix. It is not sent and not patched.
		c, created, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleFixRefused, key+"\x00"+sum), Rule: RuleFixRefused, Unit: site.Name,
			Action: cases.Quarantine, State: cases.NeedsHelp,
			Reason: "A file a case points at differs from the first-start baseline and from every approved deploy. It was not sent for a fix and not changed."}, now)
		if err == nil && created {
			rec.Stage = fixRefused
			x := a.extra(c.ID)
			x.Site, x.Path, x.Fix = site.Name, path, rec
			x.Detail = "not sent and not patched. Quarantine file moves it aside; Restore file puts it back."
		}
		return
	}
	rel, err := filepath.Rel(site.Root, path)
	if err != nil {
		return
	}
	var at []int
	if want == "" {
		want, at, _ = codefix.AnyWeak(lang, src)
	} else {
		at = codefix.Weak(lang, want, src)
	}
	if len(at) == 0 {
		// The request was refused at the door and nothing in the file reads
		// as the mistake: there is nothing a fix would repair.
		a.logf("site %s: %s holds no code a fix answers for rule %s; it is not sent", site.Name, path, rec.Rule)
		return
	}
	if why, no := codefix.ForbiddenFile(filepath.ToSlash(rel), want); no {
		a.logf("site %s: %s is %s; a fix does not change it", site.Name, path, why)
		return
	}
	rec.Want, rec.Weak, rec.Stage = string(want), len(at), fixDrafting
	a.st.Drafts[key] = rec
}

// fixProbes are the addresses asked before and after a fix of a file: the
// site's own probes and, when the file is a page of the site, the page
// itself, by a plain GET with no query. The page is asked at the address of
// the first probe.
func fixProbes(site Site, file string) []string {
	if len(site.Probes) == 0 || len(site.Probes) >= wire.MaxProbes {
		return site.Probes
	}
	docRoot := filepath.Join(site.Root, filepath.FromSlash(site.DocRoot))
	rel, err := filepath.Rel(docRoot, file)
	u, perr := url.Parse(site.Probes[0])
	if err != nil || perr != nil || !within(docRoot, file) {
		return site.Probes
	}
	page := *u
	page.Path = path.Join("/", site.URLBase, filepath.ToSlash(rel))
	page.RawPath, page.RawQuery, page.Fragment = "", "", ""
	s := page.String()
	if !wire.LoopbackURL(s) || listed(site.Probes, s) {
		return site.Probes
	}
	return append(append([]string(nil), site.Probes...), s)
}

// readSite reads a page under a site root by handle: a regular file that
// is reached without leaving the root, opened without waiting and without
// following a link, and no longer than a fix may be.
func readSite(root, path string) ([]byte, error) {
	if root == "" {
		return nil, sitefs.ErrOutside
	}
	src, _, err := sitefs.ReadFile(root, path, codefix.MaxSource)
	return src, err
}

// nextRequest hands out the id of a draft or a probe.
func (a *Agent) nextRequest() uint64 {
	a.st.Request++
	a.dirty = true
	return a.st.Request
}

func (a *Agent) probe(urls []string) uint64 {
	if a.link == nil || len(urls) == 0 {
		return 0
	}
	id := a.nextRequest()
	line, err := wire.EncodeProbe(id, urls)
	if err != nil {
		return 0
	}
	if _, err := a.link.Write(line); err != nil {
		return 0
	}
	return id
}

// sendDrafts writes the waiting draft requests to the notifier: the file
// with its secret values masked, and the typed fields. One draft is with
// the notifier at a time.
func (a *Agent) sendDrafts(now time.Time) {
	if a.link == nil || len(a.st.Drafts) == 0 {
		return
	}
	keys := make([]string, 0, len(a.st.Drafts))
	for key, rec := range a.st.Drafts {
		if rec.link == a.linkN && now.Sub(rec.RequestedAt) < draftRetry {
			return // one is out and not overdue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		rec := a.st.Drafts[key]
		site, ok := a.site(rec.Site)
		var src []byte
		err := errors.New("no site")
		if ok {
			src, err = readSite(site.Root, rec.Path)
		}
		if !ok || err != nil || sumOf(src) != rec.SHA256 || rec.Tries >= maxDraftTries {
			// The file changed or went away, or nobody answers: the
			// draft is dropped. New content is a new candidate.
			if rec.Tries >= maxDraftTries {
				a.logf("site %s: no draft arrived for %s after %d requests", rec.Site, rec.Path, rec.Tries)
			} else {
				delete(a.st.FixSeen, key)
			}
			delete(a.st.Drafts, key)
			a.dirty = true
			continue
		}
		masked, _ := codefix.MaskSecrets(src)
		rec.Request = a.nextRequest()
		line, err := wire.EncodeDraft(wire.Draft{ID: rec.Request, Rule: rec.Rule, Unit: rec.Unit, Finding: rec.Finding, Fix: rec.Want,
			Name: filepath.Base(rec.Path), Lang: rec.Lang}, masked)
		if err != nil {
			a.logf("site %s: draft request for %s not sent: %v", rec.Site, rec.Path, err)
			delete(a.st.Drafts, key)
			continue
		}
		if _, err := a.link.Write(line); err != nil {
			a.logf("the notifier went away: %v", err)
			a.link, a.sending = nil, false
			return
		}
		rec.link, rec.RequestedAt, rec.Tries = a.linkN, now, rec.Tries+1
		// What the site answers before the fix, to compare with later.
		rec.BeforeID = a.probe(fixProbes(site, rec.Path))
		return
	}
}

// handleDrafted takes the notifier's answer to a draft. The diff is data
// from the model: it is restored, validated against the file on disk and
// checked for syntax here, and nothing of a refused one is kept.
func (a *Agent) handleDrafted(ctx context.Context, m wire.Drafted, now time.Time) {
	var rec *fixRecord
	for _, r := range a.st.Drafts {
		if r.Request == m.ID {
			rec = r
		}
	}
	if rec == nil {
		a.Dropped++
		return
	}
	delete(a.st.Drafts, rec.Key)
	a.dirty = true
	if !m.OK {
		a.logf("site %s: no fix was drafted for %s: %s", rec.Site, rec.Path, m.Reason)
		if m.Reason != wire.DraftRefused {
			// The model was not asked or did not answer: the file may be
			// tried again.
			delete(a.st.FixSeen, rec.Key)
			return
		}
		// The same content is not drafted again, so the page stays weak
		// until someone changes it: one case says so.
		if c, created, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleFixNoDraft, rec.Key+"\x00"+rec.SHA256), Rule: RuleFixNoDraft,
			Unit: rec.Site, Action: cases.AlertOnly, State: cases.NeedsHelp,
			Reason: "A page that was sent attack patterns holds code a fix answers, and no fix could be drafted for it. The file is unchanged and is not drafted again until its content changes. Look at the file."}, now); err == nil && created {
			x := a.extra(c.ID)
			x.Site, x.Path, x.Detail = rec.Site, rec.Path, "rule "+rec.Rule+"; file "+filepath.Base(rec.Path)
		}
		return
	}
	site, ok := a.site(rec.Site)
	p := a.store.Current()
	diff, err := m.Bytes()
	if !ok || p == nil || err != nil {
		return
	}
	patch, err := a.validated(site, rec, diff)
	if err != nil {
		a.logf("site %s: the drafted fix for %s was not accepted: %v", rec.Site, rec.Path, err)
		if errors.Is(err, codefix.ErrChanged) {
			delete(a.st.FixSeen, rec.Key)
		}
		return
	}
	lang := codefix.Lang(rec.Lang)
	// What a fix may not be, whatever the mode and whoever taps: a change
	// to a line that signs a visitor in, checks what they may do or does
	// cryptography, and a change that leaves the mistake in the file.
	if why, no := codefix.Protected(patch); no {
		a.logf("site %s: the drafted fix for %s was not accepted: %s", rec.Site, rec.Path, why)
		return
	}
	want := codefix.Template(rec.Want)
	if src, err := readSite(site.Root, rec.Path); err != nil || sumOf(src) != rec.SHA256 {
		delete(a.st.FixSeen, rec.Key)
		return
	} else if rec.Left = len(codefix.Weak(lang, want, patch.Result)); codefix.StillWeak(lang, want, src, patch) {
		a.logf("site %s: the drafted fix for %s was not accepted: the code it was drafted for is still in the file", rec.Site, rec.Path)
		return
	}
	switch err := a.syntaxOK(ctx, site, rec.Path, lang, filepath.Base(rec.Path), patch.Result); {
	case errors.Is(err, syntax.ErrNoSyntaxCheck):
		rec.NoSyntax = true
	case err != nil:
		a.logf("site %s: the drafted fix for %s fails the syntax check: %v", rec.Site, rec.Path, err)
		return
	}
	rec.Diff, rec.Added, rec.Removed = string(diff), patch.Added, patch.Removed
	if t, ok := codefix.Recognize(lang, patch); ok {
		rec.Template = string(t)
	}
	limit := threshold(p, thresholdFixLines, 0)
	autoSite := a.isAutoSite(rec.Site)
	// Nothing is applied by itself but a fix the agent recognizes as the
	// kind the case called for. Auto mode lifts the pack's template list and
	// the local-syntax-checker requirement (standalone .aspx/.jsp files have
	// no single-file compiler), relying on diff validation, the deny-list,
	// the changed-line cap, and loopback probes with automatic rollback. If
	// a syntax checker does exist and fails, the draft was rejected above.
	autoLimit := limit
	if autoLimit == 0 {
		autoLimit = defaultAutoFixLines
	}
	// A diff that takes a check away (a condition, an early exit, a call
	// that checks or escapes) is never applied without the operator: the
	// deny-list reads only what a diff adds.
	if why, weakens := codefix.RemovedCheck(patch); weakens {
		rec.Weakens = why
	}
	expected := rec.Template != "" && rec.Template == rec.Want
	// A site that did not answer before the fix cannot show what the fix
	// did to it: such a fix waits for the operator.
	answered := len(rec.Before) > 0
	for _, s := range rec.Before {
		answered = answered && !failing(s)
	}
	rec.Auto = answered && len(site.Probes) > 0 && a.env.WriteAs != nil && rec.Weakens == "" && expected &&
		((autoSite && rec.Added+rec.Removed <= autoLimit) ||
			(!rec.NoSyntax && listed(p.Site.Allowlists[KeyFixTemplates], rec.Template) && rec.Added+rec.Removed <= limit))

	what := fmt.Sprintf("drafted fix of %s for rule %s: +%d -%d lines", filepath.Base(rec.Path), rec.Rule, rec.Added, rec.Removed)
	what += ". Checks: " + fixReport(rec, len(fixProbes(site, rec.Path)), len(site.Probes))
	if !answered && len(site.Probes) > 0 {
		what += ". The site did not answer every probe before the fix, so the fix could not be checked after it: it waits for the operator"
	}
	if !expected {
		what += ". It is not the kind of fix the case called for: it waits for the operator in every mode"
	}
	if rec.Weakens != "" {
		what += ", " + rec.Weakens + ": it waits for the operator in every mode"
	}
	rec.Stage = fixOffered
	if rec.Auto {
		if err := a.writeFix(ctx, rec, site, now); err != nil {
			a.logf("site %s: the fix of %s was not applied by itself: %v", rec.Site, rec.Path, err)
			rec.Auto = false
			what += ", not applied by itself (" + fixReason(err) + ")"
		}
	}
	spec := cases.Spec{Rule: RuleFix, Unit: site.Name, Action: cases.AlertOnly, State: cases.NeedsHelp,
		Reason: "A model-drafted fix of one file passed the agent's checks and waits for the operator."}
	detail := what + ". Apply fix writes it; Discard fix drops it."
	switch {
	case rec.Stage == fixApplied && autoSite:
		spec.State = cases.Open
		spec.Reason = "A model-drafted fix of one file passed the agent's checks and was applied automatically (auto mode). It is watched for the rollback window."
		detail = "applied automatically, auto mode. " + a.appliedText(rec)
	case rec.Stage == fixApplied:
		spec.State = cases.Open
		spec.Reason = "A model-drafted fix of one file is one of the fix templates the pack arms. It was applied and is watched for the rollback window."
		detail = a.appliedText(rec)
	case len(rec.Diff) > wire.MaxShownDiff:
		a.logf("site %s: the drafted fix for %s is too long to show an operator (%d bytes); it is dropped", rec.Site, rec.Path, len(rec.Diff))
		return
	}
	c, err := a.book.Open(spec, now)
	if err != nil {
		a.logf("fix case not opened: %v", err)
		return
	}
	x := a.extra(c.ID)
	x.Site, x.Path, x.Fix, x.Detail = site.Name, rec.Path, rec, detail
}

// fixReport says what the agent checked about a drafted fix, for the
// operator who reads the case: every item is the agent's own reading of
// the file and the diff, none is the model's word.
func fixReport(rec *fixRecord, probes, own int) string {
	parts := []string{
		"the file is the approved one",
		fmt.Sprintf("%s code found on %d line(s), %d left after the fix", rec.Want, rec.Weak, rec.Left),
	}
	switch {
	case rec.Template == "":
		parts = append(parts, "the diff is not one of the fix templates")
	case rec.Template == rec.Want:
		parts = append(parts, "the diff is the template "+rec.Template)
	default:
		parts = append(parts, "the diff is the template "+rec.Template+", not "+rec.Want)
	}
	if rec.NoSyntax {
		parts = append(parts, "no syntax check exists for this file")
	} else {
		parts = append(parts, "syntax check passed")
	}
	switch {
	case probes == 0:
		parts = append(parts, "no probe is configured, so nothing is asked of the site after it")
	case probes > own:
		parts = append(parts, fmt.Sprintf("%d address(es) asked before and after, the page itself among them", probes))
	default:
		parts = append(parts, fmt.Sprintf("%d address(es) asked before and after", probes))
	}
	return strings.Join(parts, "; ")
}

// validated makes the real diff from the masked one and validates it
// against the file on disk, which must still be the content the draft was
// asked for.
func (a *Agent) validated(site Site, rec *fixRecord, masked []byte) (*codefix.Patch, error) {
	src, err := readSite(site.Root, rec.Path)
	if err != nil {
		return nil, err
	}
	if sumOf(src) != rec.SHA256 {
		return nil, codefix.ErrChanged
	}
	_, mask := codefix.MaskSecrets(src)
	real, err := mask.RestoreDiff(masked)
	if err != nil {
		return nil, err
	}
	return codefix.Validate(codefix.File{Name: filepath.Base(rec.Path), Lang: codefix.Lang(rec.Lang), Source: src}, real,
		codefix.Limits{OperatorApproved: true})
}

// syntaxOK runs the language's own syntax check on the patched content, in
// a file of its own: the site's file is not touched for it. C# has no
// single-file check (the project build would run the site's build as
// root), so it has none here.
//
// The patched content came from the model, and a checker is a large
// parser: on a host that can, the check runs as the site file's owner, or
// as "nobody" when that owner is root, never as root, and with a time
// limit (Env.CheckAs).
func (a *Agent) syntaxOK(ctx context.Context, site Site, path string, lang codefix.Lang, name string, patched []byte) error {
	if lang == codefix.CSharp {
		return syntax.ErrNoSyntaxCheck
	}
	if a.env.CheckAs != nil {
		return a.syntaxAs(ctx, site, path, lang, name, patched)
	}
	dir := filepath.Join(a.dir, DirFixes, "check")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file := filepath.Join(dir, name)
	if _, err := syntax.Command(lang, file, ""); err != nil {
		return err
	}
	if err := writeFile(file, patched, 0o600); err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	return syntax.Check(ctx, a.env.Runner, lang, file, "")
}

// errNoCheckAccount means no account other than root was found to run a
// syntax check as.
var errNoCheckAccount = errors.New("no account other than root to run the syntax check as")

// checkAccount is the account a syntax check of a site file runs as: the
// file's owner, read on a descriptor opened through the site root, or
// "nobody" when the owner is root.
func (a *Agent) checkAccount(site Site, path string) (int, int, error) {
	f, info, err := sitefs.Open(site.Root, path, os.O_RDONLY)
	if err != nil {
		return -1, -1, err
	}
	f.Close()
	uid, gid := fileOwner(info)
	if uid > 0 && gid >= 0 {
		return uid, gid, nil
	}
	if a.env.LookupUser == nil {
		return -1, -1, errNoCheckAccount
	}
	u, gids, err := a.env.LookupUser("nobody")
	if err != nil || u == 0 || len(gids) == 0 {
		return -1, -1, errNoCheckAccount
	}
	return int(u), int(gids[0]), nil
}

// syntaxAs is syntaxOK through Env.CheckAs. The content is written to a new
// directory of the system's temporary directory, which the account can
// read; both are handed to the account only after the agent has finished
// writing, so nothing is written as root in a directory the account owns.
func (a *Agent) syntaxAs(ctx context.Context, site Site, path string, lang codefix.Lang, name string, patched []byte) error {
	uid, gid, err := a.checkAccount(site, path)
	if err != nil {
		if errors.Is(err, errNoCheckAccount) {
			return fmt.Errorf("%w: %v", syntax.ErrNoSyntaxCheck, err)
		}
		return err
	}
	dir, err := os.MkdirTemp("", "wea-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, name)
	c, err := syntax.Command(lang, file, "")
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, patched, 0o600); err != nil {
		return err
	}
	if err := os.Lchown(file, uid, gid); err != nil {
		return err
	}
	if err := os.Lchown(dir, uid, gid); err != nil {
		return err
	}
	return a.env.CheckAs(ctx, c.Argv, uid, gid)
}

func fixReason(err error) string {
	switch {
	case errors.Is(err, codefix.ErrChanged):
		return "the file changed since the fix was drafted"
	case errors.Is(err, codefix.ErrRefused):
		return "the diff no longer passes the checks"
	case errors.Is(err, errNoWriter):
		return "this host cannot write as the file's owner"
	}
	return "the write did not finish; see the agent's log"
}

var errNoWriter = errors.New("no way to write as the file's owner on this host")

// writer returns the Writer that replaces a site file as its owner. The
// owner is read on a descriptor of the file opened through the site root:
// a directory of the site swapped for a link cannot make the agent read
// the owner of a file elsewhere, such as one of root's, and write as that
// account.
func (a *Agent) writer(ctx context.Context) codefix.Writer {
	return func(root, path string, data []byte) error {
		if a.env.WriteAs == nil {
			return errNoWriter
		}
		if root == "" {
			return sitefs.ErrOutside
		}
		f, info, err := sitefs.Open(root, path, os.O_RDONLY)
		if err != nil {
			return err
		}
		f.Close()
		if !info.Mode().IsRegular() {
			return codefix.ErrFile
		}
		uid, gid := fileOwner(info)
		return a.env.WriteAs(ctx, root, path, uid, gid, data)
	}
}

func (a *Agent) fixOf(c cases.Case) (*fixRecord, Site, error) {
	x := a.extras[c.ID]
	if x == nil || x.Fix == nil {
		return nil, Site{}, errors.New("the case holds no fix")
	}
	site, ok := a.site(x.Fix.Site)
	if !ok || site.Root == "" {
		return nil, Site{}, fmt.Errorf("site %q of the case is not in the configuration", x.Fix.Site)
	}
	return x.Fix, site, nil
}

func (a *Agent) fixWindow() time.Duration {
	if p := a.store.Current(); p != nil {
		if v, ok := p.Site.Thresholds[thresholdFixWindow]; ok && v > 0 {
			return time.Duration(min(v, 24*3600)) * time.Second
		}
	}
	return defaultFixWindow
}

// writeFix writes a fix: validated once more against the file as it is now,
// written as the file's owner, the original kept in the agent's directory.
func (a *Agent) writeFix(ctx context.Context, rec *fixRecord, site Site, now time.Time) error {
	if !within(site.Root, rec.Path) {
		return errors.New("the file is no longer under the site")
	}
	patch, err := a.validated(site, rec, []byte(rec.Diff))
	if err != nil {
		return err
	}
	src, err := readSite(site.Root, rec.Path)
	if err != nil {
		if sitefs.Gone(err) {
			return errors.New("the file is no longer under the site")
		}
		return err
	}
	applied, err := codefix.Begin(site.Root, rec.Path, src, patch.Result, filepath.Join(a.dir, DirFixes))
	if err != nil {
		return err
	}
	// The rollback record is saved before the first byte of the site's file
	// is written: a write that fails, or an agent that stops in the middle
	// of it, leaves a record from which the original is put back.
	a.st.FixWrites[rec.Key] = applied
	a.dirty = true
	if err := a.save(now, false); err != nil {
		delete(a.st.FixWrites, rec.Key)
		return fmt.Errorf("the rollback record was not saved: %w", err)
	}
	if err := codefix.Finish(applied, patch.Result, a.writer(ctx)); err != nil {
		if !errors.Is(err, codefix.ErrNotRestored) {
			delete(a.st.FixWrites, rec.Key)
		} else {
			a.logf("site %s: the write of the fix of %s failed and the original is not back yet; it is retried", rec.Site, rec.Path)
		}
		a.dirty = true
		return err
	}
	delete(a.st.FixWrites, rec.Key)
	rec.Applied, rec.AppliedAt, rec.Until, rec.Stage = &applied, now, now.Add(a.fixWindow()), fixApplied
	rec.ProbeID, rec.ProbeAt, rec.Probed = a.probe(fixProbes(site, rec.Path)), now, 0
	// The patched content is the site's own from now on: the script-hash
	// check does not report the agent's own fix.
	a.rebase(site, rec.Path, applied.Patched)
	a.dirty = true
	return nil
}

func (a *Agent) appliedText(rec *fixRecord) string {
	text := fmt.Sprintf("fix of %s for rule %s applied (+%d -%d lines)", filepath.Base(rec.Path), rec.Rule, rec.Added, rec.Removed)
	if rec.Template != "" {
		text += ", template " + rec.Template
	}
	return text + fmt.Sprintf(", original kept. It is watched until %s; a failed check restores the original. Undo fix restores it now.",
		rec.Until.UTC().Format("15:04 UTC"))
}

// rebase records the hash of a site file in the first-start baseline, after
// a fix was applied or the original came back. Every configured site whose
// root contains path is updated so a sibling site sharing the same web root
// (e.g. HTTP and HTTPS sites) does not flag or quarantine the agent's own fix.
func (a *Agent) rebase(site Site, path, sum string) {
	if a.baseline == nil {
		return
	}
	updated := false
	for _, s := range a.cfg.Sites {
		if s.Root == "" {
			continue
		}
		rel, err := filepath.Rel(s.Root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		key := filepath.ToSlash(rel)
		base, ok := a.baseline.Scripts[s.Name]
		if !ok {
			continue
		}
		if _, recorded := base.Files[key]; !recorded {
			continue
		}
		base.Files[key] = sum
		updated = true
	}
	if !updated {
		return
	}
	if err := writeJSON(filepath.Join(a.dir, FileBaseline), a.baseline); err != nil {
		a.logf("baseline not saved: %v", err)
	}
}

// applyFixTap is the operator's Apply fix.
func (a *Agent) applyFixTap(ctx context.Context, c cases.Case, now time.Time) error {
	rec, site, err := a.fixOf(c)
	if err != nil {
		return err
	}
	x := a.extra(c.ID)
	if err := a.writeFix(ctx, rec, site, now); err != nil {
		if errors.Is(err, codefix.ErrChanged) || errors.Is(err, codefix.ErrRefused) {
			// The diff is for content that is gone. The case ends; the
			// file as it is now is a new candidate.
			rec.Stage = fixDiscarded
			delete(a.st.FixSeen, rec.Key)
			x.Detail = "not applied: " + fixReason(err) + ". Nothing was changed."
			a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorActed, now)
		}
		return err
	}
	x.Detail = a.appliedText(rec)
	_, err = a.book.Move(c.ID, cases.Contained, cases.CauseOperatorActed, now)
	return err
}

// discardFix is the operator's Discard fix: the diff is dropped and the
// same content is not drafted for again.
func (a *Agent) discardFix(c cases.Case, now time.Time) error {
	rec, _, err := a.fixOf(c)
	if err != nil {
		return err
	}
	rec.Stage, rec.Diff = fixDiscarded, ""
	a.extra(c.ID).Detail = "the drafted fix was discarded. Nothing was changed."
	_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorActed, now)
	return err
}

// restoreOriginal puts the kept original back, as the file's owner.
func (a *Agent) restoreOriginal(ctx context.Context, rec *fixRecord, site Site) error {
	if rec.Applied == nil {
		return errors.New("the case holds no applied fix")
	}
	if rec.Applied.Root == "" {
		// A record from before the root was kept with it.
		rec.Applied.Root = site.Root
	}
	if err := codefix.RollbackWith(*rec.Applied, a.writer(ctx)); err != nil {
		return err
	}
	a.rebase(site, rec.Path, rec.Applied.Original)
	return nil
}

// undoFix is the operator's Undo fix.
func (a *Agent) undoFix(ctx context.Context, c cases.Case, now time.Time) error {
	rec, site, err := a.fixOf(c)
	if err != nil {
		return err
	}
	x := a.extra(c.ID)
	if err := a.restoreOriginal(ctx, rec, site); err != nil {
		x.Detail = "the original was not restored: " + rollbackReason(err)
		return err
	}
	rec.Stage = fixUndone
	x.Detail = "the original of " + filepath.Base(rec.Path) + " was restored byte for byte."
	_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
	return err
}

func rollbackReason(err error) string {
	switch {
	case errors.Is(err, codefix.ErrChanged):
		return "the file was changed after the fix; it was left as it is"
	case errors.Is(err, codefix.ErrKept):
		return "the kept original is missing or damaged"
	}
	return "the write did not finish; see the agent's log"
}

// rollBack restores the original after a failed check and opens the one
// needs_help case of that fix.
func (a *Agent) rollBack(ctx context.Context, id uint64, rec *fixRecord, site Site, why string, now time.Time) {
	x := a.extra(id)
	// A restored original is a finished event: the operator is told once
	// and nothing waits on a tap. Only an original that is not back needs
	// somebody.
	state := cases.Open
	reason := "A code fix failed a check inside its rollback window. The original file was restored byte for byte."
	if err := a.restoreOriginal(ctx, rec, site); err != nil {
		a.logf("case %d: rollback of %s did not finish: %v", id, rec.Path, err)
		state = cases.NeedsHelp
		reason = "A code fix failed a check inside its rollback window and the original file could not be restored."
		x.Detail = "check failed (" + why + "); the original was not restored: " + rollbackReason(err)
		rec.Stage = fixKept
	} else {
		rec.Stage = fixRolledBack
		x.Detail = "check failed (" + why + "); the original of " + filepath.Base(rec.Path) + " was restored byte for byte." +
			" Nothing is asked of you. The same content is not drafted again; a changed file is looked at anew."
	}
	base := hashKey(RuleFixRolledBack, rec.Key+"\x00"+rec.SHA256)
	if c, created, err := a.book.OpenOnce(cases.Spec{Key: base, Rule: RuleFixRolledBack, Unit: site.Name,
		Action: cases.AlertOnly, State: state, Reason: reason}, now); err == nil && created {
		hx := a.extra(c.ID)
		hx.Site, hx.Path, hx.Detail = site.Name, rec.Path, x.Detail
	}
}

// failing reports whether a probe status is a failed check.
func failing(status int) bool { return status == 0 || status >= 500 }

// newlyFailing names the first probe that fails now and did not before the
// fix. With no record from before, any failing probe counts.
func newlyFailing(before, after []int) (int, bool) {
	for i, s := range after {
		if failing(s) && !(i < len(before) && failing(before[i])) {
			return i, true
		}
	}
	return 0, false
}

// handleProbed takes the notifier's answer to a probe: the statuses from
// before a fix, or a check inside a rollback window.
func (a *Agent) handleProbed(ctx context.Context, m wire.Probed, now time.Time) {
	for _, rec := range a.st.Drafts {
		if rec.BeforeID == m.ID {
			rec.Before, rec.BeforeID, a.dirty = m.Status, 0, true
			return
		}
	}
	for id, x := range a.extras {
		rec := x.Fix
		if rec == nil {
			continue
		}
		if rec.BeforeID == m.ID {
			rec.Before, rec.BeforeID, a.dirty = m.Status, 0, true
			return
		}
		if rec.ProbeID != m.ID || rec.Stage != fixApplied {
			continue
		}
		rec.ProbeID, a.dirty = 0, true
		site, ok := a.site(rec.Site)
		if !ok || len(m.Status) != len(fixProbes(site, rec.Path)) {
			return
		}
		if !rec.PausedAt.IsZero() || a.siteHeld(site) {
			// The agent holds a unit of the site: what the probe saw is the
			// hold, not the fix.
			return
		}
		rec.Probed++
		i, bad := newlyFailing(rec.Before, m.Status)
		if !bad {
			rec.Failed = 0
			return
		}
		if rec.Failed++; rec.Failed < failedChecks {
			// A server that reloads a changed page fails requests for a
			// moment. The same addresses are asked again on the next pass,
			// and the original comes back only when every one of the
			// checks in a row fails.
			return
		}
		what := fmt.Sprintf("probe %d of the site", i+1)
		if i >= len(site.Probes) {
			what = "the patched page"
		}
		a.rollBack(ctx, id, rec, site, fmt.Sprintf("%s answered %d in %d checks in a row", what, m.Status[i], rec.Failed), now)
		return
	}
	a.Dropped++
}

// unitDown names a unit of the site that the service manager reports as
// failed, or "".
func (a *Agent) unitDown(ctx context.Context, site Site) string {
	p := a.store.Current()
	if p == nil || a.env.GOOS != "linux" || a.env.Output == nil {
		return ""
	}
	for _, unit := range p.Site.UnitMap[site.Name] {
		if !unitRE.MatchString(unit) {
			continue
		}
		// is-active exits non-zero for a unit that is not active and still
		// prints its state.
		out, _ := a.env.Output(ctx, []string{"systemctl", "is-active", unit})
		if strings.TrimSpace(out) == "failed" {
			return unit
		}
	}
	return ""
}

// siteHeld reports whether a hold_service of the agent is in force on a unit
// of the site.
func (a *Agent) siteHeld(site Site) bool {
	p := a.store.Current()
	if p == nil {
		return false
	}
	units := p.Site.UnitMap[site.Name]
	for _, c := range a.book.List() {
		if c.State != cases.Held && c.State != cases.Containing {
			continue
		}
		x := a.extras[c.ID]
		// A page hold stops no unit: the site answers its probes.
		if x == nil || x.Contain == nil || x.Contain.HoldUnit == "" || x.Contain.Released != "" || x.Contain.HoldKind == holdKindPath {
			continue
		}
		if slices.Contains(units, x.Contain.HoldUnit) {
			return true
		}
	}
	return false
}

// watchFixes is the rollback window: each applied fix is checked until its
// window ends. The site's units must not be failed, and each probe must be
// answered and must not newly fail. While the agent itself holds a unit of
// the site the window stands still: a site the agent stopped answers no
// probe, and that says nothing about the fix. The window goes on, for the
// time it had left, when the hold ends.
func (a *Agent) watchFixes(ctx context.Context, now time.Time) {
	a.restoreUnfinished(ctx)
	ids := make([]uint64, 0, len(a.extras))
	for id, x := range a.extras {
		if x.Fix != nil && x.Fix.Stage == fixApplied {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		x := a.extras[id]
		rec := x.Fix
		site, ok := a.site(rec.Site)
		if !ok {
			continue
		}
		// Someone else changed the file: the agent's fix is no longer what
		// is there, and there is nothing of its own to watch or put back.
		if sum, _, err := hashSite(site.Root, rec.Path); err != nil || sum != rec.Applied.Patched {
			rec.Stage, a.dirty = fixKept, true
			x.Detail = "the file was changed after the fix was applied; the fix is no longer watched."
			continue
		}
		if a.siteHeld(site) {
			if rec.PausedAt.IsZero() {
				rec.PausedAt, a.dirty = now, true
			}
			continue
		}
		if !rec.PausedAt.IsZero() {
			// The hold ended: the window has the time it had left, and never
			// less than one whole check, and the next probe waits its
			// interval so the unit can start. What was probed before the
			// hold does not count for the site as it runs now: a fix is
			// kept only after a probe that was answered since.
			rec.Until = rec.Until.Add(now.Sub(rec.PausedAt))
			if least := now.Add(probeEvery + probeWait); rec.Until.Before(least) {
				rec.Until = least
			}
			rec.PausedAt, rec.ProbeID, rec.ProbeAt, rec.Probed, rec.Failed, a.dirty = time.Time{}, 0, now, 0, 0, true
			continue
		}
		if unit := a.unitDown(ctx, site); unit != "" {
			a.rollBack(ctx, id, rec, site, "unit "+unit+" failed", now)
			continue
		}
		if rec.ProbeID != 0 && now.Sub(rec.ProbeAt) >= probeWait {
			a.rollBack(ctx, id, rec, site, "a probe was not answered", now)
			continue
		}
		if !now.Before(rec.Until) {
			if rec.ProbeID != 0 {
				continue // the last probe is still out
			}
			if len(site.Probes) > 0 && rec.Probed == 0 {
				// The window ended and nothing checked the site.
				a.rollBack(ctx, id, rec, site, "no probe was answered inside the window", now)
				continue
			}
			if rec.Failed > 0 {
				a.rollBack(ctx, id, rec, site, "the last check inside the window failed", now)
				continue
			}
			rec.Stage, a.dirty = fixKept, true
			x.Detail = fmt.Sprintf("fix of %s kept: the rollback window ended with no failed check. Undo fix still restores the original.", filepath.Base(rec.Path))
			continue
		}
		if rec.ProbeID == 0 && len(site.Probes) > 0 && (rec.Failed > 0 || now.Sub(rec.ProbeAt) >= probeEvery) {
			rec.ProbeID, rec.ProbeAt, a.dirty = a.probe(fixProbes(site, rec.Path)), now, true
		}
	}
}

// restoreUnfinished puts back the kept original of each fix whose write
// began and did not finish: one whose failed write could not be undone at
// once, or one the agent was writing when it stopped.
func (a *Agent) restoreUnfinished(ctx context.Context) {
	if len(a.st.FixWrites) == 0 {
		return
	}
	keys := make([]string, 0, len(a.st.FixWrites))
	for key := range a.st.FixWrites {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		w := a.st.FixWrites[key]
		if err := codefix.Restore(w, a.writer(ctx)); err != nil {
			if errors.Is(err, codefix.ErrKept) {
				a.logf("the unfinished fix of %s cannot be undone: %v", w.Path, err)
				delete(a.st.FixWrites, key)
				a.dirty = true
			}
			continue
		}
		a.logf("the unfinished fix of %s was undone; the original is back", w.Path)
		delete(a.st.FixWrites, key)
		a.dirty = true
	}
}

// quarantineRefused is the operator's Quarantine file on a file that was
// refused for a fix: the same move aside the armed action makes, with the
// same Restore file button after it.
func (a *Agent) quarantineRefused(c cases.Case, now time.Time) error {
	rec, site, err := a.fixOf(c)
	if err != nil {
		return err
	}
	k, err := quarantineFile(filepath.Join(a.dir, DirQuarantine), site.Root, rec.Path, c.ID)
	if err != nil {
		return err
	}
	x := a.extra(c.ID)
	x.Contain, x.Fix = k, nil
	x.Detail = "moved aside; it cannot be served or executed. Restore file puts it back."
	_, err = a.book.Move(c.ID, cases.Contained, cases.CauseOperatorActed, now)
	return err
}

// shownDiff returns the diff a case notice carries: the one of a fix that
// waits for the operator.
func (a *Agent) shownDiff(c cases.Case, x *extra) string {
	if x.Fix != nil && x.Fix.Stage == fixOffered && c.State == cases.NeedsHelp && len(x.Fix.Diff) <= wire.MaxShownDiff {
		return x.Fix.Diff
	}
	return ""
}
