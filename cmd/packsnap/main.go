// Command packsnap builds the version snapshot of a rule part on an operator
// workstation (SPEC.md section 11) and drafts virtual patches for review. It
// holds no signing key and signs nothing: its output goes to packsign.
//
//	packsnap build  -distro debian:bookworm -inventory web-01=web-01.dpkg \
//	                -kev kev.json -debian debian.json -out snap.json
//	packsnap windows -inventory iis-01=iis-01.inv -msrc 2026-Dec.json \
//	                -kev kev.json -out snap.json
//	packsnap vpatch -kev kev.json -kev-prev kev-last-week.json -out-dir drafts/
//	packsnap merge  -rule core.json -snapshot snap.json -out rule.json
//
// Feeds are read from local files. With -fetch, build and windows first
// download each named feed from its public address into that file.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/snapshot"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, feedClient()))
}

const usage = `usage:
  packsnap build  -distro FAMILY:RELEASE -inventory [HOST=]FILE ... [-kev FILE] [-debian FILE]
                  [-usn FILE] [-csaf FILE|DIR ...] [-packages a,b] [-fetch] -out FILE
  packsnap windows -inventory [HOST=]FILE ... -msrc FILE ... [-kev FILE] [-kb KB1,KB2]
                  [-fetch -msrc-month 2026-Dec] -out FILE
  packsnap vpatch -kev FILE [-kev-prev FILE] [-since YYYY-MM-DD] [-advisory-dir DIR]
                  [-web-product WORD ...] -out-dir DIR
  packsnap merge  -rule FILE -snapshot FILE [-vpatch REVIEWED.json ...] -out FILE

inventory, on the host:
  apt: ` + snapshot.DpkgInventoryFormat + `
  dnf: ` + snapshot.RPMInventoryFormat + `
  Windows: agent.exe inventory
`

// feedClient follows a redirect only to another https address.
func feedClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 5 {
				return errors.New("redirect refused")
			}
			return nil
		},
	}
}

// termSafe writes text for the operator's terminal. Inventories come from
// the hosts and feeds from the network, and their text (host names, package
// names, versions, notes, error messages) is printed on the workstation that
// signs packs: a control byte, a C1 code, a bidi control or a line separator
// is written as a Go escape, so it can neither drive the terminal nor make a
// line read as something it is not. Newlines and tabs pass.
type termSafe struct{ w io.Writer }

func (t termSafe) Write(p []byte) (int, error) {
	if _, err := io.WriteString(t.w, escapeTerminal(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func escapeTerminal(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\uFFFD"):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= 0x80 && r <= 0x9f, r == 0x061c, r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202e,
			r >= 0x2060 && r <= 0x2069, r == 0xfeff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	stdout, stderr = termSafe{stdout}, termSafe{stderr}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "build":
		err = build(args[1:], stdout, stderr, client)
	case "windows":
		err = windows(args[1:], stdout, stderr, client)
	case "vpatch":
		err = vpatch(args[1:], stdout, stderr)
	case "merge":
		err = merge(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "packsnap:", err)
		return 1
	}
	return 0
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("packsnap "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func require(fs *flag.FlagSet, args []string, names ...string) error {
	if err := fs.Parse(args); err != nil {
		return flag.ErrHelp
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, n := range names {
		if fs.Lookup(n).Value.String() == "" {
			return fmt.Errorf("-%s is required", n)
		}
	}
	return nil
}

// writeNew creates a file and refuses to replace one that exists.
func writeNew(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(data, '\n')); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// readStrict reads one JSON value and refuses unknown fields.
func readStrict(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%s: trailing data after the JSON value", path)
	}
	return nil
}

func withFile[T any](path string, parse func(io.Reader) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	v, err := parse(f)
	if err != nil {
		return zero, fmt.Errorf("%s: %v", path, err)
	}
	return v, nil
}

func build(args []string, stdout, stderr io.Writer, client *http.Client) error {
	fs := flags("build", stderr)
	distroFlag := fs.String("distro", "", "the hosts' release: debian:bookworm, ubuntu:jammy, rhel:9, rocky:9")
	var inventories, csaf list
	fs.Var(&inventories, "inventory", "a host's saved package list, as [HOST=]FILE; repeat for each host on this release")
	kevPath := fs.String("kev", "", "CISA KEV catalog (JSON file)")
	debianPath := fs.String("debian", "", "Debian Security Tracker data (JSON file)")
	usnPath := fs.String("usn", "", "Ubuntu Security Notices (JSON file)")
	fs.Var(&csaf, "csaf", "a CSAF erratum, or a directory of them; repeat as needed")
	packages := fs.String("packages", "", "limit the lines to these package names, separated by commas")
	fetch := fs.Bool("fetch", false, "download the named feeds into their files before reading them")
	kevURL := fs.String("kev-url", snapshot.KEVURL, "address for -fetch")
	debianURL := fs.String("debian-url", snapshot.DebianURL, "address for -fetch")
	usnURL := fs.String("usn-url", snapshot.USNURL, "address for -fetch")
	csafURL := fs.String("csaf-url", "", "address of one CSAF erratum for -fetch; saved to the one -csaf file")
	outPath := fs.String("out", "", "file to write the snapshot to (must not exist)")
	if err := require(fs, args, "distro", "out"); err != nil {
		return err
	}
	distro, err := snapshot.ParseDistro(*distroFlag)
	if err != nil {
		return err
	}
	if len(inventories) == 0 {
		return errors.New("-inventory is required")
	}
	if *fetch {
		type feed struct{ path, url string }
		feeds := []feed{{*kevPath, *kevURL}, {*debianPath, *debianURL}, {*usnPath, *usnURL}}
		if *csafURL != "" {
			if len(csaf) != 1 {
				return errors.New("-csaf-url needs exactly one -csaf file to save to")
			}
			feeds = append(feeds, feed{csaf[0], *csafURL})
		}
		for _, f := range feeds {
			if f.path == "" {
				continue
			}
			fmt.Fprintf(stdout, "fetching %s\n", f.url)
			if err := snapshot.Fetch(context.Background(), client, f.url, f.path); err != nil {
				return err
			}
		}
	}

	o := snapshot.Options{Distro: distro}
	for _, p := range strings.Split(*packages, ",") {
		if p = strings.TrimSpace(p); p != "" {
			o.Only = append(o.Only, p)
		}
	}
	sources := map[string]bool{}
	for _, arg := range inventories {
		host, path, ok := strings.Cut(arg, "=")
		if !ok {
			host, path = "", arg
		}
		inv, err := withFile(path, func(r io.Reader) (snapshot.Inventory, error) {
			return snapshot.ParseInventory(r, distro.Installer, host)
		})
		if err != nil {
			return err
		}
		if inv.Host == "" {
			inv.Host = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		for _, p := range inv.Packages {
			sources[p.Package] = true
			if p.Source != "" {
				sources[p.Source] = true
			}
		}
		o.Inventories = append(o.Inventories, inv)
	}
	if *kevPath != "" {
		if o.KEV, err = withFile(*kevPath, snapshot.ParseKEV); err != nil {
			return err
		}
	}
	feeds := 0
	add := func(path string, parse func(io.Reader) ([]snapshot.Fix, error)) error {
		fixes, err := withFile(path, parse)
		o.Fixes = append(o.Fixes, fixes...)
		feeds++
		return err
	}
	if *debianPath != "" {
		if distro.Family != "debian" {
			return fmt.Errorf("-debian does not apply to %s", distro)
		}
		if err := add(*debianPath, func(r io.Reader) ([]snapshot.Fix, error) {
			return snapshot.ParseDebianTracker(r, distro.Release, func(s string) bool { return sources[s] })
		}); err != nil {
			return err
		}
	}
	if *usnPath != "" {
		if distro.Family != "ubuntu" {
			return fmt.Errorf("-usn does not apply to %s", distro)
		}
		if err := add(*usnPath, func(r io.Reader) ([]snapshot.Fix, error) { return snapshot.ParseUSN(r, distro.Release) }); err != nil {
			return err
		}
	}
	for _, path := range csaf {
		if distro.Family != "rhel" {
			return fmt.Errorf("-csaf does not apply to %s", distro)
		}
		files := []string{path}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			if files, err = filepath.Glob(filepath.Join(path, "*.json")); err != nil {
				return err
			}
			sort.Strings(files)
		}
		for _, f := range files {
			if err := add(f, func(r io.Reader) ([]snapshot.Fix, error) { return snapshot.ParseCSAF(r, distro.Release) }); err != nil {
				return err
			}
		}
	}
	if feeds == 0 {
		return fmt.Errorf("no advisory feed was given for %s (-debian, -usn or -csaf)", distro)
	}

	file, err := snapshot.Build(o)
	if err != nil {
		return err
	}
	if err := writeNew(*outPath, file); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d snapshot lines for %s written to %s (unsigned)\n", len(file.Lines), distro, *outPath)
	for _, l := range file.Lines {
		mark := "     "
		if l.KEV {
			mark = "KEV  "
		}
		fmt.Fprintf(stdout, "%s%s -> %s (%s) %s\n", mark, l.Package, l.FixedVersion, l.Installer, strings.Join(l.CVEs, " "))
	}
	for _, u := range file.KEVWithoutFix {
		fmt.Fprintf(stdout, "KEV  %s: %s has no fixed version in the feeds; no line (it stays a case)\n", u.Package, u.CVE)
	}
	for _, n := range file.Notes {
		fmt.Fprintf(stdout, "note: %s\n", n)
	}
	return nil
}

// windows builds the snapshot of Windows hosts: one msu line for each
// update a host lacks, from the Microsoft Security Response Center's monthly
// documents. Give every month since the hosts were last patched: a later
// month's update replaces an earlier one, and the documents say which.
func windows(args []string, stdout, stderr io.Writer, client *http.Client) error {
	fs := flags("windows", stderr)
	var inventories, msrc list
	fs.Var(&inventories, "inventory", "a host's saved `agent inventory` output, as [HOST=]FILE; repeat for each host")
	fs.Var(&msrc, "msrc", "an MSRC monthly document (CVRF as JSON); repeat for each month")
	kevPath := fs.String("kev", "", "CISA KEV catalog (JSON file)")
	kbs := fs.String("kb", "", "limit the lines to these KB articles, separated by commas")
	fetch := fs.Bool("fetch", false, "download the named feeds into their files before reading them")
	kevURL := fs.String("kev-url", snapshot.KEVURL, "address for -fetch")
	month := fs.String("msrc-month", "", "the month -fetch downloads into the one -msrc file, as 2026-Dec")
	msrcURL := fs.String("msrc-url", snapshot.MSRCURL, "address for -fetch; the month follows it")
	outPath := fs.String("out", "", "file to write the snapshot to (must not exist)")
	if err := require(fs, args, "out"); err != nil {
		return err
	}
	if len(inventories) == 0 {
		return errors.New("-inventory is required")
	}
	if len(msrc) == 0 {
		return errors.New("-msrc is required")
	}
	if *fetch {
		if *kevPath != "" {
			fmt.Fprintf(stdout, "fetching %s\n", *kevURL)
			if err := snapshot.Fetch(context.Background(), client, *kevURL, *kevPath); err != nil {
				return err
			}
		}
		if *month != "" {
			if len(msrc) != 1 {
				return errors.New("-msrc-month needs exactly one -msrc file to save to")
			}
			if !snapshot.MSRCMonth(*month) {
				return fmt.Errorf("-msrc-month %q: a year and a month, as 2026-Dec", *month)
			}
			fmt.Fprintf(stdout, "fetching %s%s\n", *msrcURL, *month)
			if err := snapshot.Fetch(context.Background(), client, *msrcURL+*month, msrc[0]); err != nil {
				return err
			}
		}
	} else if *month != "" {
		return errors.New("-msrc-month is for -fetch")
	}

	var o snapshot.WindowsOptions
	for _, kb := range strings.Split(*kbs, ",") {
		if kb = strings.TrimSpace(kb); kb != "" {
			o.Only = append(o.Only, kb)
		}
	}
	for _, arg := range inventories {
		host, path, ok := strings.Cut(arg, "=")
		if !ok {
			host, path = "", arg
		}
		h, err := withFile(path, func(r io.Reader) (snapshot.WindowsHost, error) {
			return snapshot.ParseWindowsInventory(r, host)
		})
		if err != nil {
			return err
		}
		if h.Host == "" {
			h.Host = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		o.Hosts = append(o.Hosts, h)
	}
	var err error
	if *kevPath != "" {
		if o.KEV, err = withFile(*kevPath, snapshot.ParseKEV); err != nil {
			return err
		}
	}
	for _, path := range msrc {
		doc, err := withFile(path, snapshot.ParseMSRC)
		if err != nil {
			return err
		}
		o.Docs = append(o.Docs, doc)
	}

	file, err := snapshot.BuildWindows(o)
	if err != nil {
		return err
	}
	if err := writeNew(*outPath, file); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d snapshot lines for Windows written to %s (unsigned)\n", len(file.Lines), *outPath)
	for _, l := range file.Lines {
		mark := "     "
		if l.KEV {
			mark = "KEV  "
		}
		var hosts []string
		for _, h := range l.Hosts {
			hosts = append(hosts, h.Host)
		}
		fmt.Fprintf(stdout, "%s%s -> %s (%s, %s) on %s: %s\n", mark, l.Package, l.FixedVersion, l.Installer, l.Product,
			strings.Join(hosts, " "), summary(l.CVEs, l.KEVCVEs))
	}
	for _, u := range file.KEVWithoutFix {
		fmt.Fprintf(stdout, "KEV  %s: %s has no update in the documents; no line (it stays a case)\n", u.Package, u.CVE)
	}
	for _, n := range file.Notes {
		fmt.Fprintf(stdout, "note: %s\n", n)
	}
	if len(file.Lines) > 0 {
		fmt.Fprintln(stdout, "Download each update from the Microsoft Update Catalog and put it in the agent's updates directory as <KB>.msu; the agent downloads nothing.")
	}
	return nil
}

// summary names the CVEs of a line: the exploited ones, and how many more. A
// cumulative update fixes hundreds.
func summary(cves, kev []string) string {
	show := kev
	if len(show) == 0 {
		show = cves
		if len(show) > 3 {
			show = show[:3]
		}
	}
	out := strings.Join(show, " ")
	if more := len(cves) - len(show); more > 0 {
		out += fmt.Sprintf(" and %d more", more)
	}
	return out
}

func vpatch(args []string, stdout, stderr io.Writer) error {
	fs := flags("vpatch", stderr)
	kevPath := fs.String("kev", "", "CISA KEV catalog (JSON file)")
	prevPath := fs.String("kev-prev", "", "an earlier KEV catalog; entries in it are not new")
	since := fs.String("since", "", "keep entries added on or after this date, YYYY-MM-DD")
	advisoryDir := fs.String("advisory-dir", "", "directory of saved advisory text, one file per CVE: CVE-2024-0001.txt")
	var products list
	fs.Var(&products, "web-product", "an extra web-facing product word to match in the KEV vendor and product; repeat as needed")
	outDir := fs.String("out-dir", "", "directory to write the drafts to")
	if err := require(fs, args, "kev", "out-dir"); err != nil {
		return err
	}
	if *since != "" {
		if _, err := time.Parse("2006-01-02", *since); err != nil {
			return fmt.Errorf("-since: %v", err)
		}
	}
	kev, err := withFile(*kevPath, snapshot.ParseKEV)
	if err != nil {
		return err
	}
	o := snapshot.DraftOptions{Since: *since, Products: products, Advisory: map[string]string{}}
	if *prevPath != "" {
		if o.Previous, err = withFile(*prevPath, snapshot.ParseKEV); err != nil {
			return err
		}
	}
	if *advisoryDir != "" {
		for _, e := range kev {
			text, err := os.ReadFile(filepath.Join(*advisoryDir, e.CVE+".txt"))
			if err == nil {
				o.Advisory[e.CVE] = string(text)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	for _, d := range snapshot.Drafts(kev, o) {
		path := filepath.Join(*outDir, "vpatch."+strings.ToLower(d.CVE)+".draft.json")
		err := writeNew(path, d)
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stdout, "%s exists and was left alone\n", path)
			continue
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "DRAFT %s: %d candidate patterns from %d published indicators, for operator review (unsigned)\n", path, len(d.Patterns), len(d.Indicators))
	}
	return nil
}

func merge(args []string, stdout, stderr io.Writer) error {
	fs := flags("merge", stderr)
	rulePath := fs.String("rule", "", "unsigned rule part (JSON), for example packs/rules/core.json")
	snapPath := fs.String("snapshot", "", "snapshot file from packsnap build")
	var reviewed list
	fs.Var(&reviewed, "vpatch", "a virtual-patch file an operator reviewed (draft false, reviewed_by filled); repeat as needed")
	outPath := fs.String("out", "", "file to write the unsigned rule part to (must not exist)")
	if err := require(fs, args, "rule", "snapshot", "out"); err != nil {
		return err
	}
	var core pack.RulePart
	if err := readStrict(*rulePath, &core); err != nil {
		return err
	}
	var snap snapshot.File
	if err := readStrict(*snapPath, &snap); err != nil {
		return err
	}
	var drafts []snapshot.Draft
	for _, path := range reviewed {
		var d snapshot.Draft
		if err := readStrict(path, &d); err != nil {
			return err
		}
		drafts = append(drafts, d)
	}
	rule, err := snapshot.Merge(core, snap, drafts)
	if err != nil {
		return err
	}
	if err := writeNew(*outPath, rule); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "unsigned rule part written to %s: %d patterns, %d profiles, %d snapshot lines. Sign it with packsign.\n",
		*outPath, len(rule.Patterns), len(rule.Profiles), len(rule.Snapshot))
	return nil
}
