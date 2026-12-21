package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

const (
	pciScanTimeout  = 15 * time.Second
	pciScanMaxBytes = 4 << 20
)

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return errors.New("value must not be empty")
	}
	*f = append(*f, v)
	return nil
}

type csvListFlag []string

func (f *csvListFlag) String() string { return strings.Join(*f, ",") }
func (f *csvListFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*f = append(*f, part)
		}
	}
	if len(*f) == 0 {
		return errors.New("value must not be empty")
	}
	return nil
}

// pciSiteTemplate is the unsigned site-part JSON emitted by "packsign pci".
// It intentionally omits sequence, expires, and rule_sha256 because "packsign sign"
// sets those fields from its own flags.
type pciSiteTemplate struct {
	Host            string                  `json:"host"`
	Arming          map[string]cases.Action `json:"arming,omitempty"`
	Releases        []cases.Release         `json:"releases,omitempty"`
	Thresholds      map[string]uint64       `json:"thresholds,omitempty"`
	Allowlists      map[string][]string     `json:"allowlists,omitempty"`
	TrustedHops     []netip.Prefix          `json:"trusted_hops,omitempty"`
	TrustedNetworks []netip.Prefix          `json:"trusted_networks,omitempty"`
	PathMarks       map[string][]string     `json:"path_marks,omitempty"`
	Bindings        map[string]string       `json:"bindings,omitempty"`
	UnitMap         map[string][]string     `json:"unit_map,omitempty"`
	FileHashes      map[string]string       `json:"file_hashes,omitempty"`
}

func pciInit(args []string, stdout, stderr io.Writer) error {
	fs := flags("pci", stderr)
	host := fs.String("host", "", "host name the site part is for (required unless -in sets it)")
	inPath := fs.String("in", "", "optional existing site.json or signed host.pack to harden in place")
	outPath := fs.String("out", "", "output site.json file (empty or '-' writes JSON to stdout)")
	tlsMin := fs.Uint64("tls-min", 13, "minimum TLS version: 13 (TLS 1.3 + hybrid PQ X25519MLKEM768) or 12 (TLS 1.2 AEAD+PFS)")
	eventLog := fs.Uint64("event-log", 1, "minimum ECS SIEM event-log level: 1 (hits & cases) or 2 (all requests)")
	observe := fs.Bool("observe", false, "arm response.payment-tamper as alert_only instead of reject for initial rollout")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification when scanning -scan-url staging/lab endpoints")

	var siteHosts csvListFlag
	var paymentPaths stringListFlag
	var scanHTML stringListFlag
	var scanURLs stringListFlag
	fs.Var(&siteHosts, "site-hosts", "comma-separated or repeated Host header names protected on this server")
	fs.Var(&paymentPaths, "payment-path", "payment page path to mark with 'payment' (repeatable, e.g. /checkout)")
	fs.Var(&scanHTML, "scan-html", "local HTML file to scan for authorized payment <script> hashes (repeatable)")
	fs.Var(&scanURLs, "scan-url", "live checkout URL to fetch and scan for authorized <script> hashes (repeatable)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected extra arguments")
	}
	if *tlsMin != 12 && *tlsMin != 13 {
		return fmt.Errorf("-tls-min must be 12 or 13, got %d", *tlsMin)
	}
	if *eventLog != 1 && *eventLog != 2 {
		return fmt.Errorf("-event-log must be 1 or 2, got %d", *eventLog)
	}

	var site pciSiteTemplate
	var rulePart pack.RulePart
	if *inPath != "" {
		loaded, loadedRule, err := loadSiteOrPack(*inPath)
		if err != nil {
			return err
		}
		site = loaded
		rulePart = loadedRule
	}
	if strings.TrimSpace(*host) != "" {
		site.Host = strings.TrimSpace(*host)
	}
	if site.Host == "" {
		return errors.New("-host is required (or pass -in with an existing site.json / host.pack)")
	}

	if site.Thresholds == nil {
		site.Thresholds = map[string]uint64{}
	}
	if site.Arming == nil {
		site.Arming = map[string]cases.Action{}
	}
	if site.Allowlists == nil {
		site.Allowlists = map[string][]string{}
	}
	if site.PathMarks == nil {
		site.PathMarks = map[string][]string{}
	}

	// Apply PCI DSS v4.0.1 hardened thresholds.
	site.Thresholds["tls-min"] = *tlsMin
	site.Thresholds["ring-payload"] = 0
	site.Thresholds["page-hold"] = 0
	site.Thresholds["host-settings"] = 0
	if cur := site.Thresholds["event-log"]; cur < *eventLog {
		site.Thresholds["event-log"] = *eventLog
	}

	// Arm response.payment-tamper (Req 6.4.3 & 11.6.1).
	if *observe {
		site.Arming[frontdoor.RulePaymentTamper] = cases.AlertOnly
	} else {
		site.Arming[frontdoor.RulePaymentTamper] = cases.Reject
	}

	// Add baseline response-hardening headers (Req 6.4.2 / 4.2.1).
	site.Allowlists["front-door-changes"] = mergeUniqueSorted(
		site.Allowlists["front-door-changes"],
		[]string{"banner-prod", "error-generic", "frame-deny", "hsts", "nosniff"},
	)

	// Merge site-hosts if provided.
	if len(siteHosts) > 0 {
		site.Allowlists["site-hosts"] = mergeUniqueSorted(site.Allowlists["site-hosts"], siteHosts)
	}

	// Collect payment paths from -payment-path and -scan-url.
	markedPaths := make([]string, 0, len(paymentPaths)+len(scanURLs))
	for _, p := range paymentPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("-payment-path %q must start with /", p)
		}
		markedPaths = append(markedPaths, p)
	}

	var discoveredScripts []string
	for _, f := range scanHTML {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read -scan-html %q: %w", f, err)
		}
		discoveredScripts = append(discoveredScripts, frontdoor.ExtractPaymentScripts(raw)...)
	}

	if len(scanURLs) > 0 {
		client := &http.Client{
			Timeout: pciScanTimeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: *insecure, //nolint:gosec // operator opt-in for staging/lab self-signed certs
				},
			},
		}
		for _, rawURL := range scanURLs {
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("-scan-url %q must be an http:// or https:// URL", rawURL)
			}
			body, err := fetchHTMLForScan(client, u.String())
			if err != nil {
				return fmt.Errorf("scan %q: %w", rawURL, err)
			}
			discoveredScripts = append(discoveredScripts, frontdoor.ExtractPaymentScripts(body)...)
			urlPath := u.Path
			if urlPath == "" {
				urlPath = "/"
			}
			markedPaths = append(markedPaths, urlPath)
		}
	}

	// Mark all payment paths in path_marks.
	for _, p := range markedPaths {
		site.PathMarks[p] = mergeUniqueSorted(site.PathMarks[p], []string{frontdoor.MarkPayment})
	}
	if len(site.PathMarks) == 0 {
		site.PathMarks = nil
	}

	// Merge discovered payment script hashes into allowlists["payment-script-hashes"].
	if len(discoveredScripts) > 0 {
		site.Allowlists["payment-script-hashes"] = mergeUniqueSorted(
			site.Allowlists["payment-script-hashes"],
			discoveredScripts,
		)
	}

	// Validate the generated site part with pack.Validate before emitting.
	if err := validatePCISite(site, rulePart); err != nil {
		return err
	}

	encoded, err := json.MarshalIndent(site, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	summaryOut := stdout
	if *outPath == "" || *outPath == "-" {
		if _, err := stdout.Write(encoded); err != nil {
			return err
		}
		summaryOut = stderr
	} else {
		if err := os.WriteFile(*outPath, encoded, 0o600); err != nil {
			return err
		}
	}

	printPCISummary(summaryOut, site, *outPath, discoveredScripts)
	return nil
}

func loadSiteOrPack(path string) (pciSiteTemplate, pack.RulePart, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return pciSiteTemplate{}, pack.RulePart{}, fmt.Errorf("read -in %q: %w", path, err)
	}
	var rp pack.RulePart
	// Detect signed host.pack envelope ({"format": ..., "rule": {"body": ...}, "site": {"body": ...}}).
	var env struct {
		Format any `json:"format"`
		Rule   *struct {
			Body string `json:"body"`
		} `json:"rule"`
		Site *struct {
			Body string `json:"body"`
		} `json:"site"`
	}
	if err := json.Unmarshal(raw, &env); err == nil && env.Format != nil && env.Site != nil && env.Site.Body != "" {
		decoded, err := base64.StdEncoding.DecodeString(env.Site.Body)
		if err != nil {
			return pciSiteTemplate{}, pack.RulePart{}, fmt.Errorf("decode pack site body in %q: %w", path, err)
		}
		raw = decoded
		if env.Rule != nil && env.Rule.Body != "" {
			if ruleRaw, err := base64.StdEncoding.DecodeString(env.Rule.Body); err == nil {
				_ = json.Unmarshal(ruleRaw, &rp)
			}
		}
	}

	var sp pack.SitePart
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sp); err != nil {
		return pciSiteTemplate{}, pack.RulePart{}, fmt.Errorf("parse site JSON %q: %w", path, err)
	}
	return pciSiteTemplate{
		Host:            sp.Host,
		Arming:          sp.Arming,
		Releases:        sp.Releases,
		Thresholds:      sp.Thresholds,
		Allowlists:      sp.Allowlists,
		TrustedHops:     sp.TrustedHops,
		TrustedNetworks: sp.TrustedNetworks,
		PathMarks:       sp.PathMarks,
		Bindings:        sp.Bindings,
		UnitMap:         sp.UnitMap,
		FileHashes:      sp.FileHashes,
	}, rp, nil
}

func fetchHTMLForScan(client *http.Client, target string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("User-Agent", "wafad-packsign-pci/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, pciScanMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > pciScanMaxBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", pciScanMaxBytes)
	}
	return body, nil
}

func validatePCISite(s pciSiteTemplate, rule pack.RulePart) error {
	sp := pack.SitePart{
		Host:            s.Host,
		Arming:          s.Arming,
		Releases:        s.Releases,
		Thresholds:      s.Thresholds,
		Allowlists:      s.Allowlists,
		TrustedHops:     s.TrustedHops,
		TrustedNetworks: s.TrustedNetworks,
		PathMarks:       s.PathMarks,
		Bindings:        s.Bindings,
		UnitMap:         s.UnitMap,
		FileHashes:      s.FileHashes,
	}
	hasRule := len(rule.Patterns) > 0 || len(rule.Profiles) > 0
	problems := pack.Validate(sp, rule)
	var fatal []string
	for _, p := range problems {
		// When hardening a standalone site.json without a rule part, pattern
		// and profile IDs from the rule part cannot be resolved yet; they will
		// be validated in full when "packsign sign" combines rule + site.
		if !hasRule && (strings.Contains(p.Reason, "pattern id of the rule part") ||
			strings.Contains(p.Reason, "not a pattern") ||
			strings.Contains(p.Reason, "not a profile") ||
			strings.Contains(p.Reason, "unknown rule") ||
			strings.Contains(p.Reason, "not in the rule part")) {
			continue
		}
		fatal = append(fatal, p.String())
	}
	if len(fatal) > 0 {
		return fmt.Errorf("invalid PCI site configuration:\n  %s", strings.Join(fatal, "\n  "))
	}
	return nil
}

func mergeUniqueSorted(existing, add []string) []string {
	seen := make(map[string]bool, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, s := range existing {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range add {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func printPCISummary(w io.Writer, site pciSiteTemplate, outPath string, scanned []string) {
	if outPath != "" && outPath != "-" {
		fmt.Fprintf(w, "wrote PCI DSS v4.0.1 site config: %s\n", outPath)
	}
	fmt.Fprintf(w, "host: %s\n", site.Host)
	fmt.Fprintf(w, "controls: tls-min=%d ring-payload=%d page-hold=%d host-settings=%d event-log=%d response.payment-tamper=%s\n",
		site.Thresholds["tls-min"],
		site.Thresholds["ring-payload"],
		site.Thresholds["page-hold"],
		site.Thresholds["host-settings"],
		site.Thresholds["event-log"],
		site.Arming[frontdoor.RulePaymentTamper],
	)
	var payPaths []string
	for p, marks := range site.PathMarks {
		for _, m := range marks {
			if m == frontdoor.MarkPayment {
				payPaths = append(payPaths, p)
				break
			}
		}
	}
	sort.Strings(payPaths)
	if len(payPaths) > 0 {
		fmt.Fprintf(w, "payment paths (%d): %s\n", len(payPaths), strings.Join(payPaths, ", "))
	}
	hashes := site.Allowlists["payment-script-hashes"]
	if len(hashes) > 0 {
		fmt.Fprintf(w, "authorized payment scripts (%d total, %d newly scanned):\n", len(hashes), len(scanned))
		for _, h := range hashes {
			fmt.Fprintf(w, "  - %s\n", h)
		}
	}
	siteArg := outPath
	if siteArg == "" || siteArg == "-" {
		siteArg = "site-pci.json"
	}
	fmt.Fprintf(w, "next: packsign sign -key operator.key -rule packs/rules/core.json -site %s -sequence 1 -expires 2027-06-01T00:00:00Z -out %s.pack\n", siteArg, site.Host)
}
