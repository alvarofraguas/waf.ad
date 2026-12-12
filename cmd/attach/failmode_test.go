package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

// fixturePack writes a pack for web-01 with the given arming and the public
// key it verifies under. The key is made for the test and thrown away with
// it.
func fixturePack(t *testing.T, arming map[string]cases.Action) (packPath, pubPath string, key ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath = filepath.Join(dir, "signing.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, err := signer.Seal(key, pack.RulePart{}, pack.SitePart{Host: "web-01", Arming: arming}, 41, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	packPath = filepath.Join(dir, "host.pack")
	if err := os.WriteFile(packPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return packPath, pubPath, key
}

func failMode(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	// It reads the pack and nothing of the host, so it runs anywhere.
	h := &host{}
	err = run(context.Background(), h.env("darwin"), append([]string{"fail-mode"}, args...))
	if len(h.cmds) != 0 || len(h.reads) != 0 {
		t.Fatalf("fail-mode started a program: %v %v", h.lines(), h.reads)
	}
	return h.stdout.String(), h.stderr.String(), err
}

// The fail mode comes from the signed pack: hold_service armed for any rule
// means fail closed, anything else fail open.
func TestFailModeFromThePack(t *testing.T) {
	armed := map[string]cases.Action{
		"fixture.path-marker": cases.Action("reject"),
		"db.forbidden":        cases.HoldService,
		"shell.spawn":         cases.HoldService,
	}
	packPath, pubPath, _ := fixturePack(t, armed)
	out, _, err := failMode(t, "-pack", packPath, "-pub", pubPath, "-host", "web-01")
	if err != nil || out != "closed\n" {
		t.Fatalf("hold_service armed: %q, %v", out, err)
	}

	for name, arming := range map[string]map[string]cases.Action{
		"nothing armed":       nil,
		"no hold_service":     {"fixture.path-marker": cases.Action("reject"), "fixture.body-marker": cases.AlertOnly},
		"alert only on shell": {"shell.spawn": cases.AlertOnly},
	} {
		p, k, _ := fixturePack(t, arming)
		out, _, err := failMode(t, "-pack", p, "-pub", k, "-host", "web-01")
		if err != nil || out != "open\n" {
			t.Fatalf("%s: %q, %v", name, out, err)
		}
	}

	// The record says who decided and on what.
	recPath := filepath.Join(t.TempDir(), "fail-mode.json")
	if _, _, err := failMode(t, "-pack", packPath, "-pub", pubPath, "-host", "web-01", "-out", recPath); err != nil {
		t.Fatal(err)
	}
	var rec failModeRecord
	data, err := os.ReadFile(recPath)
	if err != nil || json.Unmarshal(data, &rec) != nil {
		t.Fatalf("record %q, %v", data, err)
	}
	if _, err := time.Parse(time.RFC3339, rec.At); err != nil {
		t.Fatal(err)
	}
	rec.At = ""
	want := failModeRecord{Mode: "closed", Source: "pack", PackMode: "closed", HoldServiceRules: []string{"db.forbidden", "shell.spawn"}, Host: "web-01", PackSequence: 41}
	if !reflect.DeepEqual(rec, want) {
		t.Fatalf("record %+v", rec)
	}
}

// The operator's flag sets the other mode, and that is written down.
func TestFailModeOverrideIsRecorded(t *testing.T) {
	packPath, pubPath, _ := fixturePack(t, map[string]cases.Action{"db.forbidden": cases.HoldService})
	recPath := filepath.Join(t.TempDir(), "fail-mode.json")
	out, warn, err := failMode(t, "-pack", packPath, "-pub", pubPath, "-host", "web-01", "-override", "open", "-out", recPath)
	if err != nil || out != "open\n" {
		t.Fatalf("override: %q, %v", out, err)
	}
	if !strings.Contains(warn, "the pack sets fail closed") {
		t.Fatalf("the override was not announced: %q", warn)
	}
	var rec failModeRecord
	data, _ := os.ReadFile(recPath)
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Mode != "open" || rec.Source != "override" || rec.PackMode != "closed" || !reflect.DeepEqual(rec.HoldServiceRules, []string{"db.forbidden"}) {
		t.Fatalf("record %+v", rec)
	}

	// The other way: a pack without hold_service, closed by the flag.
	p, k, _ := fixturePack(t, nil)
	out, _, err = failMode(t, "-pack", p, "-pub", k, "-host", "web-01", "-override", "closed", "-out", recPath)
	data, _ = os.ReadFile(recPath)
	rec = failModeRecord{}
	json.Unmarshal(data, &rec)
	if err != nil || out != "closed\n" || rec.Source != "override" || rec.PackMode != "open" || rec.HoldServiceRules == nil || len(rec.HoldServiceRules) != 0 {
		t.Fatalf("closed by flag: %q, %v, %+v", out, err, rec)
	}
	// An override that agrees with the pack is still the operator's.
	out, warn, err = failMode(t, "-pack", packPath, "-pub", pubPath, "-host", "web-01", "-override", "closed")
	if err != nil || out != "closed\n" || warn != "" {
		t.Fatalf("agreeing override: %q %q %v", out, warn, err)
	}
}

// A pack that does not verify decides nothing.
func TestFailModeRefusals(t *testing.T) {
	packPath, pubPath, _ := fixturePack(t, map[string]cases.Action{"db.forbidden": cases.HoldService})
	_, otherPub, _ := fixturePack(t, nil)
	recPath := filepath.Join(t.TempDir(), "fail-mode.json")

	// The site body is edited after it was signed: hold_service is taken
	// out of the arming, which would turn fail closed into fail open.
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	var envelope pack.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(envelope.Site.Body), "hold_service", "alert_only", 1)
	if edited == string(envelope.Site.Body) {
		t.Fatal("the fixture pack does not arm hold_service")
	}
	envelope.Site.Body = []byte(edited)
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.pack")
	if err := os.WriteFile(tampered, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"another key":    {"-pack", packPath, "-pub", otherPub, "-host", "web-01"},
		"another host":   {"-pack", packPath, "-pub", pubPath, "-host", "web-02"},
		"a changed pack": {"-pack", tampered, "-pub", pubPath, "-host", "web-01"},
		"no pack":        {"-pack", filepath.Join(t.TempDir(), "none"), "-pub", pubPath, "-host", "web-01"},
		"no host":        {"-pack", packPath, "-pub", pubPath},
		"a bad override": {"-pack", packPath, "-pub", pubPath, "-host", "web-01", "-override", "maybe"},
	} {
		out, _, err := failMode(t, append(args, "-out", recPath)...)
		if err == nil || out != "" {
			t.Errorf("%s: %q, %v", name, out, err)
		}
		if exists(recPath) {
			t.Errorf("%s: a record was written", name)
		}
	}
}

func TestFailModeRelativeRecord(t *testing.T) {
	packPath, pubPath, _ := fixturePack(t, nil)
	if out, _, err := failMode(t, "-pack", packPath, "-pub", pubPath, "-host", "web-01", "-out", "fail-mode.json"); err == nil || out != "" || exists("fail-mode.json") {
		t.Fatalf("a relative -out: %q, %v", out, err)
	}
}

// The installers take the fail mode from the signed pack through "attach
// fail-mode", pass the operator's flag as an override, and hand the
// supervisor the health listeners and the bypass limit.
func TestInstallersTakeTheFailModeFromThePack(t *testing.T) {
	read := func(parts ...string) string {
		data, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "deploy"}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	holds := func(name, text string, needed ...string) {
		t.Helper()
		for _, n := range needed {
			if !strings.Contains(text, n) {
				t.Errorf("%s no longer holds %s", name, n)
			}
		}
	}
	sh := read("linux", "install.sh")
	holds("install.sh", sh,
		`"$bin/attach" fail-mode "${mode_args[@]}"`, `mode_args+=(-override "$fail_override")`,
		`closed) attach_args="-fail-closed"`, `-out "$etc/fail-mode.json"`,
		`-health /run/wea-frontdoor/$instance/health.sock`, `/run/wea-frontdoor/$instance/health.sock"`, `-bypass-rate $bypass_rate`, `-bypass-burst $bypass_burst`)
	// The supervisor no longer probes the front door's own listener.
	if strings.Contains(sh, `127.0.0.1:$door"`+"\n  instances") || strings.Contains(sh, `probes="${probes:+$probes,}127.0.0.1:$door"`) {
		t.Error("install.sh still probes the front door's listen port, where a TCP accept is the whole signal")
	}
	holds("uninstall.sh", read("linux", "uninstall.sh"), "wea_attach_bypass")
	holds("wea-attach.service", read("linux", "wea-attach.service"), "$ATTACH_ARGS", "-probe ${PROBE}")

	ps := read("windows", "install.ps1")
	holds("install.ps1", ps,
		"'fail-mode', '-pack'", "@('-override', 'closed')", "@('-override', 'open')", "fail-mode.json",
		"if ($failMode -eq 'closed') { $superviseArguments += '-fail-closed' }",
		"'-bypass-rate', [string] $BypassRate", "Test-Health $health", "WEA-HEALTH 1`n", "WEA-HEALTH-OK 1`n")
	if strings.Contains(ps, "if ($FailClosed) { $superviseArguments") {
		t.Error("install.ps1 sets the fail mode from the switch alone, not from the pack")
	}
	holds("uninstall.ps1", read("windows", "uninstall.ps1"), "'wea-bypass-limit'")
}
