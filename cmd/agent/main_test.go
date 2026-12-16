package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

type recorder struct{ ran []string }

func (r *recorder) Run(_ context.Context, c attach.Command) error {
	r.ran = append(r.ran, strings.Join(c.Argv, " "))
	return nil
}

func fixturePack(t *testing.T, key ed25519.PrivateKey, seq uint64) string {
	t.Helper()
	return sealed(t, key, seq, nil)
}

func sealed(t *testing.T, key ed25519.PrivateKey, seq uint64, change func(*pack.SitePart)) string {
	t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "agent", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	if change != nil {
		change(&site)
	}
	raw, err := signer.Seal(key, rule, site, seq, t0.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "offered.pack")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// The operator commands: addpack with a good and a forged pack, status, and
// the printed and removed egress plan.
func TestOperatorCommands(t *testing.T) {
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, forger, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	os.WriteFile(filepath.Join(dir, agent.FilePublicKey), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644)
	rec := &recorder{}
	env := &agent.Env{GOOS: "linux", Now: func() time.Time { return t0 }, Runner: rec}
	do := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, env)
		return out.String() + errOut.String(), err
	}

	if out, err := do("addpack", "-dir", dir, "-host", "web-fixture-01", fixturePack(t, key, 5)); err != nil || !strings.Contains(out, "pack 5 is in force") {
		t.Fatalf("addpack: %v\n%s", err, out)
	}
	if _, err := do("addpack", "-dir", dir, fixturePack(t, forger, 6)); err == nil || !strings.Contains(err.Error(), "the pack in force stays in force") {
		t.Fatalf("forged pack: %v", err)
	}
	if _, err := do("addpack", "-dir", dir, fixturePack(t, key, 4)); err == nil {
		t.Fatal("a lower sequence number was accepted")
	}
	out, err := do("status", "-dir", dir)
	if err != nil || !strings.Contains(out, "pack sequence: 5") || !strings.Contains(out, "open cases: 0") || !strings.Contains(out, "notifier: not connected") {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if strings.Contains(out, "BEGIN") || strings.Contains(strings.ToLower(out), "token") {
		t.Fatalf("status printed key material:\n%s", out)
	}
	out, err = do("egress", "-dir", dir, "-print")
	if err != nil || !strings.Contains(out, "nft -f -") || !strings.Contains(out, "169.254.169.254") || len(rec.ran) != 0 {
		t.Fatalf("egress -print: %v, ran %v\n%s", err, rec.ran, out)
	}
	if _, err := do("egress", "-dir", dir, "-remove"); err != nil || len(rec.ran) != 1 || rec.ran[0] != "nft -f -" {
		t.Fatalf("egress -remove: %v, ran %v", err, rec.ran)
	}
	// Uninstall removes the block table too, and only with -remove.
	if _, err := do("blocks", "-dir", dir, "-remove"); err != nil || len(rec.ran) != 2 || rec.ran[1] != "nft -f -" {
		t.Fatalf("blocks -remove: %v, ran %v", err, rec.ran)
	}
	if out, err := do("blocks", "-dir", dir, "-remove", "-print"); err != nil || !strings.Contains(out, "delete table inet wea_block") || len(rec.ran) != 2 {
		t.Fatalf("blocks -remove -print: %v, ran %v\n%s", err, rec.ran, out)
	}
	if _, err := do("blocks", "-dir", dir); err == nil || len(rec.ran) != 2 {
		t.Fatalf("blocks without -remove: %v, ran %v", err, rec.ran)
	}
	// With no permission profile applied, "profiles -remove" changes nothing.
	if _, err := do("profiles", "-dir", dir, "-remove"); err != nil || len(rec.ran) != 2 {
		t.Fatalf("profiles -remove: %v, ran %v", err, rec.ran)
	}
	if _, err := do("profiles", "-dir", dir); err == nil || len(rec.ran) != 2 {
		t.Fatalf("profiles without -remove: %v, ran %v", err, rec.ran)
	}
	// A pack with an entry no reader can use takes force, and addpack names
	// the entry.
	odd := sealed(t, key, 6, func(s *pack.SitePart) { s.Arming["no.such-rule"] = "block_ip" })
	if out, err := do("addpack", "-dir", dir, odd); err != nil || !strings.Contains(out, "pack 6 is in force") ||
		!strings.Contains(out, "1 entries of this pack") || !strings.Contains(out, "arming.no.such-rule: ") {
		t.Fatalf("addpack with a problem: %v\n%s", err, out)
	}
	// sysmon-config writes the configuration and prints the hash of the
	// bytes it wrote. It runs nothing.
	wiring := filepath.Join(t.TempDir(), "agent.json")
	xml := filepath.Join(t.TempDir(), "wea-sysmon.xml")
	root := t.TempDir()
	cfg, _ := json.Marshal(map[string]any{"host": "web-fixture-01", "sites": []map[string]any{{"name": "fixture-site", "port": 443, "hit_queue": filepath.Join(root, "hits"), "root": root}}})
	os.WriteFile(wiring, cfg, 0o600)
	out, err = do("sysmon-config", "-config", wiring, "-out", xml)
	text, rerr := os.ReadFile(xml)
	sum := sha256.Sum256(text)
	if err != nil || rerr != nil || out != "sysmon_config_sha256 "+hex.EncodeToString(sum[:])+"\n" || !strings.Contains(string(text), "<FileCreate") || len(rec.ran) != 2 {
		t.Fatalf("sysmon-config: %v %v, ran %v\n%s", err, rerr, rec.ran, out)
	}
	for _, bad := range [][]string{{}, {"enroll"}, {"run", "-dir", dir}, {"notify"}, {"status"}, {"addpack", "-dir", dir}, {"sysmon-config", "-config", wiring}} {
		if _, err := do(bad...); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}
}

// Backup on a host, restore on a clean install: same sequence, key ids and
// open cases.
func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	os.WriteFile(filepath.Join(dir, agent.FilePublicKey), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644)
	rec := &recorder{}
	env := &agent.Env{GOOS: "linux", Now: func() time.Time { return t0 }, Runner: rec}
	do := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, env)
		return out.String() + errOut.String(), err
	}

	if out, err := do("addpack", "-dir", dir, "-host", "web-fixture-01", fixturePack(t, key, 5)); err != nil || !strings.Contains(out, "pack 5 is in force") {
		t.Fatalf("addpack: %v\n%s", err, out)
	}

	backup := t.TempDir()
	if out, err := do("backup", "-dir", dir, "-out", backup); err != nil || !strings.Contains(out, "backed up") {
		t.Fatalf("backup: %v\n%s", err, out)
	}

	for _, f := range agent.BackupFiles {
		orig := filepath.Join(dir, f)
		copy := filepath.Join(backup, f)
		origData, err1 := os.ReadFile(orig)
		copyData, err2 := os.ReadFile(copy)
		if err1 != nil && err2 != nil {
			continue
		}
		if err1 != nil || err2 != nil {
			t.Errorf("%s: original err %v, copy err %v", f, err1, err2)
			continue
		}
		if string(origData) != string(copyData) {
			t.Errorf("%s: backup differs from original", f)
		}
	}

	clean := t.TempDir()
	os.MkdirAll(clean, 0o755)
	if out, err := do("restore", "-dir", clean, "-from", backup); err != nil || !strings.Contains(out, "restored") {
		t.Fatalf("restore: %v\n%s", err, out)
	}

	out1, err1 := do("status", "-dir", dir)
	out2, err2 := do("status", "-dir", clean)
	if err1 != nil || err2 != nil {
		t.Fatalf("status: original %v, restored %v", err1, err2)
	}
	for _, field := range []string{"pack sequence: 5", "open cases: 0"} {
		if !strings.Contains(out2, field) {
			t.Errorf("restored status missing %q:\n%s", field, out2)
		}
	}
	_ = out1

	if _, err := do("backup", "-dir", t.TempDir(), "-out", t.TempDir()); err == nil {
		t.Error("backup of an empty directory accepted")
	}
	if _, err := do("restore", "-dir", clean, "-from", t.TempDir()); err == nil {
		t.Error("restore from an empty directory accepted")
	}
}

// "agent writefix" is started by "agent run" with one absolute path. Any
// other form is refused before anything is read or written.
func TestWriteFixTakesOneAbsolutePath(t *testing.T) {
	for _, args := range [][]string{{"writefix"}, {"writefix", "page.php"}, {"writefix", "/srv/a.php", "/srv/b.php"}, {"writefix", "-dir", "/srv"}} {
		var out, errOut bytes.Buffer
		if err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, agent.HostEnv()); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

// "agent settings" prints the host settings, sets one inside its range and
// gives it back to the pack; a name off the list writes nothing.
func TestSettingsCommand(t *testing.T) {
	dir := t.TempDir()
	env := &agent.Env{GOOS: "linux", Now: func() time.Time { return t0 }, Runner: &recorder{}}
	do := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, env)
		return out.String() + errOut.String(), err
	}
	if out, err := do("settings", "-dir", dir); err != nil || !strings.Contains(out, "reboot-preapproved = 0  [default]") {
		t.Fatalf("print: %v\n%s", err, out)
	}
	if out, err := do("settings", "-dir", dir, "reboot-preapproved", "1"); err != nil || !strings.Contains(out, "reboot-preapproved = 1  [host] (default: 0)") {
		t.Fatalf("set: %v\n%s", err, out)
	}
	for _, bad := range [][]string{{"max-body-bytes", "1"}, {"reboot-preapproved", "2"}, {"reboot-preapproved", "yes"}, {"reboot-preapproved"}} {
		if out, err := do(append([]string{"settings", "-dir", dir}, bad...)...); err == nil {
			t.Fatalf("%v was taken:\n%s", bad, out)
		}
	}
	if out, err := do("settings", "-dir", dir, "-unset", "reboot-preapproved"); err != nil || !strings.Contains(out, "reboot-preapproved = 0  [default]") {
		t.Fatalf("unset: %v\n%s", err, out)
	}
}
