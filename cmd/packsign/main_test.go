package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const (
	fixtures = "../../internal/pack/testdata"
	// siteFixture is the shared site fixture without the threshold name no
	// reader knows, which sign now refuses.
	siteFixture = "testdata/site.json"
	fixtureHost = "web-fixture-01"
)

func packsign(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	code, stdout, stderr := packsign(t, args...)
	if code != 0 {
		t.Fatalf("packsign %v: exit %d: %s", args, code, stderr)
	}
	return stdout
}

// keygen makes a throwaway key pair in the test's temporary directory.
func newKeyPair(t *testing.T, dir, name string) (key, pub string) {
	t.Helper()
	key, pub = filepath.Join(dir, name+".key"), filepath.Join(dir, name+".pub")
	out := mustRun(t, "keygen", "-unencrypted", "-key", key, "-pub", pub)
	if !strings.HasPrefix(out, "key id ") {
		t.Fatalf("keygen output: %q", out)
	}
	return key, pub
}

func withPassphrase(t *testing.T, pp string) func() {
	t.Helper()
	orig := askPassphrase
	askPassphrase = func(string) ([]byte, error) { return []byte(pp), nil }
	t.Cleanup(func() { askPassphrase = orig })
	return func() { askPassphrase = orig }
}

func signArgs(key, out, seq string) []string {
	return []string{"sign", "-key", key, "-rule", fixtures + "/rule.json", "-site", siteFixture,
		"-sequence", seq, "-expires", time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339), "-out", out}
}

func TestKeygenSignVerifyAndAgentAccepts(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "signing")

	if runtime.GOOS != "windows" {
		if info, err := os.Stat(key); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private key file: %v %v", info, err)
		}
	}
	if code, _, _ := packsign(t, "keygen", "-key", key, "-pub", pub); code == 0 {
		t.Fatal("keygen replaced an existing key")
	}

	out := filepath.Join(dir, "host.pack")
	report := mustRun(t, signArgs(key, out, "7")...)
	if !strings.Contains(report, "sequence 7\n") || !strings.Contains(report, "host "+fixtureHost+"\n") {
		t.Fatalf("sign report: %q", report)
	}
	if code, _, _ := packsign(t, signArgs(key, out, "8")...); code == 0 {
		t.Fatal("sign replaced an existing pack file")
	}
	if got := mustRun(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", out); got != report {
		t.Fatalf("verify report %q differs from sign report %q", got, report)
	}

	// The agent side: the public key file and the pack file are all it gets.
	pubKey, err := readPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	store, err := pack.NewStore(fixtureHost, "", cases.NewBook(), pubKey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Apply(raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p.Sequence != 7 || p.Site.Arming["login.abuse"] != cases.RejectAuth || string(p.Rule.Patterns[0].Match) != "/fixture-marker-path" {
		t.Fatalf("applied pack: %+v", p)
	}

	// The pack file holds the public key and no private key material.
	var env pack.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(env.Key, pubKey) {
		t.Fatal("envelope key is not the public key")
	}
	private, err := readPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, private.Seed()) || bytes.Contains(env.Rule.Body, private.Seed()) {
		t.Fatal("pack file contains the private seed")
	}
}

func TestVerifyRefuses(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "signing")
	_, otherPub := newKeyPair(t, dir, "other")
	out := filepath.Join(dir, "host.pack")
	mustRun(t, signArgs(key, out, "1")...)

	if code, _, stderr := packsign(t, "verify", "-pub", otherPub, "-host", fixtureHost, "-pack", out); code != 1 || !strings.Contains(stderr, "has not accepted") {
		t.Fatalf("verify with another key: exit %d: %s", code, stderr)
	}
	if code, _, _ := packsign(t, "verify", "-pub", pub, "-host", "web-fixture-02", "-pack", out); code != 1 {
		t.Fatal("verify accepted a pack for another host")
	}

	raw, _ := os.ReadFile(out)
	var env pack.Envelope
	json.Unmarshal(raw, &env)
	env.Rule.Sig, env.Site.Sig = nil, nil
	unsigned, _ := json.Marshal(env)
	unsignedPath := filepath.Join(dir, "unsigned.pack")
	os.WriteFile(unsignedPath, unsigned, 0o644)
	if code, _, stderr := packsign(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", unsignedPath); code != 1 || !strings.Contains(stderr, "unsigned") {
		t.Fatalf("verify of an unsigned pack: exit %d: %s", code, stderr)
	}
	// A public key file is not a signing key.
	if code, _, _ := packsign(t, signArgs(pub, filepath.Join(dir, "x.pack"), "2")...); code != 1 {
		t.Fatal("sign ran with a public key file")
	}
}

func TestSignRefuses(t *testing.T) {
	dir := t.TempDir()
	key, _ := newKeyPair(t, dir, "signing")
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	rule, site := fixtures+"/rule.json", siteFixture

	tests := map[string][]string{
		"no sequence":        {"sign", "-key", key, "-rule", rule, "-site", site, "-expires", future, "-out", "OUT"},
		"sequence zero":      {"sign", "-key", key, "-rule", rule, "-site", site, "-sequence", "0", "-expires", future, "-out", "OUT"},
		"no expiry":          {"sign", "-key", key, "-rule", rule, "-site", site, "-sequence", "1", "-out", "OUT"},
		"expiry in the past": {"sign", "-key", key, "-rule", rule, "-site", site, "-sequence", "1", "-expires", past, "-out", "OUT"},
		"expiry not a date":  {"sign", "-key", key, "-rule", rule, "-site", site, "-sequence", "1", "-expires", "never", "-out", "OUT"},
		"unknown rule field": {"sign", "-key", key, "-rule", write("r1.json", `{"paterns":[]}`), "-site", site, "-sequence", "1", "-expires", future, "-out", "OUT"},
		"action off catalog": {"sign", "-key", key, "-rule", rule, "-site", write("s1.json", `{"host":"web-fixture-01","arming":{"login.abuse":"lock_outbound"}}`), "-sequence", "1", "-expires", future, "-out", "OUT"},
		"site without host":  {"sign", "-key", key, "-rule", rule, "-site", write("s2.json", `{}`), "-sequence", "1", "-expires", future, "-out", "OUT"},
		"sequence in a file": {"sign", "-key", key, "-rule", write("r2.json", `{"sequence":9}`), "-site", site, "-sequence", "1", "-expires", future, "-out", "OUT"},
		"missing key file":   {"sign", "-key", filepath.Join(dir, "absent.key"), "-rule", rule, "-site", site, "-sequence", "1", "-expires", future, "-out", "OUT"},
		"stray argument":     {"sign", "-key", key, "-rule", rule, "-site", site, "-sequence", "1", "-expires", future, "-out", "OUT", "extra"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "host.pack")
			for i, a := range args {
				if a == "OUT" {
					args[i] = out
				}
			}
			if code, _, stderr := packsign(t, args...); code != 1 || stderr == "" {
				t.Fatalf("exit %d, stderr %q; want a refusal", code, stderr)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a refused sign left a pack file behind")
			}
		})
	}

	if code, _, _ := packsign(t); code != 2 {
		t.Fatal("no arguments must print usage")
	}
	if code, _, _ := packsign(t, "approve"); code != 2 {
		t.Fatal("an unknown command must print usage")
	}
}

func TestPrivateKeyReadableByOthersIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on Windows")
	}
	dir := t.TempDir()
	key, _ := newKeyPair(t, dir, "signing")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := packsign(t, signArgs(key, filepath.Join(dir, "host.pack"), "1")...); code != 1 || !strings.Contains(stderr, "readable by other accounts") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// labSite is the lab mistake of 2026-12-06: a statement name with a hyphen.
// packsign signed it, the agent refused the entry, and the case did not say
// why.
const labSite = `{
  "host": "web-fixture-01",
  "unit_map": {"fixture-site": ["fixture.service", "fixture-db.service"]},
  "allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/mysql/audit.log", "drop-table|app|drop table"]}
}`

func TestSignRefusesAPackWithProblems(t *testing.T) {
	dir := t.TempDir()
	key, _ := newKeyPair(t, dir, "signing")
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	sitePath := filepath.Join(dir, "site.json")
	if err := os.WriteFile(sitePath, []byte(labSite), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "host.pack")
	code, _, stderr := packsign(t, "sign", "-key", key, "-rule", fixtures+"/rule.json", "-site", sitePath,
		"-sequence", "1", "-expires", future, "-out", out)
	if code != 1 {
		t.Fatalf("exit %d; sign must refuse a pack with problems: %s", code, stderr)
	}
	for _, want := range []string{
		"problem: allowlists.db-audit:mysql:fixture-db.service: ",
		`statement name "drop-table"`, "lower-case letters, digits and '_'",
		"1 problem(s) in the pack; nothing was signed",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused sign left a pack file behind")
	}

	// Every problem is printed, not only the first.
	if err := os.WriteFile(sitePath, []byte(`{"host":"web-fixture-01","thresholds":{"ring-slotz":8,"login-failures":0}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = packsign(t, "sign", "-key", key, "-rule", fixtures+"/rule.json", "-site", sitePath,
		"-sequence", "1", "-expires", future, "-out", out)
	if code != 1 || strings.Count(stderr, "problem: ") != 2 || !strings.Contains(stderr, "thresholds.ring-slotz") || !strings.Contains(stderr, "thresholds.login-failures") {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
}

// A pack signed before the check existed still verifies; verify prints what
// the host's readers do not use.
func TestVerifyPrintsProblems(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "signing")
	private, err := readPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var rule pack.RulePart
	if err := readPart(fixtures+"/rule.json", &rule); err != nil {
		t.Fatal(err)
	}
	var site pack.SitePart
	if err := json.Unmarshal([]byte(labSite), &site); err != nil {
		t.Fatal(err)
	}
	raw, err := signer.Seal(private, rule, site, 3, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(dir, "old.pack")
	if err := os.WriteFile(packPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := packsign(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", packPath)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "sequence 3\n") || !strings.Contains(stdout, `problem: allowlists.db-audit:mysql:fixture-db.service: statement name "drop-table"`) {
		t.Fatalf("verify output:\n%s", stdout)
	}

	// A clean pack prints no problem line.
	clean := filepath.Join(dir, "clean.pack")
	mustRun(t, signArgs(key, clean, "4")...)
	if got := mustRun(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", clean); strings.Contains(got, "problem") {
		t.Fatalf("verify of a clean pack:\n%s", got)
	}
}

func TestCosignAndAgentRequiringTwoSignatures(t *testing.T) {
	dir := t.TempDir()
	keyA, pubA := newKeyPair(t, dir, "first")
	keyB, pubB := newKeyPair(t, dir, "second")
	_, pubC := newKeyPair(t, dir, "other")
	single, both := filepath.Join(dir, "host.pack"), filepath.Join(dir, "host.cosigned.pack")
	mustRun(t, signArgs(keyA, single, "7")...)

	verifyTwo := func(packFile string) (int, string, string) {
		return packsign(t, "verify", "-pub", pubA, "-pub", pubB, "-threshold", "2", "-host", fixtureHost, "-pack", packFile)
	}
	if code, _, stderr := verifyTwo(single); code == 0 || !strings.Contains(stderr, "too few signatures") {
		t.Fatalf("verify -threshold 2 on a pack with one signature: exit %d: %s", code, stderr)
	}

	cosignArgs := func(key, pub, hostName, in, out string) []string {
		return []string{"cosign", "-key", key, "-pub", pub, "-host", hostName, "-pack", in, "-out", out}
	}
	scratch := filepath.Join(dir, "refused.pack")
	for name, args := range map[string][]string{
		"the signing key co-signing its own pack": cosignArgs(keyA, pubA, fixtureHost, single, scratch),
		"a pack the named first key did not sign": cosignArgs(keyB, pubC, fixtureHost, single, scratch),
		"a pack for another host":                 cosignArgs(keyB, pubA, "web-other-01", single, scratch),
		"no first public key":                     {"cosign", "-key", keyB, "-host", fixtureHost, "-pack", single, "-out", scratch},
	} {
		if code, _, _ := packsign(t, args...); code == 0 {
			t.Errorf("cosign: %s: accepted", name)
		}
		if _, err := os.Stat(scratch); err == nil {
			t.Fatalf("cosign: %s: wrote a file", name)
		}
	}

	report := mustRun(t, cosignArgs(keyB, pubA, fixtureHost, single, both)...)
	pubKeyA, err := readPublicKey(pubA)
	if err != nil {
		t.Fatal(err)
	}
	pubKeyB, err := readPublicKey(pubB)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report, "key id "+pack.KeyID(pubKeyA)+"\n") ||
		!strings.Contains(report, "rule co-signed by key id "+pack.KeyID(pubKeyB)+"\n") {
		t.Fatalf("cosign report: %q", report)
	}
	if code, _, _ := packsign(t, cosignArgs(keyB, pubA, fixtureHost, single, both)...); code == 0 {
		t.Fatal("cosign replaced an existing pack file")
	}
	if code, _, _ := packsign(t, cosignArgs(keyB, pubA, fixtureHost, both, scratch)...); code == 0 {
		t.Fatal("one key co-signed the same pack twice")
	}
	code, stdout, stderr := verifyTwo(both)
	if code != 0 || stdout != report {
		t.Fatalf("verify -threshold 2 on the co-signed pack: exit %d: %q %s", code, stdout, stderr)
	}
	if code, _, _ := packsign(t, "verify", "-pub", pubA, "-threshold", "2", "-host", fixtureHost, "-pack", both); code == 0 {
		t.Fatal("verify took a threshold above the number of keys given")
	}

	// The agent side: two public keys, a threshold of two, and pack files.
	store, err := pack.NewStore(fixtureHost, "", cases.NewBook(), pubKeyA, pubKeyB)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRuleThreshold(2); err != nil {
		t.Fatal(err)
	}
	rawSingle, err := os.ReadFile(single)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(rawSingle, time.Now()); !errors.Is(err, pack.ErrThreshold) || store.Current() != nil {
		t.Fatalf("agent requiring two signatures, pack with one: %v", err)
	}
	rawBoth, err := os.ReadFile(both)
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Apply(rawBoth, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p.Sequence != 7 || len(p.RuleSigners) != 2 {
		t.Fatalf("applied pack: sequence %d, signers %v", p.Sequence, p.RuleSigners)
	}
}

func TestKeygenEncrypted(t *testing.T) {
	dir := t.TempDir()
	withPassphrase(t, "hunter2")
	key, pub := filepath.Join(dir, "enc.key"), filepath.Join(dir, "enc.pub")
	out := mustRun(t, "keygen", "-key", key, "-pub", pub)
	if !strings.HasPrefix(out, "key id ") {
		t.Fatalf("keygen output: %q", out)
	}
	raw, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("expected ENCRYPTED PRIVATE KEY, got %v", block)
	}

	// The encrypted key can sign a pack.
	packOut := filepath.Join(dir, "host.pack")
	mustRun(t, signArgs(key, packOut, "1")...)
	mustRun(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", packOut)
}

func TestKeygenUnencryptedFlag(t *testing.T) {
	dir := t.TempDir()
	key, pub := filepath.Join(dir, "plain.key"), filepath.Join(dir, "plain.pub")
	out := mustRun(t, "keygen", "-unencrypted", "-key", key, "-pub", pub)
	if !strings.HasPrefix(out, "key id ") {
		t.Fatalf("keygen output: %q", out)
	}
	raw, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("expected PRIVATE KEY, got %v", block)
	}
}

func TestKeygenRefusesEmptyPassphrase(t *testing.T) {
	withPassphrase(t, "")
	dir := t.TempDir()
	code, _, stderr := packsign(t, "keygen", "-key", filepath.Join(dir, "k.key"), "-pub", filepath.Join(dir, "k.pub"))
	if code != 1 || !strings.Contains(stderr, "passphrase is empty") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestKeygenRefusesMismatchedPassphrase(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	orig := askPassphrase
	askPassphrase = func(string) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("alpha"), nil
		}
		return []byte("beta"), nil
	}
	t.Cleanup(func() { askPassphrase = orig })
	code, _, stderr := packsign(t, "keygen", "-key", filepath.Join(dir, "k.key"), "-pub", filepath.Join(dir, "k.pub"))
	if code != 1 || !strings.Contains(stderr, "do not match") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestEncryptedKeyWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	withPassphrase(t, "correct")
	key, _ := filepath.Join(dir, "enc.key"), filepath.Join(dir, "enc.pub")
	mustRun(t, "keygen", "-key", key, "-pub", filepath.Join(dir, "enc.pub"))

	restore := withPassphrase(t, "wrong")
	_ = restore
	askPassphrase = func(string) ([]byte, error) { return []byte("wrong"), nil }
	code, _, stderr := packsign(t, signArgs(key, filepath.Join(dir, "host.pack"), "1")...)
	if code != 1 || !strings.Contains(stderr, "wrong passphrase") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// S-36: a new key is encrypted with a work factor of today, a key written
// with the earlier one still opens, and a key file that names an absurd
// count is refused before any work is done.
func TestEncryptedKeyWorkFactor(t *testing.T) {
	dir := t.TempDir()
	withPassphrase(t, "hunter2")
	key := filepath.Join(dir, "enc.key")
	mustRun(t, "keygen", "-key", key, "-pub", filepath.Join(dir, "enc.pub"))
	ek := readEncrypted(t, key)
	if ek.Iterations < 600000 {
		t.Fatalf("a new key is encrypted with %d PBKDF2 rounds", ek.Iterations)
	}

	der := []byte("not a key, only bytes to encrypt")
	old, err := encryptKeyDERWith(der, []byte("hunter2"), 100000)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decryptKeyDER(old, func() ([]byte, error) { return []byte("hunter2"), nil }); err != nil || !bytes.Equal(got, der) {
		t.Fatalf("a key from the earlier packsign: %v", err)
	}

	for _, n := range []int{1, 1 << 40} {
		bad := reencode(t, old, func(ek *encryptedKey) { ek.Iterations = n })
		asked := false
		start := time.Now()
		_, err := decryptKeyDER(bad, func() ([]byte, error) { asked = true; return []byte("hunter2"), nil })
		if err == nil || asked || time.Since(start) > time.Second {
			t.Fatalf("a key file naming %d rounds: err %v, asked %v, took %v", n, err, asked, time.Since(start))
		}
	}
}

func readEncrypted(t *testing.T, path string) encryptedKey {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	var ek encryptedKey
	if block == nil || json.Unmarshal(block.Bytes, &ek) != nil {
		t.Fatal("not an encrypted key file")
	}
	return ek
}

func reencode(t *testing.T, pemData []byte, change func(*encryptedKey)) []byte {
	t.Helper()
	block, _ := pem.Decode(pemData)
	var ek encryptedKey
	if err := json.Unmarshal(block.Bytes, &ek); err != nil {
		t.Fatal(err)
	}
	change(&ek)
	body, err := json.Marshal(ek)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: body})
}

// sign-rules writes a rules update a host with the public key accepts, and
// verify-rules reads it the same way.
func TestSignAndVerifyRules(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "rules")
	_, otherPub := newKeyPair(t, dir, "other")
	out := filepath.Join(dir, "core.rules")
	if got := mustRun(t, "sign-rules", "-key", key, "-rule", fixtures+"/rule.json", "-sequence", "7", "-out", out); !strings.Contains(got, "signed rules update 7") {
		t.Fatalf("sign-rules: %q", got)
	}
	if got := mustRun(t, "verify-rules", "-pub", pub, "-rules", out); !strings.HasPrefix(got, "rules update 7 of ") {
		t.Fatalf("verify-rules: %q", got)
	}
	if code, _, stderr := packsign(t, "verify-rules", "-pub", otherPub, "-rules", out); code == 0 || !strings.Contains(stderr, "not signed by a rules key") {
		t.Fatalf("another key: exit %d, %q", code, stderr)
	}
	// A rules update is not a pack, and a pack is not a rules update.
	if code, _, _ := packsign(t, "verify", "-pub", pub, "-pack", out); code == 0 {
		t.Fatal("a rules update verified as a pack")
	}
	if code, _, _ := packsign(t, "sign-rules", "-key", key, "-rule", fixtures+"/rule.json", "-out", out); code == 0 {
		t.Fatal("sign-rules without a sequence")
	}
}

// autoRuleFile writes the rule file of an automated update: n fixture
// patterns numbered from first, and the withdrawn ids.
func autoRuleFile(t *testing.T, dir, name string, first, n int, withdrawn ...string) string {
	t.Helper()
	var part struct {
		Patterns  []pack.Pattern `json:"patterns"`
		Withdrawn []string       `json:"withdrawn,omitempty"`
	}
	for i := first; i < first+n; i++ {
		part.Patterns = append(part.Patterns, pack.Pattern{ID: fmt.Sprintf("auto.fixture-%d-query", i), Where: "query", Match: []byte(fmt.Sprintf("fixture-auto-%d", i))})
	}
	part.Withdrawn = withdrawn
	data, err := json.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// autoRuleFileWith is autoRuleFile of n patterns from 0, one of them with
// other bytes.
func autoRuleFileWith(t *testing.T, dir, name string, n int, id, match string) string {
	t.Helper()
	path := autoRuleFile(t, dir, name, 0, n)
	var part struct {
		Patterns []pack.Pattern `json:"patterns"`
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &part); err != nil {
		t.Fatal(err)
	}
	for i := range part.Patterns {
		if part.Patterns[i].ID == id {
			part.Patterns[i].Match = []byte(match)
		}
	}
	if data, err = json.Marshal(part); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// sign-auto-rules writes an automated rules update a host with the
// automation key accepts, verify-auto-rules reads it the same way, and
// both check a step the way a host does. The keys are made for the test.
func TestSignAndVerifyAutoRules(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "auto")
	releaseKey, releasePub := newKeyPair(t, dir, "release")
	first := filepath.Join(dir, "auto-1.rules")
	if got := mustRun(t, "sign-auto-rules", "-key", key, "-rule", autoRuleFile(t, dir, "one.json", 0, 10), "-sequence", "1", "-out", first); !strings.Contains(got, "signed automated rules update 1: 10 patterns, 0 withdrawn") {
		t.Fatalf("sign-auto-rules: %q", got)
	}
	if got := mustRun(t, "verify-auto-rules", "-pub", pub, "-rules", first); !strings.HasPrefix(got, "automated rules update 1 of ") {
		t.Fatalf("verify-auto-rules: %q", got)
	}
	// Each kind of update verifies with its own command and its own key.
	if code, _, stderr := packsign(t, "verify-auto-rules", "-pub", releasePub, "-rules", first); code == 0 || !strings.Contains(stderr, "not signed by a rules key") {
		t.Fatalf("the release key: exit %d, %q", code, stderr)
	}
	if code, _, _ := packsign(t, "verify-rules", "-pub", pub, "-rules", first); code == 0 {
		t.Fatal("an automated rules update verified as a release rules update")
	}
	core := filepath.Join(dir, "core.rules")
	mustRun(t, "sign-rules", "-key", releaseKey, "-rule", fixtures+"/rule.json", "-sequence", "3", "-out", core)
	if code, _, _ := packsign(t, "verify-auto-rules", "-pub", releasePub, "-rules", core); code == 0 {
		t.Fatal("a release rules update verified as an automated one")
	}
	if code, _, _ := packsign(t, "verify", "-pub", pub, "-pack", first); code == 0 {
		t.Fatal("an automated rules update verified as a pack")
	}

	// The step over the update before it, as a host counts it: by whole
	// days between the two dates. An update is dated by its day.
	at := func(now time.Time, args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		err := signAutoRules(args, &stdout, &stderr, now)
		return stdout.String(), err
	}
	day := time.Date(2026, 12, 6, 23, 50, 0, 0, time.UTC)
	base := filepath.Join(dir, "auto-10.rules")
	if _, err := at(day, "-key", key, "-rule", autoRuleFile(t, dir, "base.json", 0, 10), "-sequence", "10", "-out", base); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(dir, "auto-11.rules")
	soon, next, later := day.Add(5*time.Minute), day.Add(20*time.Minute), day.Add(49*time.Hour)
	for name, c := range map[string]struct {
		now  time.Time
		rule string
		seq  string
		want string
	}{
		"fifty more the day after":             {next, autoRuleFile(t, dir, "a.json", 0, 60), "11", ""},
		"fifty-one more the day after":         {next, autoRuleFile(t, dir, "b.json", 0, 61), "11", "the most it may add after 1 whole days is 50"},
		"one more the same day":                {soon, autoRuleFile(t, dir, "h.json", 0, 11), "11", "the most it may add after 0 whole days is 0"},
		"withdrawn the same day":               {soon, autoRuleFile(t, dir, "d.json", 0, 9, "auto.fixture-9-query"), "11", ""},
		"a hundred and fifty after three":      {later, autoRuleFile(t, dir, "i.json", 0, 160), "11", ""},
		"a pattern dropped":                    {next, autoRuleFile(t, dir, "c.json", 0, 9), "11", ""},
		"the same sequence":                    {next, autoRuleFile(t, dir, "e.json", 0, 10), "10", "not higher"},
		"a sequence a thousand higher":         {next, autoRuleFile(t, dir, "j.json", 0, 10), "1010", ""},
		"a sequence further than that":         {next, autoRuleFile(t, dir, "k.json", 0, 10), "1011", "more than 1000 above update 10"},
		"an id with other bytes, a day after":  {next, autoRuleFileWith(t, dir, "l.json", 10, "auto.fixture-3-query", "fixture-other-bytes"), "11", ""},
		"an id with other bytes, the same day": {soon, autoRuleFileWith(t, dir, "m.json", 10, "auto.fixture-3-query", "fixture-other-bytes"), "11", "the most it may add after 0 whole days is 0"},
		"a pattern of seven bytes":             {next, autoRuleFileWith(t, dir, "n.json", 10, "auto.fixture-3-query", "fixture"), "11", "at least 8 bytes"},
		"carried and withdrawn":                {next, autoRuleFile(t, dir, "f.json", 0, 10, "auto.fixture-3-query"), "11", "both carried and withdrawn"},
	} {
		os.Remove(second)
		stdout, err := at(c.now, "-key", key, "-rule", c.rule, "-sequence", c.seq, "-previous", base, "-out", second)
		if c.want == "" {
			if err != nil || !strings.Contains(stdout, "signed automated rules update "+c.seq) {
				t.Fatalf("%s: %q, %v", name, stdout, err)
			}
			if got := mustRun(t, "verify-auto-rules", "-pub", pub, "-rules", second, "-previous", base); !strings.HasPrefix(got, "automated rules update "+c.seq+" of ") {
				t.Fatalf("%s: verify-auto-rules: %q", name, got)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(second); !os.IsNotExist(err) {
			t.Fatalf("%s: a refused update was written", name)
		}
	}

	// The first update of a key has a sequence a host accepts.
	if _, err := at(day, "-key", key, "-rule", autoRuleFile(t, dir, "o.json", 0, 2), "-sequence", "1000001", "-out", second); err == nil || !strings.Contains(err.Error(), "is 1000000 at most") {
		t.Fatalf("a first update over a million: %v", err)
	}
	if _, err := at(day, "-key", key, "-rule", autoRuleFile(t, dir, "o.json", 0, 2), "-sequence", "1000000", "-out", second); err != nil {
		t.Fatalf("a first update of a million: %v", err)
	}

	// An automated pattern has an id of its own kind: the id of a pattern
	// of the release rules, or any other id, is not signed.
	var rule pack.RulePart
	data, err := os.ReadFile(fixtures + "/rule.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &rule); err != nil || len(rule.Patterns) == 0 {
		t.Fatalf("the fixture rule part: %v", err)
	}
	third := filepath.Join(dir, "auto-3.rules")
	for name, part := range map[string]map[string]any{
		"a release pattern":            {"patterns": []pack.Pattern{rule.Patterns[0]}},
		"a release pattern, withdrawn": {"patterns": []pack.Pattern{}, "withdrawn": []string{rule.Patterns[0].ID}},
	} {
		clash, _ := json.Marshal(part)
		clashPath := filepath.Join(dir, "clash.json")
		if err := os.WriteFile(clashPath, clash, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := packsign(t, "sign-auto-rules", "-key", key, "-rule", clashPath, "-sequence", "3", "-out", third); code == 0 || !strings.Contains(stderr, `starts with "auto."`) {
			t.Fatalf("%s: exit %d, %q", name, code, stderr)
		}
		if _, err := os.Stat(third); !os.IsNotExist(err) {
			t.Fatalf("%s: a refused update was written", name)
		}
	}
	if code, _, _ := packsign(t, "sign-auto-rules", "-key", key, "-rule", autoRuleFile(t, dir, "g.json", 0, 2), "-out", third); code == 0 {
		t.Fatal("sign-auto-rules without a sequence")
	}
}

// The arming list of a site may name a pattern of an automated rules
// update, to set it to alert only on that site. It may say nothing else of
// one.
func TestSignAPackThatSetsAnAutomatedPatternToAlertOnly(t *testing.T) {
	dir := t.TempDir()
	key, pub := newKeyPair(t, dir, "signing")
	data, err := os.ReadFile(siteFixture)
	if err != nil {
		t.Fatal(err)
	}
	site := func(action string) string {
		var part map[string]any
		if err := json.Unmarshal(data, &part); err != nil {
			t.Fatal(err)
		}
		arming, _ := part["arming"].(map[string]any)
		if arming == nil {
			arming = map[string]any{}
		}
		arming["auto.sqli-fixture-query"] = action
		part["arming"] = arming
		out, err := json.Marshal(part)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "site-"+action+".json")
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	out := filepath.Join(dir, "host.pack")
	mustRun(t, "sign", "-key", key, "-rule", fixtures+"/rule.json", "-site", site("alert_only"), "-sequence", "1", "-expires", future, "-out", out)
	mustRun(t, "verify", "-pub", pub, "-host", fixtureHost, "-pack", out)
	for _, action := range []string{"reject", "block_ip"} {
		refused := filepath.Join(dir, action+".pack")
		code, _, stderr := packsign(t, "sign", "-key", key, "-rule", fixtures+"/rule.json", "-site", site(action), "-sequence", "1", "-expires", future, "-out", refused)
		if code == 0 || !strings.Contains(stderr, "can only be set to alert_only") {
			t.Fatalf("%s: exit %d, %q", action, code, stderr)
		}
		if _, err := os.Stat(refused); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a refused sign left a pack file behind", action)
		}
	}
}
