package hostrecord

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/attach"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTableListed(t *testing.T) {
	if !TableListed("table ip filter\ntable inet wea_attach\n") {
		t.Fatal("the table was not found")
	}
	for _, text := range []string{"", "table ip filter\n", "table ip wea_attach\n", "table inet wea_attach_old\n", "table inet wea_attach extra\n"} {
		if TableListed(text) {
			t.Errorf("found in %q", text)
		}
	}
	if got := strings.Join(RuleCommand(), " "); got != "nft list table inet wea_attach" {
		t.Fatalf("rule command %q", got)
	}
}

func TestRuleFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "attach.rule")
	if _, err := LoadRule(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing record: %v", err)
	}
	if err := WriteRule(path, "first\n"); err != nil {
		t.Fatal(err)
	}
	if err := WriteRule(path, fixture(t, "nft-list-80-443.txt")); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadRule(path); err != nil || got != fixture(t, "nft-list-80-443.txt") {
		t.Fatalf("read back %q, %v", got, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("a temporary file was left: %v", entries)
	}
	os.WriteFile(path, []byte(" \n"), 0o600)
	if _, err := LoadRule(path); err == nil {
		t.Fatal("an empty record was accepted")
	}
	os.WriteFile(path, []byte(strings.Repeat("x", maxRecord+1)), 0o600)
	if _, err := LoadRule(path); err == nil {
		t.Fatal("an oversize record was accepted")
	}
}

// Expected is the record while detached and the moved configuration while
// the move file exists.
func TestExpected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	if err := os.WriteFile(path, []byte(fixture(t, "record-default.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Expected(path)
	if err != nil || len(attach.Drift(rec, got)) != 0 {
		t.Fatalf("detached: %+v, %v", got, err)
	}
	if err := os.WriteFile(MovePath(path), EncodeMove(map[uint16]uint16{80: 8080, 443: 8443}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = Expected(path)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := Build([]byte(fixture(t, "appcmd-site-moved.xml")), fixture(t, "netsh-sslcert-moved.txt"), rec.Site)
	if err != nil {
		t.Fatal(err)
	}
	if d := attach.Drift(got, moved); len(d) != 0 {
		t.Fatalf("attached: the moved fixture differs from what is expected: %v", d)
	}
	if d := attach.Drift(got, rec); len(d) == 0 {
		t.Fatal("attached: the unmoved site was taken for the expected one")
	}
	os.WriteFile(MovePath(path), []byte("{"), 0o600)
	if _, err := Expected(path); err == nil {
		t.Fatal("a broken move file was accepted")
	}
}

func TestReadHost(t *testing.T) {
	getenv := func(string) string { return `C:\Windows` }
	var asked []string
	host := func(site, certs string, err error) Output {
		return func(_ context.Context, argv []string) (string, error) {
			asked = append(asked, strings.Join(argv, " "))
			if strings.HasSuffix(argv[0], "appcmd.exe") {
				return site, err
			}
			return certs, nil
		}
	}
	rec, err := ReadHost(context.Background(), host(fixture(t, "appcmd-site-default.xml"), fixture(t, "netsh-sslcert-default.txt"), nil), getenv, "Default Web Site")
	if err != nil || rec.Site != "Default Web Site" || len(rec.Bindings) != 2 || len(rec.SSLCerts) != 1 {
		t.Fatalf("read %+v, %v", rec, err)
	}
	want := []string{`C:\Windows\System32\inetsrv\appcmd.exe list site Default Web Site /config /xml`, `C:\Windows\System32\netsh.exe http show sslcert`}
	if strings.Join(asked, "\n") != strings.Join(want, "\n") {
		t.Fatalf("asked %q", asked)
	}
	// A host whose certificate binding is gone is still read: the caller
	// compares it. Only "attach record" refuses to rely on it.
	rec, err = ReadHost(context.Background(), host(fixture(t, "appcmd-site-default.xml"), fixture(t, "netsh-sslcert-none.txt"), nil), getenv, "Default Web Site")
	if err != nil || len(rec.SSLCerts) != 0 || CheckRecorded(rec) == nil {
		t.Fatalf("no certificate binding: %+v, %v", rec, err)
	}
	// appcmd answered with no site, with or without an exit status.
	for _, exit := range []error{nil, errors.New("exit status 1")} {
		_, err = ReadHost(context.Background(), host("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<appcmd />\r\n", "", exit), getenv, "Default Web Site")
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("no site (%v): %v", exit, err)
		}
	}
	// appcmd did not answer: that is not "the site is gone".
	_, err = ReadHost(context.Background(), host("", "", errors.New("not started")), getenv, "Default Web Site")
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("appcmd failed: %v", err)
	}
	if _, err := ReadHost(context.Background(), host("", "", nil), getenv, `bad"name`); err == nil {
		t.Fatal("a malformed site name was used as an argument")
	}
}
