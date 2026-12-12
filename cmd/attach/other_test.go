package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const (
	scStop  = `C:\Windows\System32\sc.exe stop Apache2.4`
	scStart = `C:\Windows\System32\sc.exe start Apache2.4`
)

// otherSite is a host with one Apache httpd configuration file and a signed
// pack whose site part names its listen line. The key is made for the test
// and thrown away with it.
type otherSite struct {
	h                    *host
	e                    *env
	dir, conf, pack, pub string
	record               string
	original             []byte
	key                  ed25519.PrivateKey
}

func (s *otherSite) seal(t *testing.T, key ed25519.PrivateKey, host string, lists map[string][]string) {
	t.Helper()
	raw, err := signer.Seal(key, pack.RulePart{}, pack.SitePart{Host: host, Allowlists: lists}, 7, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.pack, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newOtherSite(t *testing.T, fixtureName string, entry func(conf string) []string, port string) *otherSite {
	t.Helper()
	dir := t.TempDir()
	s := &otherSite{dir: dir, conf: filepath.Join(dir, "server.conf"), pack: filepath.Join(dir, "host.pack"),
		pub: filepath.Join(dir, "signing.pub"), record: filepath.Join(dir, "record.json"), original: []byte(fixture(t, fixtureName))}
	if err := os.WriteFile(s.conf, s.original, 0o644); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.key = key
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	s.seal(t, key, "web-01", map[string][]string{"listen-line:" + port: entry(s.conf)})
	s.h = &host{up: true, outputs: map[string]string{"sc.exe": fixture(t, "sc-query-stopped.txt")}}
	s.e = s.h.env("windows")
	s.e.serviceWait = 40 * time.Millisecond
	return s
}

func httpdSite(t *testing.T) *otherSite {
	return newOtherSite(t, "other-httpd.conf", func(conf string) []string { return []string{conf, "Listen 80", "Apache2.4"} }, "80")
}

func (s *otherSite) recordArgs(mapText string) []string {
	return []string{"record-other", "-pack", s.pack, "-pub", s.pub, "-host", "web-01", "-map", mapText, "-out", s.record}
}

func (s *otherSite) content(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(s.conf)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestServiceState(t *testing.T) {
	if got := serviceState(fixture(t, "sc-query-stopped.txt")); got != serviceStopped {
		t.Fatalf("stopped: %d", got)
	}
	if got := serviceState(fixture(t, "sc-query-running.txt")); got != 4 {
		t.Fatalf("running: %d", got)
	}
	// Another display language labels the line differently; the number is
	// what is read.
	if got := serviceState("SERVICE_NAME: 1 STOPPED\r\n        TYP                : 10  WIN32_OWN_PROCESS\r\n        STATUS             : 3  STOP_PENDING\r\n"); got != 3 {
		t.Fatalf("stop pending: %d", got)
	}
	if got := serviceState("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n"); got != 0 {
		t.Fatalf("no service: %d", got)
	}
}

// The file, the line and the service come from the signed pack, verified
// with the operator key and checked against the host name.
func TestRecordOtherReadsTheSignedPack(t *testing.T) {
	s := httpdSite(t)
	if err := run(context.Background(), s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	rec, err := hostrecord.LoadOther(s.record)
	want := []hostrecord.OtherPort{{Public: 80, File: s.conf, SHA256: hostrecord.SumHex(s.original), Line: "Listen 80", Service: "Apache2.4", Loopback: "127.0.0.1:8080"}}
	if err != nil || rec.Host != "web-01" || !reflect.DeepEqual(rec.Ports, want) {
		t.Fatalf("record %+v, %v", rec, err)
	}
	if !bytes.Equal(s.content(t), s.original) || len(s.h.lines()) != 0 || exists(movePath(s.record)) {
		t.Fatal("record-other changed the host")
	}
	// A record is not overwritten.
	if err := run(context.Background(), s.e, s.recordArgs("80:8080")); err == nil || !strings.Contains(err.Error(), "not overwritten") {
		t.Fatalf("second record: %v", err)
	}
	// No flag names a file, a line or a service.
	for _, flagName := range []string{"-file", "-line", "-service"} {
		os.Remove(s.record)
		if err := run(context.Background(), s.e, append(s.recordArgs("80:8080"), flagName, "x")); err == nil || exists(s.record) {
			t.Fatalf("%s was accepted", flagName)
		}
	}

	refused := func(name string, prepare func(s *otherSite), mapText string, wantErr error) {
		t.Helper()
		s := httpdSite(t)
		prepare(s)
		before := s.content(t)
		err := run(context.Background(), s.e, s.recordArgs(mapText))
		if err == nil || (wantErr != nil && !errors.Is(err, wantErr)) {
			t.Errorf("%s: %v", name, err)
		}
		if exists(s.record) || !bytes.Equal(s.content(t), before) || len(s.h.lines()) != 0 {
			t.Errorf("%s: something was written", name)
		}
	}
	refused("a pack for another host", func(s *otherSite) {
		s.seal(t, s.key, "web-02", map[string][]string{"listen-line:80": {s.conf, "Listen 80", "Apache2.4"}})
	}, "80:8080", nil)
	refused("a pack signed by another key", func(s *otherSite) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		s.seal(t, key, "web-01", map[string][]string{"listen-line:80": {s.conf, "Listen 80", "Apache2.4"}})
	}, "80:8080", pack.ErrUnknownKey)
	refused("a pack that was changed", func(s *otherSite) {
		raw, _ := os.ReadFile(s.pack)
		os.WriteFile(s.pack, bytes.Replace(raw, []byte(`"format"`), []byte(` "format"`), 1)[:len(raw)-8], 0o600)
	}, "80:8080", nil)
	refused("a port the pack names no line for", func(*otherSite) {}, "8081:8080", attach.ErrNotAttachable)

	// The line twice, and absent: needs_help, nothing edited.
	for name, change := range map[string]func([]byte) []byte{
		"twice":  func(d []byte) []byte { return append(d, "Listen 80\r\n"...) },
		"absent": func(d []byte) []byte { return bytes.Replace(d, []byte("\r\nListen 80\r\n"), []byte("\r\n"), 1) },
	} {
		s := httpdSite(t)
		os.WriteFile(s.conf, change(s.original), 0o644)
		before := s.content(t)
		err := run(context.Background(), s.e, s.recordArgs("80:8080"))
		if !errors.Is(err, hostrecord.ErrLineCount) || !strings.HasPrefix(err.Error(), "needs_help: ") || !strings.Contains(err.Error(), "nothing was edited") {
			t.Errorf("the line %s: %v", name, err)
		}
		if exists(s.record) || !bytes.Equal(s.content(t), before) || len(s.h.lines()) != 0 {
			t.Errorf("the line %s: something was written", name)
		}
	}
}

// attach rewrites the one line and restarts the service; detach writes it
// back and the file is the recorded file again, byte for byte.
func TestOtherAttachAndDetach(t *testing.T) {
	for name, c := range map[string]struct {
		fixture, port, mapText string
		entry                  func(string) []string
		service, from, to      string
	}{
		"httpd": {"other-httpd.conf", "80", "80:8080", func(c string) []string { return []string{c, "Listen 80", "Apache2.4"} }, "Apache2.4", "Listen 80\r\n", "Listen 127.0.0.1:8080\r\n"},
		"nginx": {"other-nginx.conf", "80", "80:8080", func(c string) []string { return []string{c, "listen       80;", "nginx"} }, "nginx", "\tlisten       80;\n", "\tlisten       127.0.0.1:8080;\n"},
		"tomcat": {"other-tomcat-server.xml", "8080", "8080:18080", func(c string) []string {
			return []string{c, `<Connector port="8080" protocol="HTTP/1.1" connectionTimeout="20000" redirectPort="8443" />`, "Tomcat10"}
		}, "Tomcat10", `<Connector port="8080" protocol`, `<Connector port="18080" address="127.0.0.1" protocol`},
	} {
		t.Run(name, func(t *testing.T) {
			s := newOtherSite(t, c.fixture, c.entry, c.port)
			ctx := context.Background()
			if err := run(ctx, s.e, s.recordArgs(c.mapText)); err != nil {
				t.Fatal(err)
			}
			if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
				t.Fatal(err)
			}
			want := bytes.Replace(s.original, []byte(c.from), []byte(c.to), 1)
			if got := s.content(t); !bytes.Equal(got, want) || bytes.Equal(got, s.original) {
				t.Fatalf("attached file:\n%q", got)
			}
			if !exists(movePath(s.record)) {
				t.Fatal("no move file while attached")
			}
			// The service restart: separate arguments, no shell line.
			sc := `C:\Windows\System32\sc.exe`
			wantCmds := [][]string{{sc, "stop", c.service}, {sc, "start", c.service}}
			var got [][]string
			for _, cmd := range s.h.cmds {
				got = append(got, cmd.Argv)
			}
			if !reflect.DeepEqual(got, wantCmds) {
				t.Fatalf("commands %q", got)
			}
			if len(s.h.reads) == 0 || !reflect.DeepEqual(s.h.reads[0], []string{sc, "query", c.service}) {
				t.Fatalf("service query %q", s.h.reads)
			}
			// A second attach finds the agent's own edit and does nothing.
			if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil || len(s.h.cmds) != 2 {
				t.Fatalf("second attach: %v, %d commands", err, len(s.h.cmds))
			}

			if err := run(ctx, s.e, []string{"detach", "-record", s.record}); err != nil {
				t.Fatal(err)
			}
			if got := s.content(t); !bytes.Equal(got, s.original) || hostrecord.SumHex(got) != hostrecord.SumHex(s.original) {
				t.Fatalf("the restore is not byte-identical:\n%q", got)
			}
			if exists(movePath(s.record)) || len(s.h.cmds) != 4 || !strings.Contains(s.h.stdout.String(), "matches the record") {
				t.Fatalf("after detach: %d commands, %q", len(s.h.cmds), s.h.stdout.String())
			}
			entries, _ := os.ReadDir(s.dir)
			if len(entries) != 4 { // the file, the pack, the key, the record
				t.Fatalf("%d files left in the directory", len(entries))
			}
			// Detach again: nothing to do, still a match.
			if err := run(ctx, s.e, []string{"detach", "-record", s.record}); err != nil || len(s.h.cmds) != 4 {
				t.Fatalf("second detach: %v", err)
			}
		})
	}
}

// A file changed outside the agent's own edit: attach and detach refuse,
// report drift (exit status 3) and edit nothing.
func TestOtherDriftRefuses(t *testing.T) {
	ctx := context.Background()
	s := httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	changed := append(bytes.Clone(s.original), "ServerTokens Prod\r\n"...)
	os.WriteFile(s.conf, changed, 0o644)
	for _, verb := range []string{"attach", "detach"} {
		err := run(ctx, s.e, []string{verb, "-record", s.record})
		if !errors.Is(err, errDrift) || !strings.Contains(err.Error(), "needs_help") || !strings.Contains(err.Error(), s.conf) {
			t.Fatalf("%s on a changed file: %v", verb, err)
		}
		if !bytes.Equal(s.content(t), changed) || len(s.h.lines()) != 0 || exists(movePath(s.record)) {
			t.Fatalf("%s edited a changed file", verb)
		}
	}

	// Changed while attached.
	os.WriteFile(s.conf, s.original, 0o644)
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	attached := s.content(t)
	changed = append(bytes.Clone(attached), "ServerTokens Prod\r\n"...)
	os.WriteFile(s.conf, changed, 0o644)
	ran := len(s.h.lines())
	for _, verb := range []string{"attach", "detach"} {
		if err := run(ctx, s.e, []string{verb, "-record", s.record}); !errors.Is(err, errDrift) {
			t.Fatalf("%s on a file changed while attached: %v", verb, err)
		}
	}
	if !bytes.Equal(s.content(t), changed) || len(s.h.lines()) != ran {
		t.Fatal("a changed file was edited or the service restarted")
	}
	// The loopback line removed by hand is drift too: the recorded line
	// is not written into a file the agent does not recognize.
	os.WriteFile(s.conf, bytes.Replace(attached, []byte("Listen 127.0.0.1:8080\r\n"), nil, 1), 0o644)
	if err := run(ctx, s.e, []string{"detach", "-record", s.record}); !errors.Is(err, errDrift) {
		t.Fatalf("detach without the loopback line: %v", err)
	}
	// A map that is not the record's is refused; the record's own is fine.
	os.WriteFile(s.conf, attached, 0o644)
	if err := run(ctx, s.e, []string{"detach", "-record", s.record, "-map", "80:9090"}); err == nil || errors.Is(err, errDrift) {
		t.Fatalf("another map: %v", err)
	}
	if err := run(ctx, s.e, []string{"detach", "-record", s.record, "-map", "80:8080"}); err != nil || !bytes.Equal(s.content(t), s.original) {
		t.Fatalf("detach with the record's map: %v", err)
	}
}

// A service that does not come up on loopback gets its recorded file back.
func TestOtherAttachTakenBack(t *testing.T) {
	ctx := context.Background()
	s := httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	s.h.setUp(false)
	err := run(ctx, s.e, []string{"attach", "-record", s.record})
	if err == nil || !strings.Contains(err.Error(), "does not listen on 127.0.0.1:8080") || !strings.Contains(err.Error(), "written back") {
		t.Fatalf("attach with no listener: %v", err)
	}
	if !bytes.Equal(s.content(t), s.original) || exists(movePath(s.record)) {
		t.Fatal("the recorded file is not back")
	}
	if got := s.h.lines(); !reflect.DeepEqual(got, []string{scStop, scStart, scStop, scStart}) {
		t.Fatalf("commands %q", got)
	}

	// The service never stops: the start is not run on top of it.
	s = httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	s.h.outputs["sc.exe"] = fixture(t, "sc-query-running.txt")
	err = run(ctx, s.e, []string{"attach", "-record", s.record})
	if err == nil || !strings.Contains(err.Error(), "did not stop") {
		t.Fatalf("attach with a service that does not stop: %v", err)
	}
	for _, line := range s.h.lines() {
		if line == scStart {
			t.Fatalf("the service was started while it had not stopped: %q", s.h.lines())
		}
	}
	if !bytes.Equal(s.content(t), s.original) {
		t.Fatal("the recorded file is not back")
	}
}

// The supervisor's bypass is the same remove and restore.
func TestOtherSupervisorRedirect(t *testing.T) {
	ctx := context.Background()
	s := httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	attached := s.content(t)
	rec, err := hostrecord.LoadOther(s.record)
	if err != nil {
		t.Fatal(err)
	}
	var redirect attach.Redirect = &other{e: s.e, path: s.record, rec: rec, run: resolved{s.e, s.e.runner}}
	if err := redirect.Remove(ctx); err != nil || !bytes.Equal(s.content(t), s.original) {
		t.Fatalf("bypass: %v", err)
	}
	if !exists(movePath(s.record)) {
		t.Fatal("the bypass removed the move file")
	}
	if err := redirect.Restore(ctx); err != nil || !bytes.Equal(s.content(t), attached) {
		t.Fatalf("back behind the front door: %v", err)
	}
	if got := s.h.lines(); !reflect.DeepEqual(got, []string{scStop, scStart, scStop, scStart, scStop, scStart}) {
		t.Fatalf("commands %q", got)
	}
	// Drift during a bypass: nothing is edited and the error says so.
	os.WriteFile(s.conf, append(bytes.Clone(attached), '#'), 0o644)
	if err := redirect.Remove(ctx); !errors.Is(err, errDrift) {
		t.Fatalf("bypass of a changed file: %v", err)
	}

	// "attach supervise" takes the record and runs until its context ends.
	os.WriteFile(s.conf, attached, 0o644)
	ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := run(ctx, s.e, []string{"supervise", "-record", s.record, "-probe", "127.0.0.1:47100", "-start-wait", "0s"}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.content(t), attached) {
		t.Fatal("the supervisor moved a site whose front door is up")
	}
}

func TestOtherPrint(t *testing.T) {
	s := httpdSite(t)
	if err := run(context.Background(), s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	// print runs nothing and works on any platform.
	h := &host{}
	if err := run(context.Background(), h.env("darwin"), []string{"print", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{
		`the line "Listen 80" becomes "Listen 127.0.0.1:8080"`,
		`the line "Listen 127.0.0.1:8080" becomes "Listen 80"`,
		"sc.exe stop Apache2.4    # may fail", "sc.exe start Apache2.4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("print lacks %q:\n%s", want, out)
		}
	}
	if len(h.lines()) != 0 || !bytes.Equal(s.content(t), s.original) {
		t.Fatal("print changed the host")
	}
	// record-other is a Windows command.
	if err := run(context.Background(), h.env("linux"), s.recordArgs("80:8080")); err == nil {
		t.Fatal("record-other ran on Linux")
	}
}

// The installer attaches a site that is not IIS through the same commands,
// and gives them no file, line or service of its own.
func TestInstallerOther(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "windows", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	install, uninstall := read("install.ps1"), read("uninstall.ps1")
	for _, needed := range []string{"[switch] $Other", "'record-other', '-pack'", "'-pub'", "'-forward-header'", "'-wait-for-port'",
		"@('attach') + $moveArguments", "@('detach') + $moveArguments", "'supervise', '-record'"} {
		if !strings.Contains(install, needed) {
			t.Errorf("install.ps1 no longer holds %s", needed)
		}
	}
	for _, flagName := range []string{"'-file'", "'-line'", "'-service'"} {
		if strings.Contains(install, flagName) {
			t.Errorf("install.ps1 passes %s: the listen line comes from the signed pack", flagName)
		}
	}
	for _, needed := range []string{"'detach', '-record', $record", "$status -eq 3", "'other'"} {
		if !strings.Contains(uninstall, needed) {
			t.Errorf("uninstall.ps1 no longer holds %s", needed)
		}
	}
}

// A web server accepts connections but does not answer the front door's
// health exchange. Attach must wait for it with a plain accept (live
// regression 2026-12-06: Apache on Windows never passed the
// health probe, so every attach was taken back).
func TestOtherAttachWaitsForAPlainListener(t *testing.T) {
	s := newOtherSite(t, "other-httpd.conf", func(c string) []string { return []string{c, "Listen 80", "Apache2.4"} }, "80")
	s.h.up, s.h.listens = false, true
	ctx := context.Background()
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
		t.Fatalf("attach with a listener that does not speak the health exchange: %v", err)
	}
}

// An operator change to the configuration file, made on purpose, is taken
// as recorded by rerecord-other: only the hash changes, nothing is edited or
// restarted, and detach afterwards gives back the changed file, not the old
// one.
func TestOtherRerecord(t *testing.T) {
	ctx := context.Background()
	s := httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	attached := s.content(t)
	old, err := hostrecord.LoadOther(s.record)
	if err != nil {
		t.Fatal(err)
	}
	ran := len(s.h.lines())

	// Changed while attached.
	hardened := append(bytes.Clone(attached), "ServerTokens Prod\r\n"...)
	os.WriteFile(s.conf, hardened, 0o644)
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); !errors.Is(err, errDrift) {
		t.Fatalf("before the re-record the change is drift: %v", err)
	}
	if err := run(ctx, s.e, []string{"rerecord-other", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.content(t), hardened) || len(s.h.lines()) != ran {
		t.Fatal("rerecord-other edited the file or restarted the service")
	}
	rec, err := hostrecord.LoadOther(s.record)
	recorded := append(bytes.Clone(s.original), "ServerTokens Prod\r\n"...)
	if err != nil || rec.Ports[0].SHA256 != hostrecord.SumHex(recorded) || !rec.SameLines(old) {
		t.Fatalf("record %+v, %v", rec, err)
	}
	if !strings.Contains(s.h.stdout.String(), "re-recorded "+s.conf+" (on loopback)") {
		t.Fatalf("output %q", s.h.stdout.String())
	}
	// The agent's comparison finds no drift now.
	if want, found, file := hostrecord.OtherStates(rec, true, hostrecord.ReadConfig); want != found || file != "" {
		t.Fatalf("still drift:\n%s\n%s", want, found)
	}

	// A supervisor started before the re-record reads the new hash at its
	// next edit.
	var redirect attach.Redirect = &other{e: s.e, path: s.record, rec: old, run: resolved{s.e, s.e.runner}}
	if err := redirect.Remove(ctx); err != nil || !bytes.Equal(s.content(t), recorded) {
		t.Fatalf("bypass after the re-record: %v", err)
	}
	if err := redirect.Restore(ctx); err != nil || !bytes.Equal(s.content(t), hardened) {
		t.Fatalf("restore after the re-record: %v", err)
	}

	// Nothing changed: the record is not written again.
	before, _ := os.ReadFile(s.record)
	if err := run(ctx, s.e, []string{"rerecord-other", "-record", s.record}); err != nil || !strings.Contains(s.h.stdout.String(), "nothing to record") {
		t.Fatalf("no change: %v, %q", err, s.h.stdout.String())
	}
	if after, _ := os.ReadFile(s.record); !bytes.Equal(before, after) {
		t.Fatal("the record was rewritten without a change")
	}

	// Detach gives back the operator's file.
	if err := run(ctx, s.e, []string{"detach", "-record", s.record}); err != nil || !bytes.Equal(s.content(t), recorded) {
		t.Fatalf("detach: %v", err)
	}
	// Changed while not attached is taken as well.
	again := append(bytes.Clone(recorded), "ServerSignature Off\r\n"...)
	os.WriteFile(s.conf, again, 0o644)
	if err := run(ctx, s.e, []string{"rerecord-other", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	if rec, err := hostrecord.LoadOther(s.record); err != nil || rec.Ports[0].SHA256 != hostrecord.SumHex(again) {
		t.Fatalf("record after a change while detached: %+v, %v", rec, err)
	}
	entries, _ := os.ReadDir(s.dir)
	if len(entries) != 4 { // the file, the pack, the key, the record
		t.Fatalf("%d files left in the directory", len(entries))
	}
}

// A changed listen line is a new attachment, not a re-record: refused, and
// the record stays as it was.
func TestOtherRerecordRefuses(t *testing.T) {
	ctx := context.Background()
	s := httpdSite(t)
	if err := run(ctx, s.e, s.recordArgs("80:8080")); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, s.e, []string{"attach", "-record", s.record}); err != nil {
		t.Fatal(err)
	}
	attached := s.content(t)
	before, _ := os.ReadFile(s.record)
	for name, data := range map[string][]byte{
		"loopback line moved":   bytes.Replace(attached, []byte("Listen 127.0.0.1:8080\r\n"), []byte("Listen 127.0.0.1:9090\r\n"), 1),
		"loopback line removed": bytes.Replace(attached, []byte("Listen 127.0.0.1:8080\r\n"), nil, 1),
		"public line added":     append(bytes.Clone(attached), "Listen 80\r\n"...),
		"loopback line twice":   append(bytes.Clone(attached), "Listen 127.0.0.1:8080\r\n"...),
		"recorded line twice":   append(bytes.Clone(s.original), "Listen 80\r\n"...),
	} {
		os.WriteFile(s.conf, data, 0o644)
		err := run(ctx, s.e, []string{"rerecord-other", "-record", s.record})
		if err == nil || !strings.Contains(err.Error(), "needs_help") {
			t.Errorf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(s.record); !bytes.Equal(before, after) {
			t.Errorf("%s: the record was rewritten", name)
		}
	}
	// A Windows command.
	h := &host{}
	if err := run(ctx, h.env("linux"), []string{"rerecord-other", "-record", s.record}); err == nil {
		t.Fatal("rerecord-other ran on Linux")
	}
}
