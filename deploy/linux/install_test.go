// Package frontdeploy holds the checks of the front door's Linux deploy
// files: install.sh and uninstall.sh run against stub programs and a
// temporary directory that stands for the host's file system
// (WEA_INSTALL_ROOT), and, on Linux with root, against a real nft and ip in a
// network namespace (netns_linux_test.go). No host is changed and nothing is
// contacted. The pack is signed with a key made for the test.
package frontdeploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const (
	// envClient makes the test program one remote client (netns test).
	envClient = "WEA_DEPLOY_NETNS_CLIENT"
	// envBin names a directory that already holds "frontdoor" and "attach",
	// for a run where the go command is not at hand (netns-in-docker.sh).
	envBin = "WEA_DEPLOY_BIN"

	packHost = "web-fixture-01"
	siteHost = "www.fixture.example"
)

var built struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	if target := os.Getenv(envClient); target != "" {
		os.Exit(clientMain(target, os.Args[len(os.Args)-1]))
	}
	code := m.Run()
	if built.dir != "" && os.Getenv(envBin) == "" {
		os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// clientMain is the remote client of the netns test: one request for a
// path, the status line and the body on standard output. Exit 3: no answer.
func clientMain(target, path string) int {
	c, err := net.DialTimeout("tcp", target, 1500*time.Millisecond)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, siteHost)
	raw, err := io.ReadAll(c)
	head, body, ok := strings.Cut(string(raw), "\r\n\r\n")
	if err != nil || !ok {
		fmt.Fprintln(os.Stderr, "bad reply:", err)
		return 3
	}
	status, _, _ := strings.Cut(head, "\r\n")
	fmt.Printf("%s\n%s", status, body)
	return 0
}

// binaries is a directory with the two programs install.sh installs, built
// once for the platform the test runs on.
func binaries(t *testing.T) string {
	t.Helper()
	built.once.Do(func() {
		if dir := os.Getenv(envBin); dir != "" {
			built.dir = dir
			return
		}
		if built.dir, built.err = os.MkdirTemp("", "wea-deploy-bin"); built.err != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", built.dir+string(os.PathSeparator), "web-edge-agent/cmd/frontdoor", "web-edge-agent/cmd/attach")
		if out, err := cmd.CombinedOutput(); err != nil {
			built.err = fmt.Errorf("go build: %v: %s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.dir
}

func bash(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Linux deploy scripts are not run on Windows")
	}
	path, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	return path
}

// stubBodies are the stand-ins for the programs the scripts call. Each one
// writes its arguments to the call log.
var stubBodies = map[string]string{
	"uname":     `echo Linux`,
	"id":        `case "$1" in -u) echo 0 ;; -nG) echo "$2" ;; *) echo 0 ;; esac`,
	"systemctl": `echo "systemctl $*" >>"$WEA_STUB_LOG"`,
	"useradd":   `echo "useradd $*" >>"$WEA_STUB_LOG"`,
	"userdel":   `echo "userdel $*" >>"$WEA_STUB_LOG"`,
	"chgrp":     `echo "chgrp $*" >>"$WEA_STUB_LOG"`,
	"gpasswd":   `echo "gpasswd $*" >>"$WEA_STUB_LOG"`,
	"groupdel":  `echo "groupdel $*" >>"$WEA_STUB_LOG"`,
	// Every account and group asked for exists.
	"getent": `exit 0`,
	// No table is loaded.
	"nft": `echo "nft $*" >>"$WEA_STUB_LOG"; exit 1`,
	// The listeners are a fixture file in the layout "ss -ltn6" prints.
	"ss": `echo "ss $*" >>"$WEA_STUB_LOG"; [ "$*" = "-ltn6" ] && [ -f "$WEA_STUB_SS" ] || exit 1; cat "$WEA_STUB_SS"`,
	// The host's IPv6 addresses are a fixture file; no routing rule exists.
	"ip": `echo "ip $*" >>"$WEA_STUB_LOG"; if [ "$*" = "-6 -o addr show" ]; then cat "$WEA_STUB_ADDRS6"; fi`,
	// install without owners: the test does not run as root.
	"install": `dir=0
while [ $# -gt 0 ]; do
  case "$1" in -d) dir=1; shift ;; -m|-o|-g) shift 2 ;; *) break ;; esac
done
if [ "$dir" -eq 1 ]; then mkdir -p "$@"; else cp "$1" "$2"; fi`,
}

// host is one fixture host: a directory that stands for its file system,
// the stub programs, the call log and a signed pack.
type host struct {
	t                *testing.T
	dir, root, log   string
	pack, pub        string
	key              ed25519.PrivateKey
	sequence         uint64
	env              []string
	listeners, addrs string
}

const (
	ssHeader  = "State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n"
	loopback6 = "1: lo    inet6 ::1/128 scope host \\       valid_lft forever preferred_lft forever\n"
	global6   = "2: eth0    inet6 2001:db8::10/64 scope global \\       valid_lft forever preferred_lft forever\n"
)

func listener6(local string) string {
	return fmt.Sprintf("LISTEN 0      511    %18s           [::]:*\n", local)
}

// newHost makes the fixture host. The named programs are stubs; any other
// program the scripts call is the real one.
func newHost(t *testing.T, stubs ...string) *host {
	t.Helper()
	dir := t.TempDir()
	h := &host{t: t, dir: dir, root: filepath.Join(dir, "root"), log: filepath.Join(dir, "calls.log"),
		pack: filepath.Join(dir, "in", "host.pack"), pub: filepath.Join(dir, "in", "signing.pub"),
		listeners: filepath.Join(dir, "ss.txt"), addrs: filepath.Join(dir, "addrs6.txt")}
	stubDir := filepath.Join(dir, "stubs")
	for _, d := range []string{h.root, stubDir, filepath.Dir(h.pack)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range stubs {
		body, ok := stubBodies[name]
		if !ok {
			t.Fatalf("no stub for %s", name)
		}
		h.write(filepath.Join(stubDir, name), "#!/bin/sh\n"+body+"\n", 0o755)
	}
	h.write(h.log, "", 0o644)
	h.write(h.addrs, loopback6+global6, 0o644)
	h.env = []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WEA_INSTALL_ROOT=" + h.root, "WEA_STUB_LOG=" + h.log, "WEA_STUB_SS=" + h.listeners, "WEA_STUB_ADDRS6=" + h.addrs,
	}

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	h.key = key
	h.write(h.pub, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), 0o644)
	h.seal(nil)
	return h
}

func (h *host) write(path, text string, mode os.FileMode) {
	h.t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		h.t.Fatal(err)
	}
}

// seal writes the next pack: the front door's fixture rules and site, with
// the given arming added. hold_service armed for a rule makes it a
// fail-closed pack (SPEC.md section 6.4).
func (h *host) seal(arming map[string]cases.Action) {
	h.t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "frontdoor", "testdata", name))
		if err != nil {
			h.t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			h.t.Fatal(err)
		}
	}
	for id, action := range arming {
		site.Arming[id] = action
	}
	h.sequence++
	raw, err := signer.Seal(h.key, rule, site, h.sequence, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(h.pack, string(raw), 0o644)
}

func (h *host) script(name string, args ...string) (string, int) {
	h.t.Helper()
	cmd := exec.Command(bash(h.t), append([]string{name}, args...)...)
	cmd.Env = append(os.Environ(), h.env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	h.t.Fatalf("%s: %v", name, err)
	return "", -1
}

func (h *host) install(args ...string) (string, int) {
	h.t.Helper()
	return h.script("install.sh", append([]string{"--host", packHost, "--pack", h.pack, "--pub", h.pub, "--bin", binaries(h.t), "--unverified"}, args...)...)
}

func (h *host) path(name string) string { return filepath.Join(h.root, filepath.FromSlash(name)) }

// file reads a file of the fixture host; "" when it does not exist.
func (h *host) file(name string) string {
	h.t.Helper()
	data, err := os.ReadFile(h.path(name))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *host) calls() string {
	h.t.Helper()
	data, err := os.ReadFile(h.log)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

// envFile reads a KEY=VALUE file install.sh wrote.
func envFile(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			out[k] = v
		}
	}
	return out
}

func hasWord(text, word string) bool {
	for _, f := range strings.Fields(text) {
		if f == word {
			return true
		}
	}
	return false
}

var allStubs = []string{"uname", "id", "systemctl", "useradd", "userdel", "chgrp", "gpasswd", "groupdel", "getent", "nft", "ss", "ip", "install"}

func TestScriptsParse(t *testing.T) {
	shells := []string{bash(t)}
	// The oldest bash in use (3.2) as well, where it is installed.
	if _, err := os.Stat("/bin/bash"); err == nil && shells[0] != "/bin/bash" {
		shells = append(shells, "/bin/bash")
	}
	for _, sh := range shells {
		for _, s := range []string{"install.sh", "uninstall.sh"} {
			if out, err := exec.Command(sh, "-n", s).CombinedOutput(); err != nil {
				t.Errorf("%s -n %s: %v: %s", sh, s, err, out)
			}
		}
	}
}

// Acceptance (P-O5): a web server that holds the public port on IPv6 gets a
// front door on [::1] and the redirect gets -ipv6.
func TestInstallSetsUpIPv6ForAnIPv6Listener(t *testing.T) {
	h := newHost(t, allStubs...)
	// Port 80 on [::], as nginx, Apache and Caddy listen by default; 443 on
	// IPv4 only; two listeners that are not public ports of the map.
	h.write(h.listeners, ssHeader+listener6("[::]:80")+listener6("[::1]:631")+listener6("*:18443"), 0o644)
	out, code := h.install("80:18080,443:18443")
	if code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	if !strings.Contains(h.calls(), "ss -ltn6\n") {
		t.Errorf("the listeners were not read with ss -ltn6:\n%s", h.calls())
	}

	v6 := envFile(h.file("etc/wea-frontdoor/80-v6.env"))
	if v6["LISTEN"] != "[::1]:18080" || v6["BACKEND"] != "[::1]:80" || v6["PACK_HOST"] != packHost || v6["EXTRA_ARGS"] != "-health /run/wea-frontdoor/80-v6/health.sock" {
		t.Errorf("80-v6.env: %v", v6)
	}
	v4 := envFile(h.file("etc/wea-frontdoor/80.env"))
	if v4["LISTEN"] != "127.0.0.1:18080" || v4["BACKEND"] != "127.0.0.1:80" || v4["EXTRA_ARGS"] != "-health /run/wea-frontdoor/80/health.sock" {
		t.Errorf("80.env: %v", v4)
	}
	if text := h.file("etc/wea-frontdoor/443-v6.env"); text != "" {
		t.Errorf("an IPv6 front door for a port the web server does not hold on IPv6:\n%s", text)
	}

	att := envFile(h.file("etc/wea-frontdoor/attach.env"))
	if !hasWord(att["ATTACH_ARGS"], "-ipv6") {
		t.Errorf("attach.env does not carry -ipv6: %v", att)
	}
	// The supervisor probes all three front doors.
	if att["PROBE"] != "/run/wea-frontdoor/80/health.sock,/run/wea-frontdoor/443/health.sock,/run/wea-frontdoor/80-v6/health.sock" || att["MAP"] != "80:18080,443:18443" {
		t.Errorf("attach.env: %v", att)
	}

	calls := h.calls()
	for _, verb := range []string{"systemctl enable ", "systemctl restart "} {
		found := false
		for _, line := range strings.Split(calls, "\n") {
			found = found || strings.HasPrefix(line, verb) && hasWord(line, "wea-frontdoor@80-v6.service") && hasWord(line, "wea-frontdoor@80.service")
		}
		if !found {
			t.Errorf("no %q of the IPv6 front door:\n%s", verb, calls)
		}
	}
	if strings.Contains(calls, "443-v6") {
		t.Errorf("a unit for 443-v6 was touched:\n%s", calls)
	}
	// A reload of the IPv4 front door (what the agent does for a new pack)
	// reaches the IPv6 one.
	if got := h.file("etc/systemd/system/wea-frontdoor@80-v6.service.d/reload.conf"); got != "[Unit]\nReloadPropagatedFrom=wea-frontdoor@80.service\n" {
		t.Errorf("reload drop-in: %q", got)
	}
}

// A dual-stack listener ("*:443"), a TLS port and a fail-closed pack: the
// IPv6 front door gets the certificate, and -ipv6 stands beside
// -fail-closed.
func TestInstallIPv6WithTLSAndFailClosed(t *testing.T) {
	h := newHost(t, allStubs...)
	h.seal(map[string]cases.Action{"shell.spawn": cases.HoldService})
	cert, key := filepath.Join(h.dir, "in", "site.crt"), filepath.Join(h.dir, "in", "site.private")
	h.write(cert, "fixture\n", 0o644)
	h.write(key, "fixture\n", 0o644)
	h.write(h.listeners, ssHeader+listener6("*:443"), 0o644)
	out, code := h.install("--tls", "443:"+cert+":"+key, "--bypass-rate", "20", "--health-port", "48000", "443:18443")
	if code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	tlsArgs := " -cert " + cert + " -certkey " + key + " -backend-tls"
	if got := envFile(h.file("etc/wea-frontdoor/443.env"))["EXTRA_ARGS"]; got != "-health /run/wea-frontdoor/443/health.sock"+tlsArgs {
		t.Errorf("443.env EXTRA_ARGS: %q", got)
	}
	v6 := envFile(h.file("etc/wea-frontdoor/443-v6.env"))
	if v6["LISTEN"] != "[::1]:18443" || v6["BACKEND"] != "[::1]:443" || v6["EXTRA_ARGS"] != "-health /run/wea-frontdoor/443-v6/health.sock"+tlsArgs {
		t.Errorf("443-v6.env: %v", v6)
	}
	if got := envFile(h.file("etc/wea-frontdoor/attach.env"))["ATTACH_ARGS"]; got != "-fail-closed -bypass-rate 20 -ipv6" {
		t.Errorf("ATTACH_ARGS: %q", got)
	}
}

// IPv4 only is the result when no public port is held on IPv6, and the
// answer to --no-ipv6 only when the host has no IPv6 address at all. Every
// other case stops before anything on the host changes.
func TestInstallIPv6Decision(t *testing.T) {
	const noAddrs = ""
	for _, tc := range []struct {
		name      string
		listeners string // "" with fails set: ss itself fails
		ssFails   bool
		addrs     string
		args      []string
		refused   string // part of the message; "" means installed, IPv4 only
	}{
		{name: "no IPv6 listener", listeners: listener6("[::]:8081") + listener6("[::1]:631"), addrs: loopback6 + global6},
		{name: "an IPv4-mapped listener is an IPv4 listener", listeners: listener6("[::ffff:192.0.2.7]:80"), addrs: loopback6 + global6},
		{name: "no IPv6 listener and --no-ipv6", listeners: "", addrs: loopback6 + global6, args: []string{"--no-ipv6"}},
		{name: "--no-ipv6 on a host with no IPv6 address", listeners: listener6("[::]:80"), addrs: noAddrs, args: []string{"--no-ipv6"}},
		{name: "--no-ipv6 on a host with no IPv6 address where ss fails", ssFails: true, addrs: noAddrs, args: []string{"--no-ipv6"}},
		{name: "--no-ipv6 while the port is held on IPv6", listeners: listener6("[::]:80"), addrs: loopback6 + global6, args: []string{"--no-ipv6"},
			refused: "--no-ipv6 is for a host with no IPv6"},
		{name: "--no-ipv6 while the port is held on one IPv6 address", listeners: listener6("[2001:db8::10]:80"), addrs: loopback6 + global6, args: []string{"--no-ipv6"},
			refused: "--no-ipv6 is for a host with no IPv6"},
		{name: "held on one IPv6 address and not on ::1", listeners: listener6("[2001:db8::10]:80") + listener6("[fe80::1%eth0]:80"), addrs: loopback6 + global6,
			refused: "holds port 80 ([2001:db8::10] [fe80::1%eth0]) on IPv6 but not on ::1"},
		{name: "held on IPv6 on a host without ::1", listeners: listener6("[::]:80"), addrs: global6, refused: "this host has no ::1"},
		{name: "held on IPv6 on a host with no IPv6 address, no flag", listeners: listener6("*:80"), addrs: noAddrs, refused: "pass --no-ipv6 when the host has no IPv6 at all"},
		{name: "ss fails", ssFails: true, addrs: loopback6 + global6, refused: "ss -ltn6 failed"},
		{name: "ss fails and --no-ipv6 on a host with IPv6", ssFails: true, addrs: loopback6 + global6, args: []string{"--no-ipv6"}, refused: "ss -ltn6 failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, allStubs...)
			if !tc.ssFails {
				h.write(h.listeners, ssHeader+listener6("[::]:22")+tc.listeners, 0o644)
			}
			h.write(h.addrs, tc.addrs, 0o644)
			out, code := h.install(append(tc.args, "80:18080")...)
			if tc.refused != "" {
				if code == 0 || !strings.Contains(out, tc.refused) || !strings.Contains(out, "nothing was changed") {
					t.Fatalf("exit %d, want a refusal that says %q:\n%s", code, tc.refused, out)
				}
				if entries, _ := os.ReadDir(h.root); len(entries) != 0 {
					t.Fatalf("the refused install wrote to the host: %v", entries)
				}
				if strings.Contains(h.calls(), "systemctl") || strings.Contains(h.calls(), "useradd") {
					t.Fatalf("the refused install changed the host:\n%s", h.calls())
				}
				return
			}
			if code != 0 {
				t.Fatalf("install: exit %d: %s", code, out)
			}
			att := envFile(h.file("etc/wea-frontdoor/attach.env"))
			if hasWord(att["ATTACH_ARGS"], "-ipv6") || att["PROBE"] != "/run/wea-frontdoor/80/health.sock" {
				t.Errorf("attach.env: %v", att)
			}
			if h.file("etc/wea-frontdoor/80.env") == "" || h.file("etc/wea-frontdoor/80-v6.env") != "" {
				t.Errorf("env files: 80.env %q, 80-v6.env %q", h.file("etc/wea-frontdoor/80.env"), h.file("etc/wea-frontdoor/80-v6.env"))
			}
			if strings.Contains(h.calls(), "-v6") {
				t.Errorf("an IPv6 unit was touched:\n%s", h.calls())
			}
		})
	}
}

// An install after the web server stopped listening on IPv6 takes the IPv6
// front door of the earlier install away.
func TestInstallRemovesAStaleIPv6FrontDoor(t *testing.T) {
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader+listener6("[::]:80"), 0o644)
	if out, code := h.install("80:18080"); code != 0 || h.file("etc/wea-frontdoor/80-v6.env") == "" {
		t.Fatalf("first install: exit %d: %s", code, out)
	}
	h.write(h.listeners, ssHeader, 0o644)
	h.write(h.log, "", 0o644)
	if out, code := h.install("80:18080"); code != 0 {
		t.Fatalf("second install: exit %d: %s", code, out)
	}
	if h.file("etc/wea-frontdoor/80-v6.env") != "" || h.file("etc/systemd/system/wea-frontdoor@80-v6.service.d/reload.conf") != "" {
		t.Error("the IPv6 front door's files are still there")
	}
	if !strings.Contains(h.calls(), "systemctl disable --now wea-frontdoor@80-v6.service\n") {
		t.Errorf("the IPv6 front door was not stopped:\n%s", h.calls())
	}
	if att := envFile(h.file("etc/wea-frontdoor/attach.env")); hasWord(att["ATTACH_ARGS"], "-ipv6") || att["PROBE"] != "/run/wea-frontdoor/80/health.sock" {
		t.Errorf("attach.env: %v", att)
	}
}

// uninstall.sh detaches both families and removes the IPv6 front door. The
// installed attach program is replaced by a stub here; the netns test runs
// the real one against a real nft.
func TestUninstallRemovesIPv6(t *testing.T) {
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader+listener6("[::]:80"), 0o644)
	if out, code := h.install("80:18080,443:18443"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\necho \"wea-attach $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	out, code := h.script("uninstall.sh", "80:18080,443:18443")
	if code != 0 {
		t.Fatalf("uninstall: exit %d: %s", code, out)
	}
	calls := h.calls()
	want := "wea-attach detach -map 80:18080,443:18443 -ipv6 -record " + h.path("var/lib/wea-attach/attach.rule") + "\n"
	if !strings.Contains(calls, want) {
		t.Errorf("detach did not name IPv6, want %q:\n%s", want, calls)
	}
	for _, line := range []string{
		"systemctl disable --now wea-frontdoor@80.service\n", "systemctl disable --now wea-frontdoor@80-v6.service\n",
		"nft list table inet wea_attach\n", "nft list table inet wea_attach_bypass\n", "ip -6 rule list\n", "ip -4 rule list\n",
	} {
		if !strings.Contains(calls, line) {
			t.Errorf("uninstall did not run %q:\n%s", strings.TrimSpace(line), calls)
		}
	}
	if strings.Index(calls, "wea-attach detach") > strings.Index(calls, "wea-frontdoor@80-v6.service") {
		t.Errorf("the IPv6 front door was stopped before the redirect was removed:\n%s", calls)
	}
	for _, gone := range []string{
		"etc/systemd/system/wea-frontdoor@80-v6.service.d", "etc/systemd/system/wea-frontdoor@.service",
		"usr/local/bin/wea-frontdoor", "usr/local/bin/wea-attach",
	} {
		if _, err := os.Stat(h.path(gone)); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", gone, err)
		}
	}
	// Without --purge the pack and the env files stay.
	if h.file("etc/wea-frontdoor/80-v6.env") == "" {
		t.Error("the env files were removed without --purge")
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\nexit 0\n", 0o755)
	if out, code := h.script("uninstall.sh", "--purge", "80:18080,443:18443"); code != 0 {
		t.Fatalf("uninstall --purge: exit %d: %s", code, out)
	}
	if _, err := os.Stat(h.path("etc/wea-frontdoor")); !os.IsNotExist(err) {
		t.Errorf("--purge left /etc/wea-frontdoor (%v)", err)
	}
}

// A table or an IPv6 routing rule that is still there stops uninstall.sh
// before the front doors are stopped.
func TestUninstallStopsWhileAnIPv6RuleIsLeft(t *testing.T) {
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader+listener6("[::]:80"), 0o644)
	if out, code := h.install("80:18080"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\nexit 0\n", 0o755)
	h.write(filepath.Join(h.dir, "stubs", "ip"), "#!/bin/sh\nif [ \"$*\" = \"-6 rule list\" ]; then echo '5745:	from all fwmark 0x57454101 lookup 5745'; fi\n", 0o755)
	h.write(h.log, "", 0o644)
	out, code := h.script("uninstall.sh", "80:18080")
	if code == 0 || !strings.Contains(out, "ip -6 rule still names routing table 5745") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if strings.Contains(h.calls(), "wea-frontdoor@80") {
		t.Errorf("a front door was stopped while the host was still attached:\n%s", h.calls())
	}
	if _, err := os.Stat(h.path("usr/local/bin/wea-frontdoor")); err != nil {
		t.Errorf("the front door program was removed: %v", err)
	}
}
