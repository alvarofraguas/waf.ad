//go:build linux

package frontdeploy

// The installed front door over IPv6, in a network namespace (P-O5).
//
// Two namespaces joined by one veth pair stand for the host and a remote
// client, as in internal/attach. In the host namespace a fixture web server
// holds port 80 on [::]. install.sh runs there with the real ss, ip and nft;
// only systemctl and the account programs are stubs, and its files go under
// a temporary directory (WEA_INSTALL_ROOT). The test then does what systemd
// would: it starts the front doors from the unit's ExecStart line and the
// env files install.sh wrote, and runs the attach line of
// wea-attach.service. Nothing outside the two namespaces is contacted or
// changed, and both are deleted when the test ends.
//
// The test needs root, ip, nft, ss and bash. Without them it is skipped and
// says so. Set WEA_NETNS=require to make a skip a failure
// (netns-in-docker.sh does).

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
)

const (
	envInner = "WEA_DEPLOY_NETNS_INNER"
	envPeer  = "WEA_DEPLOY_NETNS_PEER"

	hostIP   = "10.78.0.1"
	clientIP = "10.78.0.2"
	hostIP6  = "fd78::1"
	clientI6 = "fd78::2"

	site4 = hostIP + ":80"
	site6 = "[" + hostIP6 + "]:80"

	// The path the fixture pack's rule fixture.path-marker rejects.
	markedPath = "/fixture-marker-path"
)

func sh(t *testing.T, argv ...string) {
	t.Helper()
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(argv, " "), err, out)
	}
}

func skipOrFail(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("WEA_NETNS") == "require" {
		t.Fatalf("network namespace test cannot run: %s", why)
	}
	t.Skipf("network namespace test not run: %s", why)
}

func TestNetnsInstalledFrontDoorIPv6(t *testing.T) {
	if os.Getenv(envInner) != "" {
		inner(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFail(t, "needs root")
	}
	for _, tool := range []string{"ip", "nft", "ss", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			skipOrFail(t, "needs "+tool)
		}
	}
	host := fmt.Sprintf("wea-dh-%d", os.Getpid())
	peer := fmt.Sprintf("wea-dc-%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", host).CombinedOutput(); err != nil {
		skipOrFail(t, fmt.Sprintf("cannot create a namespace: %v: %s", err, out))
	}
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", host).Run()
		exec.Command("ip", "netns", "del", peer).Run()
	})
	sh(t, "ip", "netns", "add", peer)
	sh(t, "ip", "-n", host, "link", "add", "veth-h", "type", "veth", "peer", "name", "veth-c", "netns", peer)
	for _, x := range [][]string{
		{host, "lo"}, {peer, "lo"},
		{host, "veth-h", hostIP + "/24", hostIP6 + "/64"}, {peer, "veth-c", clientIP + "/24", clientI6 + "/64"},
	} {
		for _, a := range x[2:] {
			args := []string{"ip", "-n", x[0], "addr", "add", a, "dev", x[1]}
			if strings.Contains(a, ":") {
				args = append(args, "nodad")
			}
			sh(t, args...)
		}
		sh(t, "ip", "-n", x[0], "link", "set", x[1], "up")
	}
	// The programs are built here, where the go command is.
	bin := binaries(t)

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", host, self, "-test.run", "^TestNetnsInstalledFrontDoorIPv6$", "-test.v", "-test.timeout", "120s")
	cmd.Env = append(os.Environ(), envInner+"=1", envPeer+"="+peer, envBin+"="+bin)
	out, err := cmd.CombinedOutput()
	t.Logf("inside the host namespace:\n%s", out)
	if err != nil {
		t.Fatalf("namespace run failed: %v", err)
	}
}

// web is the fixture web server: it holds port 80 on [::] and counts the
// requests it sees per path.
type web struct {
	mu   sync.Mutex
	seen map[string]int
}

func startWeb(t *testing.T) *web {
	t.Helper()
	l, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Fatal(err)
	}
	w := &web{seen: map[string]int{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.seen[r.URL.Path]++
		w.mu.Unlock()
		addr, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(rw, "site saw %s", addr)
	})}
	srv.SetKeepAlivesEnabled(false)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return w
}

func (w *web) count(path string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen[path]
}

// fromClient makes one request from the client namespace and returns the
// status line and the body.
func fromClient(target, path string) (status, body string, err error) {
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", os.Getenv(envPeer), self, path)
	cmd.Env = append(os.Environ(), envClient+"="+target)
	out, err := cmd.Output()
	status, body, _ = strings.Cut(string(out), "\n")
	return status, body, err
}

// unitLine reads one Exec line of an installed unit and returns its words,
// with the unit's variables replaced from the env file and the instance
// name, and the host's directories taken under the fixture root. It is the
// part of systemd the test stands in for.
func (h *host) unitLine(unit, key, envName, instance string) []string {
	h.t.Helper()
	text := strings.ReplaceAll(h.file("etc/systemd/system/"+unit), "\\\n", " ")
	var line string
	for _, l := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			line = v
		}
	}
	if line == "" {
		h.t.Fatalf("%s has no %s line", unit, key)
	}
	env := envFile(h.file("etc/wea-frontdoor/" + envName))
	if len(env) == 0 {
		h.t.Fatalf("no env file %s", envName)
	}
	var out []string
	for _, word := range strings.Fields(line) {
		word = strings.ReplaceAll(word, "%i", instance)
		if name, ok := strings.CutPrefix(word, "$"); ok {
			name = strings.Trim(name, "{}")
			val, known := env[name]
			if !known {
				h.t.Fatalf("%s: %s is not in %s", unit, word, envName)
			}
			// ${NAME} is one word; $NAME is split into words.
			if strings.HasPrefix(word, "${") {
				out = append(out, val)
			} else {
				out = append(out, strings.Fields(val)...)
			}
			continue
		}
		for _, dir := range []string{"/usr/local/bin/", "/etc/wea-frontdoor/", "/var/lib/"} {
			if strings.HasPrefix(word, dir) {
				word = h.path(word)
			}
		}
		out = append(out, word)
	}
	return out
}

// startDoor starts the front door of one instance (for example "80-v6") the
// way its unit would, and waits until its health listener accepts.
func (h *host) startDoor(instance string) *exec.Cmd {
	h.t.Helper()
	argv := h.unitLine("wea-frontdoor@.service", "ExecStart", instance+".env", instance)
	// StateDirectory=wea-frontdoor/%i
	if err := os.MkdirAll(h.path("var/lib/wea-frontdoor/"+instance), 0o750); err != nil {
		h.t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(h.dir, "door-"+instance+".log"))
	if err != nil {
		h.t.Fatal(err)
	}
	defer logFile.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		h.t.Fatalf("%v: %v", argv, err)
	}
	h.t.Cleanup(func() { stopDoor(cmd) })
	health := ""
	for i, a := range argv {
		if a == "-health" && i+1 < len(argv) {
			health = argv[i+1]
		}
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", health, time.Second); err == nil {
			c.Close()
			return cmd
		}
		if time.Now().After(deadline) {
			out, _ := os.ReadFile(logFile.Name())
			h.t.Fatalf("front door %s did not come up on %s (%v):\n%s", instance, health, argv, out)
		}
	}
}

func stopDoor(cmd *exec.Cmd) {
	if cmd.ProcessState == nil {
		cmd.Process.Kill()
		cmd.Wait()
	}
}

// attach runs the attach line of wea-attach.service.
func (h *host) attach() {
	h.t.Helper()
	// StateDirectory=wea-attach
	if err := os.MkdirAll(h.path("var/lib/wea-attach"), 0o700); err != nil {
		h.t.Fatal(err)
	}
	sh(h.t, h.unitLine("wea-attach.service", "ExecStartPre", "attach.env", "")...)
}

func tableLoaded(name string) bool {
	return exec.Command("nft", "list", "table", "inet", name).Run() == nil
}

func inner(t *testing.T) {
	site := startWeb(t)
	// Real ss, ip and nft; install.sh sees the namespace as it is.
	h := newHost(t, "systemctl", "useradd", "userdel", "chgrp", "getent", "install")
	rules6Before, _ := exec.Command("ip", "-6", "rule", "list").Output()
	routes6Before, _ := exec.Command("ip", "-6", "route", "show", "table", "5745").Output()

	// served asks for the plain page and wants the web server's answer with
	// the client's own address as the source it saw.
	served := func(t *testing.T, target, client string) {
		t.Helper()
		status, body, err := fromClient(target, "/")
		if err != nil || !strings.Contains(status, " 200 ") || body != "site saw "+client {
			t.Fatalf("%s: %q %q, %v; want 200 and the client %s", target, status, body, err, client)
		}
	}
	// refused asks for the marked path and wants the front door's 403, with
	// nothing reaching the web server.
	refused := func(t *testing.T, target string) {
		t.Helper()
		before := site.count(markedPath)
		status, body, err := fromClient(target, markedPath)
		if err != nil || !strings.Contains(status, " 403 ") {
			t.Fatalf("%s%s: %q %q, %v; want the front door's 403", target, markedPath, status, body, err)
		}
		if n := site.count(markedPath) - before; n != 0 {
			t.Fatalf("%s%s: the web server saw the refused request %d times", target, markedPath, n)
		}
	}

	t.Run("before the install the marked request reaches the web server over IPv6", func(t *testing.T) {
		status, body, err := fromClient(site6, markedPath)
		if err != nil || !strings.Contains(status, " 200 ") || body != "site saw "+clientI6 {
			t.Fatalf("%q %q, %v", status, body, err)
		}
	})

	out, code := h.install("80:18080")
	if code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	t.Run("install.sh found the IPv6 listener with ss", func(t *testing.T) {
		v6 := envFile(h.file("etc/wea-frontdoor/80-v6.env"))
		if v6["LISTEN"] != "[::1]:18080" || v6["BACKEND"] != "[::1]:80" {
			t.Fatalf("80-v6.env: %v\n%s", v6, out)
		}
		if att := envFile(h.file("etc/wea-frontdoor/attach.env")); att["ATTACH_ARGS"] != "-ipv6" {
			t.Fatalf("attach.env: %v", att)
		}
	})
	door4 := h.startDoor("80")
	door6 := h.startDoor("80-v6")
	h.attach()

	t.Run("a request over IPv6 goes through the front door to the web server", func(t *testing.T) {
		served(t, site6, clientI6)
	})
	t.Run("a request over IPv6 that hits a rejecting rule is refused", func(t *testing.T) {
		refused(t, site6)
	})
	t.Run("IPv4 is served and refused as before", func(t *testing.T) {
		served(t, site4, clientIP)
		refused(t, site4)
	})

	// A pack that arms hold_service: fail closed (SPEC.md section 6.4).
	h.seal(map[string]cases.Action{"shell.spawn": cases.HoldService})
	if out, code = h.install("80:18080"); code != 0 {
		t.Fatalf("install with the fail-closed pack: exit %d: %s", code, out)
	}
	if att := envFile(h.file("etc/wea-frontdoor/attach.env")); att["ATTACH_ARGS"] != "-fail-closed -ipv6" {
		t.Fatalf("attach.env with the fail-closed pack: %v", att)
	}
	// "systemctl restart" of the instances and of wea-attach.service.
	stopDoor(door4)
	stopDoor(door6)
	door4 = h.startDoor("80")
	door6 = h.startDoor("80-v6")
	h.attach()

	t.Run("fail closed: with the IPv6 front door stopped the IPv6 port is closed", func(t *testing.T) {
		served(t, site6, clientI6)
		refused(t, site6)
		stopDoor(door6)
		before := site.count("/") + site.count(markedPath)
		for _, path := range []string{"/", markedPath} {
			if status, body, err := fromClient(site6, path); err == nil {
				t.Fatalf("%s%s answered with the front door stopped: %q %q", site6, path, status, body)
			}
		}
		if n := site.count("/") + site.count(markedPath) - before; n != 0 {
			t.Fatalf("the web server saw %d requests over IPv6 with the front door stopped", n)
		}
		// The IPv4 front door is still up and still serves.
		served(t, site4, clientIP)
	})
	t.Run("fail closed: with the IPv4 front door stopped the IPv4 port is closed", func(t *testing.T) {
		stopDoor(door4)
		if status, body, err := fromClient(site4, "/"); err == nil {
			t.Fatalf("%s answered with the front door stopped: %q %q", site4, status, body)
		}
	})

	t.Run("uninstall.sh removes the IPv6 rules and the IPv6 instance", func(t *testing.T) {
		if !tableLoaded("wea_attach") {
			t.Fatal("the redirect table is not loaded before the uninstall")
		}
		if rules, _ := exec.Command("ip", "-6", "rule", "list").Output(); !strings.Contains(string(rules), "lookup 5745") {
			t.Fatalf("no IPv6 routing rule before the uninstall:\n%s", rules)
		}
		h.write(h.log, "", 0o644)
		out, code := h.script("uninstall.sh", "80:18080")
		if code != 0 {
			t.Fatalf("uninstall: exit %d: %s", code, out)
		}
		for _, table := range []string{"wea_attach", "wea_attach_bypass"} {
			if tableLoaded(table) {
				t.Errorf("the table inet %s is still loaded", table)
			}
		}
		if rules, _ := exec.Command("ip", "-6", "rule", "list").Output(); string(rules) != string(rules6Before) {
			t.Errorf("IPv6 routing rules after the uninstall:\n%s\nbefore the install:\n%s", rules, rules6Before)
		}
		if routes, _ := exec.Command("ip", "-6", "route", "show", "table", "5745").Output(); string(routes) != string(routes6Before) {
			t.Errorf("IPv6 routing table 5745 after the uninstall:\n%s", routes)
		}
		for _, line := range []string{"systemctl disable --now wea-frontdoor@80-v6.service\n", "systemctl disable --now wea-frontdoor@80.service\n"} {
			if !strings.Contains(h.calls(), line) {
				t.Errorf("uninstall did not run %q:\n%s", strings.TrimSpace(line), h.calls())
			}
		}
		if _, err := os.Stat(h.path("etc/systemd/system/wea-frontdoor@80-v6.service.d")); !os.IsNotExist(err) {
			t.Errorf("the IPv6 instance's drop-in is still there (%v)", err)
		}
		// The web server is back on its own port, on both families.
		served(t, site6, clientI6)
		served(t, site4, clientIP)
	})
}
