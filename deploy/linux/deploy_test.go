package frontdeploy

// The checks of the front door's units (review P-O8) and of a fail-closed
// host at boot (review P-O12):
//
//   - the caps and the sandbox lines of wea-frontdoor@.service and
//     wea-attach.service, read from the unit files;
//   - what install.sh writes for a fail-closed host (the boot guard and the
//     ordering drop-in) and removes for a fail-open one, against stub
//     programs;
//   - TestSystemdContainer: the same install started by a real systemd in a
//     local container, rebooted with an attach that fails and with the real
//     one. It needs docker and is run with WEA_SYSTEMD=require (or =1 to
//     skip when docker is missing); it is skipped otherwise. The container
//     has no site behind it but its own nginx and nothing off the machine
//     is contacted after the image is built.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

// unitKeys reads a unit file: every value of every key, in file order. A
// line that ends in a backslash continues on the next.
func unitKeys(t *testing.T, text string) map[string][]string {
	t.Helper()
	set := map[string][]string{}
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("not a key=value line: %q", line)
		}
		set[k] = append(set[k], v)
	}
	return set
}

func unitFile(t *testing.T, name string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return unitKeys(t, string(data))
}

func wantKeys(t *testing.T, unit string, set map[string][]string, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got := strings.Join(set[k], " | "); got != v {
			t.Errorf("%s: %s = %q, want %q", unit, k, got, v)
		}
	}
}

// fences are the sandbox lines both units carry. Review P-O8: the unit that
// faces the internet had fewer of them than the root agent.
var fences = map[string]string{
	"NoNewPrivileges":         "yes",
	"ProtectSystem":           "strict",
	"PrivateTmp":              "yes",
	"PrivateDevices":          "yes",
	"ProtectKernelTunables":   "yes",
	"ProtectKernelModules":    "yes",
	"ProtectKernelLogs":       "yes",
	"ProtectControlGroups":    "yes",
	"ProtectClock":            "yes",
	"ProtectHostname":         "yes",
	"ProtectProc":             "invisible",
	"RestrictNamespaces":      "yes",
	"RestrictRealtime":        "yes",
	"RestrictSUIDSGID":        "yes",
	"LockPersonality":         "yes",
	"MemoryDenyWriteExecute":  "yes",
	"LimitCORE":               "0",
	"SystemCallArchitectures": "native",
	"SystemCallErrorNumber":   "EPERM",
	"MemorySwapMax":           "0",
}

// TestUnitSandbox pins the caps of SPEC.md section 16 and the sandbox of the
// front door's unit.
func TestUnitSandbox(t *testing.T) {
	set := unitFile(t, "wea-frontdoor@.service")
	wantKeys(t, "wea-frontdoor@.service", set, fences)
	wantKeys(t, "wea-frontdoor@.service", set, map[string]string{
		"MemoryMax":               "512M",
		"CPUQuota":                "50%",
		"User":                    "wea-frontdoor",
		"ProtectHome":             "read-only",
		"AmbientCapabilities":     "CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet":   "CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
		"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
		"SystemCallFilter":        "@system-service | ~@privileged @resources",
		"Restart":                 "always",
	})
	// Every fence of the agent's unit is on the front door too, at least as
	// tight. ProtectControlGroups is the agent's one exception.
	agent := unitFile(t, filepath.Join("agent", "wea-agent.service"))
	for _, k := range []string{"PrivateTmp", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
		"SystemCallArchitectures", "LockPersonality", "RestrictRealtime", "SystemCallErrorNumber"} {
		if a, f := strings.Join(agent[k], " | "), strings.Join(set[k], " | "); a == "" || a != f {
			t.Errorf("%s: the agent has %q, the front door %q", k, a, f)
		}
	}
	for _, k := range []string{"RestrictAddressFamilies", "SystemCallFilter", "MemoryMax", "CPUQuota"} {
		if len(agent[k]) == 0 {
			t.Errorf("the agent's unit lost %s", k)
		}
	}
	// The front door opens no netlink socket; the agent's list has one.
	if strings.Contains(strings.Join(set["RestrictAddressFamilies"], " "), "AF_NETLINK") {
		t.Error("the front door's unit allows AF_NETLINK")
	}
	// Lines that would break it: it marks sockets transparent in the
	// host's network namespace with its two capabilities.
	for _, k := range []string{"PrivateNetwork", "PrivateUsers", "IPAddressDeny", "ProcSubset"} {
		if v, ok := set[k]; ok {
			t.Errorf("wea-frontdoor@.service: %s=%s is set", k, strings.Join(v, " "))
		}
	}
}

// TestAttachUnitSandbox is the same for the redirect and its supervisor.
func TestAttachUnitSandbox(t *testing.T) {
	set := unitFile(t, "wea-attach.service")
	wantKeys(t, "wea-attach.service", set, fences)
	wantKeys(t, "wea-attach.service", set, map[string]string{
		"MemoryMax":             "128M",
		"CPUQuota":              "25%",
		"User":                  "root",
		"ProtectHome":           "yes",
		"CapabilityBoundingSet": "CAP_NET_ADMIN",
		// nft and ip speak netlink; the probe is a unix socket (a loopback
		// connection on an earlier install).
		"RestrictAddressFamilies": "AF_UNIX AF_NETLINK AF_INET AF_INET6",
		"SystemCallFilter":        "@system-service | ~@resources",
		"Restart":                 "always",
		// An attach that fails is retried without end.
		"StartLimitIntervalSec": "0",
		// S-16: the front doors' health sockets are reached through their
		// group; root holds no CAP_DAC_OVERRIDE here.
		"SupplementaryGroups": "wea-frontdoor",
	})
	// S-16: the health socket's directory is the front door's, closed to
	// other accounts, and install.sh points the front door and the
	// supervisor at it.
	door := unitFile(t, "wea-frontdoor@.service")
	wantKeys(t, "wea-frontdoor@.service", door, map[string]string{
		"RuntimeDirectory":     "wea-frontdoor/%i",
		"RuntimeDirectoryMode": "0750",
	})
	sh, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`EXTRA_ARGS=-health /run/wea-frontdoor/$instance/health.sock`, `probes="${probes:+$probes,}/run/wea-frontdoor/$instance/health.sock"`} {
		if !strings.Contains(string(sh), want) {
			t.Errorf("install.sh does not write %s", want)
		}
	}
	// The unit itself is the same for both fail modes. What orders it
	// before the web server is the drop-in of a fail-closed install.
	if v, ok := set["Before"]; ok {
		t.Errorf("wea-attach.service: Before=%s is set in the unit; it belongs to the fail-closed drop-in", strings.Join(v, " "))
	}
}

// sealUnits writes the next pack with an arming and a unit_map.
func (h *host) sealUnits(arming map[string]cases.Action, units map[string][]string) {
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
	site.UnitMap = units
	h.sequence++
	raw, err := signer.Seal(h.key, rule, site, h.sequence, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(h.pack, string(raw), 0o644)
}

var (
	holdArmed = map[string]cases.Action{"shell.spawn": cases.HoldService}
	siteUnits = map[string][]string{"fixture-site": {"nginx.service", "php8.2-fpm.service"}}
)

const (
	guardUnitPath = "etc/systemd/system/wea-attach-guard.service"
	guardRulePath = "etc/wea-frontdoor/boot-guard.nft"
	orderPath     = "etc/systemd/system/wea-attach.service.d/10-fail-closed.conf"
)

// A fail-closed install is closed at boot: the guard table's text, the unit
// that loads it before the network, and the redirect ordered before the
// site's units of the signed pack.
func TestInstallFailClosedBoot(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(holdArmed, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	out, code := h.install("80:18080,443:18443")
	if code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	rules := h.file(guardRulePath)
	if !strings.Contains(rules, "table inet wea_attach_guard {") || !strings.Contains(rules, `iifname != "lo" tcp dport { 80, 443 } drop`) ||
		!strings.Contains(rules, "hook prerouting priority raw") {
		t.Errorf("boot-guard.nft:\n%s", rules)
	}
	guard := unitKeys(t, h.file(guardUnitPath))
	exec := strings.Join(guard["ExecStart"], " | ")
	if !strings.HasPrefix(exec, "/") || !strings.HasSuffix(exec, "/nft -f /etc/wea-frontdoor/boot-guard.nft") {
		t.Errorf("guard ExecStart: %q", exec)
	}
	wantKeys(t, "wea-attach-guard.service", guard, map[string]string{
		"DefaultDependencies":   "no",
		"Wants":                 "network-pre.target",
		"Before":                "network-pre.target wea-attach.service shutdown.target",
		"Type":                  "oneshot",
		"RemainAfterExit":       "yes",
		"WantedBy":              "sysinit.target",
		"CapabilityBoundingSet": "CAP_NET_ADMIN",
		"ConditionPathExists":   "/etc/wea-frontdoor/boot-guard.nft",
		// The systemd hardening the install review found missing.
		"PrivateTmp":       "yes",
		"PrivateDevices":   "yes",
		"SystemCallFilter": "@system-service",
		"RestrictSUIDSGID": "yes",
		"IPAddressDeny":    "any",
	})
	if after := strings.Join(guard["After"], " "); !hasWord(after, "nftables.service") {
		t.Errorf("the guard is not ordered after the host's nftables.service: After=%s", after)
	}
	order := unitKeys(t, h.file(orderPath))
	wantKeys(t, "10-fail-closed.conf", order, map[string]string{
		"Before": "nginx.service php8.2-fpm.service",
		"After":  "wea-attach-guard.service",
	})
	calls := h.calls()
	if !strings.Contains(calls, "systemctl enable wea-attach-guard.service\n") {
		t.Errorf("the guard unit was not enabled:\n%s", calls)
	}
	// It is not started: on a running host the attach closes or filters.
	for _, line := range strings.Split(calls, "\n") {
		if strings.Contains(line, "wea-attach-guard") && (strings.Contains(line, " start") || strings.Contains(line, "--now")) {
			t.Errorf("install started the guard: %s", line)
		}
	}

	// A pack with no unit in unit_map: the guard, and no Before= line.
	h.sealUnits(holdArmed, nil)
	if out, code := h.install("80:18080,443:18443"); code != 0 || !strings.Contains(out, "names no service unit") {
		t.Fatalf("install with no unit_map: exit %d: %s", code, out)
	}
	if order := unitKeys(t, h.file(orderPath)); len(order["Before"]) != 0 || strings.Join(order["After"], " ") != "wea-attach-guard.service" {
		t.Errorf("drop-in with no unit_map: %v", order)
	}
	if h.file(guardUnitPath) == "" || h.file(guardRulePath) == "" {
		t.Error("the guard is gone after a fail-closed install with no unit_map")
	}

	// The next pack is fail open: all three are removed, and the unit is
	// disabled while its file is still there.
	h.sealUnits(nil, siteUnits)
	h.write(h.log, "", 0o644)
	if out, code := h.install("80:18080,443:18443"); code != 0 {
		t.Fatalf("fail-open install: exit %d: %s", code, out)
	}
	for _, name := range []string{guardUnitPath, guardRulePath, orderPath} {
		if _, err := os.Stat(h.path(name)); !os.IsNotExist(err) {
			t.Errorf("%s is left on a fail-open host (%v)", name, err)
		}
	}
	calls = h.calls()
	if !strings.Contains(calls, "systemctl disable wea-attach-guard.service\n") || strings.Contains(calls, "enable wea-attach-guard") {
		t.Errorf("fail-open install and the guard unit:\n%s", calls)
	}

	// --fail-closed against a fail-open pack is a fail-closed host.
	if out, code := h.install("--fail-closed", "80:18080,443:18443"); code != 0 {
		t.Fatalf("install --fail-closed: exit %d: %s", code, out)
	}
	if h.file(guardUnitPath) == "" || !strings.Contains(h.file(orderPath), "Before=nginx.service php8.2-fpm.service") {
		t.Error("--fail-closed wrote no guard or no ordering")
	}
}

// A fail-open install has no guard and no ordering.
func TestInstallFailOpenHasNoGuard(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(nil, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	if out, code := h.install("80:18080"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	for _, name := range []string{guardUnitPath, guardRulePath, orderPath} {
		if _, err := os.Stat(h.path(name)); !os.IsNotExist(err) {
			t.Errorf("%s exists on a fail-open host (%v)", name, err)
		}
	}
	if strings.Contains(h.calls(), "wea-attach-guard") {
		t.Errorf("a fail-open install touched the guard unit:\n%s", h.calls())
	}
}

// uninstall.sh removes the guard: left enabled it would close the ports at
// the next boot with nothing to open them.
func TestUninstallRemovesTheGuard(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(holdArmed, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	if out, code := h.install("80:18080"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	// The installed attach is a stub that records its call: the test may
	// run where "attach detach" does not (cmd/attach tests the guard's
	// removal by detach).
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\necho \"wea-attach $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	if out, code := h.script("uninstall.sh", "80:18080"); code != 0 {
		t.Fatalf("uninstall: exit %d: %s", code, out)
	}
	for _, name := range []string{guardUnitPath, guardRulePath, orderPath} {
		if _, err := os.Stat(h.path(name)); !os.IsNotExist(err) {
			t.Errorf("%s is left after uninstall (%v)", name, err)
		}
	}
	calls := h.calls()
	disable := strings.Index(calls, "systemctl disable --now wea-attach-guard.service")
	detach := strings.Index(calls, "wea-attach detach ")
	if disable < 0 || detach < 0 || disable > detach {
		t.Errorf("the guard unit is disabled first, then the host detached:\n%s", calls)
	}
	if !strings.Contains(calls, "nft list table inet wea_attach_guard") {
		t.Errorf("uninstall did not check that the guard table is gone:\n%s", calls)
	}
}

// ---------------------------------------------------------------------------
// The install under a real systemd, in a local container.

const (
	envSystemd   = "WEA_SYSTEMD"
	systemdImage = "wea-systemd-test:debian12"
	// The image: Debian 12 with systemd, nftables, iproute2 and nginx as the
	// web server, listening on IPv4 port 80 with one page. netbase is
	// /etc/protocols: "ip rule .. ipproto tcp" reads the name there.
	systemdDockerfile = `FROM debian:12
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv nftables iproute2 netbase nginx-light procps \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'server { listen 80; root /var/www/html; }\n' >/etc/nginx/sites-available/default \
 && echo 'fixture page' >/var/www/html/index.html \
 && systemctl enable nginx.service
`
)

var exposureRE = regexp.MustCompile(`Overall exposure level for \S+: ([0-9.]+)`)

type box struct {
	t    *testing.T
	name string
}

// sh runs a shell line in the container.
func (b *box) sh(line string) (string, error) {
	out, err := exec.Command("docker", "exec", b.name, "bash", "-c", line).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (b *box) must(line string) string {
	b.t.Helper()
	out, err := b.sh(line)
	if err != nil {
		b.t.Fatalf("%s: %v\n%s", line, err, out)
	}
	return out
}

// boot stops the container and starts it again: a new systemd and a new
// network namespace, so no nftables table and no routing rule survives, as
// on a host that reboots. Then it waits for the web server and makes the
// client's namespace.
func (b *box) boot(restart bool) {
	b.t.Helper()
	if restart {
		for _, verb := range []string{"stop", "start"} {
			if out, err := exec.Command("docker", verb, b.name).CombinedOutput(); err != nil {
				b.t.Fatalf("docker %s: %v: %s", verb, err, out)
			}
		}
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		// The boot is over when no start job is queued.
		state, _ := b.sh("systemctl is-active nginx.service && test -z \"$(systemctl list-jobs --no-legend)\"")
		if strings.HasPrefix(state, "active") && !strings.Contains(state, "\n") {
			break
		}
		if time.Now().After(deadline) {
			jobs, _ := b.sh("systemctl list-jobs --no-pager; systemctl --no-pager --failed")
			b.t.Fatalf("the container did not finish its boot: nginx %q\n%s", state, jobs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	b.must("ip netns add wea-client && ip link add veth-h type veth peer name veth-c netns wea-client" +
		" && ip addr add 10.79.0.1/24 dev veth-h && ip link set veth-h up" +
		" && ip -n wea-client addr add 10.79.0.2/24 dev veth-c && ip -n wea-client link set veth-c up && ip -n wea-client link set lo up")
}

// client makes one request from the client's namespace, which reaches the
// host over a link that is not loopback. ok is false when nothing answered.
func (b *box) client(path string) (status string, ok bool) {
	out, err := b.sh("ip netns exec wea-client env " + envClient + "=10.79.0.1:80 /w/deploy.test " + path)
	status, _, _ = strings.Cut(out, "\n")
	return status, err == nil
}

// local makes the same request on the host itself, over loopback.
func (b *box) local(path string) (status string, ok bool) {
	out, err := b.sh("env " + envClient + "=127.0.0.1:80 /w/deploy.test " + path)
	status, _, _ = strings.Cut(out, "\n")
	return status, err == nil
}

func (b *box) exposure(unit string) float64 {
	b.t.Helper()
	out, _ := b.sh("systemd-analyze security --no-pager " + unit + " | tail -n 3")
	m := exposureRE.FindStringSubmatch(out)
	if m == nil {
		b.t.Fatalf("systemd-analyze security %s: no exposure level in:\n%s", unit, out)
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		b.t.Fatal(err)
	}
	return v
}

// monotonic reads one timestamp property of a unit, in microseconds since
// the boot.
func (b *box) monotonic(unit, property string) int64 {
	b.t.Helper()
	out := b.must("systemctl show -P " + property + " " + unit)
	v, err := strconv.ParseInt(out, 10, 64)
	if err != nil {
		b.t.Fatalf("%s %s: %q", unit, property, out)
	}
	return v
}

// selfTestUnit is wea-frontdoor@.service with its program replaced by the
// front door's own test of transparent mode: the same user, capabilities,
// caps and sandbox lines, nothing added and nothing taken away.
func selfTestUnit(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("wea-frontdoor@.service")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\\\n", " ")
	var b strings.Builder
	section := ""
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") {
			section = trim
			if section == "[Service]" {
				b.WriteString("[Unit]\nDescription=front door transparent-mode test inside the front door's sandbox\n\n[Service]\n")
				b.WriteString("Type=oneshot\nWorkingDirectory=/src/cmd/frontdoor\nEnvironment=WEA_NETNS=require\n")
				b.WriteString("ExecStart=/w/frontdoor.test -test.run ^TestTransparentLoopback$ -test.v -test.count=1\n")
			}
			continue
		}
		if section != "[Service]" || trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		key, _, _ := strings.Cut(trim, "=")
		switch key {
		case "Type", "EnvironmentFile", "ExecStart", "ExecReload", "Restart", "RestartSec", "StateDirectory", "StateDirectoryMode":
			continue
		}
		b.WriteString(trim + "\n")
	}
	return b.String()
}

func TestSystemdContainer(t *testing.T) {
	mode := os.Getenv(envSystemd)
	if mode == "" {
		t.Skip("set " + envSystemd + "=require to run the install under a real systemd in a local container (needs docker)")
	}
	skip := func(why string) {
		if mode == "require" {
			t.Fatalf("the systemd container test cannot run: %s", why)
		}
		t.Skipf("the systemd container test was not run: %s", why)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		skip("docker is not installed")
	}
	archOut, err := exec.Command("docker", "info", "--format", "{{.Architecture}}").Output()
	if err != nil {
		skip(fmt.Sprintf("docker does not answer: %v", err))
	}
	arch := strings.TrimSpace(string(archOut))
	switch arch {
	case "aarch64":
		arch = "arm64"
	case "x86_64":
		arch = "amd64"
	}

	build := exec.Command("docker", "build", "-q", "-t", systemdImage, "-")
	build.Stdin = strings.NewReader(systemdDockerfile)
	// The builder keeps its own state out of the home directory, which a
	// sandboxed run may not write.
	build.Env = append(os.Environ(), "BUILDX_CONFIG="+t.TempDir())
	if out, err := build.CombinedOutput(); err != nil {
		skip(fmt.Sprintf("the image could not be built: %v: %s", err, out))
	}

	// The pack is fail closed and names the web server's unit.
	h := newHost(t)
	h.sealUnits(holdArmed, map[string][]string{"fixture-site": {"nginx.service"}})
	w := filepath.Join(h.dir, "w")
	if err := os.MkdirAll(filepath.Join(w, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	goEnv := append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	for _, argv := range [][]string{
		{"go", "build", "-o", filepath.Join(w, "bin") + string(os.PathSeparator), "./cmd/frontdoor", "./cmd/attach"},
		{"go", "test", "-c", "-o", filepath.Join(w, "deploy.test"), "./deploy/linux"},
		{"go", "test", "-c", "-o", filepath.Join(w, "frontdoor.test"), "./cmd/frontdoor"},
	} {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir, cmd.Env = repo, goEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", argv, err, out)
		}
	}
	for src, dst := range map[string]string{h.pack: "host.pack", h.pub: "signing.pub"} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		h.write(filepath.Join(w, dst), string(data), 0o644)
	}
	h.write(filepath.Join(w, "wea-frontdoor-selftest.service"), selfTestUnit(t), 0o644)

	b := &box{t: t, name: fmt.Sprintf("wea-systemd-%d", os.Getpid())}
	run := exec.Command("docker", "run", "-d", "--name", b.name, "--privileged", "--cgroupns=private",
		"--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp", "--stop-signal", "SIGRTMIN+3", "-e", "container=docker",
		"-v", w+":/w:ro", "-v", repo+":/src:ro", systemdImage, "/lib/systemd/systemd")
	if out, err := run.CombinedOutput(); err != nil {
		skip(fmt.Sprintf("the container did not start: %v: %s", err, out))
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", b.name).Run() })
	b.boot(false)
	t.Log(b.must("systemctl --version | head -n 1; uname -r"))
	if status, ok := b.client("/"); !ok || !strings.Contains(status, " 200 ") {
		t.Fatalf("before the install the web server answers the client directly: %q %v", status, ok)
	}

	// 1. The install, started by systemd inside the tightened units.
	out, err := b.sh("bash /src/deploy/linux/install.sh --host " + packHost + " --pack /w/host.pack --pub /w/signing.pub --bin /w/bin --unverified 80:18080")
	if err != nil {
		journal, _ := b.sh("journalctl --no-pager -n 60 -u 'wea-*'")
		t.Fatalf("install.sh: %v\n%s\n%s", err, out, journal)
	}
	if !strings.Contains(out, "install.sh: fail closed") || !strings.Contains(out, "redirect before nginx.service") {
		t.Fatalf("install.sh did not install fail closed with the ordering:\n%s", out)
	}
	t.Run("caps", func(t *testing.T) {
		got := b.must("systemctl show -p MemoryMax -p MemorySwapMax -p CPUQuotaPerSecUSec wea-frontdoor@80.service")
		for _, want := range []string{"MemoryMax=536870912", "MemorySwapMax=0", "CPUQuotaPerSecUSec=500ms"} {
			if !hasWord(got, want) {
				t.Errorf("wea-frontdoor@80.service: no %s in %q", want, got)
			}
		}
		got = b.must("systemctl show -p MemoryMax -p CPUQuotaPerSecUSec wea-attach.service")
		for _, want := range []string{"MemoryMax=134217728", "CPUQuotaPerSecUSec=250ms"} {
			if !hasWord(got, want) {
				t.Errorf("wea-attach.service: no %s in %q", want, got)
			}
		}
	})
	t.Run("filtered", func(t *testing.T) {
		// Through the front door inside its sandbox: the page, and the
		// front door's refusal of the marked path, which nginx would
		// answer with 404.
		if status, ok := b.client("/"); !ok || !strings.Contains(status, " 200 ") {
			t.Errorf("/: %q %v", status, ok)
		}
		if status, ok := b.client("/fixture-marker-path"); !ok || !strings.Contains(status, " 403 ") {
			t.Errorf("/fixture-marker-path: %q %v; want the front door's 403", status, ok)
		}
		if out, err := b.sh("nft list table inet wea_attach_guard"); err == nil {
			t.Errorf("the guard table is loaded on an attached host:\n%s", out)
		}
	})
	t.Run("exposure", func(t *testing.T) {
		b.must("cp /src/deploy/linux/agent/wea-agent.service /etc/systemd/system/ && systemctl daemon-reload")
		door, sup, agent := b.exposure("wea-frontdoor@80.service"), b.exposure("wea-attach.service"), b.exposure("wea-agent.service")
		t.Logf("systemd-analyze security: wea-frontdoor@80.service %.1f, wea-attach.service %.1f, wea-agent.service %.1f", door, sup, agent)
		if door > agent || sup > agent {
			t.Errorf("exposure: front door %.1f, supervisor %.1f; the agent has %.1f and they must not be above it", door, sup, agent)
		}
		b.must("rm /etc/systemd/system/wea-agent.service && systemctl daemon-reload")
	})
	t.Run("TestTransparentLoopback in the unit", func(t *testing.T) {
		b.must("cp /w/wea-frontdoor-selftest.service /etc/systemd/system/ && systemctl daemon-reload")
		_, err := b.sh("systemctl start wea-frontdoor-selftest.service")
		journal, _ := b.sh("journalctl --no-pager -o cat -u wea-frontdoor-selftest.service")
		if err != nil || !strings.Contains(journal, "--- PASS: TestTransparentLoopback") || strings.Contains(journal, "SKIP") {
			t.Errorf("the test did not pass inside the unit (%v):\n%s", err, journal)
		}
		if got := b.must("systemctl show -P MemoryMax wea-frontdoor-selftest.service"); got != "536870912" {
			t.Errorf("the test unit does not carry the front door's lines: MemoryMax=%s", got)
		}
		b.must("rm /etc/systemd/system/wea-frontdoor-selftest.service && systemctl daemon-reload")
	})
	t.Run("ordering", func(t *testing.T) {
		if after := b.must("systemctl show -P After nginx.service"); !hasWord(after, "wea-attach.service") {
			t.Errorf("nginx.service is not ordered after wea-attach.service: After=%s", after)
		}
		if before := b.must("systemctl show -P Before wea-attach-guard.service"); !hasWord(before, "network-pre.target") || !hasWord(before, "wea-attach.service") {
			t.Errorf("the guard is not ordered before the network and the redirect: Before=%s", before)
		}
		// systemd-analyze dot: a green edge "a"->"b" says a starts after b.
		dot := b.must("systemd-analyze dot --order nginx.service wea-attach.service 2>/dev/null")
		if !strings.Contains(dot, `"nginx.service"->"wea-attach.service" [color="green"]`) {
			t.Errorf("systemd-analyze dot has no edge from nginx.service after wea-attach.service:\n%s", dot)
		}
		if out, err := b.sh("systemd-analyze verify /etc/systemd/system/wea-attach-guard.service /etc/systemd/system/wea-attach.service 2>&1 | grep -i 'wea-' "); err == nil {
			t.Errorf("systemd-analyze verify:\n%s", out)
		}
	})
	if t.Failed() {
		return
	}

	// 2. A boot where "attach attach" fails. The web server starts; the
	// public port answers nobody from outside.
	b.must("mv /usr/local/bin/wea-attach /usr/local/bin/wea-attach.real && printf '#!/bin/sh\\nexit 1\\n' >/usr/local/bin/wea-attach && chmod 0755 /usr/local/bin/wea-attach")
	b.boot(true)
	t.Run("boot with a failing attach", func(t *testing.T) {
		if state, _ := b.sh("systemctl is-active wea-attach.service"); state == "active" {
			t.Fatalf("wea-attach.service is %s with a program that fails", state)
		}
		state := b.must("systemctl show -p ActiveState -p SubState -p Result -p NRestarts wea-attach.service | tr '\n' ' '")
		journal, _ := b.sh("journalctl --no-pager -o cat -b -u wea-attach.service | tail -n 8")
		t.Logf("wea-attach.service: %s\n%s", state, journal)
		if !strings.Contains(journal, "Control process exited") {
			t.Errorf("wea-attach.service was not started at this boot")
		}
		if status, ok := b.local("/"); !ok || !strings.Contains(status, " 200 ") {
			t.Errorf("the web server is not up on loopback, so the check below proves nothing: %q %v", status, ok)
		}
		for i := 0; i < 3; i++ {
			for _, path := range []string{"/", "/fixture-marker-path"} {
				if status, ok := b.client(path); ok {
					t.Fatalf("%s was answered from outside with %q on a fail-closed host whose attach fails", path, status)
				}
			}
			time.Sleep(time.Second)
		}
		if out, err := b.sh("nft list table inet wea_attach_guard"); err != nil || !strings.Contains(out, "tcp dport 80 drop") && !strings.Contains(out, "tcp dport { 80 } drop") {
			t.Errorf("the guard table is not loaded (%v):\n%s", err, out)
		}
		if out, err := b.sh("nft list table inet wea_attach"); err == nil {
			t.Errorf("a redirect table is loaded though attach fails:\n%s", out)
		}
		// systemd has not given up: more starts than the default limit of
		// five, and the next one is due.
		state = b.must("systemctl show -p ActiveState -p Result -p NRestarts wea-attach.service | tr '\n' ' '")
		n, _ := strconv.Atoi(b.must("systemctl show -P NRestarts wea-attach.service"))
		if n < 6 || strings.Contains(state, "start-limit") || strings.Contains(state, "ActiveState=failed") {
			t.Errorf("wea-attach.service is no longer retried: %s", state)
		}
	})
	if t.Failed() {
		return
	}

	// 3. A boot with the real program: the redirect is loaded before the
	// web server starts and the guard is gone.
	b.must("mv /usr/local/bin/wea-attach.real /usr/local/bin/wea-attach")
	b.boot(true)
	t.Run("boot", func(t *testing.T) {
		deadline := time.Now().Add(20 * time.Second)
		for {
			status, ok := b.client("/")
			if ok && strings.Contains(status, " 200 ") {
				break
			}
			if time.Now().After(deadline) {
				journal, _ := b.sh("journalctl --no-pager -n 40 -u 'wea-*'")
				t.Fatalf("after the boot the site does not answer through the front door: %q %v\n%s", status, ok, journal)
			}
			time.Sleep(500 * time.Millisecond)
		}
		if status, ok := b.client("/fixture-marker-path"); !ok || !strings.Contains(status, " 403 ") {
			t.Errorf("/fixture-marker-path after the boot: %q %v; want the front door's 403", status, ok)
		}
		if out, err := b.sh("nft list table inet wea_attach_guard"); err == nil {
			t.Errorf("the guard table is still loaded after a successful attach:\n%s", out)
		}
		guard := b.monotonic("wea-attach-guard.service", "ActiveEnterTimestampMonotonic")
		attachStart := b.monotonic("wea-attach.service", "InactiveExitTimestampMonotonic")
		attached := b.monotonic("wea-attach.service", "ActiveEnterTimestampMonotonic")
		web := b.monotonic("nginx.service", "InactiveExitTimestampMonotonic")
		t.Logf("microseconds since the boot: guard loaded %d, attach started %d, redirect loaded %d, nginx started %d", guard, attachStart, attached, web)
		if guard == 0 || guard > attachStart {
			t.Errorf("the guard (%d) was not loaded before the redirect unit started (%d)", guard, attachStart)
		}
		if attached == 0 || web < attached {
			t.Errorf("nginx started (%d) before the redirect was loaded (%d)", web, attached)
		}
		chain := b.must("systemd-analyze critical-chain --no-pager nginx.service")
		t.Logf("systemd-analyze critical-chain nginx.service:\n%s", chain)
		if !strings.Contains(chain, "wea-attach.service") {
			t.Errorf("wea-attach.service is not in the critical chain of nginx.service")
		}
	})
}

// ---------------------------------------------------------------------------
// P-O10: uninstall.sh reads the stored map and refuses a conflicting one.

// Acceptance: uninstall.sh with no map argument uses the stored map.
func TestUninstallUsesStoredMap(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(nil, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	if out, code := h.install("80:18080,443:18443"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	// The install wrote attach.env with MAP=80:18080,443:18443.
	att := envFile(h.file("etc/wea-frontdoor/attach.env"))
	if att["MAP"] != "80:18080,443:18443" {
		t.Fatalf("attach.env MAP=%q", att["MAP"])
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\necho \"wea-attach $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	// No map argument: the script reads it from attach.env.
	out, code := h.script("uninstall.sh")
	if code != 0 {
		t.Fatalf("uninstall with stored map: exit %d: %s", code, out)
	}
	if !strings.Contains(h.calls(), "wea-attach detach -map 80:18080,443:18443 ") {
		t.Errorf("detach did not use the stored map:\n%s", h.calls())
	}
}

// Acceptance: uninstall.sh with a map that differs from the stored one is refused.
func TestUninstallRefusesConflictingMap(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(nil, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	if out, code := h.install("80:18080,443:18443"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\necho \"wea-attach $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	// A shorter map must be refused.
	out, code := h.script("uninstall.sh", "80:18080")
	if code == 0 {
		t.Fatalf("uninstall accepted a shorter map: %s", out)
	}
	if !strings.Contains(out, "differs from the stored map") {
		t.Fatalf("uninstall did not name the conflict: %s", out)
	}
	// Nothing was detached.
	if strings.Contains(h.calls(), "wea-attach detach") {
		t.Errorf("the conflicting map ran detach:\n%s", h.calls())
	}
}

// Acceptance: --purge removes /var/lib/wea-attach, the account and its group.
func TestUninstallPurgeRemovesAllPaths(t *testing.T) {
	h := newHost(t, allStubs...)
	h.sealUnits(nil, siteUnits)
	h.write(h.listeners, ssHeader, 0o644)
	if out, code := h.install("80:18080"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	// Create the directories --purge must remove.
	for _, dir := range []string{"var/lib/wea-attach", "etc/wea-frontdoor", "var/lib/wea-frontdoor"} {
		if err := os.MkdirAll(h.path(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.write(h.path("usr/local/bin/wea-attach"), "#!/bin/sh\necho \"wea-attach $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	out, code := h.script("uninstall.sh", "--purge")
	if code != 0 {
		t.Fatalf("uninstall --purge: exit %d: %s", code, out)
	}
	for _, dir := range []string{"var/lib/wea-attach", "etc/wea-frontdoor", "var/lib/wea-frontdoor"} {
		if _, err := os.Stat(h.path(dir)); !os.IsNotExist(err) {
			t.Errorf("--purge left %s (%v)", dir, err)
		}
	}
	calls := h.calls()
	if !strings.Contains(calls, "userdel wea-frontdoor") {
		t.Errorf("--purge did not remove the account:\n%s", calls)
	}
	if !strings.Contains(calls, "groupdel wea-frontdoor") {
		t.Errorf("--purge did not remove the group:\n%s", calls)
	}
}

// ---------------------------------------------------------------------------
// P-O10: uninstall-agent.sh quarantine guard.

// Acceptance: --purge with a non-empty quarantine exits non-zero and names
// the files unless --discard-quarantine is given.
func TestUninstallAgentQuarantineGuard(t *testing.T) {
	h := newHost(t, allStubs...)
	dir := h.path("var/lib/wea-agent")
	agentPath := h.path("usr/local/bin/wea-agent")
	if err := os.MkdirAll(filepath.Dir(agentPath), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(agentPath, "#!/bin/sh\necho \"wea-agent $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)

	for _, d := range []string{dir, h.path("var/lib/wea-notify"), h.path("etc/wea-agent"),
		h.path("etc/systemd/system"), h.path("etc/audit/rules.d")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	qdir := filepath.Join(dir, "quarantine")
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(filepath.Join(qdir, "malicious.php"), "quarantined content\n", 0o644)

	h.write(h.log, "", 0o644)
	out, code := h.script(filepath.Join("agent", "uninstall-agent.sh"), "--purge")
	if code == 0 {
		t.Fatalf("uninstall-agent.sh --purge accepted a non-empty quarantine: %s", out)
	}
	if !strings.Contains(out, "malicious.php") {
		t.Errorf("the refusal did not name the quarantined file: %s", out)
	}
	if !strings.Contains(out, "--discard-quarantine") {
		t.Errorf("the refusal did not name the flag: %s", out)
	}
	if _, err := os.Stat(filepath.Join(qdir, "malicious.php")); err != nil {
		t.Errorf("the quarantined file was removed: %v", err)
	}

	h.write(agentPath, "#!/bin/sh\necho \"wea-agent $*\" >>\"$WEA_STUB_LOG\"\n", 0o755)
	h.write(h.log, "", 0o644)
	out, code = h.script(filepath.Join("agent", "uninstall-agent.sh"), "--purge", "--discard-quarantine")
	if code != 0 {
		t.Fatalf("uninstall-agent.sh --purge --discard-quarantine: exit %d: %s", code, out)
	}
	for _, d := range []string{dir, h.path("var/lib/wea-notify"), h.path("etc/wea-agent")} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Errorf("--purge --discard-quarantine left %s (%v)", d, err)
		}
	}
	calls := h.calls()
	if !strings.Contains(calls, "userdel wea-notify") {
		t.Errorf("--purge did not remove the account:\n%s", calls)
	}
	if !strings.Contains(calls, "groupdel wea-notify") {
		t.Errorf("--purge did not remove the group:\n%s", calls)
	}
}

// ---------------------------------------------------------------------------
// P-O11: preflight checks.

// preflightEnv builds the stubs and env for a preflight test. The ss stub
// reports a listener for every port listed in listenPorts.
func preflightEnv(t *testing.T, osID, osVer string, listenPorts []int) (dir string, env []string) {
	t.Helper()
	dir = t.TempDir()
	stubDir := filepath.Join(dir, "stubs")
	if err := os.MkdirAll(stubDir, 0o755); err != nil {
		t.Fatal(err)
	}

	osRelease := filepath.Join(dir, "os-release")
	if err := os.WriteFile(osRelease, []byte(fmt.Sprintf(
		"ID=%s\nVERSION_ID=%s\nPRETTY_NAME=\"%s %s\"\n", osID, osVer, osID, osVer)), 0o644); err != nil {
		t.Fatal(err)
	}

	stubs := map[string]string{
		"systemctl": `case "$1" in --version) echo "systemd 252 (252-1)" ;; is-active) exit 1 ;; *) ;; esac`,
		"nft":       `exit 0`,
		"ip":        `case "$1" in netns) ;; *) ;; esac`,
		"awk":       `exec /usr/bin/awk "$@"`,
		"ss": fmt.Sprintf(`ports="%s"
for p in $ports; do
  for arg in "$@"; do
    if echo "$arg" | grep -q ":$p\$"; then
      echo "LISTEN 0 511 0.0.0.0:$p 0.0.0.0:*"
      exit 0
    fi
  done
done
exit 0`, func() string {
			parts := make([]string, len(listenPorts))
			for i, p := range listenPorts {
				parts[i] = fmt.Sprintf("%d", p)
			}
			return strings.Join(parts, " ")
		}()),
		"command": `exit 0`,
	}

	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(stubDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	env = []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WEA_OS_RELEASE=" + osRelease,
	}
	return dir, env
}

func TestPreflightTakenPort(t *testing.T) {
	bash(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	doorPort := ln.Addr().(*net.TCPAddr).Port

	// Front door port is in use: preflight must fail and name it.
	_, env := preflightEnv(t, "debian", "12", []int{80, doorPort})
	map_ := fmt.Sprintf("80:%d", doorPort)
	cmd := exec.Command("bash", "preflight.sh", "--map", map_)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("preflight did not catch the taken front door port %d: %s", doorPort, out)
	}
	if !strings.Contains(string(out), fmt.Sprintf("port %d is in use", doorPort)) {
		t.Errorf("preflight did not name the taken front door port: %s", out)
	}
}

func TestPreflightPublicPortInUseAllowed(t *testing.T) {
	bash(t)
	// Public ports 80 and 443 are held by the web server being attached;
	// front door loopback ports 18080/18443 and health ports are free.
	_, env := preflightEnv(t, "debian", "12", []int{80, 443})
	cmd := exec.Command("bash", "preflight.sh", "--map", "80:18080,443:18443")
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("preflight failed when only public ports 80/443 were in use: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "public port 80 has an active listener") {
		t.Errorf("preflight did not note the active public listener:\n%s", out)
	}
}

func TestPreflightTproxyAddressFamily(t *testing.T) {
	bash(t)
	dir, env := preflightEnv(t, "debian", "12", nil)
	captured := filepath.Join(dir, "nft-stdin.txt")
	// Replace ip and nft stubs so `ip netns exec ... nft -f -` captures the ruleset.
	ipStub := "#!/bin/sh\nif [ \"$1\" = netns ] && [ \"$2\" = exec ]; then shift 3; exec \"$@\"; fi\nexit 0\n"
	nftStub := fmt.Sprintf("#!/bin/sh\ncat > %q\nexit 0\n", captured)
	if err := os.WriteFile(filepath.Join(dir, "stubs", "ip"), []byte(ipStub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stubs", "nft"), []byte(nftStub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "preflight.sh")
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("preflight failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(captured)
	if err != nil {
		t.Fatalf("reading captured nft input: %v", err)
	}
	if !strings.Contains(string(data), "tproxy ip to 127.0.0.1:0") {
		t.Errorf("preflight nft tproxy check must specify ip address family for inet tables; got:\n%s", string(data))
	}
}

func TestPreflightUnsupportedOS(t *testing.T) {
	bash(t)
	_, env := preflightEnv(t, "centos", "7", nil)
	cmd := exec.Command("bash", "preflight.sh")
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("preflight accepted unsupported OS centos 7: %s", out)
	}
	if !strings.Contains(string(out), "unsupported OS") {
		t.Errorf("preflight did not name the unsupported OS: %s", out)
	}
}
