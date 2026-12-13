// Package watchdeploy holds the checks of the fleet watcher's deploy files:
// the unit's sandbox lines, install, upgrade with rollback, uninstall and
// backup against stub programs and a temporary directory that stands for the
// host's file system (WEA_INSTALL_ROOT), and the watcher options of the
// agent's two installers. No host is changed and nothing is contacted. The
// certificate authority in these tests is made by the test's own build of
// cmd/watch in a temporary directory.
package watchdeploy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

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

// run starts a program and returns its combined output and exit status.
func run(t *testing.T, env []string, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	t.Fatalf("%s: %v", name, err)
	return "", -1
}

// TestUnitSandbox pins the sandbox of wea-watch.service: not root, no
// capability and no way to gain one, a read-only file system but for the
// state directory, and the bot settings from a file, not the unit.
func TestUnitSandbox(t *testing.T) {
	data, err := os.ReadFile("wea-watch.service")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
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
	want := map[string]string{
		"User":                    "wea-watch",
		"Group":                   "wea-watch",
		"NoNewPrivileges":         "yes",
		"CapabilityBoundingSet":   "",
		"AmbientCapabilities":     "",
		"ProtectSystem":           "strict",
		"ProtectHome":             "yes",
		"PrivateTmp":              "yes",
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
		"RestrictNamespaces":      "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"MemoryDenyWriteExecute":  "yes",
		"LimitCORE":               "0",
		"SystemCallArchitectures": "native",
		"SystemCallFilter":        "@system-service | ~@privileged",
		"StateDirectory":          "wea-watch",
		"StateDirectoryMode":      "0700",
		"UMask":                   "0077",
		"EnvironmentFile":         "/etc/wea-watch/listen.env | /etc/wea-watch/watch.env",
		"ExecStart":               "/usr/local/bin/wea-watch serve -dir /var/lib/wea-watch -listen ${WEA_WATCH_LISTEN}",
	}
	for k, v := range want {
		got, ok := set[k]
		if !ok {
			t.Errorf("%s is not set, want %q", k, v)
		} else if joined := strings.Join(got, " | "); joined != v {
			t.Errorf("%s = %q, want %q", k, joined, v)
		}
	}
	// Each of these would give the watcher something it has no use for: a
	// writable path outside its state, a way around the read-only file
	// system, or a secret in a world-readable unit file.
	for _, k := range []string{"ReadWritePaths", "BindPaths", "SupplementaryGroups", "Environment", "PermissionsStartOnly", "ExecStartPre", "ExecStartPost"} {
		if v, ok := set[k]; ok {
			t.Errorf("%s=%s is set", k, strings.Join(v, " "))
		}
	}
	for k, vs := range set {
		for _, v := range vs {
			if strings.Contains(v, "root") && k != "Documentation" {
				t.Errorf("%s=%s names root", k, v)
			}
		}
	}
}

func TestScriptsParse(t *testing.T) {
	sh := bash(t)
	scripts, err := filepath.Glob("*.sh")
	if err != nil || len(scripts) != 4 {
		t.Fatalf("scripts: %v %v", scripts, err)
	}
	scripts = append(scripts, "../agent/install-agent.sh")
	for _, s := range scripts {
		if out, code := run(t, nil, sh, "-n", s); code != 0 {
			t.Errorf("bash -n %s: %s", s, out)
		}
		if info, err := os.Stat(s); err != nil || info.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable", s)
		}
	}
	if check, err := exec.LookPath("shellcheck"); err == nil {
		args := append([]string{"--severity=warning"}, scripts...)
		if out, code := run(t, nil, check, args...); code != 0 {
			t.Errorf("shellcheck:\n%s", out)
		}
	} else {
		t.Log("shellcheck is not installed; only bash -n ran")
	}
}

// The stubs. "install" keeps the modes and logs the owner it was asked for;
// "runuser" logs the account and runs the command as the test's own user.
// "getent" finds the account once "useradd" has been called.
var stubs = map[string]string{
	"uname":      "#!/bin/sh\necho Linux\n",
	"id":         "#!/bin/sh\necho 0\n",
	"sleep":      "#!/bin/sh\nexit 0\n",
	"journalctl": "#!/bin/sh\nexit 0\n",
	"chown":      "#!/bin/sh\necho \"chown $*\" >>\"$WEA_T_LOG\"\n",
	"useradd":    "#!/bin/sh\necho \"useradd $*\" >>\"$WEA_T_LOG\"\n: >\"$WEA_T_DIR/account\"\n",
	"userdel":    "#!/bin/sh\necho \"userdel $*\" >>\"$WEA_T_LOG\"\nrm -f \"$WEA_T_DIR/account\"\n",
	"getent":     "#!/bin/sh\n[ -f \"$WEA_T_DIR/account\" ]\n",
	"runuser":    "#!/bin/sh\necho \"runuser $*\" >>\"$WEA_T_LOG\"\n[ \"$1\" = -u ] && [ \"$3\" = -- ] || exit 64\nshift 3\nexec \"$@\"\n",
	"systemctl": "#!/bin/sh\necho \"systemctl $*\" >>\"$WEA_T_LOG\"\ncase \"$1\" in\n" +
		"  is-active) [ -z \"${WEA_T_TARGET:-}\" ] || grep -q GOOD \"$WEA_T_TARGET\" ;;\n" +
		"  show) echo 4242 ;;\nesac\n",
	"install": `#!/usr/bin/env bash
mode="" dir=0 owner="" group="" rest=()
while [ $# -gt 0 ]; do
  case "$1" in
    -d) dir=1 ;;
    -m) mode="$2"; shift ;;
    -o) owner="$2"; shift ;;
    -g) group="$2"; shift ;;
    *) rest+=("$1") ;;
  esac
  shift
done
if [ "$dir" -eq 1 ]; then
  for d in "${rest[@]}"; do
    mkdir -p "$d" || exit 1
    [ -z "$mode" ] || chmod "$mode" "$d"
    echo "install-dir $d $mode $owner:$group" >>"$WEA_T_LOG"
  done
  exit 0
fi
cp "${rest[0]}" "${rest[1]}" && chmod "${mode:-0755}" "${rest[1]}" || exit 1
echo "install-file ${rest[1]} $mode $owner:$group" >>"$WEA_T_LOG"
`,
}

// host is a temporary directory that stands in for a host.
type host struct {
	t    *testing.T
	dir  string
	root string
	env  []string
}

func newHost(t *testing.T) *host {
	t.Helper()
	bash(t)
	h := &host{t: t, dir: t.TempDir()}
	h.root = filepath.Join(h.dir, "root")
	bin := filepath.Join(h.dir, "stubs")
	for _, d := range []string{h.root, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.env = []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WEA_INSTALL_ROOT=" + h.root,
		"WEA_T_DIR=" + h.dir,
		"WEA_T_LOG=" + h.logPath(),
	}
	return h
}

func (h *host) logPath() string { return filepath.Join(h.dir, "calls.log") }

func (h *host) path(p string) string { return filepath.Join(h.root, filepath.FromSlash(p)) }

func (h *host) sh(script string, args ...string) (string, int) {
	h.t.Helper()
	return run(h.t, h.env, bash(h.t), append([]string{script}, args...)...)
}

// calls returns the log of the stub programs and empties it.
func (h *host) calls() string {
	data, _ := os.ReadFile(h.logPath())
	os.Remove(h.logPath())
	return strings.ReplaceAll(string(data), h.root, "")
}

func (h *host) read(p string) string {
	h.t.Helper()
	data, err := os.ReadFile(h.path(p))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *host) mode(p string) os.FileMode {
	h.t.Helper()
	info, err := os.Stat(h.path(p))
	if err != nil {
		h.t.Fatal(err)
	}
	return info.Mode().Perm()
}

func (h *host) exists(p string) bool {
	_, err := os.Lstat(h.path(p))
	return err == nil
}

var built struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// watchBinary is a directory holding cmd/watch, built once for the platform
// the test runs on.
func watchBinary(t *testing.T) string {
	t.Helper()
	built.once.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "wea-watch-bin"); built.err != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", filepath.Join(built.dir, "watch"), "web-edge-agent/cmd/watch")
		if out, err := cmd.CombinedOutput(); err != nil {
			built.err = fmt.Errorf("go build: %v: %s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.dir
}

func wantLines(t *testing.T, what, log string, lines ...string) {
	t.Helper()
	at := 0
	for _, line := range lines {
		i := strings.Index(log[at:], line)
		if i < 0 {
			t.Errorf("%s: no %q (in this order) in:\n%s", what, line, log)
			return
		}
		at += i + len(line)
	}
}

// TestInstall runs install-watch.sh with the real watch program: the first
// install makes the account, the directories, the two environment files and
// the certificate authority, and starts the unit. A second run keeps the
// certificate authority, the bot settings and the address.
func TestInstall(t *testing.T) {
	h := newHost(t)
	bin := watchBinary(t)

	// Refused before anything is changed.
	for _, args := range [][]string{
		{"--bin", bin}, // no address at the first install
		{"--bin", bin, "--listen", "0.0.0.0:8444"},   // every address
		{"--bin", bin, "--listen", "[::]:8444"},      // every address
		{"--bin", bin, "--listen", "10.0.0.6:443"},   // needs a capability
		{"--bin", bin, "--listen", "10.0.0.6:99999"}, // not a port
		{"--bin", bin, "--listen", "10.0.0.6"},       // no port
		{"--bin", bin, "--listen", "10.0.0.6:8444", "--name", "a b"},
		{"--bin", h.dir, "--listen", "10.0.0.6:8444"}, // no program there
	} {
		if out, code := h.sh("install-watch.sh", args...); code != 1 {
			t.Fatalf("install %v: exit %d, want 1: %s", args, code, out)
		}
		if entries, _ := os.ReadDir(h.root); len(entries) != 0 {
			t.Fatalf("install %v was refused but changed the host: %v", args, entries)
		}
		if log := h.calls(); log != "" {
			t.Fatalf("install %v was refused but called:\n%s", args, log)
		}
	}

	out, code := h.sh("install-watch.sh", "--bin", bin, "--listen", "10.0.0.6:8444", "--name", "watch.fixture.example,10.0.0.6")
	if code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	log := h.calls()
	wantLines(t, "install", log,
		"install-file /usr/local/bin/wea-watch.install 0755 root:root",
		"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin wea-watch",
		"install-dir /var/lib/wea-watch 0700 wea-watch:wea-watch",
		"install-dir /etc/wea-watch 0750 root:wea-watch",
		"chown root:root /etc/wea-watch/listen.env",
		"chown root:wea-watch /etc/wea-watch/watch.env",
		"runuser -u wea-watch -- /usr/local/bin/wea-watch init -dir /var/lib/wea-watch -name watch.fixture.example,10.0.0.6",
		"install-file /etc/systemd/system/wea-watch.service 0644",
		"systemctl daemon-reload",
		"systemctl enable wea-watch.service",
		"systemctl restart wea-watch.service",
		"systemctl --no-pager --lines=0 status wea-watch.service",
		"runuser -u wea-watch -- /usr/local/bin/wea-watch hosts -dir /var/lib/wea-watch",
	)
	if got := h.read("etc/wea-watch/listen.env"); !strings.Contains(got, "\nWEA_WATCH_LISTEN=10.0.0.6:8444\n") {
		t.Errorf("listen.env: %q", got)
	}
	env := h.read("etc/wea-watch/watch.env")
	for _, line := range []string{"\nWEA_WATCH_BOT_TOKEN=\n", "\nWEA_WATCH_CHAT_ID=\n"} {
		if !strings.Contains(env, line) {
			t.Errorf("watch.env has no empty %q: %q", strings.TrimSpace(line), env)
		}
	}
	for p, want := range map[string]os.FileMode{
		"etc/wea-watch/watch.env":  0o640,
		"etc/wea-watch/listen.env": 0o644,
		"etc/wea-watch":            0o750,
		"var/lib/wea-watch":        0o700,
		"var/lib/wea-watch/ca.key": 0o600,
		"usr/local/bin/wea-watch":  0o755,
	} {
		if got := h.mode(p); got != want {
			t.Errorf("%s has mode %o, want %o", p, got, want)
		}
	}
	unit, _ := os.ReadFile("wea-watch.service")
	if h.read("etc/systemd/system/wea-watch.service") != string(unit) {
		t.Error("the installed unit is not wea-watch.service")
	}
	if h.exists("usr/local/bin/wea-watch.install") {
		t.Error("wea-watch.install was left behind")
	}
	if !h.exists("usr/local/share/doc/wea-watch/README.md") {
		t.Error("the README was not installed")
	}
	// The installed program reads what the install made.
	if out, code := run(t, nil, h.path("usr/local/bin/wea-watch"), "token", "-dir", h.path("var/lib/wea-watch"), "-host", "web-fixture-01"); code != 0 || len(strings.TrimSpace(out)) < 20 {
		t.Errorf("token on the installed state: exit %d: %s", code, out)
	}

	// The operator's bot settings and the certificate authority survive a
	// second install, with and without a new address.
	ca := h.read("var/lib/wea-watch/ca.crt")
	kept := env + "WEA_WATCH_CHAT_ID=-100200300\n"
	if err := os.WriteFile(h.path("etc/wea-watch/watch.env"), []byte(kept), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--bin", bin},
		{"--bin", bin, "--listen", "[fd00::6]:9444", "--name", "other.fixture.example"},
	} {
		out, code := h.sh("install-watch.sh", args...)
		if code != 0 {
			t.Fatalf("install %v again: exit %d: %s", args, code, out)
		}
		log := h.calls()
		if strings.Contains(log, " init ") || strings.Contains(log, "useradd") {
			t.Errorf("install %v again made the account or the certificate authority again:\n%s", args, log)
		}
		wantLines(t, "second install", log, "systemctl restart wea-watch.service")
		if h.read("var/lib/wea-watch/ca.crt") != ca {
			t.Fatalf("install %v again replaced the certificate authority", args)
		}
		if h.read("etc/wea-watch/watch.env") != kept {
			t.Errorf("install %v again changed watch.env", args)
		}
	}
	if got := h.read("etc/wea-watch/listen.env"); !strings.Contains(got, "\nWEA_WATCH_LISTEN=[fd00::6]:9444\n") {
		t.Errorf("listen.env after a new address: %q", got)
	}
}

// TestInstallDefaultName: without --name the certificate is for the address
// of --listen, brackets removed.
func TestInstallDefaultName(t *testing.T) {
	for listen, name := range map[string]string{"10.0.0.6:8444": "10.0.0.6", "[fd00::6]:8444": "fd00::6", "watch.fixture.example:8444": "watch.fixture.example"} {
		h := newHost(t)
		if out, code := h.sh("install-watch.sh", "--bin", watchBinary(t), "--listen", listen); code != 0 {
			t.Fatalf("install %s: exit %d: %s", listen, code, out)
		}
		wantLines(t, listen, h.calls(), "init -dir /var/lib/wea-watch -name "+name+"\n")
	}
}

// TestInstallStopsWhenTheUnitDoesNot: a unit that does not start is an
// error, not an install.
func TestInstallStopsWhenTheUnitDoesNotStart(t *testing.T) {
	h := newHost(t)
	failing := filepath.Join(h.dir, "stubs", "systemctl")
	body := "#!/bin/sh\necho \"systemctl $*\" >>\"$WEA_T_LOG\"\ncase \"$*\" in *status*) exit 3 ;; esac\n"
	if err := os.WriteFile(failing, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code := h.sh("install-watch.sh", "--bin", watchBinary(t), "--listen", "10.0.0.6:8444")
	if code != 1 || !strings.Contains(out, "did not start") {
		t.Errorf("exit %d, want 1 with the reason: %s", code, out)
	}
}

func TestUninstall(t *testing.T) {
	h := newHost(t)
	if out, code := h.sh("uninstall-watch.sh"); code != 1 || !strings.Contains(out, "not installed") {
		t.Fatalf("uninstall with nothing installed: exit %d: %s", code, out)
	}
	if out, code := h.sh("install-watch.sh", "--bin", watchBinary(t), "--listen", "10.0.0.6:8444"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	// What an upgrade keeps beside the program goes too.
	for _, left := range []string{".prev", ".prev.old", ".new"} {
		if err := os.WriteFile(h.path("usr/local/bin/wea-watch"+left), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.calls()

	out, code := h.sh("uninstall-watch.sh")
	if code != 0 || !strings.Contains(out, "are kept") {
		t.Fatalf("uninstall: exit %d: %s", code, out)
	}
	log := h.calls()
	wantLines(t, "uninstall", log, "systemctl disable --now wea-watch.service", "systemctl daemon-reload")
	if strings.Contains(log, "userdel") {
		t.Errorf("uninstall without --purge removed the account:\n%s", log)
	}
	for _, gone := range []string{"usr/local/bin/wea-watch", "usr/local/bin/wea-watch.prev", "usr/local/bin/wea-watch.prev.old",
		"usr/local/bin/wea-watch.new", "etc/systemd/system/wea-watch.service", "usr/local/share/doc/wea-watch"} {
		if h.exists(gone) {
			t.Errorf("uninstall left %s", gone)
		}
	}
	for _, kept := range []string{"etc/wea-watch/watch.env", "etc/wea-watch/listen.env", "var/lib/wea-watch/ca.crt", "var/lib/wea-watch/ca.key"} {
		if !h.exists(kept) {
			t.Errorf("uninstall without --purge removed %s", kept)
		}
	}

	// --purge works on what the first uninstall kept, and removes it all.
	out, code = h.sh("uninstall-watch.sh", "--purge")
	if code != 0 {
		t.Fatalf("uninstall --purge: exit %d: %s", code, out)
	}
	wantLines(t, "purge", h.calls(), "userdel wea-watch")
	for _, gone := range []string{"etc/wea-watch", "var/lib/wea-watch"} {
		if h.exists(gone) {
			t.Errorf("uninstall --purge left %s", gone)
		}
	}
	// Nothing else below the root was touched or left.
	var left []string
	filepath.Walk(h.root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 0 {
		t.Errorf("files left after --purge: %v", left)
	}
	if out, code := h.sh("uninstall-watch.sh", "--purge"); code != 1 {
		t.Errorf("second --purge: exit %d, want 1: %s", code, out)
	}
}

// TestBackupAndRestore: the backup is one file only its owner reads, and
// after a purge and a new install it brings back the same certificate
// authority and the enrolled hosts.
func TestBackupAndRestore(t *testing.T) {
	h := newHost(t)
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar is not installed")
	}
	bin := watchBinary(t)
	file := filepath.Join(h.dir, "watch-backup.tar")
	if out, code := h.sh("backup-watch.sh", "--out", file); code != 1 || !strings.Contains(out, "nothing to back up") {
		t.Fatalf("backup with no state: exit %d: %s", code, out)
	}
	if out, code := h.sh("install-watch.sh", "--bin", bin, "--listen", "10.0.0.6:8444"); code != 0 {
		t.Fatalf("install: exit %d: %s", code, out)
	}
	state := h.path("var/lib/wea-watch")
	if out, code := run(t, nil, filepath.Join(bin, "watch"), "token", "-dir", state, "-host", "web-fixture-01"); code != 0 {
		t.Fatalf("token: %s", out)
	}
	tokens := func() []string {
		names, _ := filepath.Glob(filepath.Join(state, "tokens", "*.json"))
		for i := range names {
			names[i] = filepath.Base(names[i])
		}
		return names
	}
	before := tokens()
	if len(before) != 1 {
		t.Fatalf("tokens before the backup: %v", before)
	}
	ca, key := h.read("var/lib/wea-watch/ca.crt"), h.read("var/lib/wea-watch/ca.key")

	out, code := h.sh("backup-watch.sh", "--out", file)
	if code != 0 || !strings.Contains(out, "SHA-256") {
		t.Fatalf("backup: exit %d: %s", code, out)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the backup is not a 0600 file: %v %v", info, err)
	}
	if out, code := h.sh("backup-watch.sh", "--out", file); code != 1 || !strings.Contains(out, "not overwritten") {
		t.Errorf("backup over a file: exit %d: %s", code, out)
	}

	// The host is lost and built again: a new certificate authority.
	if out, code := h.sh("uninstall-watch.sh", "--purge"); code != 0 {
		t.Fatalf("purge: %s", out)
	}
	if out, code := h.sh("backup-watch.sh", "--restore", file); code != 1 || !strings.Contains(out, "install-watch.sh first") {
		t.Fatalf("restore with no account: exit %d: %s", code, out)
	}
	if out, code := h.sh("install-watch.sh", "--bin", bin, "--listen", "10.0.0.6:8444"); code != 0 {
		t.Fatalf("install again: exit %d: %s", code, out)
	}
	if h.read("var/lib/wea-watch/ca.crt") == ca {
		t.Fatal("the new install has the old certificate authority")
	}
	h.calls()

	out, code = h.sh("backup-watch.sh", "--restore", file)
	if code != 0 {
		t.Fatalf("restore: exit %d: %s", code, out)
	}
	wantLines(t, "restore", h.calls(), "systemctl stop wea-watch.service", "chown -R wea-watch:wea-watch /var/lib/wea-watch", "systemctl start wea-watch.service")
	if h.read("var/lib/wea-watch/ca.crt") != ca || h.read("var/lib/wea-watch/ca.key") != key {
		t.Error("the restore did not bring the certificate authority back")
	}
	if got := tokens(); len(got) != 1 || got[0] != before[0] {
		t.Errorf("tokens after the restore: %v, want %v", got, before)
	}
	if h.mode("var/lib/wea-watch") != 0o700 || h.mode("var/lib/wea-watch/ca.key") != 0o600 {
		t.Errorf("modes after the restore: %o %o", h.mode("var/lib/wea-watch"), h.mode("var/lib/wea-watch/ca.key"))
	}
	if !h.exists("var/lib/wea-watch.before-restore/ca.crt") {
		t.Error("the state that was there was not kept aside")
	}
	if out, code := h.sh("backup-watch.sh", "--restore", file); code != 1 || !strings.Contains(out, "before-restore") {
		t.Errorf("second restore over the kept state: exit %d: %s", code, out)
	}

	// A tar file that is not a backup of the watcher is refused untouched.
	other := filepath.Join(h.dir, "other")
	if err := os.MkdirAll(filepath.Join(other, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(other, "etc", "ca.key"), []byte("x"), 0o600)
	bad := filepath.Join(h.dir, "bad.tar")
	if out, code := run(t, nil, "tar", "-C", other, "-cf", bad, "etc"); code != 0 {
		t.Fatalf("tar: %s", out)
	}
	os.RemoveAll(h.path("var/lib/wea-watch.before-restore"))
	h.calls()
	if out, code := h.sh("backup-watch.sh", "--restore", bad); code != 1 || !strings.Contains(out, "not a backup") {
		t.Errorf("restore of another tar file: exit %d: %s", code, out)
	}
	if log := h.calls(); strings.Contains(log, "systemctl stop") {
		t.Errorf("a refused restore stopped the service:\n%s", log)
	}
	if h.read("var/lib/wea-watch/ca.crt") != ca {
		t.Error("a refused restore changed the state")
	}
}

// upgradeHost is a host with a fake watcher installed: a shell script that
// answers "hosts" with a chosen status. The stub systemctl reports the
// service active only while the installed one carries the word GOOD.
type upgradeHost struct {
	*host
	target string
}

const fakeWatch = "#!/bin/sh\n# %s %s\n[ \"$1\" = hosts ] && exit %d\nexit 0\n"

func newUpgradeHost(t *testing.T) *upgradeHost {
	t.Helper()
	h := &upgradeHost{host: newHost(t)}
	h.target = h.path("usr/local/bin/wea-watch")
	if err := os.MkdirAll(h.path("var/lib/wea-watch"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.env = append(h.env, "WEA_T_TARGET="+h.target)
	h.write(h.target, "GOOD", "v1", 0)
	return h
}

// write makes a fake watcher and returns its SHA-256.
func (h *upgradeHost) write(path, health, version string, hostsExit int) string {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	body := fmt.Sprintf(fakeWatch, health, version, hostsExit)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (h *upgradeHost) build(health, version string, hostsExit int) (dir, sum string) {
	dir = filepath.Join(h.dir, "build-"+version)
	return dir, h.write(filepath.Join(dir, "watch"), health, version, hostsExit)
}

func (h *upgradeHost) upgrade(args ...string) (string, int) {
	h.t.Helper()
	return h.sh("upgrade-watch.sh", append([]string{"--target", h.target, "--dir", h.path("var/lib/wea-watch"), "--settle", "1"}, args...)...)
}

// version reads which fake watcher is at a path; "" when there is none.
func (h *upgradeHost) version(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.Fields(strings.SplitN(string(data), "\n", 3)[1])[2]
}

func (h *upgradeHost) expect(what, installed, prev string) {
	h.t.Helper()
	if got := h.version(h.target); got != installed {
		h.t.Errorf("%s: installed program is %q, want %q", what, got, installed)
	}
	if got := h.version(h.target + ".prev"); got != prev {
		h.t.Errorf("%s: kept program is %q, want %q", what, got, prev)
	}
	for _, left := range []string{".new", ".new.swap", ".prev.old"} {
		if _, err := os.Stat(h.target + left); err == nil {
			h.t.Errorf("%s: %s was left behind", what, filepath.Base(h.target)+left)
		}
	}
}

// TestUpgradeAndRollback: the hash the operator passes decides whether
// anything changes, the new program is tried as the service account before
// the swap, the previous program is kept, and a new program that does not
// stay up is replaced by the previous one.
func TestUpgradeAndRollback(t *testing.T) {
	h := newUpgradeHost(t)
	v2, sum2 := h.build("GOOD", "v2", 0)

	// A wrong hash, a missing hash and a malformed hash change nothing.
	for _, args := range [][]string{
		{"--sha256", strings.Repeat("0", 64), "--bin", v2},
		{"--bin", v2},
		{"--sha256", sum2[:40], "--bin", v2},
	} {
		if out, code := h.upgrade(args...); code != 1 {
			t.Fatalf("upgrade %v: exit %d, want 1: %s", args, code, out)
		}
		h.expect("refused upgrade", "v1", "")
	}
	// A new program that cannot run "hosts" here is refused before the swap.
	broken, sumBroken := h.build("GOOD", "broken", 1)
	if out, code := h.upgrade("--sha256", sumBroken, "--bin", broken); code != 1 {
		t.Fatalf("program that does not run: exit %d, want 1: %s", code, out)
	}
	h.expect("program that does not run", "v1", "")
	if log := h.calls(); strings.Contains(log, "restart") {
		t.Fatalf("a refused upgrade restarted the service:\n%s", log)
	} else if !strings.Contains(log, "runuser -u wea-watch -- "+strings.TrimPrefix(h.target, h.root)+".new hosts") {
		t.Errorf("the new program was not tried as the service account:\n%s", log)
	}

	// The good upgrade. An upper-case hash is the same hash.
	out, code := h.upgrade("--sha256", strings.ToUpper(sum2), "--bin", v2)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	h.expect("upgrade", "v2", "v1")
	wantLines(t, "upgrade", h.calls(), "systemctl restart wea-watch.service", "systemctl is-active --quiet wea-watch.service",
		"systemctl show wea-watch.service -p MainPID --value")

	// The same program again: nothing to do.
	if out, code := h.upgrade("--sha256", sum2, "--bin", v2); code != 0 || !strings.Contains(out, "already") {
		t.Errorf("same program: exit %d: %s", code, out)
	}
	h.expect("same program", "v2", "v1")

	// A program that passes the hash and "hosts" but does not stay up: the
	// previous one comes back, and so does the program kept before.
	v3, sum3 := h.build("FAILS", "v3", 0)
	out, code = h.upgrade("--sha256", sum3, "--bin", v3)
	if code != 3 || !strings.Contains(out, "running again") {
		t.Fatalf("failing program: exit %d, want 3: %s", code, out)
	}
	h.expect("failed upgrade", "v2", "v1")

	// The first upgrade that fails leaves no kept program: it is installed.
	first := newUpgradeHost(t)
	f3, fsum3 := first.build("FAILS", "v3", 0)
	if out, code := first.upgrade("--sha256", fsum3, "--bin", f3); code != 3 {
		t.Fatalf("first upgrade failing: exit %d, want 3: %s", code, out)
	}
	first.expect("first upgrade failing", "v1", "")

	// --rollback changes the two places, and a second one changes them back.
	if out, code := h.upgrade("--rollback"); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, out)
	}
	h.expect("rollback", "v1", "v2")
	if out, code := h.upgrade("--rollback"); code != 0 {
		t.Fatalf("second rollback: exit %d: %s", code, out)
	}
	h.expect("second rollback", "v2", "v1")

	// When the previous program does not stay up either, the status says so.
	h.write(h.target, "FAILS", "v2", 0)
	h.write(h.target+".prev", "FAILS", "v1", 0)
	v4, sum4 := h.build("FAILS", "v4", 0)
	if out, code := h.upgrade("--sha256", sum4, "--bin", v4); code != 4 {
		t.Fatalf("nothing stays up: exit %d, want 4: %s", code, out)
	}
	if got := h.version(h.target); got != "v2" {
		t.Errorf("nothing stays up: installed program is %q, want the previous one, v2", got)
	}
}

func TestRollbackWithoutKeptProgram(t *testing.T) {
	h := newUpgradeHost(t)
	if out, code := h.upgrade("--rollback"); code != 1 || !strings.Contains(out, "no upgrade kept") {
		t.Errorf("rollback with nothing kept: exit %d: %s", code, out)
	}
	h.expect("rollback with nothing kept", "v1", "")
}

func TestUpgradeNeedsAnInstall(t *testing.T) {
	h := newUpgradeHost(t)
	os.Remove(h.target)
	v2, sum2 := h.build("GOOD", "v2", 0)
	if out, code := h.upgrade("--sha256", sum2, "--bin", v2); code != 1 || !strings.Contains(out, "install-watch.sh installs") {
		t.Errorf("upgrade with nothing installed: exit %d: %s", code, out)
	}
}
