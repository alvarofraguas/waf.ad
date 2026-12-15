package wua

import (
	"reflect"
	"strings"
	"testing"
)

const (
	ps      = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	idOne   = "a1b2c3d4-0001-4000-8000-00000000a001"
	idTwo   = "a1b2c3d4-0002-4000-8000-00000000a002"
	wantTwo = "$want = @{ '" + idOne + "' = 201; '" + idTwo + "' = 3; };"
)

func script(t *testing.T, argv []string, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) != 5 || argv[0] != ps || !reflect.DeepEqual(argv[1:4], []string{"-NoProfile", "-NonInteractive", "-Command"}) {
		t.Fatalf("argv: %q", argv)
	}
	return argv[4]
}

// Only a GUID and digits are written into a script.
func TestTargetsAreChecked(t *testing.T) {
	for _, versions := range []map[string]string{
		{},
		{"a1b2c3d4-0001-4000-8000-00000000a001'; exit": "1"},
		{"A1B2C3D4-0001-4000-8000-00000000A001": "1"},
		{idOne: "1; exit"},
		{idOne: "$x"},
		{idOne: ""},
		{"KB9900101": "1"},
	} {
		if targets, err := Targets(versions); err == nil {
			t.Errorf("%v: taken as %v", versions, targets)
		}
	}
	// A target that did not come through Targets is checked again where the
	// script is written.
	for _, bad := range [][]Target{nil, {{idOne + "'", "1"}}, {{idOne, "1+1"}}, {{idOne, "201"}, {"x", "1"}}} {
		for name, build := range map[string]func(string, []Target) ([]string, error){"install": InstallArgv, "uninstall": UninstallArgv, "state": StateArgv} {
			if argv, err := build(ps, bad); err == nil {
				t.Errorf("%s %v: a script was written: %q", name, bad, argv)
			}
		}
	}
	targets, err := Targets(map[string]string{idTwo: "003", idOne: "201"})
	if err != nil || !reflect.DeepEqual(targets, []Target{{idOne, "201"}, {idTwo, "003"}}) {
		t.Fatalf("targets %v, %v", targets, err)
	}
	if got := scriptOf(t)(InstallArgv(ps, targets)); !strings.Contains(got, " "+wantTwo+" ") || strings.Count(got, "$want = ") != 1 {
		t.Fatalf("the install names: %s", got)
	}
}

func scriptOf(t *testing.T) func([]string, error) string {
	return func(argv []string, err error) string {
		t.Helper()
		return script(t, argv, err)
	}
}

// The scripts are fixed text: one line each, no double quote, and nothing
// in them but the ids of a job.
func TestScriptsAreFixed(t *testing.T) {
	targets := []Target{{idOne, "201"}, {idTwo, "3"}}
	install := scriptOf(t)(InstallArgv(ps, targets))
	uninstall := scriptOf(t)(UninstallArgv(ps, targets))
	state := scriptOf(t)(StateArgv(ps, targets))
	scan, restart, boot := script(t, ScanArgv(ps), nil), script(t, RestartArgv(ps), nil), script(t, BootArgv(ps), nil)
	all := map[string]string{"scan": scan, "install": install, "uninstall": uninstall, "state": state, "restart": restart, "boot": boot}
	for name, s := range all {
		if strings.ContainsAny(s, "\"\n\r\t`") || strings.Contains(s, "  ") || !strings.HasSuffix(s, ";") {
			t.Errorf("%s: not one plain line: %q", name, s)
		}
		// Nothing changes the update policy or the update source of the
		// host, nothing unhides an update, and nothing is fetched by the
		// script itself.
		for _, never := range []string{"ServerSelection", "ServiceID", "AddService", "Set-ItemProperty", "New-ItemProperty", "Remove-Item", "reg.exe", "Invoke-", "DownloadFile", "Start-BitsTransfer", "IsHidden =", "UsoClient", "Start-Process", "iex"} {
			if strings.Contains(s, never) {
				t.Errorf("%s: the script holds %q", name, never)
			}
		}
		// The text of a script is the same for every job but for the line
		// that names the updates.
		if name == "install" || name == "uninstall" || name == "state" {
			other, _ := map[string]func(string, []Target) ([]string, error){"install": InstallArgv, "uninstall": UninstallArgv, "state": StateArgv}[name](ps, []Target{{idTwo, "9"}})
			if strings.Replace(s, wantTwo, "", 1) != strings.Replace(other[4], "$want = @{ '"+idTwo+"' = 9; };", "", 1) {
				t.Errorf("%s: the script differs by more than its targets", name)
			}
		}
	}
	// Only the install accepts licence terms, downloads and installs; only
	// the uninstall uninstalls; the others change nothing.
	changes := []string{"AcceptEula", "Download()", "Install()", "Uninstall()", "CreateUpdateInstaller", "CreateUpdateDownloader", "exit "}
	for _, name := range []string{"scan", "state", "restart", "boot"} {
		for _, never := range changes {
			if strings.Contains(all[name], never) {
				t.Errorf("%s: the script holds %q", name, never)
			}
		}
	}
	if strings.Contains(uninstall, "Install()") || strings.Contains(uninstall, "AcceptEula") || strings.Contains(uninstall, "Download()") || !strings.Contains(uninstall, "IsUninstallable") {
		t.Errorf("the uninstall: %q", uninstall)
	}
	// The install takes only what is offered now, not hidden, at the
	// revision named, and stops before any change when one is missing.
	for _, must := range []string{"IsInstalled=0 and Type=''Software'' and IsHidden=0", "$want[$id] -eq [int]$u.Identity.RevisionNumber", "if ($set.Count -ne $want.Count) { exit 20; };"} {
		if !strings.Contains(install, must) {
			t.Errorf("the install does not hold %q", must)
		}
	}
	if strings.Index(install, "exit 20;") > strings.Index(install, "AcceptEula") {
		t.Error("the install accepts licence terms before it knows the set is whole")
	}
	if !strings.Contains(scan, "IsInstalled=0 and Type=''Software'' and IsHidden=0") {
		t.Errorf("the scan: %q", scan)
	}
}

func TestShutdown(t *testing.T) {
	got := ShutdownArgv(`C:\Windows\System32\shutdown.exe`)
	if want := []string{`C:\Windows\System32\shutdown.exe`, "/r", "/t", "30", "/d", "p:2:18", "/c", "Restart to finish security updates"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("shutdown: %q", got)
	}
}
