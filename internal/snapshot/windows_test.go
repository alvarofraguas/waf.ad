package snapshot

import (
	"strings"
	"testing"
)

func msrcDoc(t *testing.T) MSRCDoc {
	t.Helper()
	doc, err := ParseMSRC(open(t, "msrc-2026-dec.json"))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func winHost(t *testing.T, name string) WindowsHost {
	t.Helper()
	h, err := ParseWindowsInventory(open(t, name), "")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func lineNames(f File) string {
	var out []string
	for _, l := range f.Lines {
		out = append(out, l.Package)
	}
	return strings.Join(out, " ")
}

func TestParseMSRC(t *testing.T) {
	doc := msrcDoc(t)
	if doc.ID != "2026-Dec" {
		t.Fatalf("id %q", doc.ID)
	}
	kinds := map[string]MSRCFix{}
	for _, f := range doc.Fixes {
		kinds[f.KB] = f
	}
	// A hotpatch is not an update a host installs from one package.
	if _, ok := kinds["KB5143587"]; ok {
		t.Fatal("the hotpatch update is a fix")
	}
	f := kinds["KB5143584"]
	if f.CVE != "CVE-2026-105519" || f.FixedBuild != "10.0.20348.6019" || !f.Exploited ||
		strings.Join(f.Supersedes, " ") != "KB5133464" || len(f.Products) != 2 {
		t.Fatalf("the Windows Server 2022 update: %+v", f)
	}
	if f := kinds["KB5137287"]; f.CVE != "CVE-2026-142748" || fixedText(f) != "4.8.4813.0" {
		t.Fatalf("the .NET Framework update: %+v", f)
	}
	if _, err := ParseMSRC(strings.NewReader(`{"ProductTree":{}}`)); err == nil {
		t.Fatal("a document without products was read")
	}
}

func TestParseWindowsInventory(t *testing.T) {
	h := winHost(t, "win-2019-core.inv")
	if h.Host != "iis-02" || h.Build != 17763 || h.UBR != 9625 || h.Type != "Server Core" || !h.Net35 ||
		net4(h.Net4Release) != "4.7.2" || !h.KBs["KB5137290"] {
		t.Fatalf("%+v", h)
	}
	for _, bad := range []string{
		"os-build\t20348\n",                            // no installation type
		"os-build\tx\nos-type\tServer\n",               // not a number
		"os-build\t20348\nos-type\tDesktop\n",          // unknown type
		"os-build\t20348\nos-type\tServer\nkb\t1\n",    // not an article
		"nginx\t1.22.1-9\tnginx\t1.22.1-9\n",           // a Linux inventory
		"os-build\t20348\nos-type\tServer\npkg\tx\n",   // unknown key
		"os-build 20348\nos-type\tServer\n",            // no tab
		"os-build\t20348\nos-type\tServer\nos-ubr\t\n", // no value
	} {
		if _, err := ParseWindowsInventory(strings.NewReader(bad), "h"); err == nil {
			t.Errorf("read without an error: %q", bad)
		}
	}
}

func TestWindowsProduct(t *testing.T) {
	h := WindowsHost{Host: "h", Build: 20348, Type: "Server", Arch: "AMD64", Net4Release: 528449}
	os, err := h.osName()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"Windows Server 2022":                                                                        ProductWindows,
		"Windows Server 2022 (Server Core installation)":                                             "",
		"Windows Server 2019":                                                                        "",
		"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022":                                ProductDotNet,
		"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022":                              "",
		"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2019":                                "",
		"Microsoft .NET Framework 3.5 on Windows Server 2022":                                        "", // 3.5 is not enabled
		"Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2022":              "",
		"Microsoft Dynamics 365 (on-premises) version 9.1 on Microsoft .NET Framework 3.5 AND 4.8.1": "",
	} {
		got, ok := h.product(name, os)
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	client := WindowsHost{Host: "c", Build: 26100, Type: "Client", Arch: "ARM64"}
	os, _ = client.osName()
	if _, ok := client.product("Windows 11 Version 24H2 for ARM64-based Systems", os); !ok {
		t.Error("the ARM64 name is not the ARM64 host's")
	}
	if _, ok := client.product("Windows 11 Version 24H2 for x64-based Systems", os); ok {
		t.Error("the x64 name is the ARM64 host's")
	}
	if _, err := (WindowsHost{Host: "x", Build: 12345, Type: "Server"}).osName(); err == nil {
		t.Error("an unknown build has a name")
	}
}

func TestBuildWindows(t *testing.T) {
	doc := msrcDoc(t)
	kev := []KEVEntry{{CVE: "CVE-2026-142748"}}
	// iis-01: Windows Server 2022 below the fixed build, .NET Framework 4.8
	// without its update. iis-02: Windows Server 2019 Server Core at the
	// fixed build, .NET Framework 4.7.2 with its update.
	hosts := []WindowsHost{winHost(t, "win-2022.inv"), winHost(t, "win-2019-core.inv")}
	f, err := BuildWindows(WindowsOptions{Hosts: hosts, Docs: []MSRCDoc{doc}, KEV: kev})
	if err != nil {
		t.Fatal(err)
	}
	if got := lineNames(f); got != "KB5137287 KB5143584" {
		t.Fatalf("lines %q, notes %v", got, f.Notes)
	}
	net, win := f.Lines[0], f.Lines[1]
	if !net.KEV || net.Product != ProductDotNet || net.FixedVersion != "4.8.4813.0" || net.Installer != "msu" ||
		len(net.Hosts) != 1 || net.Hosts[0].Host != "iis-01" {
		t.Fatalf("the .NET Framework line: %+v", net)
	}
	if win.KEV || win.Product != ProductWindows || win.FixedVersion != "10.0.20348.6019" || strings.Join(win.CVEs, " ") != "CVE-2026-105519" {
		t.Fatalf("the Windows line: %+v", win)
	}
	if n := strings.Join(f.Notes, "\n"); !strings.Contains(n, "KB5143584: Microsoft lists as exploited: CVE-2026-105519") {
		t.Fatalf("notes: %v", f.Notes)
	}

	// A later document's update replaces this month's: a host that has it
	// needs neither, and a host that has neither is given only the later.
	later := MSRCDoc{ID: "2027-Jan", Fixes: []MSRCFix{{
		CVE: "CVE-2099-0001", KB: "KB9000001", Supersedes: []string{"KB5137287"},
		Products: []string{"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022"}, FixedBuild: "4.8.5000.0",
	}}}
	f, err = BuildWindows(WindowsOptions{Hosts: hosts[:1], Docs: []MSRCDoc{doc, later}})
	if err != nil || lineNames(f) != "KB5143584 KB9000001" {
		t.Fatalf("with a later document: %q, %v", lineNames(f), err)
	}
	patched := hosts[0]
	patched.KBs = map[string]bool{"KB9000001": true}
	patched.UBR = 6019
	f, err = BuildWindows(WindowsOptions{Hosts: []WindowsHost{patched}, Docs: []MSRCDoc{doc, later}})
	if err != nil || len(f.Lines) != 0 {
		t.Fatalf("a patched host: %q, %v", lineNames(f), err)
	}

	// Only the named article.
	f, err = BuildWindows(WindowsOptions{Hosts: hosts, Docs: []MSRCDoc{doc}, Only: []string{"KB5137287"}})
	if err != nil || lineNames(f) != "KB5137287" {
		t.Fatalf("limited to one article: %q, %v", lineNames(f), err)
	}

	// A CVE on the exploited list with no update named for the host's
	// product stays a case.
	none := MSRCDoc{ID: "x", Unfixed: []MSRCFix{{CVE: "CVE-2099-0002", Products: []string{"Windows Server 2022"}}}}
	f, err = BuildWindows(WindowsOptions{Hosts: hosts[:1], Docs: []MSRCDoc{none}, KEV: []KEVEntry{{CVE: "CVE-2099-0002"}}})
	if err != nil || len(f.Lines) != 0 || len(f.KEVWithoutFix) != 1 || f.KEVWithoutFix[0].Package != ProductWindows {
		t.Fatalf("no update named: %+v, %v", f, err)
	}

	if _, err := BuildWindows(WindowsOptions{Docs: []MSRCDoc{doc}}); err == nil {
		t.Fatal("a build without an inventory")
	}
}
