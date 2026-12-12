package service

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestParseLimits(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	l, err := ParseLimits(env(nil))
	if err != nil || l != (Limits{}) {
		t.Fatalf("no value: %+v %v", l, err)
	}
	l, err = ParseLimits(env(map[string]string{EnvMemoryMax: "536870912", EnvCPUQuota: "50"}))
	if err != nil || l.MemoryMax != 512<<20 || l.CPUPercent != 50 {
		t.Fatalf("the SPEC caps: %+v %v", l, err)
	}
	// A value that is not a cap is an error, never "no cap".
	for _, bad := range []map[string]string{
		{EnvMemoryMax: "512M"}, {EnvMemoryMax: "0"}, {EnvMemoryMax: "-1"}, {EnvMemoryMax: "1048576"}, {EnvMemoryMax: " 536870912"},
		{EnvCPUQuota: "0"}, {EnvCPUQuota: "50%"}, {EnvCPUQuota: "0.5"}, {EnvCPUQuota: "+50"}, {EnvCPUQuota: "99999999"},
	} {
		if l, err := ParseLimits(env(bad)); err == nil {
			t.Errorf("%v was read as %+v", bad, l)
		}
	}
}

func TestCPURate(t *testing.T) {
	for _, c := range []struct {
		percent    uint32
		processors int
		want       uint32
	}{
		{50, 1, 5000}, // half of the one core
		{50, 4, 1250}, // half of one core of four
		{50, 64, 78},
		{100, 2, 5000},
		{400, 2, 10000}, // never more than everything
		{1, 256, 1},     // never zero, which the job object refuses
		{50, 0, 5000},
	} {
		if got := cpuRate(c.percent, c.processors); got != c.want {
			t.Errorf("cpuRate(%d%%, %d processors) = %d, want %d", c.percent, c.processors, got, c.want)
		}
	}
}

// The Windows installer gives the front door the caps of SPEC.md section 16
// in the two values this package reads, before the service is started.
func TestWindowsInstallerSetsTheCaps(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "windows", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{EnvMemoryMax + "=", EnvCPUQuota + "="} {
		if !strings.Contains(text, want) {
			t.Errorf("install.ps1 does not write %s", want)
		}
	}
	door := regexp.MustCompile(`Set-ServiceCaps -Name \$door\.Name -MemoryBytes (\d+) -CpuPercent (\d+)`).FindStringSubmatch(text)
	if door == nil || door[1] != "536870912" || door[2] != "50" {
		t.Fatalf("the front door's caps in install.ps1: %v, want 536870912 bytes and 50%%", door)
	}
	caps := strings.Index(text, "Set-ServiceCaps -Name $door.Name")
	start := strings.Index(text, "foreach ($service in $doorServices) { Start-Service")
	if start < 0 || caps > start {
		t.Error("the caps are written after the front door services are started")
	}
}
