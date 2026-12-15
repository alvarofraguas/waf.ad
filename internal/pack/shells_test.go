package pack

import "testing"

func TestParseShellShape(t *testing.T) {
	for _, ok := range []string{
		"cmd.exe /c ping -n 1 {value}",
		"sh -c ping -c 1 {value}",
		"convert -resize 200x200 in.png {value}",
		"python3 /opt/app/report.py --day {value}",
		"cmd.exe /c ver",
	} {
		if _, err := ParseShellShape(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"cmd.exe",
		"cmd.exe /c",
		"sh -c {value}",
		"cmd.exe /c {value}",
		"python3 {value}",
		"convert {value} -resize 200x200 out.png",
		"bash -l --login",
		"/bin/sh -c ping {value}",
		`C:\Windows\System32\cmd.exe /c ping {value}`,
		"sh -c ping {host}",
		"sh -c ping x{value}",
		"sh -c ping \x01",
	} {
		if _, err := ParseShellShape(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestShellShapeMatch(t *testing.T) {
	win, err := ParseShellShape("cmd.exe /c ping -n 1 {value}")
	if err != nil {
		t.Fatal(err)
	}
	nix, err := ParseShellShape("dash -c ping -c 1 {value}")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		shape   ShellShape
		program string
		argv    []string
		fold    bool
		want    bool
	}{
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host-1.example.test`}, true, true},
		{win, "CMD.EXE", []string{`cmd.exe /C ping -n 1 2001:db8::1`}, true, true},
		{win, "cmd.exe", []string{`"C:\Windows\System32\cmd.exe"  /c  ping -n 1 192.0.2.7`}, true, true},
		// No value, a second command, an option in the value's place.
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 `}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host&ver`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host & ver`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host|more`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 -t`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 /t`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 "host"`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 %COMSPEC%`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host^`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe"/c ping -n 1 host`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe /c ping -n 1 host`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 2 host`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /k ping -n 1 host`}, true, false},
		{win, "powershell.exe", []string{`"cmd.exe" /c ping -n 1 host`}, true, false},
		{win, "cmd.exe", []string{`"cmd.exe" /c ping -n 1 host extra`}, true, false},
		// Case counts where the system says it does.
		{win, "cmd.exe", []string{`cmd.exe /C ping -n 1 host`}, false, false},

		{nix, "dash", []string{"sh", "-c", "ping -c 1 host.example.test"}, false, true},
		{nix, "dash", []string{"sh", "-c", "ping", "-c", "1", "192.0.2.7"}, false, true},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 host; id"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 host;id"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 $(id)"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 `id`"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 host\nid"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 ../x"}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1 host", ""}, false, false},
		{nix, "dash", []string{"sh", "-c", "ping -c 1"}, false, false},
		{nix, "dash", []string{"sh"}, false, false},
		{nix, "dash", nil, false, false},
		{nix, "bash", []string{"sh", "-c", "ping -c 1 host"}, false, false},
	}
	for _, c := range cases {
		if got := c.shape.Match(c.program, c.argv, c.fold); got != c.want {
			t.Errorf("%s %q: %v, want %v", c.program, c.argv, got, c.want)
		}
	}
}

func TestShellShapeExtended(t *testing.T) {
	win, _ := ParseShellShape("cmd.exe /c ping -n 1 {value}")
	fixed, _ := ParseShellShape("cmd.exe /c ver")
	for line, want := range map[string]bool{
		`"cmd.exe" /c ping -n 1 host`:       false, // the entry itself
		`"cmd.exe" /c ping -n 1 `:           false, // run with no value
		`"cmd.exe" /c ping -n 1 host&ver`:   true,
		`"cmd.exe" /c ping -n 1 host & ver`: true,
		`"cmd.exe" /c ping -n 1 host extra`: true,
		`"cmd.exe" /c ping -n 1 -t`:         true,
		`"cmd.exe" /c ping -n 1 "host"`:     false, // one value, quoted by the page
		`"cmd.exe" /c ping -n 1 "host&ver"`: true,
		`"cmd.exe" /c ping -n 1 "-t"`:       true,
		`"cmd.exe" /c whoami`:               false, // another command altogether
		`"cmd.exe" /c ping -n 2 host`:       false,
	} {
		if got := win.Extended("cmd.exe", []string{line}, true); got != want {
			t.Errorf("%s: %v, want %v", line, got, want)
		}
	}
	if win.Extended("powershell.exe", []string{`"cmd.exe" /c ping -n 1 host&ver`}, true) {
		t.Error("another program")
	}
	// An entry with no value has no place for a request's text.
	if fixed.Extended("cmd.exe", []string{`"cmd.exe" /c ver & dir`}, true) {
		t.Error("an entry with no value")
	}
}
