package agent

import "runtime"

// absPath gives a fixture path that is absolute on this system: on Windows
// "/srv/x" has no volume and is not absolute, so it gets "C:" in front. The
// slashes stay as they are, which Windows accepts and JSON needs no escape for.
func absPath(p string) string {
	if runtime.GOOS == "windows" {
		return "C:" + p
	}
	return p
}
