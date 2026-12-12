//go:build unix

package attach

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// systemDirs are where nft and ip are installed, in the order they are
// searched. PATH is not: the supervisor runs them as root, and a directory
// of its environment is not a place to take a program from (S-56).
var systemDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// SystemProgram returns the program to start for name: an absolute path as
// it is, a bare name from the system directories.
func SystemProgram(name string) (string, error) { return lookSystem(name, systemDirs) }

func lookSystem(name string, dirs []string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	if name == "" || strings.ContainsRune(name, '/') {
		return "", fmt.Errorf("attach: program %q is not a bare name or an absolute path", name)
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("attach: %s is in none of %s", name, strings.Join(dirs, ", "))
}
