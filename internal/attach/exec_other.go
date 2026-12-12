//go:build !unix

package attach

// SystemProgram returns the program to start for name. On Windows the
// supervisor's programs are found as the platform finds them.
func SystemProgram(name string) (string, error) { return name, nil }
