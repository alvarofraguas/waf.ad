package pack

import "regexp"

// The Windows installer kinds (SPEC.md section 11, review A3). Like apt and
// dnf each is one fixed argument template inside the agent; the pack names
// only the package and the version.
const (
	// InstallerWinget upgrades one winget package: Package is the package
	// id in the winget source and FixedVersion is the version to install.
	InstallerWinget = "winget"
	// InstallerMSU installs one Windows update: Package is the knowledge
	// base article ("KB" and its number). FixedVersion is what the snapshot
	// calls the fixed state (the build the update brings, or the article
	// again); the agent compares presence of the update, not that text.
	InstallerMSU = "msu"
)

func init() {
	installers[InstallerWinget] = true
	installers[InstallerMSU] = true
}

var (
	wingetIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_-]*(\.[A-Za-z0-9+_-]+){1,7}$`)
	kbRE       = regexp.MustCompile(`^KB[0-9]{6,8}$`)
	// wingetVersionRE is a version winget can be asked for as one argument.
	wingetVersionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_-]{0,63}$`)
)

// WindowsInstaller reports whether kind is a Windows installer kind.
func WindowsInstaller(kind string) bool {
	return kind == InstallerWinget || kind == InstallerMSU
}

// WindowsLine checks what a Windows snapshot line names beyond the plain
// names every line holds: a winget line is a publisher.package id and a
// version that starts with a digit, an msu line is one KB article. A line
// of another kind is not checked here.
func WindowsLine(s SnapshotLine) error {
	switch s.Installer {
	case InstallerWinget:
		if len(s.Package) > 128 || !wingetIDRE.MatchString(s.Package) {
			return invalid("snapshot line for %q: %q is not a winget package id", s.Product, s.Package)
		}
		if !wingetVersionRE.MatchString(s.FixedVersion) {
			return invalid("snapshot line for %q: %q is not a version winget can be asked for", s.Product, s.FixedVersion)
		}
	case InstallerMSU:
		if !kbRE.MatchString(s.Package) {
			return invalid("snapshot line for %q: %q is not a KB article (KB and its number)", s.Product, s.Package)
		}
		if !nameRE.MatchString(s.FixedVersion) {
			return invalid("snapshot line for %q: the fixed version is not a plain name", s.Product)
		}
	}
	return nil
}

// KBNumber returns the digits of a KB article name, or "" when it is not one.
func KBNumber(kb string) string {
	if !kbRE.MatchString(kb) {
		return ""
	}
	return kb[2:]
}
