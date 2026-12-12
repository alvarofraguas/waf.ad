//go:build unix && !linux && !darwin

package agent

// renameNoReplace renames without replacing an entry at the new name: the
// new name is linked, which fails when it exists, and the old one removed.
func renameNoReplace(fromFd int, from string, toFd int, to string) error {
	return linkMove(fromFd, from, toFd, to)
}
