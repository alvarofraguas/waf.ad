package posture

import "io/fs"

// facts are what the filesystem says about one path.
type facts struct {
	mode fs.FileMode
	// unix is true when mode, uid and gid are real. On Windows they are
	// not, and sddl holds the DACL instead.
	unix     bool
	uid, gid uint32
	sddl     string
}

func (f facts) state() PermState { return PermState{Mode: modeOf(f.mode), UID: f.uid, GID: f.gid} }
