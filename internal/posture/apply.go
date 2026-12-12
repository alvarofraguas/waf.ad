package posture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"web-edge-agent/internal/sitefs"
)

// ErrChanged means the path no longer matches the plan's record. Nothing was
// changed.
var ErrChanged = errors.New("posture: state differs from the plan's record; nothing changed")

// ErrUnsupported means this host cannot apply this type of plan.
var ErrUnsupported = errors.New("posture: plan type not supported on this host")

// Applier applies plans. It is the only writer in this package, and it
// starts no program: the front door and the service manager are reached
// through the functions the caller supplies.
type Applier struct {
	// Edge hands a rule to the front door.
	Edge func(EdgeFix) error
	// Reload reloads the named service after a configuration edit.
	Reload func(service string) error

	// Root is the site root. A path of a plan that is under it is reached
	// through it and never leaves it, whatever links the site's account
	// puts on the way. The agent always sets it.
	Root string

	// chown replaces the change of owner in tests.
	chown func(path string, uid, gid int) error
	// swap runs in tests around the open of a path, where the site's
	// account can swap what the name leads to.
	swap func(stage, path string)
}

// Apply carries out one plan. To undo it, apply p.Undo(). Deciding whether a
// plan may run (its Risk, the operator's approval) is the caller's job.
func (a Applier) Apply(p Plan) error {
	set := 0
	for _, ok := range []bool{p.Edge != nil, p.Perm != nil, p.ACL != nil, p.Edit != nil} {
		if ok {
			set++
		}
	}
	if set != 1 {
		return errors.New("posture: a plan carries exactly one change")
	}
	switch {
	case p.Type == PlanEdge && p.Edge != nil:
		if a.Edge == nil {
			return fmt.Errorf("%w: no front door", ErrUnsupported)
		}
		return a.Edge(*p.Edge)
	case p.Type == PlanPerm && p.Perm != nil:
		return a.perm(*p.Perm)
	case p.Type == PlanACL && p.ACL != nil:
		return a.acl(*p.ACL)
	case p.Type == PlanEdit && p.Edit != nil:
		return a.edit(*p.Edit)
	}
	return errors.New("posture: plan type does not match its change")
}

// open opens a path a plan names, for the change itself. Under Root it is
// reached through the root and cannot lead out of the site; anywhere it is
// opened without following a link put in its place and without waiting on
// a FIFO. What the caller then checks and changes is the descriptor, so the
// file that was checked is the file that is changed.
func (a Applier) open(path string, flag int) (*os.File, os.FileInfo, error) {
	root := a.Root
	if root != "" {
		if _, err := sitefs.Rel(root, path); err != nil {
			root = ""
		}
	}
	a.swapped("open", path)
	f, info, err := sitefs.Open(root, path, flag)
	if err != nil {
		if sitefs.Gone(err) && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s is not a file or directory", ErrChanged, path)
		}
		return nil, nil, err
	}
	a.swapped("opened", path)
	return f, info, nil
}

func (a Applier) swapped(stage, path string) {
	if a.swap != nil {
		a.swap(stage, path)
	}
}

func (a Applier) perm(c PermChange) error {
	f, info, err := a.open(c.Path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	ff := statFacts(c.Path, info)
	if !ff.unix {
		return ErrUnsupported
	}
	if ff.state() != c.Prior {
		return fmt.Errorf("%w: %s", ErrChanged, c.Path)
	}
	// A change of owner never leaves the file setuid to the new owner, nor
	// setgid to the new group, whatever the plan says.
	if c.New.Mode&0o4000 != 0 && c.New.UID != c.Prior.UID || c.New.Mode&0o2000 != 0 && c.New.GID != c.Prior.GID {
		return fmt.Errorf("posture: %s: a plan may not give a file a new owner and keep it setuid or setgid", c.Path)
	}
	if c.Prior.UID != c.New.UID || c.Prior.GID != c.New.GID {
		chown := a.chown
		if chown == nil {
			chown = func(_ string, uid, gid int) error { return f.Chown(uid, gid) }
		}
		if err := chown(c.Path, int(c.New.UID), int(c.New.GID)); err != nil {
			return err
		}
	}
	// The mode is set after the owner, because a change of owner clears
	// setuid and setgid. Both are set on the descriptor: a link put at the
	// path by now is not followed, it is not looked at.
	return f.Chmod(c.New.Mode.fileMode())
}

func (a Applier) edit(e ConfigEdit) error {
	if e.Service != "" && a.Reload == nil {
		return fmt.Errorf("%w: no way to reload %q", ErrUnsupported, e.Service)
	}
	if e.LineNo < 1 || strings.ContainsAny(e.Line+e.Replacement, "\r\n") {
		return errors.New("posture: an edit replaces one whole line")
	}
	// One descriptor for the check, the read and the write.
	f, info, err := a.open(e.File, os.O_RDWR)
	if err != nil {
		return err
	}
	defer f.Close()
	if !info.Mode().IsRegular() || info.Size() > maxConfig {
		return fmt.Errorf("%w: %s is not a regular configuration file", ErrChanged, e.File)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return err
	}
	if len(data) > maxConfig {
		return fmt.Errorf("%w: %s is not a regular configuration file", ErrChanged, e.File)
	}
	if sum(data) != e.SHA256 {
		return fmt.Errorf("%w: %s", ErrChanged, e.File)
	}
	off, n := 0, 1
	for ; n < e.LineNo; n++ {
		i := strings.IndexByte(string(data[off:]), '\n')
		if i < 0 {
			return fmt.Errorf("%w: %s", ErrChanged, e.File)
		}
		off += i + 1
	}
	rest := string(data[off:])
	if i := strings.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	}
	if strings.TrimSuffix(rest, "\r") != e.Line {
		return fmt.Errorf("%w: %s", ErrChanged, e.File)
	}
	out := make([]byte, 0, len(data)+len(e.Replacement))
	out = append(out, data[:off]...)
	out = append(out, e.Replacement...)
	out = append(out, data[off+len(e.Line):]...)
	if sum(out) != e.AfterSHA256 {
		return fmt.Errorf("%w: %s", ErrChanged, e.File)
	}
	// Written in place, so the file keeps its owner, mode and ACL.
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt(out, 0); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if e.Service != "" {
		if err := a.Reload(e.Service); err != nil {
			return fmt.Errorf("posture: %s was edited, but reloading %q failed: %w", e.File, e.Service, err)
		}
	}
	return nil
}

// acl replaces a DACL when the one in place matches the record. The path
// is opened as every plan's path is (open): under Root through the root,
// without following a link or a junction put in its place. The list is
// read, checked, written and read back on that one handle, never by name.
func (a Applier) acl(c ACLChange) error {
	want, ok := parseDACL(c.Prior)
	next, ok2 := parseDACL(c.New)
	if !ok || !ok2 {
		return errors.New("posture: the plan's ACL is not SDDL")
	}
	f, _, err := a.open(c.Path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	cur, err := readDACLOf(f)
	if err != nil {
		return err
	}
	have, ok := parseDACL(cur)
	if !ok || have.norm() != want.norm() {
		return fmt.Errorf("%w: %s", ErrChanged, c.Path)
	}
	if err := writeDACLOf(f, next); err != nil {
		return err
	}
	cur, err = readDACLOf(f)
	if err != nil {
		return err
	}
	if have, ok = parseDACL(cur); !ok || have.norm() != next.norm() {
		return fmt.Errorf("posture: the ACL of %s is not the planned one after the change", c.Path)
	}
	return nil
}
