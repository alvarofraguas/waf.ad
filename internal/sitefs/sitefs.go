// Package sitefs reaches the files of a site tree by handle.
//
// The site tree is writable by the account an attacker holds after a web
// compromise, and the agent reads and changes it as root. A path that was
// checked by name can be something else by the time it is used: a parent
// directory swapped for a link out of the site, a file swapped for a link
// or for a FIFO whose open never returns. Everything here opens through an
// os.Root, which refuses to leave the site, opens without waiting, and
// looks at the descriptor it got. The caller then acts on that descriptor.
package sitefs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrNotPlain means the entry is not a regular file or a directory, or
// stopped being the one that was looked at before it was opened.
var ErrNotPlain = errors.New("sitefs: not a regular file or directory")

// ErrOutside means the path is not under the root, or leaves it through a
// link.
var ErrOutside = errors.New("sitefs: path is not under the root")

// Rel returns path relative to root. Both are cleaned by name only: no link
// is resolved here, that is the job of the open. The root itself is ".".
func Rel(root, path string) (string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(path) {
		return "", ErrOutside
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || !filepath.IsLocal(rel) {
		return "", ErrOutside
	}
	return rel, nil
}

func plain(m fs.FileMode) bool { return m.IsRegular() || m.IsDir() }

// escaped reports whether an error of os.Root says the name left the root.
// os keeps that error private; TestLinkOutOfRoot holds this to its text.
func escaped(err error) bool {
	return err != nil && strings.Contains(err.Error(), "path escapes")
}

func pathErr(op, name string, err error) error {
	if escaped(err) {
		err = ErrOutside
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// beforeOpen runs between the look at the name and the open, in tests.
var beforeOpen func(name string)

// In opens name, a path relative to r, which must be a regular file or a
// directory and not a link. flag is os.O_RDONLY, os.O_WRONLY or os.O_RDWR.
// The open does not wait (a FIFO does not hold it) and does not follow a
// link in the last element. The returned info is that of the descriptor,
// which is the entry that was looked at by name just before.
func In(r *os.Root, name string, flag int) (*os.File, fs.FileInfo, error) {
	before, err := r.Lstat(name)
	if err != nil {
		return nil, nil, pathErr("lstat", name, err)
	}
	if !plain(before.Mode()) {
		return nil, nil, pathErr("open", name, ErrNotPlain)
	}
	if beforeOpen != nil {
		beforeOpen(name)
	}
	f, err := r.OpenFile(name, flag|openFlags, 0)
	if err != nil {
		return nil, nil, pathErr("open", name, err)
	}
	return same(f, name, before)
}

// Path is In for a file that is under no site root, such as a server
// configuration file the operator named. Only the last element is guarded:
// it is not followed when it is a link, and the open does not wait.
func Path(path string, flag int) (*os.File, fs.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !plain(before.Mode()) {
		return nil, nil, pathErr("open", path, ErrNotPlain)
	}
	if beforeOpen != nil {
		beforeOpen(path)
	}
	f, err := os.OpenFile(path, flag|openFlags|noFollow, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			err = ErrNotPlain
		}
		return nil, nil, pathErr("open", path, err)
	}
	return same(f, path, before)
}

func same(f *os.File, name string, before fs.FileInfo) (*os.File, fs.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, pathErr("stat", name, err)
	}
	if !plain(info.Mode()) || !os.SameFile(before, info) {
		f.Close()
		return nil, nil, pathErr("open", name, ErrNotPlain)
	}
	return f, info, nil
}

// Open is In or Path: through root when path is under it, by its own name
// when root is "".
func Open(root, path string, flag int) (*os.File, fs.FileInfo, error) {
	if root == "" {
		return Path(path, flag)
	}
	rel, err := Rel(root, path)
	if err != nil {
		return nil, nil, pathErr("open", path, err)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	return In(r, rel, flag)
}

// ReadFile reads the regular file at path under root (or by its own name
// when root is ""), at most max bytes. A longer file is an error, and so
// is an empty root-relative path.
func ReadFile(root, path string, max int64) ([]byte, fs.FileInfo, error) {
	f, info, err := Open(root, path, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return nil, nil, pathErr("read", path, ErrNotPlain)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > max {
		return nil, nil, pathErr("read", path, errors.New("file too large"))
	}
	return data, info, nil
}

// Gone reports whether an error from this package means the entry changed
// or went away while the tree was read. A walker skips such an entry: the
// account that owns the tree must not be able to stop a whole pass.
func Gone(err error) bool {
	return errors.Is(err, ErrNotPlain) || errors.Is(err, ErrOutside) || errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)
}

// FS is a read-only fs.FS of the tree under r. Open gives a regular file or
// a directory and nothing else, as In does.
func FS(r *os.Root) fs.FS { return tree{r: r} }

// Dir is FS for a directory named by path. The root is opened for each
// Open, so the value holds no descriptor and needs no Close.
func Dir(path string) fs.FS { return tree{dir: path} }

type tree struct {
	r   *os.Root
	dir string
}

func (t tree) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	r := t.r
	if r == nil {
		var err error
		if r, err = os.OpenRoot(t.dir); err != nil {
			return nil, pathErr("open", name, err)
		}
		defer r.Close()
	}
	f, _, err := In(r, filepath.FromSlash(name), os.O_RDONLY)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Path = name
		}
		return nil, err
	}
	return f, nil
}
