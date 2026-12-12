package codefix

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"web-edge-agent/internal/sitefs"
)

var (
	// ErrChanged means the file on disk is not the content the caller
	// expects: it changed between validation and Apply, or after Apply
	// and before Rollback. Nothing is written.
	ErrChanged = errors.New("codefix: file changed on disk")
	// ErrKept means the kept original is missing or is not the bytes that
	// were kept. Nothing is written.
	ErrKept = errors.New("codefix: kept original unusable")
	// ErrNotRestored means a write of a fix did not finish and the kept
	// original could not be put back either. The caller keeps the record
	// and calls Restore again.
	ErrNotRestored = errors.New("codefix: unfinished write not restored")
)

// Applied records one applied fix. It is plain data so the agent can store
// it with the case and roll back after a restart.
type Applied struct {
	// Root is the site root the file is under. Every read and write of the
	// file goes through it: a directory of the site swapped for a link out
	// of the site is not followed. A record from before the field existed
	// has none; the caller fills it in from the site.
	Root string `json:"root,omitempty"`
	// Path is the file that was fixed.
	Path string `json:"path"`
	// Kept is the copy of the original, outside the site.
	Kept string `json:"kept"`
	// Original and Patched are SHA-256 sums of the file before and after.
	Original string `json:"original_sha256"`
	Patched  string `json:"patched_sha256"`
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// maxFile bounds a read of a site file here: the largest result a diff may
// have (Validate).
const maxFile = 2 * MaxSource

// Apply replaces the file at path under root, whose content must be
// original, with patched. The original is first kept in keepDir, which
// must be outside the site so the web server cannot serve it. The
// replacement is atomic: the new content is written beside the file, given
// the file's mode and owner, and renamed over it. A reader sees the old
// file or the new one, never a part.
//
// On any error the file is as it was.
func Apply(root, path string, original, patched []byte, keepDir string) (Applied, error) {
	return ApplyWith(root, path, original, patched, keepDir, Replace)
}

// Writer replaces the content of the regular file at path, which is under
// root, with data, keeping its mode and owner. It reaches the file through
// root, never by its whole name.
type Writer func(root, path string, data []byte) error

// ApplyWith is Apply with the write made by write. The agent passes a
// writer that runs as the file's owner, so the site's file is never written
// as root (SPEC.md section 11.1). The original is kept by this process, and
// the result is read back here whoever wrote it.
//
// When the write fails and the original cannot be put back, the error holds
// ErrNotRestored and the record is returned with it, for Restore.
func ApplyWith(root, path string, original, patched []byte, keepDir string, write Writer) (Applied, error) {
	a, err := Begin(root, path, original, patched, keepDir)
	if err != nil {
		return Applied{}, err
	}
	if err := Finish(a, patched, write); err != nil {
		if errors.Is(err, ErrNotRestored) {
			return a, err
		}
		return Applied{}, err
	}
	return a, nil
}

// Begin is the first half of Apply: the file must hold original, and the
// original is kept in keepDir. Nothing under the site is written. The
// record it returns is what Restore needs to undo a write that does not
// finish, so the caller can store it before the first byte is written.
func Begin(root, path string, original, patched []byte, keepDir string) (Applied, error) {
	if !filepath.IsAbs(keepDir) {
		return Applied{}, fmt.Errorf("%w: keep directory is not absolute", ErrFile)
	}
	cur, err := read(root, path)
	if err != nil {
		return Applied{}, err
	}
	if !bytes.Equal(cur, original) {
		return Applied{}, ErrChanged
	}
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		return Applied{}, err
	}
	a := Applied{Root: root, Path: path, Original: sum(original), Patched: sum(patched)}
	a.Kept = filepath.Join(keepDir, sum([]byte(path))[:16]+"-"+a.Original[:16]+".orig")
	if err := writeKept(a.Kept, original); err != nil {
		return Applied{}, err
	}
	return a, nil
}

// Finish is the second half of Apply: patched is written over the file of a
// begun record and read back. When the write or the read-back fails,
// the kept original is put back at once, so a failed write does not leave
// the page changed. If that fails too, the error holds ErrNotRestored.
func Finish(a Applied, patched []byte, write Writer) error {
	if sum(patched) != a.Patched {
		return fmt.Errorf("%w: not the content the record was begun for", ErrChanged)
	}
	err := write(a.Root, a.Path, patched)
	if err == nil {
		err = wrote(a.Root, a.Path, patched)
	}
	if err == nil {
		return nil
	}
	if rerr := Restore(a, write); rerr != nil {
		return errors.Join(err, fmt.Errorf("%w: %v", ErrNotRestored, rerr))
	}
	return err
}

// Restore puts the kept original back after a write that did not finish,
// whatever the file holds now: a part of the agent's own write is not a
// change someone else made. A file that holds the original is left alone.
func Restore(a Applied, write Writer) error {
	kept, err := readKept(a)
	if err != nil {
		return err
	}
	if cur, err := read(a.Root, a.Path); err == nil && sum(cur) == a.Original {
		return nil
	}
	if err := write(a.Root, a.Path, kept); err != nil {
		return err
	}
	return wrote(a.Root, a.Path, kept)
}

// wrote reads path back and reports whether it holds data.
func wrote(root, path string, data []byte) error {
	got, err := read(root, path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return ErrChanged
	}
	return nil
}

// siteDir opens the directory of path through root: a directory on the way
// that is a link leaving root is refused. It returns the directory and the
// file's name in it.
func siteDir(root, path string) (*os.Root, string, error) {
	if root == "" || !filepath.IsAbs(path) {
		return nil, "", fmt.Errorf("%w: path is not absolute or has no site root", ErrFile)
	}
	rel, err := sitefs.Rel(root, path)
	if err != nil || rel == "." {
		return nil, "", fmt.Errorf("%w: path is not under the site root", ErrFile)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	d, err := r.OpenRoot(filepath.Dir(rel))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrFile, err)
	}
	return d, filepath.Base(rel), nil
}

// Replace is the Writer of this process: the content of path is replaced in
// one rename when the directory can be written, and in place when it
// cannot (the file's owner need not own its directory). Both go through
// the directory opened under root, and a link in the file's place is
// refused.
func Replace(root, path string, data []byte) error {
	d, name, err := siteDir(root, path)
	if err != nil {
		return err
	}
	defer d.Close()
	fi, err := d.Lstat(name)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrFile)
	}
	err = replace(d, name, data, fi)
	if !errors.Is(err, os.ErrPermission) {
		return err
	}
	// The open does not follow a link and does not wait on a FIFO, and the
	// file opened is the one that was looked at, not something put there
	// in between.
	f, now, err := sitefs.In(d, name, os.O_WRONLY)
	if err != nil {
		if errors.Is(err, sitefs.ErrNotPlain) {
			return ErrChanged
		}
		return err
	}
	if !now.Mode().IsRegular() || !os.SameFile(fi, now) {
		f.Close()
		return ErrChanged
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return err
	}
	return writeSync(f, data)
}

// Rollback restores the original of an applied fix, byte-identical, with the
// mode and owner the file has now. It is safe to call twice.
//
// If the file is neither the applied fix nor the original, someone changed
// it after the fix and Rollback returns ErrChanged without writing: the
// caller opens a needs_help case rather than overwrite that change.
func Rollback(a Applied) error { return RollbackWith(a, Replace) }

// RollbackWith is Rollback with the write made by write.
func RollbackWith(a Applied, write Writer) error {
	kept, err := readKept(a)
	if err != nil {
		return err
	}
	cur, err := read(a.Root, a.Path)
	if err != nil {
		return err
	}
	switch sum(cur) {
	case a.Original:
		return nil
	case a.Patched:
		if err := write(a.Root, a.Path, kept); err != nil {
			return err
		}
		return wrote(a.Root, a.Path, kept)
	}
	return ErrChanged
}

// readKept reads the kept original of a record and checks it.
func readKept(a Applied) ([]byte, error) {
	kept, err := os.ReadFile(a.Kept)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKept, err)
	}
	if sum(kept) != a.Original {
		return nil, fmt.Errorf("%w: checksum", ErrKept)
	}
	return kept, nil
}

// read returns the content of the regular file at path under root. The
// file is opened once through root, without following a link in its place
// and without waiting (a FIFO put there would hold a plain open for ever),
// it is looked at on the descriptor, and at most maxFile bytes come from
// that descriptor: what was checked is what is read.
func read(root, path string) ([]byte, error) {
	d, name, err := siteDir(root, path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	f, info, err := sitefs.In(d, name, os.O_RDONLY)
	if err != nil {
		if errors.Is(err, sitefs.ErrNotPlain) || errors.Is(err, sitefs.ErrOutside) {
			return nil, fmt.Errorf("%w: not a regular file", ErrFile)
		}
		return nil, err
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("%w: size", ErrFile)
	}
	return data, nil
}

// writeKept stores the original where only the agent reads it.
func writeKept(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kept-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := writeSync(tmp, data); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// tempName is a name for the new content beside the file.
func tempName() string {
	var b [8]byte
	rand.Read(b[:])
	return ".wea-fix-" + hex.EncodeToString(b[:])
}

// replace swaps the content of name in the directory d for data in one
// rename, keeping the mode and owner in fi. The new file is made in d, its
// owner and mode are set on its descriptor, and the rename names both
// entries in d.
func replace(d *os.Root, name string, data []byte, fi os.FileInfo) error {
	tmpName := tempName()
	tmp, err := createTemp(d, tmpName)
	if err != nil {
		return err
	}
	defer func() {
		// The name is gone after the rename; before it, it is ours.
		if left, err := d.Lstat(tmpName); err == nil && left.Mode().IsRegular() {
			d.Remove(tmpName)
		}
	}()
	// Owner first: changing the owner can clear mode bits.
	if err := keepOwner(d, name, tmp, fi); err != nil {
		tmp.Close()
		return fmt.Errorf("codefix: keeping the owner: %w", err)
	}
	const bits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if err := tmp.Chmod(fi.Mode() & bits); err != nil {
		tmp.Close()
		return err
	}
	if err := writeSync(tmp, data); err != nil {
		return err
	}
	if err := d.Rename(tmpName, name); err != nil {
		return err
	}
	if dir, err := d.Open("."); err == nil {
		dir.Sync() // best effort: not every system syncs a directory
		dir.Close()
	}
	return nil
}

// writeSync writes data, flushes it to disk and closes the file.
func writeSync(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
