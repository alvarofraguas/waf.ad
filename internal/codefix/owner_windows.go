//go:build windows

package codefix

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"web-edge-agent/internal/sitefs"
)

// createTemp makes the file for the new content in the directory d, by
// name relative to d's handle, never by a whole path. The handle carries
// the rights to give the file the security descriptor of the one it
// replaces (keepOwner). The name must not exist, and a reparse point is
// not followed.
func createTemp(d *os.Root, name string) (*os.File, error) {
	dir, err := d.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	uname, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(dir.Fd()),
		ObjectName:    uname,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h,
		windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.DELETE|windows.SYNCHRONIZE,
		&oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT,
		0, 0)
	if err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			err = st.Errno()
		}
		return nil, &os.PathError{Op: "create", Path: name, Err: err}
	}
	return os.NewFile(uintptr(h), name), nil
}

// keepOwner gives the new file the owner, group and access list of the file
// it replaces. A file created beside it would otherwise take only what the
// directory hands down. Both are reached by handle: the file replaced is
// opened in d and must be the one that was looked at.
func keepOwner(d *os.Root, name string, tmp *os.File, fi os.FileInfo) error {
	orig, info, err := sitefs.In(d, name, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer orig.Close()
	if !os.SameFile(fi, info) {
		return ErrChanged
	}
	info2 := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION |
		windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	sd, err := windows.GetSecurityInfo(windows.Handle(orig.Fd()), windows.SE_FILE_OBJECT, info2)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	group, _, err := sd.Group()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if control, _, err := sd.Control(); err == nil && control&windows.SE_DACL_PROTECTED != 0 {
		info2 |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(windows.Handle(tmp.Fd()), windows.SE_FILE_OBJECT, info2, owner, group, dacl, nil)
}
