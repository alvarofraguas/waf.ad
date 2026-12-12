//go:build windows

package posture

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"

	"web-edge-agent/internal/sitefs"
)

// statFacts reads the DACL of a path. Mode bits mean nothing on Windows and
// are not used. The list is read on a handle, and only when that handle is
// the entry info describes. A file another program holds open without
// sharing cannot be opened for reading; its list is read by name, as the
// scan did before. That read only proposes a plan: applying one checks the
// list again on a handle (Applier.acl).
func statFacts(path string, info fs.FileInfo) facts {
	f := facts{mode: info.Mode()}
	h, now, err := sitefs.Path(path, os.O_RDONLY)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			if sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
				f.sddl = sd.String()
			}
		}
		return f
	}
	defer h.Close()
	if !os.SameFile(info, now) {
		return f
	}
	if s, err := readDACLOf(h); err == nil {
		f.sddl = s
	}
	return f
}

// readDACLOf reads the DACL of an open file or directory.
func readDACLOf(f *os.File) (string, error) {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	return sd.String(), nil
}

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// reopen opens the file behind f again, with access: the same file
// object, not a path looked up again.
func reopen(f *os.File, access uint32) (windows.Handle, error) {
	r, _, err := procReOpenFile.Call(f.Fd(), uintptr(access),
		uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE),
		uintptr(windows.FILE_FLAG_BACKUP_SEMANTICS))
	h := windows.Handle(r)
	if h == windows.InvalidHandle || h == 0 {
		return windows.InvalidHandle, &os.PathError{Op: "reopen", Path: f.Name(), Err: err}
	}
	return h, nil
}

// writeDACLOf sets the DACL of an open file or directory, on a handle to
// the same file with the right to do it. A protected DACL is written
// whole. An unprotected one is written without its inherited entries, and
// the system puts those back from the parent.
func writeDACLOf(f *os.File, d dacl) error {
	var info windows.SECURITY_INFORMATION = windows.DACL_SECURITY_INFORMATION
	if d.protected() {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
		d = d.explicit()
	}
	sd, err := windows.SecurityDescriptorFromString(d.String())
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	h, err := reopen(f, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil)
}
