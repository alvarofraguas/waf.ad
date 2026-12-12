//go:build windows

package agent

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// aclDir is a directory held open for its access list.
type aclDir struct{ h windows.Handle }

// hostOpenACL is Env.OpenACL. The directory is opened as itself: a junction,
// a symbolic link or a mount point at the path is opened, not followed, and
// then refused. A link in a part above it is found by the handle's own
// path, which the system gives after every link was followed: it is the
// path that was asked for only when there was none.
func hostOpenACL(path string, write bool) (ACLHandle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if write {
		access |= windows.WRITE_DAC
	}
	h, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	final, err := finalPath(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if err := openedDir(path, final, info.FileAttributes); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &aclDir{h: h}, nil
}

// finalPath is the drive path of an open file with every link resolved.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

var (
	modadvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	procSDToStr = modadvapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
)

// daclSDDL serializes only the discretionary access list of sd ("D:...").
// (*windows.SECURITY_DESCRIPTOR).String() asks Windows for all sections (0xff),
// which includes O:... and G:... on Windows Server 2025 even for a DACL-only
// query.
func daclSDDL(sd *windows.SECURITY_DESCRIPTOR) (string, error) {
	var sddl *uint16
	r1, _, e1 := procSDToStr.Call(
		uintptr(unsafe.Pointer(sd)),
		1, // SDDL_REVISION_1
		uintptr(windows.DACL_SECURITY_INFORMATION),
		uintptr(unsafe.Pointer(&sddl)),
		0,
	)
	runtime.KeepAlive(sd)
	if r1 == 0 {
		return "", e1
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sddl)))
	return windows.UTF16PtrToString(sddl), nil
}

// DACL reads the access list on the handle.
func (d *aclDir) DACL() (string, error) {
	sd, err := windows.GetSecurityInfo(d.h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	return daclSDDL(sd)
}

// SetDACL writes the access list on the handle. sddl holds the explicit
// entries; the system puts the inherited ones back from the parent unless
// the list is protected.
func (d *aclDir) SetDACL(sddl string, protected bool) error {
	var info windows.SECURITY_INFORMATION = windows.DACL_SECURITY_INFORMATION
	if protected {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(d.h, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil)
}

func (d *aclDir) Close() error { return windows.CloseHandle(d.h) }

var (
	modwintrust                = windows.NewLazySystemDLL("wintrust.dll")
	procProvDataFromStateData  = modwintrust.NewProc("WTHelperProvDataFromStateData")
	procGetProvSignerFromChain = modwintrust.NewProc("WTHelperGetProvSignerFromChain")
)

// microsoftApplicationRoot makes the Microsoft root policy accept the roots
// Microsoft signs its applications with, beside those of Windows itself.
const microsoftApplicationRoot = 0x00020000

var errNotMicrosoft = errors.New("the signature is valid, but its signer does not lead to a Microsoft root")

// provSigner is CRYPT_PROVIDER_SGNR: one signer of a verified file, as the
// trust provider keeps it.
type provSigner struct {
	Size               uint32
	VerifyAsOf         windows.Filetime
	CertChainCount     uint32
	CertChain          uintptr
	SignerType         uint32
	Signer             uintptr
	Error              uint32
	CounterSignerCount uint32
	CounterSigners     uintptr
	ChainContext       *windows.CertChainContext
}

// hostSigned is Env.Signed: the file carries a signature Windows trusts,
// and the signer's certificate leads to a root of Microsoft. An update
// package signed by anybody else is not installed, whatever the host's
// stores trust. No window is shown and no revocation server is asked: the
// agent makes no outbound call. wusa.exe checks the package again when it
// installs it.
func hostSigned(path string) error { return verifySignature(path, true) }

// verifySignature checks the signature of a file and, with microsoft, the
// root of its signer.
func verifySignature(path string, microsoft bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := &windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: name,
	}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr == nil && microsoft {
		// The signer's chain belongs to the verification state and is read
		// before that state is closed.
		verr = microsoftSigner(data.StateData)
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	runtime.KeepAlive(file)
	runtime.KeepAlive(name)
	return verr
}

// microsoftSigner checks the first signer of a verified file against the
// Microsoft root policy of Windows.
func microsoftSigner(state windows.Handle) error {
	if state == 0 {
		return errNotMicrosoft
	}
	prov, _, _ := procProvDataFromStateData.Call(uintptr(state))
	if prov == 0 {
		return errNotMicrosoft
	}
	found, _, _ := procGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if found == 0 {
		return errNotMicrosoft
	}
	signer := *(**provSigner)(unsafe.Pointer(&found))
	if uintptr(signer.Size) < unsafe.Offsetof(signer.ChainContext)+unsafe.Sizeof(signer.ChainContext) || signer.ChainContext == nil {
		return errNotMicrosoft
	}
	for _, flags := range []uint32{0, microsoftApplicationRoot} {
		para := windows.CertChainPolicyPara{Flags: flags}
		para.Size = uint32(unsafe.Sizeof(para))
		status := windows.CertChainPolicyStatus{}
		status.Size = uint32(unsafe.Sizeof(status))
		if err := windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_MICROSOFT_ROOT, signer.ChainContext, &para, &status); err != nil {
			return err
		}
		if status.Error == 0 {
			return nil
		}
	}
	return errNotMicrosoft
}
