//go:build windows

package agent

import (
	"errors"

	"golang.org/x/sys/windows"
)

// heldSDDL is the access list of a held file: SYSTEM and Administrators
// only, not inherited.
const heldSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// holdFile makes a quarantined file the agent's: its owner becomes SYSTEM
// (or BUILTIN\Administrators when called by an elevated administrator without
// SeRestorePrivilege) and its access list SYSTEM and Administrators only, so
// the site's account keeps no owner's right to change the list again. The
// owner, group and list it had are returned as SDDL for restore. The file is
// named in the quarantine directory, which the site's account cannot enter.
func holdFile(path string) (string, error) {
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION |
		windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info)
	if err != nil {
		return "", err
	}
	was := sd.String()
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return was, err
	}
	held, err := windows.SecurityDescriptorFromString(heldSDDL)
	if err != nil {
		return was, err
	}
	dacl, _, err := held.DACL()
	if err != nil {
		return was, err
	}
	flags := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION |
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, system, nil, dacl, nil)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		admins, aerr := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if aerr == nil {
			err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, admins, nil, dacl, nil)
		}
	}
	return was, err
}

// releaseHeld gives a held file the owner, group and access list it had.
// When the system will not set the old owner, the access list still comes
// back: the site's account can use the file as before.
func releaseHeld(path string, k *containment) error {
	if k.SD == "" {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(k.SD)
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
	// The list is set whole and protected, while the file is still in the
	// quarantine directory: entries it had inherited from the site's
	// directory are kept as they were, not replaced by what the quarantine
	// directory would hand down. Its access is what it was before.
	daclInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		daclInfo|windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION, owner, group, dacl, nil)
	if err != nil {
		err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, daclInfo, nil, nil, dacl, nil)
	}
	return err
}
