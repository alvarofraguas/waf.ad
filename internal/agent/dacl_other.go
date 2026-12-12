//go:build !windows

package agent

import "errors"

var errNoDACL = errors.New("access lists are read and written on Windows only")

func hostOpenACL(string, bool) (ACLHandle, error) { return nil, errNoDACL }

func hostSigned(string) error {
	return errors.New("package signatures are checked on Windows only")
}
