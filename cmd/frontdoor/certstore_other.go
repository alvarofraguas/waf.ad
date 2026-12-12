//go:build !windows

package main

import (
	"fmt"
	"runtime"
)

// openCertStore: there is no certificate store to read on this platform.
// parse refuses the flags first; this is the same refusal for any other
// caller.
func openCertStore(storeName, string) (certStore, func() (thumbprint, error), error) {
	return nil, nil, fmt.Errorf("-cert-store needs Windows; on %s pass the certificate and key files with -cert and -certkey", runtime.GOOS)
}
