//go:build !unix

package agent

import "os"

// fileOwner is not known here. On Windows a file keeps its security
// descriptor when it is moved inside one volume.
func fileOwner(os.FileInfo) (uid, gid int) { return -1, -1 }

func restoreOwner(string, int, int) error { return nil }
