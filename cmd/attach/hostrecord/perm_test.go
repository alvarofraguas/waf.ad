package hostrecord

import (
	"os"
	"runtime"
)

// permIs says whether a file's permission bits are want. Windows keeps no
// such bits (access is the file's access list, which the installers set; Go
// reports 0666 or 0444), so there it is always true.
func permIs(m os.FileMode, want os.FileMode) bool {
	return runtime.GOOS == "windows" || m.Perm() == want
}
