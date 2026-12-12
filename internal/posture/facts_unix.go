//go:build unix

package posture

import (
	"io/fs"
	"os"
	"syscall"
)

func statFacts(_ string, info fs.FileInfo) facts {
	f := facts{mode: info.Mode()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		f.unix, f.uid, f.gid = true, st.Uid, st.Gid
	}
	return f
}

func readDACLOf(*os.File) (string, error) { return "", ErrUnsupported }

func writeDACLOf(*os.File, dacl) error { return ErrUnsupported }
