//go:build !unix && !windows

package posture

import (
	"io/fs"
	"os"
)

func statFacts(_ string, info fs.FileInfo) facts { return facts{mode: info.Mode()} }

func readDACLOf(*os.File) (string, error) { return "", ErrUnsupported }

func writeDACLOf(*os.File, dacl) error { return ErrUnsupported }
