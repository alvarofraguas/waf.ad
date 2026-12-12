//go:build windows

package agent

import "os"

func fileInode(_ os.FileInfo) uint64 { return 0 }
