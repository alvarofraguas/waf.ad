package main

import (
	"fmt"
	"os"

	stamp "web-edge-agent/internal/build"
)

// "packsnap -version" prints the version stamp the binary was linked with
// (internal/build) and does nothing else: no flag is parsed and no file is
// opened. scripts/release.sh checks this line on every program it builds.
func init() {
	if stamp.IsVersionArg(os.Args) {
		fmt.Println(stamp.Line("packsnap"))
		os.Exit(0)
	}
}
