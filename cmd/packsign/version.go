package main

import (
	"fmt"
	"os"

	"web-edge-agent/internal/build"
)

// "packsign -version" prints the version stamp the binary was linked with
// (internal/build) and does nothing else: no flag is parsed and no file is
// opened. scripts/release.sh checks this line on every program it builds.
func init() {
	if build.IsVersionArg(os.Args) {
		fmt.Println(build.Line("packsign"))
		os.Exit(0)
	}
}
