package main

import (
	"fmt"
	"os"

	"web-edge-agent/internal/build"
)

// "frontdoor -version" prints the version stamp the binary was linked with
// (internal/build) and does nothing else: no flag is parsed, no file is
// opened and no listener is started.
func init() {
	if build.IsVersionArg(os.Args) {
		fmt.Println(build.Line("frontdoor"))
		os.Exit(0)
	}
}
