package main

import (
	"fmt"
	"os"

	"web-edge-agent/internal/build"
)

// "attach -version" prints the version stamp the binary was linked with
// (internal/build) and does nothing else: nothing on the host is read or
// changed.
func init() {
	if build.IsVersionArg(os.Args) {
		fmt.Println(build.Line("attach"))
		os.Exit(0)
	}
}
