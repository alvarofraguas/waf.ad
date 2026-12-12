// Package build holds the version stamp of the binaries and the hash of a
// program file. The stamp is set when the binaries are linked:
//
//	go build -ldflags "-X web-edge-agent/internal/build.Version=1.0.3" ./cmd/agent ./cmd/frontdoor ./cmd/attach
//
// A binary built without it says "dev".
package build

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"runtime"
)

// Version is the stamp the linker sets. Read it through Stamp.
var Version = "dev"

// maxStamp is the longest stamp the heartbeat carries.
const maxStamp = 64

// Stamp returns the version stamp as plain bounded text: letters, digits and
// ". _ + -" only, at most 64 bytes. A stamp with nothing left is "dev".
func Stamp() string { return clean(Version) }

func clean(v string) string {
	out := make([]byte, 0, len(v))
	for _, c := range []byte(v) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '+', c == '-':
			out = append(out, c)
		}
		if len(out) == maxStamp {
			break
		}
	}
	if len(out) == 0 {
		return "dev"
	}
	return string(out)
}

// Line is what "-version" prints for one program.
func Line(program string) string {
	return program + " " + Stamp() + " " + runtime.GOOS + "/" + runtime.GOARCH
}

// IsVersionArg reports whether the command line (os.Args) asks only for the
// version.
func IsVersionArg(args []string) bool {
	return len(args) == 2 && (args[1] == "-version" || args[1] == "--version")
}

// HashFile returns the lower-case hex SHA-256 of a file.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashText returns the lower-case hex SHA-256 of a text.
func HashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
