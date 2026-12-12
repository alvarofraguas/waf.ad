//go:build !unix

package agent

import (
	"context"
	"errors"

	"web-edge-agent/internal/codefix"
)

// VerbWriteFix is the command a Linux agent starts as the owner of a site
// file. It exists on every platform so the command line is the same.
const VerbWriteFix = "writefix"

// hostWriteAs is Env.WriteAs on Windows. The agent has no credential of the
// site's account to act as, so the write is made by the agent, through the
// site root: no directory of the site that was swapped for a link or a
// junction is followed, and the replacement takes the owner, group and
// access list of the file it replaces on its handle (internal/codefix).
func hostWriteAs(_ context.Context, root, path string, _, _ int, data []byte) error {
	return codefix.Replace(root, path, data)
}

// hostCheckAs is nil here: there is no other account's identity to run a
// syntax check as, and it runs through the runner, with its time limit.
var hostCheckAs func(ctx context.Context, argv []string, uid, gid int) error

func hostLookupUser(string) (uint32, []uint32, error) {
	return 0, nil, errors.New("accounts are named by SID on this platform")
}

// WriteFix is not used on this platform.
func WriteFix(string, string, []byte) error {
	return errors.New("writefix is not used on this platform")
}
