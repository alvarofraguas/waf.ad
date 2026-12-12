package attach

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Exec runs commands on the host. Each is started directly with its
// arguments; there is no shell. A program named without a path (nft, ip) is
// found in the system directories, never through PATH (S-56).
type Exec struct{}

// Run starts the program and waits for it.
func (Exec) Run(ctx context.Context, c Command) error {
	if len(c.Argv) == 0 {
		return fmt.Errorf("attach: empty command")
	}
	path, err := SystemProgram(c.Argv[0])
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path, c.Argv[1:]...)
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(out))
		if len(text) > 300 {
			text = text[:300]
		}
		return fmt.Errorf("%w: %s", err, text)
	}
	return nil
}
