//go:build unix

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"web-edge-agent/internal/codefix"
)

// VerbWriteFix is the hidden command "agent run" starts as the owner of a
// site file to write a code fix: "agent writefix ROOT PATH", the new
// content on standard input. The file is reached through the site root.
const VerbWriteFix = "writefix"

// hostWriteAs is Env.WriteAs on a real host. The agent is root; the file
// belongs to the site's account. The write is made by a child process that
// has only that account's identity, so a link or a directory the site's
// account controls cannot turn the write into a write as root. When the
// agent already is that account, or the file is root's own, there is no
// identity to drop to and the write is made here.
func hostWriteAs(ctx context.Context, root, path string, uid, gid int, data []byte) error {
	if uid < 0 || gid < 0 {
		return errors.New("the owner of the file is not known")
	}
	if os.Geteuid() != 0 || uid == 0 {
		if os.Geteuid() != uid {
			return fmt.Errorf("the file belongs to uid %d and the agent cannot write as that account", uid)
		}
		return codefix.Replace(root, path, data)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, VerbWriteFix, root, path)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("writing as uid %d: %w: %s", uid, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}

// checkTime bounds a syntax check. A checker reads one file; one that runs
// longer is stopped and the check fails.
var checkTime = time.Minute

// hostCheckAs is Env.CheckAs on a real host: the checker runs with only the
// identity uid:gid, no supplementary groups, an empty environment but for
// PATH and HOME, and a time limit. It never runs as root: an agent that is
// root refuses uid 0, and one that is not root runs it only as itself.
func hostCheckAs(ctx context.Context, argv []string, uid, gid int) error {
	if len(argv) == 0 {
		return errors.New("empty command")
	}
	if uid < 0 || gid < 0 {
		return errors.New("the account to run the check as is not known")
	}
	if uid == 0 {
		return errors.New("the syntax check does not run as root")
	}
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/"}
	cmd.Dir = "/"
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}
	} else if os.Geteuid() != uid {
		return fmt.Errorf("the check is for uid %d and the agent cannot run as that account", uid)
	}
	// The whole process group goes when the time is up: a checker that
	// started children does not leave them behind.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("the syntax check did not finish in %s", checkTime)
	}
	if err != nil {
		text := strings.TrimSpace(string(out))
		if len(text) > 300 {
			text = text[:300]
		}
		return fmt.Errorf("%w: %s", err, text)
	}
	return nil
}

func hostLookupUser(name string) (uint32, []uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, nil, err
	}
	var gids []uint32
	ids, _ := u.GroupIds()
	for _, g := range append([]string{u.Gid}, ids...) {
		if n, err := strconv.ParseUint(g, 10, 32); err == nil {
			gids = append(gids, uint32(n))
		}
	}
	return uint32(uid), gids, nil
}

// WriteFix is "agent writefix ROOT PATH": it replaces the content of the
// regular file at path, reached through the site root, with what it reads,
// as the account it was started as. It refuses to run as root.
func WriteFix(root, path string, data []byte) error {
	if os.Geteuid() == 0 {
		return errors.New("writefix does not run as root")
	}
	return codefix.Replace(root, path, data)
}
