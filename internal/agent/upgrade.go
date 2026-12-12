package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	"web-edge-agent/internal/pack"
)

// "agent upgrade -sha256 HEX FILE" replaces the agent's own program with a
// file the operator already put on the host, and puts the previous program
// back when the new one does not run. The agent downloads nothing: FILE is
// local, and HEX is the SHA-256 the build host printed, which reaches the
// operator by another path than the file.
//
// Order: hash FILE and compare; copy it beside the installed program and
// hash the copy; run the copy once ("status") to see that it starts on this
// host; keep the installed program as PROGRAM.prev; move the copy into
// place; record the new hash in the integrity record; restart the agent and
// the notifier through the service manager (systemd units, or the scheduled
// tasks on Windows); then check. The check: "PROGRAM status" answers and
// says the agent is running, the running agent reports the new hash, and it
// is the same process before and after the settle time.
//
// A failed check puts PROGRAM.prev back, restarts and checks again. A
// refusal before the move changes nothing on the host. Cases, the pack in
// force and the keyring are in the agent's directory and are not touched.

// UpgradeError is an upgrade that changed the host and did not end with the
// new program running. Code is the exit status: 3 the new program failed
// and the previous one is running again; 4 the previous one does not pass
// the check either.
type UpgradeError struct {
	Code int
	Err  error
}

func (e *UpgradeError) Error() string { return e.Err.Error() }
func (e *UpgradeError) Unwrap() error { return e.Err }

// Upgrader is one run of "agent upgrade".
type Upgrader struct {
	Env *Env
	// Dir is the agent's directory.
	Dir string
	// Target is the installed program. Empty means the program that runs.
	Target string
	// Settle is how long the restarted agent must stay the same process.
	Settle time.Duration
	Out    io.Writer
	// Sig is the path to a detached ed25519 release signature.
	Sig string
	// Version is the version stamp the signature covers.
	Version string
	// Arch is the GOOS/GOARCH the signature covers.
	Arch string
	// HostArch overrides the host's GOOS/GOARCH for testing. Empty means
	// Env.GOOS + "/" + runtime.GOARCH.
	HostArch string
	// InstalledVer overrides build.Stamp() for testing.
	InstalledVer string
	// Manifest is the release's SHA256SUMS, with SHA256SUMS.sig beside it.
	// When set, the signature must verify with the keyring and the manifest
	// must list the new program; then each program installed beside the
	// agent (front door, attach) whose hash it lists is recorded in the
	// integrity record as well.
	Manifest string
}

const (
	agentUnit  = "wea-agent.service"
	notifyUnit = "wea-notify.service"
	// The Windows services install-agent.ps1 registers.
	agentService  = "wea-agent"
	notifyService = "wea-notify"
	upgradePause  = 2 * time.Second
	// DefaultSettle is the settle time when none is given.
	DefaultSettle = 10 * time.Second
)

func (u *Upgrader) say(format string, args ...any) {
	if u.Out != nil {
		fmt.Fprintf(u.Out, format+"\n", args...)
	}
}

func (u *Upgrader) sleep(ctx context.Context, d time.Duration) {
	if u.Env.Sleep != nil {
		u.Env.Sleep(d)
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (u *Upgrader) target() (string, error) {
	target := u.Target
	if target == "" {
		target = u.Env.executable()
	}
	if target == "" || !filepath.IsAbs(target) {
		return "", errors.New("the installed program was not found")
	}
	if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not an installed program", target)
	}
	return target, nil
}

// copyProgram writes src to dst, mode 0755, and syncs it.
func copyProgram(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(dst, 0o755)
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

// restart restarts the agent and then the notifier through the service
// manager.
func (u *Upgrader) restart(ctx context.Context) error {
	run := func(cmds ...attach.Command) error {
		for _, c := range cmds {
			if err := u.Env.Runner.Run(ctx, c); err != nil && !c.MayFail {
				return fmt.Errorf("%s: %w", strings.Join(c.Argv, " "), err)
			}
		}
		return nil
	}
	switch u.Env.GOOS {
	case "linux":
		return run(attach.Command{Argv: []string{"systemctl", "restart", agentUnit}},
			attach.Command{Argv: []string{"systemctl", "restart", notifyUnit}})
	case "windows":
		// The two programs are Windows services. "net stop" returns when
		// the service has stopped; /y also stops what depends on it. A
		// service that is not running makes it fail, which is not an error
		// here.
		if err := run(attach.Command{Argv: []string{"net.exe", "stop", notifyService}, MayFail: true},
			attach.Command{Argv: []string{"net.exe", "stop", agentService, "/y"}, MayFail: true}); err != nil {
			return err
		}
		// The process ends a moment after the service reports "stopped".
		u.sleep(ctx, upgradePause)
		return run(attach.Command{Argv: []string{"net.exe", "start", agentService}},
			attach.Command{Argv: []string{"net.exe", "start", notifyService}})
	}
	return fmt.Errorf("no service manager is known for %s", u.Env.GOOS)
}

// running asks the installed program for its status and reads the running
// agent's own report. It is an error unless the agent runs the program with
// the hash want. older says the program may be one from before the stamp.
func (u *Upgrader) running(ctx context.Context, target, want string, older bool) (pid int, err error) {
	if u.Env.GOOS == "linux" {
		if _, err := u.Env.Output(ctx, []string{"systemctl", "is-active", "--quiet", agentUnit, notifyUnit}); err != nil {
			return 0, errors.New("a service is not active")
		}
	}
	out, err := u.Env.Output(ctx, []string{target, "status", "-dir", u.Dir})
	if err != nil {
		return 0, fmt.Errorf("\"status\" failed: %w", err)
	}
	if !strings.Contains(out, "agent: running") {
		return 0, errors.New("\"status\" says the agent is not running")
	}
	// The status file is the new program's, read by the program that runs
	// the upgrade, which may be the older of the two: a field it does not
	// know is ignored. Only a higher schema number is refused, by name.
	var run struct {
		runStatus
		Schema int `json:"schema"`
	}
	runPath := filepath.Join(u.Dir, FileRun)
	ok, err := readJSON(runPath, &run)
	if err == nil {
		if err := checkSchema(runPath, run.Schema); err != nil {
			return 0, err
		}
	}
	if err != nil || !ok || run.PID == 0 {
		return 0, errors.New("the running agent wrote no status")
	}
	// A program built before the version stamp reports no hash. That is
	// accepted only for a program that is being put back.
	if run.BinaryHash != want && !(older && run.BinaryHash == "") {
		return 0, fmt.Errorf("the running agent reports program %s, not %s", orDash(run.BinaryHash), want)
	}
	return run.PID, nil
}

// healthy is the check after a restart.
func (u *Upgrader) healthy(ctx context.Context, target, want string, older bool) error {
	u.sleep(ctx, upgradePause)
	before, err := u.running(ctx, target, want, older)
	if err != nil {
		return err
	}
	settle := u.Settle
	if settle <= 0 {
		settle = DefaultSettle
	}
	u.sleep(ctx, settle)
	after, err := u.running(ctx, target, want, older)
	if err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("the agent restarted during the settle time (process %d, then %d)", before, after)
	}
	return ctx.Err()
}

// recordBinary puts the program's hash in the integrity record, when the
// agent has written one, so the scheduled check does not report the
// operator's own upgrade as drift.
func (u *Upgrader) recordBinary(sum string) {
	rec, ok, err := loadIntegrity(u.Dir)
	if err != nil || !ok {
		return
	}
	if _, tracked := rec.Items[itemAgentBinary]; !tracked {
		return
	}
	rec.Items[itemAgentBinary] = sum
	if err := writeJSON(filepath.Join(u.Dir, FileIntegrity), rec); err != nil {
		u.say("warning: the integrity record was not updated: %v", err)
	}
}

// manifestSums reads the release manifest, checks SHA256SUMS.sig beside it
// with the keyring and returns, per hash, the base names of the files the
// manifest lists with it.
func (u *Upgrader) manifestSums() (map[string][]string, error) {
	manifest, err := os.ReadFile(u.Manifest)
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(filepath.Join(filepath.Dir(u.Manifest), "SHA256SUMS.sig"))
	if err != nil {
		return nil, err
	}
	statePath := filepath.Join(u.Dir, FilePackState)
	keys, err := pack.LoadKeyringFromState(statePath)
	if err != nil {
		return nil, fmt.Errorf("cannot load keyring from %s: %w", statePath, err)
	}
	keyID, err := keys.VerifyManifestSig(manifest, sig)
	if err != nil {
		return nil, fmt.Errorf("SHA256SUMS.sig: %w", err)
	}
	u.say("release manifest verified, key id %s", keyID)
	sums := map[string][]string{}
	for _, line := range strings.Split(string(manifest), "\n") {
		sum, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok || !sha256RE.MatchString(sum) {
			continue
		}
		name = strings.TrimPrefix(strings.TrimSpace(name), "*")
		sums[sum] = append(sums[sum], name[strings.LastIndex(name, "/")+1:])
	}
	return sums, nil
}

// recordSiblings records the front door and attach programs installed beside
// the agent when the signed manifest lists their hash under their own name.
// Without a manifest it records nothing and names the programs that differ
// from the record, with the command that records them.
func (u *Upgrader) recordSiblings(ctx context.Context, target string, sums map[string][]string) {
	rec, ok, err := loadIntegrity(u.Dir)
	if err != nil || !ok {
		return
	}
	var left []string
	changed := false
	for name, file := range siblingBinaries(u.Env.GOOS) {
		item := "binary:" + name
		sum, err := build.HashFile(filepath.Join(filepath.Dir(target), file))
		if err != nil || rec.Items[item] == sum {
			continue
		}
		listed := false
		for _, base := range sums[sum] {
			listed = listed || base == name || base == name+".exe"
		}
		if !listed {
			left = append(left, item)
			continue
		}
		rec.Items[item] = sum
		changed = true
		u.say("recorded %s %s (listed in the signed manifest)", item, sum)
	}
	if changed {
		if err := writeJSON(filepath.Join(u.Dir, FileIntegrity), rec); err != nil {
			u.say("warning: the integrity record was not updated: %v", err)
		}
	}
	if len(left) > 0 {
		sort.Strings(left)
		u.say("still drift: %s. If you replaced it with a release program: agent integrity -dir %s -config FILE -accept -only %s",
			strings.Join(left, ", "), u.Dir, strings.Join(left, ","))
	}
}

// reloadAudit loads the audit rules again on Linux: a rule that watches the
// program by path still names the replaced file until then.
func (u *Upgrader) reloadAudit(ctx context.Context) {
	if u.Env.GOOS != "linux" {
		return
	}
	if _, err := os.Stat(filepath.Join(u.Env.root(), "etc", "audit", "rules.d", "wea.rules")); err != nil {
		return
	}
	if err := u.Env.Runner.Run(ctx, attach.Command{Argv: []string{"augenrules", "--load"}, MayFail: true}); err != nil {
		u.say("warning: \"augenrules --load\" failed; the audit rules name the replaced file until the next boot")
	}
}

// swapIn moves the file at from into the place of target. The program at
// target may be running: it is moved aside first, never written over.
func swapIn(from, target string) error {
	aside := target + ".old"
	os.Remove(aside)
	if err := os.Rename(target, aside); err != nil {
		return err
	}
	if err := os.Rename(from, target); err != nil {
		os.Rename(aside, target)
		return err
	}
	os.Remove(aside) // Windows keeps a running program's file until it ends
	return nil
}

// Upgrade is "agent upgrade -sig FILE [-sha256 HEX] FILE" or the legacy
// "agent upgrade -sha256 HEX FILE".
func (u *Upgrader) Upgrade(ctx context.Context, want, file string) error {
	want = strings.ToLower(strings.TrimSpace(want))
	if u.Sig == "" && !sha256RE.MatchString(want) {
		return errors.New("-sig FILE is required (or -sha256 HEX for legacy upgrade)")
	}
	if u.Dir == "" {
		return errors.New("-dir DIR is required")
	}
	target, err := u.target()
	if err != nil {
		return err
	}
	got, err := build.HashFile(file)
	if err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if u.Sig != "" {
		keyID, err := u.verifyReleaseSig(got)
		if err != nil {
			return fmt.Errorf("signature verification failed: %w. Nothing was changed", err)
		}
		u.say("signature verified, key id %s", keyID)
		hostArch := u.HostArch
		if hostArch == "" {
			hostArch = u.Env.GOOS + "/" + runtime.GOARCH
		}
		if u.Arch != "" && u.Arch != hostArch {
			return fmt.Errorf("the signature covers %s but this host is %s. Nothing was changed", u.Arch, hostArch)
		}
		if u.Version != "" {
			instVer := u.InstalledVer
			if instVer == "" {
				instVer = build.Stamp()
			}
			if instVer != "" && instVer != "dev" {
				// Compared as versions, not as text: v1.10.0 is newer
				// than v1.9.0, and v1.0.0 than v1.0.0-rc.16.
				newer, err := build.Compare(u.Version, instVer)
				if err != nil {
					return fmt.Errorf("the signed version %q and the installed %q cannot be compared as versions. Nothing was changed", u.Version, instVer)
				}
				if newer <= 0 {
					return fmt.Errorf("the signed version %s is not newer than the installed %s. Nothing was changed", u.Version, instVer)
				}
			}
		}
		if want != "" && want != got {
			return fmt.Errorf("%s has SHA-256 %s, not the expected %s. Nothing was changed", file, got, want)
		}
		want = got
	} else if got != want {
		return fmt.Errorf("%s has SHA-256 %s, not the expected %s. Nothing was changed", file, got, want)
	}
	var sums map[string][]string
	if u.Manifest != "" {
		if sums, err = u.manifestSums(); err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
		if len(sums[want]) == 0 {
			return fmt.Errorf("the signed manifest does not list SHA-256 %s. Nothing was changed", want)
		}
	}
	old, err := build.HashFile(target)
	if err != nil {
		return err
	}
	if old == want {
		u.say("%s already has that SHA-256. Nothing was changed.", target)
		u.recordSiblings(ctx, target, sums)
		return nil
	}
	staged, prev := target+".new", target+".prev"
	os.Remove(staged)
	if err := copyProgram(file, staged); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if got, err := build.HashFile(staged); err != nil || got != want {
		os.Remove(staged)
		return fmt.Errorf("the copy of %s does not have the expected SHA-256. Nothing was changed", file)
	}
	if _, err := u.Env.Output(ctx, []string{staged, "status", "-dir", u.Dir}); err != nil {
		os.Remove(staged)
		return fmt.Errorf("the new program does not run \"status\" on this host (%v; wrong build for this machine?). Nothing was changed", err)
	}
	u.say("installed %s", old)
	u.say("new       %s", want)
	// The program kept by an earlier upgrade stays until this one counts.
	earlier := prev + ".earlier"
	os.Remove(earlier)
	if _, err := os.Stat(prev); err == nil {
		if err := os.Rename(prev, earlier); err != nil {
			os.Remove(staged)
			return fmt.Errorf("%w. Nothing was changed", err)
		}
	}
	undoKeep := func() {
		os.Remove(prev)
		os.Rename(earlier, prev)
	}
	if err := copyProgram(target, prev); err != nil {
		os.Remove(staged)
		undoKeep()
		return fmt.Errorf("the installed program was not kept: %w. Nothing was changed", err)
	}
	if err := swapIn(staged, target); err != nil {
		os.Remove(staged)
		undoKeep()
		return fmt.Errorf("the new program was not moved into place: %w. Nothing was changed", err)
	}
	u.recordBinary(want)
	u.say("restarting the agent, then the notifier")
	err = u.restart(ctx)
	if err == nil {
		err = u.healthy(ctx, target, want, false)
	}
	if err == nil {
		u.reloadAudit(ctx)
		u.recordSiblings(ctx, target, sums)
		os.Remove(earlier)
		u.say("upgraded. The previous program is kept as %s (agent upgrade -rollback puts it back).", prev)
		return nil
	}
	u.say("the new program failed the check: %v", err)
	u.say("putting the previous program back")
	code := 3
	back := swapIn(prev, target)
	if back == nil {
		u.recordBinary(old)
		if back = u.restart(ctx); back == nil {
			back = u.healthy(ctx, target, old, true)
		}
		u.reloadAudit(ctx)
	}
	if back != nil {
		code = 4
		u.say("the previous program does not pass the check either: %v", back)
	} else {
		u.say("the previous program (%s) is running again", old)
	}
	// The kept program is the installed one again; the one an earlier
	// upgrade kept is the previous one again.
	os.Rename(earlier, prev)
	return &UpgradeError{Code: code, Err: fmt.Errorf("the new program failed the check: %w", err)}
}

func (u *Upgrader) verifyReleaseSig(hash string) (string, error) {
	sig, err := os.ReadFile(u.Sig)
	if err != nil {
		return "", err
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("signature file is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	statePath := filepath.Join(u.Dir, FilePackState)
	keys, err := pack.LoadKeyringFromState(statePath)
	if err != nil {
		return "", fmt.Errorf("cannot load keyring from %s: %w", statePath, err)
	}
	return keys.VerifyReleaseSig(hash, u.Version, u.Arch, sig)
}

// Rollback is "agent upgrade -rollback": the program the last upgrade kept
// and the installed one change places.
func (u *Upgrader) Rollback(ctx context.Context) error {
	if u.Dir == "" {
		return errors.New("-dir DIR is required")
	}
	target, err := u.target()
	if err != nil {
		return err
	}
	prev := target + ".prev"
	kept, err := build.HashFile(prev)
	if err != nil {
		return fmt.Errorf("%s does not exist: no upgrade kept a previous program", prev)
	}
	installed, err := build.HashFile(target)
	if err != nil {
		return err
	}
	if kept == installed {
		return errors.New("the kept program is the installed one. Nothing was changed")
	}
	u.say("installed %s, previous %s", installed, kept)
	staged := target + ".new"
	if err := copyProgram(target, staged); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if err := swapIn(prev, target); err != nil {
		os.Remove(staged)
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if err := os.Rename(staged, prev); err != nil {
		u.say("warning: the replaced program was not kept: %v", err)
	}
	u.recordBinary(kept)
	err = u.restart(ctx)
	if err == nil {
		err = u.healthy(ctx, target, kept, true)
	}
	u.reloadAudit(ctx)
	if err != nil {
		return &UpgradeError{Code: 4, Err: fmt.Errorf("the program that was put back does not pass the check (%w); -rollback again puts the other one back", err)}
	}
	u.say("rolled back to %s", kept)
	return nil
}
