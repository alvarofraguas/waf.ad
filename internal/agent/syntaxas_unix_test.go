//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// On a real host the syntax check of a drafted fix runs as the site file's
// owner, never as root, on a copy that account can read, and within a time
// limit (S-29).
func TestSyntaxCheckRunsAsTheFilesOwner(t *testing.T) {
	if HostEnv().CheckAs == nil {
		t.Fatal("the host runs syntax checks through the root runner")
	}
	w := newWired(t, "linux", ordersSite, fixSites())
	type ask struct {
		argv     []string
		uid, gid int
		readable bool
	}
	var asked []ask
	w.a.env.CheckAs = func(_ context.Context, argv []string, uid, gid int) error {
		file := argv[len(argv)-1]
		info, err := os.Lstat(file)
		ok := err == nil
		if ok {
			u, _ := fileOwner(info)
			d, _ := os.Lstat(filepath.Dir(file))
			du, _ := fileOwner(d)
			ok = u == uid && du == uid
		}
		asked = append(asked, ask{argv, uid, gid, ok})
		return nil
	}
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	if len(asked) != 1 {
		t.Fatalf("syntax checks: %+v", asked)
	}
	info, _ := os.Lstat(filepath.Join(w.root, "orders.php"))
	uid, gid := fileOwner(info)
	got := asked[0]
	if got.argv[0] != "php" || got.argv[1] != "-l" || got.uid != uid || got.gid != gid || !got.readable {
		t.Fatalf("the check ran as %+v; the file's owner is %d:%d", got, uid, gid)
	}
	if strings.HasPrefix(got.argv[2], w.dir) {
		t.Fatal("the check file is in the agent's directory, which the account cannot read")
	}
	for _, c := range w.host.argvs() {
		if strings.HasPrefix(c, "php -l") {
			t.Fatalf("the check also ran through the root runner: %s", c)
		}
	}
	if _, err := os.Lstat(filepath.Dir(got.argv[2])); !os.IsNotExist(err) {
		t.Fatal("the check directory was left behind")
	}
	if len(w.rule(RuleFix)) != 1 {
		t.Fatal("the fix was not offered after a passing check")
	}
}

// The host's checker never runs as root and stops at its time limit.
func TestHostCheckAsRefusesRootAndStops(t *testing.T) {
	ctx := context.Background()
	if err := hostCheckAs(ctx, []string{"true"}, 0, 0); err == nil {
		t.Fatal("a syntax check ran as root")
	}
	if os.Geteuid() == 0 {
		t.Skip("the rest runs the check as the test's own account")
	}
	if err := hostCheckAs(ctx, []string{"true"}, os.Geteuid()+1, os.Getegid()); err == nil {
		t.Fatal("a check for another account ran as the agent's own")
	}
	if err := hostCheckAs(ctx, []string{"true"}, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatal(err)
	}
	old := checkTime
	checkTime = 200 * time.Millisecond
	t.Cleanup(func() { checkTime = old })
	start := time.Now()
	err := hostCheckAs(ctx, []string{"sleep", "30"}, os.Geteuid(), os.Getegid())
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("a check that does not end: %v after %s", err, time.Since(start))
	}
}
