package checks

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/sitefs"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// done fails the test when f does not return in time: a check that reads
// without a bound does not return here.
func done(t *testing.T, what string, f func()) {
	t.Helper()
	ch := make(chan struct{})
	go func() { defer close(ch); f() }()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// A script file of a terabyte that uses no disk blocks is not hashed and
// not scanned to its end. It is reported by name and size, and the files
// beside it are still read.
func TestHugeSparseFileIsReportedNotRead(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "index.php", "<?php echo 1;\n")
	writeFile(t, root, "big.php", "")
	const huge = 1 << 40
	if err := os.Truncate(filepath.Join(root, "big.php"), huge); err != nil {
		t.Skipf("no sparse file here: %v", err)
	}
	tree := sitefs.Dir(root)
	done(t, "the record", func() {
		b, err := Record("shop", tree)
		if err != nil {
			t.Error(err)
			return
		}
		if b.Unread["big.php"] != huge || b.Files["index.php"] == "" || b.Files["big.php"] != "" {
			t.Errorf("record %+v", b)
		}
	})
	if t.Failed() {
		return
	}
	base, _ := Record("shop", tree)
	done(t, "the script check", func() {
		f, err := Scripts{Site: "shop", Root: tree, Baseline: base}.Run()
		if err != nil || len(f) != 1 || f[0].Rule != RuleScriptUnread || f[0].Path != "big.php" || f[0].Key == "" {
			t.Errorf("findings %+v, %v", f, err)
		}
	})
	done(t, "the secret check", func() {
		partly := -1
		f, err := Secrets{Site: "shop", Root: tree, Scanned: func(n int, _ bool) { partly = n }}.Run()
		if err != nil || len(f) != 0 || partly != 1 {
			t.Errorf("findings %+v, %v, %d read in part", f, err, partly)
		}
	})
}

// A file that crawls is given up after its time limit and reported.
func TestSlowFileIsReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "slow.php", "<?php echo 1;\n")
	at := time.Unix(1796551200, 0)
	clock = func() time.Time { at = at.Add(time.Minute); return at }
	t.Cleanup(func() { clock = time.Now })
	b, _, err := RecordPass("shop", sitefs.Dir(root), Limits{FileTime: time.Second, PassTime: -1, PassBytes: -1}, nil)
	if err != nil || len(b.Files) != 0 || len(b.Unread) != 1 {
		t.Fatalf("record %+v, %v", b, err)
	}
}

// A pass stops at its budget, and the next pass reads on from there: a tree
// too large for one pass is still read to its end.
func TestPassBudgetReadsOn(t *testing.T) {
	root := t.TempDir()
	names := []string{"a.php", "a/z.php", "a.b/c.php", "b/one.php", "b/two/three.php", "c.php", "z/z.php"}
	for _, n := range names {
		writeFile(t, root, n, strings.Repeat("x", 100))
	}
	tree := sitefs.Dir(root)
	lim := Limits{PassBytes: 150, PassTime: -1}
	cur := &Cursor{}
	seen := map[string]int{}
	passes := 0
	for {
		b, complete, err := RecordPass("shop", tree, lim, cur)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Files) > 2 {
			t.Fatalf("one pass read %d files", len(b.Files))
		}
		for p := range b.Files {
			seen[p]++
		}
		if passes++; complete {
			break
		}
		if passes > 20 {
			t.Fatal("the passes never reach the end")
		}
	}
	if passes < 3 || len(seen) != len(names) {
		t.Fatalf("%d passes read %v", passes, seen)
	}
	for p, n := range seen {
		if n != 1 {
			t.Fatalf("%s was read %d times", p, n)
		}
	}
	// The secret scan takes the same budget.
	writeFile(t, root, "b/server.txt", strings.Repeat("-", 5)+"BEGIN PRIVATE KEY"+strings.Repeat("-", 5)+"\n")
	cur, found := &Cursor{}, 0
	for passes = 1; ; passes++ {
		complete := false
		f, err := Secrets{Site: "shop", Root: tree, Limits: lim, Cursor: cur, Scanned: func(_ int, c bool) { complete = c }}.Run()
		if err != nil {
			t.Fatal(err)
		}
		found += len(f)
		if complete {
			break
		}
		if passes > 20 {
			t.Fatal("the scan never reaches the end")
		}
	}
	if found != 1 || passes < 2 {
		t.Fatalf("%d findings in %d passes", found, passes)
	}
}

// A published hash approves the file it was published for. The same content
// at another path is still a change.
func TestApprovedHashIsForItsOwnPath(t *testing.T) {
	now, err := Record("shop", os.DirFS("testdata/site-changed"))
	if err != nil {
		t.Fatal(err)
	}
	sum := now.Files["js/checkout.js"]
	elsewhere := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t),
		Deploy: Deploy{Files: map[string]string{"index.html": sum}}}
	if f := run(t, elsewhere); len(f) != 1 || f[0].Path != "js/checkout.js" {
		t.Fatalf("a hash published for another file hid the change: %v", f)
	}
	folded := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t),
		Deploy: Deploy{Files: map[string]string{"JS/Checkout.js": sum}, Fold: true}}
	if f := run(t, folded); len(f) != 0 {
		t.Fatalf("a Windows path differs only by case: %v", f)
	}
}

// wireKey is an ed25519 public key in the form an authorized-keys line
// carries, made from one repeated byte.
func wireKey(fill byte) string {
	blob := append([]byte{0, 0, 0, 11}, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	blob = append(blob, bytes.Repeat([]byte{fill}, 32)...)
	return base64.StdEncoding.EncodeToString(blob)
}

// The identity of a line is the key the SSH server reads from it: the key
// after the options. Key-shaped text inside a quoted option is not it.
func TestKeyInsideAnOptionIsNotTheKey(t *testing.T) {
	known, added := wireKey(1), wireKey(2)
	base := keyID("ssh-ed25519 " + known + " ops@host")
	plain := keyID("ssh-ed25519 " + added)
	line := keyID(`environment="NOTE=was ssh-ed25519 ` + known + ` before" ssh-ed25519 ` + added + " new@host")
	if line == base || line != plain || !strings.HasPrefix(line, "SHA256:") {
		t.Fatalf("the line has the identity %q; the known key is %q, the key it carries %q", line, base, plain)
	}
	if got := New(Inventory{{Kind: KindKey, Path: "k", ID: base}}, Inventory{{Kind: KindKey, Path: "k", ID: base}, {Kind: KindKey, Path: "k", ID: line}}); len(got) != 1 {
		t.Fatalf("the new line is not new: %v", got)
	}
	// Options, an escaped quote in them, and tabs do not change the key.
	for _, same := range []string{
		`command="echo \"hi there\"",no-pty ssh-ed25519 ` + added,
		"no-pty\tssh-ed25519\t" + added + "\tc",
	} {
		if keyID(same) != plain {
			t.Fatalf("%q is not the key it carries", same)
		}
	}
	// A blob of another type than the line names is no key to the server.
	if id := keyID("ssh-rsa " + added); !strings.HasPrefix(id, "line:") {
		t.Fatalf("a type that does not match its blob: %q", id)
	}
	if id := keyID(`command="open ssh-ed25519 ` + known); !strings.HasPrefix(id, "line:") {
		t.Fatalf("an open quote: %q", id)
	}
}

// One file does not flood the cases, and no line stops the read.
func TestAuthorizedKeysAreBounded(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 100; i++ {
		many.WriteString("junk line " + strings.Repeat("x", i) + "\n")
	}
	root := t.TempDir()
	writeFile(t, root, "home/web/.ssh/authorized_keys", many.String())
	writeFile(t, root, "home/ops/.ssh/authorized_keys", "ssh-ed25519 "+wireKey(3)+" ops\n")
	f := run(t, Persistence{Root: os.DirFS(root), Layout: LinuxLayout})
	if len(f) != 2 {
		t.Fatalf("want one finding per file, got %d: %+v", len(f), f)
	}
	for _, x := range f {
		if strings.Contains(x.Path, "/web/") && (len(x.Detail) != maxNewKeys+1 || !strings.HasPrefix(x.Reason, "Many new")) {
			t.Fatalf("the flooded file: %+v", x)
		}
	}
	// A line with no end, and a file with more than the check reads.
	ids, err := AuthorizedKeys(strings.NewReader("ssh-ed25519 " + wireKey(4) + " a\n" + strings.Repeat("A", maxLine+10) + "\nssh-ed25519 " + wireKey(5) + "\n"))
	if err != nil || len(ids) != 3 || !strings.HasPrefix(ids[1], "line:") || !strings.HasPrefix(ids[2], "SHA256:") {
		t.Fatalf("a long line: %v, %v", ids, err)
	}
	ids, err = AuthorizedKeys(strings.NewReader("ssh-ed25519 " + wireKey(4) + " a\n" + strings.Repeat("A", 2*maxKeyFile)))
	if err != nil || len(ids) != 2 || ids[1] != IDTooLarge {
		t.Fatalf("an endless file: %v, %v", ids, err)
	}
}
