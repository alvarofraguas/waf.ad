//go:build unix

package posture

import (
	"os"
	"path/filepath"
	"testing"
)

// The site's TLS key is reported when the web account can read it, with the
// way it can, and not when it cannot.
func TestTLSKeyReadableByWebAccount(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := tlsKeyTop
	tlsKeyTop = top
	t.Cleanup(func() { tlsKeyTop = old })
	me := uint32(os.Getuid())
	if me == 0 {
		t.Skip("the files of this test must not belong to root")
	}
	// The group a new file gets here: the account's own, or the directory's.
	info, err := os.Stat(top)
	if err != nil {
		t.Fatal(err)
	}
	myGroup := statFacts(top, info).gid
	other := me + 1000
	root := filepath.Join(top, "site")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	key := func(dirMode, mode os.FileMode) string {
		dir, err := os.MkdirTemp(top, "tls")
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "privkey.pem")
		if err := os.WriteFile(p, []byte("fixture, not a key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, dirMode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		return p
	}
	inGroup := Account{Known: true, UID: other, GIDs: []uint32{other, myGroup}}
	stranger := Account{Known: true, UID: other, GIDs: []uint32{other}}
	for _, c := range []struct {
		name    string
		web     Account
		dirMode os.FileMode
		mode    os.FileMode
		want    string
		plan    bool
	}{
		{"owner only, a stranger", stranger, 0o755, 0o600, "", false},
		{"group may read, not in the group", stranger, 0o755, 0o640, "", false},
		{"group may read, in the group", inGroup, 0o755, 0o640, "group", false},
		{"in the group, the group may not read", inGroup, 0o755, 0o604, "", false},
		{"every account may read", stranger, 0o755, 0o644, "everyone", true},
		{"every account may read, the directory is closed", stranger, 0o700, 0o644, "", false},
		{"the web account owns it", Account{Known: true, UID: me, GIDs: []uint32{myGroup}}, 0o755, 0o600, "owner", false},
		{"the web account is not known", Account{}, 0o755, 0o644, "", false},
		{"the web account is root", Account{Known: true, UID: 0, GIDs: []uint32{0}}, 0o755, 0o644, "", false},
	} {
		p := key(c.dirMode, c.mode)
		r, err := Scan(Target{Site: "shop", Root: root, Web: c.web, TLSKeys: []string{p}})
		if err != nil {
			t.Fatal(err)
		}
		real, _ := filepath.EvalSymlinks(p)
		var got *Finding
		for i, f := range r.Findings {
			if f.Kind == KindTLSKey {
				got = &r.Findings[i]
			}
		}
		switch {
		case c.want == "" && got != nil:
			t.Errorf("%s: reported as %q", c.name, got.What)
		case c.want != "" && (got == nil || got.What != c.want || got.Path != real):
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		case got != nil && (len(got.Plans) == 1) != c.plan:
			t.Errorf("%s: %d plans", c.name, len(got.Plans))
		case got != nil && c.plan:
			ch := got.Plans[0].Perm
			if got.Plans[0].Risk != RiskApprove || ch == nil || ch.New.Mode != 0o640 || ch.Prior.Mode != 0o644 {
				t.Errorf("%s: plan %+v", c.name, got.Plans[0])
			}
		}
	}

	// A key that is a link is reported as the file it leads to.
	p := key(0o755, 0o644)
	link := filepath.Join(top, "live.pem")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(Target{Site: "shop", Root: root, Web: stranger, TLSKeys: []string{link}})
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(p)
	if len(r.Findings) != 1 || r.Findings[0].Path != real {
		t.Errorf("a linked key: %+v", r.Findings)
	}
}
