package snapshot

import "testing"

type cmpCase struct {
	a, b string
	want int
}

var dpkgCases = []cmpCase{
	{"1.22.1-9", "1.22.1-9+deb12u1", -1},
	{"1.22.1-9+deb12u1", "1.22.1-9+deb12u2", -1},
	{"1.22.1-9+b1", "1.22.1-9+deb12u1", -1},
	{"2.4.62-1~deb12u2", "2.4.62-1~deb12u10", -1},
	{"8.2.7-1~deb12u1", "8.2.7-1", -1}, // a tilde sorts before the end
	{"1.0~rc1-1", "1.0-1", -1},         // and before a release
	{"1:10.11.4-1~deb12u1", "1:10.11.6-0+deb12u1", -1},
	{"1:1.0-1", "2.0-1", 1}, // the epoch wins
	{"0:1.0-1", "1.0-1", 0}, // no epoch is epoch 0
	{"1.10-1", "1.9-1", 1},  // numbers compare as numbers
	{"1.010-1", "1.10-1", 0},
	{"1.0a-1", "1.0+-1", -1}, // letters sort before other signs
	{"1.0-1", "1.0-1", 0},
	{"1.0", "1.0-0", 0},
	{"1.0-1", "1.0-1.1", -1},
	{"1.2.3-4-5", "1.2.3-5-1", -1}, // the revision is after the last hyphen
}

var rpmCases = []cmpCase{
	{"1.20.1-14.el9", "1.20.1-14.el9_2.1", -1},
	{"1:1.20.1-14.el9", "1:1.20.1-14.el9_2.1", -1},
	{"1:1.0-1", "2.0-1", 1}, // the epoch wins
	{"0:1.0-1", "1.0-1", 0}, // no epoch is epoch 0
	{"(none):1.0-1", "0:1.0-1", 0},
	{"1.10-1", "1.9-1", 1},
	{"1.01-1", "1.1-1", 0},
	{"1.0~rc1-1", "1.0-1", -1}, // a tilde sorts before the end
	{"1.0~rc1-1", "1.0~rc2-1", -1},
	{"1.0^git1-1", "1.0-1", 1},    // a caret sorts after the end
	{"1.0^git1-1", "1.0.1-1", -1}, // and before the next segment
	{"1.0a-1", "1.0-1", 1},
	{"1.a-1", "1.1-1", -1}, // a number is newer than a word
	{"8.0.27-1.el9_1", "8.0.30-1.el9_2", -1},
	{"1.0-1.el9", "1.0-1.el9", 0},
	{"1.0_1-1", "1.0.1-1", 0}, // separators only separate
}

func TestCompareDpkg(t *testing.T) { compareTable(t, "dpkg", CompareDpkg, dpkgCases) }
func TestCompareRPM(t *testing.T)  { compareTable(t, "rpm", CompareRPM, rpmCases) }

func compareTable(t *testing.T, name string, cmp func(a, b string) int, cases []cmpCase) {
	t.Helper()
	var all []string
	for _, c := range cases {
		if got := cmp(c.a, c.b); got != c.want {
			t.Errorf("%s: compare(%q, %q) = %d, want %d", name, c.a, c.b, got, c.want)
		}
		if got := cmp(c.b, c.a); got != -c.want {
			t.Errorf("%s: compare(%q, %q) = %d, want %d", name, c.b, c.a, got, -c.want)
		}
		all = append(all, c.a, c.b)
	}
	// The order must be consistent over every pair, not only the listed ones.
	for _, a := range all {
		if cmp(a, a) != 0 {
			t.Errorf("%s: %q is not equal to itself", name, a)
		}
		for _, b := range all {
			if cmp(a, b) != -cmp(b, a) {
				t.Errorf("%s: compare(%q, %q) and its reverse disagree", name, a, b)
			}
			for _, c := range all {
				if cmp(a, b) < 0 && cmp(b, c) < 0 && cmp(a, c) >= 0 {
					t.Errorf("%s: %q < %q < %q but the first is not older than the last", name, a, b, c)
				}
			}
		}
	}
}

func FuzzCompare(f *testing.F) {
	for _, c := range append(append([]cmpCase{}, dpkgCases...), rpmCases...) {
		f.Add(c.a, c.b)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareDpkg(a, b) != -CompareDpkg(b, a) || CompareRPM(a, b) != -CompareRPM(b, a) {
			t.Fatalf("compare(%q, %q) and its reverse disagree", a, b)
		}
	})
}
