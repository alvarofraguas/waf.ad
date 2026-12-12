package build

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "v1.0.0-rc.16", 1},
		{"v1.0.0-rc.10", "v1.0.0-rc.9", 1},
		{"v1.0.0-rc.16", "v1.0.0-rc.16", 0},
		{"v1.10.0", "v1.9.0", 1},
		{"v1.9.0", "v1.10.0", -1},
		{"v2.0.0", "v1.99.99", 1},
		{"1.0", "1.0.0", 0},
		{"v1.0.0+build.7", "v1.0.0", 0},
		{"v1.0.0-alpha", "v1.0.0-alpha.1", -1},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1},
		{"v1.0.0-beta.2", "v1.0.0-beta.11", -1},
		{"v1.0.0-rc.1", "v1.0.0-beta", 1},
		{"20261206.0001", "20261205.0001", 1},
		{"20261205.0001", "20261205.0001", 0},
		{"v0.0.0-ci.g0123456789ab", "v1.0.0-rc.1", -1},
		{"v1.0.010", "v1.0.9", 1},
	} {
		got, err := Compare(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
		if back, _ := Compare(c.b, c.a); back != -c.want {
			t.Errorf("Compare(%q, %q) = %d; want %d", c.b, c.a, back, -c.want)
		}
	}
	for _, bad := range []string{"", "dev", "v", "1..0", "1.0.0-", "1.0.0-rc..1", "1.x.0", "1.0.0-rc_1", "123456789012345678901.0"} {
		if _, err := Compare(bad, "1.0.0"); err == nil {
			t.Errorf("%q compared", bad)
		}
	}
}
