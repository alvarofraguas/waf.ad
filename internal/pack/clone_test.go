package pack_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

func TestCurrentReturnsIsolatedDeepCopy(t *testing.T) {
	pub, key := newKey(t)
	rule, site := fixtureParts(t)
	site.TrustedHops = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	site.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	site.PathMarks = map[string][]string{"login": {"/login", "/signin"}}
	site.Bindings = map[string]string{"app": "127.0.0.1:8080"}
	site.UnitMap = map[string][]string{"app": {"apache2.service"}}
	site.FileHashes = map[string]string{"/etc/app.conf": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	site.Allowlists = map[string][]string{"unit.exec:apache2.service": {"/usr/bin/php"}}

	raw, err := signer.Seal(key, rule, site, 1, expires)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := newStore(t, "", pub)
	if _, err := s.Apply(raw, now); err != nil {
		t.Fatal(err)
	}

	want := s.Current()
	got := s.Current()

	// Mutate every mutable field on got, including appending to Pattern[0].Match
	// to verify 3-index slab slicing does not overwrite Pattern[1].Match.
	got.RuleSigners[0] = "tampered"
	secondMatchBefore := append([]byte(nil), got.Rule.Patterns[1].Match...)
	got.Rule.Patterns[0].Match = append(got.Rule.Patterns[0].Match, 'X', 'Y', 'Z')
	if !bytes.Equal(got.Rule.Patterns[1].Match, secondMatchBefore) {
		t.Fatalf("append to Pattern[0].Match corrupted Pattern[1].Match: got %q, want %q", got.Rule.Patterns[1].Match, secondMatchBefore)
	}
	got.Rule.Patterns[0].Match[0] ^= 0xff
	got.Rule.Patterns[0].ID = "tampered"
	if len(got.Rule.Profiles) > 0 && len(got.Rule.Profiles[0].WritableDirs) > 0 {
		got.Rule.Profiles[0].WritableDirs[0] = "/tampered"
	}
	if len(got.Rule.Snapshot) > 0 {
		got.Rule.Snapshot[0].FixedVersion = "0.0.0"
	}
	got.Site.Arming["tampered"] = cases.Reject
	if len(got.Site.Releases) > 0 {
		got.Site.Releases[0] = "tampered"
	}
	got.Site.Thresholds["tampered"] = 999
	got.Site.Allowlists["unit.exec:apache2.service"][0] = "/tampered"
	got.Site.TrustedHops[0] = netip.MustParsePrefix("192.0.2.0/24")
	got.Site.TrustedNetworks[0] = netip.MustParsePrefix("192.0.2.0/24")
	got.Site.PathMarks["login"][0] = "/tampered"
	got.Site.Bindings["app"] = "127.0.0.1:9999"
	got.Site.UnitMap["app"][0] = "tampered.service"
	got.Site.FileHashes["/etc/app.conf"] = "tampered"

	after := s.Current()
	if !reflect.DeepEqual(after, want) {
		t.Fatalf("mutating Current() copy changed stored pack:\ngot:  %+v\nwant: %+v", after, want)
	}
}

func BenchmarkStoreCurrent(b *testing.B) {
	pub, key := newKey(b)
	rule, site := fixtureParts(b)
	if data, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json")); err == nil {
		var realRule pack.RulePart
		if err := json.Unmarshal(data, &realRule); err == nil && len(realRule.Patterns) > 0 {
			rule = realRule
		}
	}
	raw, err := signer.Seal(key, rule, site, 1, expires)
	if err != nil {
		b.Fatal(err)
	}
	s, _ := newStore(b, "", pub)
	if _, err := s.Apply(raw, now); err != nil {
		b.Fatal(err)
	}
	keys, err := pack.NewKeyring(pub)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("Current", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if p := s.Current(); p == nil {
				b.Fatal("nil pack")
			}
		}
	})
	b.Run("Open", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if p, err := pack.Open(raw, keys, host); err != nil || p == nil {
				b.Fatal(err)
			}
		}
	})
}
