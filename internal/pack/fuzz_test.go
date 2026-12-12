package pack_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"web-edge-agent/internal/pack"
)

// FuzzOpen is the fuzz target for the pack reader (SPEC.md section 17). The
// reader takes bytes from the center, which is not trusted. For any input it
// must not panic, and it must accept nothing but the packs the test signed:
// the fuzzer has no key, so anything else it gets accepted is a forgery.
func FuzzOpen(f *testing.F) {
	pub, key := newKey(f)
	otherPub, otherKey := newKey(f)
	signed := [][]byte{seal(f, key, 1, expires), seal(f, key, 2, expires.AddDate(1, 0, 0))}
	foreign := seal(f, otherKey, 3, expires)

	for _, raw := range signed {
		f.Add(raw)
		f.Add(edit(f, raw, func(e *pack.Envelope) { e.Site.Sig = nil }))
		f.Add(edit(f, raw, func(e *pack.Envelope) { e.Rule, e.Site = e.Site, e.Rule }))
		f.Add(edit(f, raw, func(e *pack.Envelope) { e.Key = otherPub }))
	}
	f.Add(foreign)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"format":"wea-pack/1","key":"","rule":{"body":"e30=","sig":""},"site":{"body":"e30=","sig":""}}`))
	f.Add([]byte(`[1,2,3]`))
	f.Add([]byte(nil))

	type bodies struct{ rule, site string }
	genuine := map[bodies]bool{}
	for _, raw := range signed {
		var env pack.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			f.Fatal(err)
		}
		genuine[bodies{string(env.Rule.Body), string(env.Site.Body)}] = true
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		keys, err := pack.NewKeyring(pub)
		if err != nil {
			t.Fatal(err)
		}
		p, err := pack.Open(raw, keys, host)
		if (p == nil) == (err == nil) {
			t.Fatalf("Open returned pack=%v err=%v", p, err)
		}
		if len(keys.Pending()) != 0 || len(keys.Accepted()) != 1 {
			t.Fatal("Open changed the keyring")
		}
		if err != nil {
			return
		}
		var env pack.Envelope
		if json.Unmarshal(raw, &env) != nil || !bytes.Equal(env.Key, pub) ||
			!genuine[bodies{string(env.Rule.Body), string(env.Site.Body)}] {
			t.Fatalf("accepted a pack this test did not sign: %q", raw)
		}
		if p.Sequence == 0 || p.Sequence != p.Site.Sequence || p.Site.Host != host || p.KeyID != pack.KeyID(pub) {
			t.Fatalf("accepted pack is inconsistent: %+v", p)
		}
	})
}
