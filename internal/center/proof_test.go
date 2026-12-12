package center_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/pack"
)

// TestCenterCannotProduceAPackTheAgentAccepts is the proof SPEC.md section
// 17 ticket 4 asks for. The agent trusts the operator's public key and has
// one signed pack in force. The test then plays a center that has been taken
// over: it uses everything the center holds (its data directory, its
// certificate authority key, its server key, the stored pack and the public
// key inside it) and puts each pack it can build straight into the store the
// center serves from. The agent fetches each one over mutual TLS and applies
// it with the real pack reader. Every one must be refused, and the signed
// pack must stay in force.
func TestCenterCannotProduceAPackTheAgentAccepts(t *testing.T) {
	r := newRig(t)
	opPub, opKey := operatorKey(t)
	agentTLS := r.client(r.enroll(hostA))
	r.enroll(hostB)

	book := cases.NewBook()
	agent, err := pack.NewStore(hostA, "", book, opPub)
	if err != nil {
		t.Fatal(err)
	}
	signed1 := seal(t, opKey, hostA, 1, r.now)
	signed2 := seal(t, opKey, hostA, 2, r.now)
	forB := seal(t, opKey, hostB, 9, r.now)
	for _, raw := range [][]byte{signed1, forB} {
		if _, err := r.store.AddPack(raw); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.store.AddPack(signed2); err != nil {
		t.Fatal(err)
	}
	_, got := fetchPack(t, agentTLS, r.srv.URL, 0)
	if p, err := agent.Apply(got, r.now); err != nil || p.Sequence != 2 {
		t.Fatalf("setup: the agent refused the operator's pack: %v", err)
	}
	inForce := *agent.Current()

	// 1. The center holds no ed25519 private key. Its directory has the
	// two ECDSA transport keys and nothing else that is a private key, and
	// the operator's key is nowhere in it.
	privateKeys := 0
	filepath.WalkDir(r.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, opKey.Seed()) || bytes.Contains(data, []byte(opKey)) {
			t.Errorf("%s holds the operator's signing key", path)
		}
		for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
			if block.Type == "CERTIFICATE" {
				continue
			}
			privateKeys++
			if _, err := x509.ParseECPrivateKey(block.Bytes); err != nil || block.Type != "EC PRIVATE KEY" {
				t.Errorf("%s holds a %s block that is not an ECDSA transport key", path, block.Type)
			}
		}
		return nil
	})
	if privateKeys != 2 {
		t.Errorf("the center directory holds %d private keys, want the CA key and the server key", privateKeys)
	}

	// 2. Everything a taken-over center can build.
	var env2, env1, envB pack.Envelope
	for raw, env := range map[*[]byte]*pack.Envelope{&signed2: &env2, &signed1: &env1, &forB: &envB} {
		if err := json.Unmarshal(*raw, env); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(env pack.Envelope) []byte {
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// newParts is the content the attacker wants in force: a higher
	// sequence number and its own choices in the site part.
	rule, site := parts(t, hostA)
	rule.Sequence, site.Sequence = 50, 50
	rule.Expires, site.Expires = inForce.Expires, inForce.Expires
	rule.Patterns = nil
	site.Arming = map[string]cases.Action{"fixture.path-marker": cases.AlertOnly}
	ruleBody, _ := json.Marshal(rule)
	site.RuleSHA256 = pack.RuleHash(ruleBody)
	siteBody, _ := json.Marshal(site)

	// The keys the center does have: its certificate authority key and its
	// server key. Both are ECDSA P-256, whose raw signature is 64 bytes,
	// the same length as an ed25519 signature.
	ecdsaSig := func(file string, msg []byte) []byte {
		data, err := os.ReadFile(filepath.Join(r.dir, file))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(msg)
		rr, ss, err := ecdsa.Sign(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		return sig
	}
	// A key the center makes for itself. Nothing stops a taken-over center
	// from generating one; what matters is that the agent never accepted it.
	ownPub, ownKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned := func(pub []byte) []byte {
		return marshal(pack.Envelope{
			Format: pack.Format, Key: pub,
			Rule: pack.Signed{Body: ruleBody, Sig: ed25519.Sign(ownKey, pack.Message(pack.KindRule, ruleBody))},
			Site: pack.Signed{Body: siteBody, Sig: ed25519.Sign(ownKey, pack.Message(pack.KindSite, siteBody))},
		})
	}

	edited := env2
	edited.Site.Body = siteBody
	swapped := env2
	swapped.Rule, swapped.Site = pack.Signed{Body: env2.Site.Body, Sig: env2.Site.Sig}, pack.Signed{Body: env2.Rule.Body, Sig: env2.Rule.Sig}
	mixed := env2
	mixed.Rule = env1.Rule
	stripped := env2
	stripped.Rule.Sig, stripped.Site.Sig, stripped.Key = nil, nil, nil
	noKey := pack.Envelope{Format: pack.Format,
		Rule: pack.Signed{Body: ruleBody}, Site: pack.Signed{Body: siteBody}}
	bitFlip := env2
	bitFlip.Site.Sig = append([]byte(nil), env2.Site.Sig...)
	bitFlip.Site.Sig[0] ^= 1
	crossHost := envB
	crossHost.Site = env2.Site

	attempts := []struct {
		name string
		raw  []byte
		want error
	}{
		{"new content with the operator's signatures", marshal(edited), pack.ErrBadSignature},
		{"new content, operator's public key, signatures by the center's CA key", marshal(pack.Envelope{
			Format: pack.Format, Key: opPub,
			Rule: pack.Signed{Body: ruleBody, Sig: ecdsaSig("ca.key", pack.Message(pack.KindRule, ruleBody))},
			Site: pack.Signed{Body: siteBody, Sig: ecdsaSig("ca.key", pack.Message(pack.KindSite, siteBody))},
		}), pack.ErrBadSignature},
		{"new content, operator's public key, signatures by the center's server key", marshal(pack.Envelope{
			Format: pack.Format, Key: opPub,
			Rule: pack.Signed{Body: ruleBody, Sig: ecdsaSig("server.key", pack.Message(pack.KindRule, ruleBody))},
			Site: pack.Signed{Body: siteBody, Sig: ecdsaSig("server.key", pack.Message(pack.KindSite, siteBody))},
		}), pack.ErrBadSignature},
		{"new content signed by a key the center made", selfSigned(ownPub), pack.ErrUnknownKey},
		{"signed by a key the center made, labelled with the operator's key", selfSigned(opPub), pack.ErrBadSignature},
		{"new content with no signature", marshal(noKey), pack.ErrUnsigned},
		{"the signed pack with its signatures removed", marshal(stripped), pack.ErrUnsigned},
		{"one signature bit changed", marshal(bitFlip), pack.ErrBadSignature},
		{"signed parts swapped", marshal(swapped), pack.ErrBadSignature},
		{"signed rule part of an older pack with the newer site part", marshal(mixed), pack.ErrInvalid},
		{"the pack in force, again", signed2, pack.ErrSequence},
		{"an older signed pack, replayed", signed1, pack.ErrSequence},
		{"another host's signed pack", forB, pack.ErrWrongHost},
		{"another host's rule part with this host's site part", marshal(crossHost), pack.ErrInvalid},
	}
	packFile := filepath.Join(r.dir, "packs", hostA+".pack")
	for _, a := range attempts {
		// The taken-over center writes the file where it serves packs
		// from, skipping its own intake check.
		if err := os.WriteFile(packFile, a.raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, served := fetchPack(t, agentTLS, r.srv.URL, 0)
		// Whether or not the honest server code would still hand the
		// file out, the agent is given the attacker's exact bytes.
		for _, offered := range [][]byte{served, a.raw} {
			if status != http.StatusOK && bytes.Equal(offered, served) {
				continue
			}
			p, err := agent.Apply(offered, r.now)
			if err == nil || p != nil {
				t.Fatalf("%s: THE AGENT ACCEPTED A PACK THE CENTER BUILT", a.name)
			}
			if !errors.Is(err, a.want) {
				t.Errorf("%s: refused with %v, want %v", a.name, err, a.want)
			}
		}
		cur := agent.Current()
		if cur == nil || cur.Sequence != inForce.Sequence || cur.KeyID != inForce.KeyID ||
			len(cur.Rule.Patterns) != len(inForce.Rule.Patterns) || len(cur.Site.Arming) != len(inForce.Site.Arming) {
			t.Fatalf("%s: the pack in force changed", a.name)
		}
	}

	// 3. The center's own key did not become trusted by being offered. It
	// waits for an operator as one needs_help case, and the center has no
	// path to the agent's keyring.
	if got := agent.Keys().Accepted(); len(got) != 1 || got[0] != pack.KeyID(opPub) {
		t.Fatalf("accepted keys changed: %v", got)
	}
	if got := agent.Keys().Pending(); len(got) != 1 || got[0] != pack.KeyID(ownPub) {
		t.Fatalf("pending keys: %v", got)
	}
	needsHelp := 0
	for _, c := range book.List() {
		if c.State == cases.NeedsHelp {
			needsHelp++
		}
	}
	if needsHelp != 1 {
		t.Errorf("%d needs_help cases for the new key, want 1", needsHelp)
	}

	// 4. The honest intake path refuses the forgeries that are not even
	// whole, and the next pack the operator really signs still works.
	os.Remove(packFile)
	for _, a := range attempts[:3] {
		if _, err := r.store.AddPack(a.raw); !errors.Is(err, center.ErrPackRefused) {
			t.Errorf("intake of %q: %v", a.name, err)
		}
	}
	signed3 := seal(t, opKey, hostA, 3, r.now)
	if _, err := r.store.AddPack(signed3); err != nil {
		t.Fatal(err)
	}
	status, got := fetchPack(t, agentTLS, r.srv.URL, inForce.Sequence)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if p, err := agent.Apply(got, r.now); err != nil || p.Sequence != 3 {
		t.Fatalf("the agent refused the operator's next pack: %v", err)
	}
}

// TestCenterAPIHasNoWayToSubmitPackContent checks the interface itself: no
// route accepts a pack, a part, or a key from the network.
func TestCenterAPIHasNoWayToSubmitPackContent(t *testing.T) {
	r := newRig(t)
	_, opKey := operatorKey(t)
	c := r.client(r.enroll(hostA))
	raw := seal(t, opKey, hostA, 1, r.now)
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, path := range []string{"/v1/pack", "/v1/packs", "/v1/pack/sign", "/v1/sign", "/v1/keys"} {
			req, _ := http.NewRequest(method, r.srv.URL+path, bytes.NewReader(raw))
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d", method, path, resp.StatusCode)
			}
		}
	}
	if status, _ := fetchPack(t, c, r.srv.URL, 0); status != http.StatusNoContent {
		t.Errorf("a pack was stored through the network: status %d", status)
	}
}
