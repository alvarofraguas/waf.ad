package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"web-edge-agent/internal/pack"
)

// signRules is "packsign sign-rules": the patterns of a rule part become a
// rules update (SPEC.md section 11.6), signed with the rules key. Only the
// patterns are taken: a rules update carries nothing else.
func signRules(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("sign-rules", stderr)
	keyPath := fs.String("key", "", "private rules key file from keygen")
	rulePath := fs.String("rule", "", "rule part JSON file; its patterns are signed")
	sequence := fs.Uint64("sequence", 0, "sequence number of the update, higher than the one published before")
	out := fs.String("out", "", "output file for the rules update")
	if err := require(fs, args, "key", "rule", "sequence", "out"); err != nil {
		return err
	}
	key, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*rulePath)
	if err != nil {
		return err
	}
	var part struct {
		Patterns []pack.Pattern `json:"patterns"`
	}
	if err := json.Unmarshal(data, &part); err != nil {
		return fmt.Errorf("%s: %w", *rulePath, err)
	}
	u := pack.RulesUpdate{Sequence: *sequence, Issued: now.UTC().Truncate(time.Second), Patterns: part.Patterns}
	if err := u.Validate(); err != nil {
		return err
	}
	body, err := json.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.RulesFormat, Body: body, Sig: ed25519.Sign(key, pack.RulesMessage(body))})
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	pub := key.Public().(ed25519.PublicKey)
	// What was written is read back the way a host reads it.
	if _, err := pack.OpenRules(raw, pub); err != nil {
		return err
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed rules update %d: %d patterns, %d bytes\nkey id %s\n", u.Sequence, len(u.Patterns), len(raw), pack.KeyID(pub))
	return nil
}

// verifyRules is "packsign verify-rules": a rules update is read the way a
// host reads it.
func verifyRules(args []string, stdout, stderr io.Writer) error {
	fs := flags("verify-rules", stderr)
	pubPath := fs.String("pub", "", "public rules key file")
	file := fs.String("rules", "", "rules update file")
	if err := require(fs, args, "pub", "rules"); err != nil {
		return err
	}
	pub, err := readPublicKey(*pubPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	u, err := pack.OpenRules(raw, pub)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "rules update %d of %s: %d patterns\n", u.Sequence, u.Issued.UTC().Format(time.RFC3339), len(u.Patterns))
	return nil
}
