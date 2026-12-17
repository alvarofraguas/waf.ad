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

// signAutoRules is "packsign sign-auto-rules": a list of patterns and of
// withdrawn ids becomes an automated rules update (SPEC.md section 11.6),
// signed with the automation key. The rule file is a rule part with an
// optional "withdrawn" list; only those two lists are taken.
//
// What is written is read back the way a host reads it. With -previous,
// the update it follows, the step is checked the way a host checks it: no
// more new patterns than a host accepts for the days between the two, and
// a sequence a host accepts after it.
func signAutoRules(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("sign-auto-rules", stderr)
	keyPath := fs.String("key", "", "private automation key file from keygen")
	rulePath := fs.String("rule", "", "JSON file with \"patterns\" and, optionally, \"withdrawn\" ids")
	sequence := fs.Uint64("sequence", 0, "sequence number of the update, higher than the one published before")
	previous := fs.String("previous", "", "the automated rules update this one follows; the step is checked as a host checks it")
	out := fs.String("out", "", "output file for the automated rules update")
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
		Patterns  []pack.Pattern `json:"patterns"`
		Withdrawn []string       `json:"withdrawn"`
	}
	if err := json.Unmarshal(data, &part); err != nil {
		return fmt.Errorf("%s: %w", *rulePath, err)
	}
	// An update is dated by its day: the hosts count whole days between
	// two of them, and a list signed a little earlier than the day before
	// is still one day after it.
	u := pack.AutoRules{Sequence: *sequence, Issued: now.UTC().Truncate(24 * time.Hour), Patterns: part.Patterns, Withdrawn: part.Withdrawn}
	if err := u.Validate(); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	if err := checkAutoStep(&u, *previous, now, pub); err != nil {
		return err
	}
	body, err := json.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: body, Sig: ed25519.Sign(key, pack.AutoRulesMessage(body))})
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	// What was written is read back the way a host reads it.
	if _, err := pack.OpenAutoRules(raw, pub); err != nil {
		return err
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed automated rules update %d: %d patterns, %d withdrawn, %d bytes\nkey id %s\n",
		u.Sequence, len(u.Patterns), len(u.Withdrawn), len(raw), pack.KeyID(pub))
	return nil
}

// checkAutoStep checks u the way a host does: by itself when no file is
// named (the first update a host takes from a key), and against the update
// it follows when that file is named. A host also counts the days by its
// own clock since it took that update, and remembers the highest sequence
// it took from the key; the signer has the two files only.
func checkAutoStep(u *pack.AutoRules, previous string, now time.Time, pub ed25519.PublicKey) error {
	var prev *pack.AutoRules
	if previous != "" {
		raw, err := os.ReadFile(previous)
		if err != nil {
			return err
		}
		if prev, err = pack.OpenAutoRules(raw, pub); err != nil {
			return fmt.Errorf("%s: %w", previous, err)
		}
		if u.Sequence <= prev.Sequence {
			return fmt.Errorf("%w: sequence %d is not higher than %d of %s", pack.ErrRulesOld, u.Sequence, prev.Sequence, previous)
		}
	}
	return pack.AutoStep(prev, u, now, time.Time{}, 0)
}

// verifyAutoRules is "packsign verify-auto-rules": an automated rules
// update is read the way a host reads it, and with -previous the step is
// checked too.
func verifyAutoRules(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("verify-auto-rules", stderr)
	pubPath := fs.String("pub", "", "public automation key file")
	file := fs.String("rules", "", "automated rules update file")
	previous := fs.String("previous", "", "the automated rules update this one follows")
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
	u, err := pack.OpenAutoRules(raw, pub)
	if err != nil {
		return err
	}
	if err := checkAutoStep(u, *previous, now, pub); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "automated rules update %d of %s: %d patterns, %d withdrawn\n", u.Sequence, u.Issued.UTC().Format(time.RFC3339), len(u.Patterns), len(u.Withdrawn))
	return nil
}
