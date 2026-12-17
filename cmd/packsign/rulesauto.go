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
// pattern changed or dropped without being withdrawn, and no more new
// patterns than a host accepts. With -release, the rule part the release
// key signs, a pattern that would change one of its patterns is refused
// here and not on every host.
func signAutoRules(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("sign-auto-rules", stderr)
	keyPath := fs.String("key", "", "private automation key file from keygen")
	rulePath := fs.String("rule", "", "JSON file with \"patterns\" and, optionally, \"withdrawn\" ids")
	sequence := fs.Uint64("sequence", 0, "sequence number of the update, higher than the one published before")
	previous := fs.String("previous", "", "the automated rules update this one follows; the step is checked as a host checks it")
	release := fs.String("release", "", "rule part JSON file of the release rules; no pattern of it may be changed")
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
	u := pack.AutoRules{Sequence: *sequence, Issued: now.UTC().Truncate(time.Second), Patterns: part.Patterns, Withdrawn: part.Withdrawn}
	if err := u.Validate(); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	if err := checkAutoStep(&u, *previous, *release, now, pub); err != nil {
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

// checkAutoStep checks u against the update it follows and against the
// release rules, when those files are named.
func checkAutoStep(u *pack.AutoRules, previous, release string, now time.Time, pub ed25519.PublicKey) error {
	if previous != "" {
		raw, err := os.ReadFile(previous)
		if err != nil {
			return err
		}
		prev, err := pack.OpenAutoRules(raw, pub)
		if err != nil {
			return fmt.Errorf("%s: %w", previous, err)
		}
		if u.Sequence <= prev.Sequence {
			return fmt.Errorf("%w: sequence %d is not higher than %d of %s", pack.ErrRulesOld, u.Sequence, prev.Sequence, previous)
		}
		if err := pack.AutoStep(prev, u, now); err != nil {
			return err
		}
	}
	if release != "" {
		data, err := os.ReadFile(release)
		if err != nil {
			return err
		}
		var part struct {
			Patterns []pack.Pattern `json:"patterns"`
		}
		if err := json.Unmarshal(data, &part); err != nil {
			return fmt.Errorf("%s: %w", release, err)
		}
		if err := pack.AutoAgainst(&pack.Pack{Rule: pack.RulePart{Patterns: part.Patterns}}, u); err != nil {
			return err
		}
	}
	return nil
}

// verifyAutoRules is "packsign verify-auto-rules": an automated rules
// update is read the way a host reads it, and with -previous or -release
// the step is checked too.
func verifyAutoRules(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("verify-auto-rules", stderr)
	pubPath := fs.String("pub", "", "public automation key file")
	file := fs.String("rules", "", "automated rules update file")
	previous := fs.String("previous", "", "the automated rules update this one follows")
	release := fs.String("release", "", "rule part JSON file of the release rules")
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
	if err := checkAutoStep(u, *previous, *release, now, pub); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "automated rules update %d of %s: %d patterns, %d withdrawn\n", u.Sequence, u.Issued.UTC().Format(time.RFC3339), len(u.Patterns), len(u.Withdrawn))
	return nil
}
