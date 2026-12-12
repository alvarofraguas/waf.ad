package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// The fail mode of a site (SPEC.md section 6.4). The signed pack decides:
// a site part that arms hold_service for any rule belongs to an operator who
// takes the site offline rather than leave it unprotected, so the front door
// fails closed there. Any other site fails open. The operator can set the
// other mode with a flag; that is written down with the rules that were
// armed, so the record shows the choice was made against the pack.

const (
	failOpen   = "open"
	failClosed = "closed"
)

// failModeRecord is what "attach fail-mode -out" writes.
type failModeRecord struct {
	// Mode is the mode in force: "open" or "closed".
	Mode string `json:"mode"`
	// Source is "pack" when the pack decided and "override" when the
	// operator's flag did.
	Source string `json:"source"`
	// PackMode is what the pack alone sets.
	PackMode string `json:"pack_mode"`
	// HoldServiceRules are the rules the site part arms with hold_service.
	HoldServiceRules []string `json:"hold_service_rules"`
	Host             string   `json:"host"`
	PackSequence     uint64   `json:"pack_sequence"`
	At               string   `json:"at"`
}

// holdRules are the rules the site part arms with hold_service, sorted.
func holdRules(site pack.SitePart) []string {
	rules := []string{}
	for rule, action := range site.Arming {
		if action == cases.HoldService {
			rules = append(rules, rule)
		}
	}
	sort.Strings(rules)
	return rules
}

// decideFailMode applies the override, if any, to what the pack sets.
func decideFailMode(site pack.SitePart, override string) (failModeRecord, error) {
	rec := failModeRecord{HoldServiceRules: holdRules(site), Host: site.Host, PackMode: failOpen, Source: "pack"}
	if len(rec.HoldServiceRules) > 0 {
		rec.PackMode = failClosed
	}
	rec.Mode = rec.PackMode
	switch override {
	case "":
	case failOpen, failClosed:
		rec.Mode, rec.Source = override, "override"
	default:
		return rec, fmt.Errorf("-override %q is not open or closed", override)
	}
	return rec, nil
}

// failModeCommand is "attach fail-mode". It verifies the pack, prints the
// mode as one word, and with -out writes the record. It changes nothing
// else.
func failModeCommand(e *env, args []string) error {
	fs := newFlags(e, "fail-mode")
	packPath := fs.String("pack", "", "signed pack for this host")
	pubPath := fs.String("pub", "", "operator public key the pack is verified with")
	host := fs.String("host", "", "host name the pack's site part is for")
	override := fs.String("override", "", "open or closed: the operator's choice against the pack; it is recorded")
	out := fs.String("out", "", "file the decision is written to")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *packPath == "" || *pubPath == "" || *host == "" {
		return errors.New("-pack, -pub and -host are required")
	}
	if *out != "" && !filepath.IsAbs(*out) {
		return fmt.Errorf("-out %q is not an absolute path", *out)
	}
	// An unverified pack decides nothing: the installer stops.
	p, err := openPack(*packPath, *pubPath, *host)
	if err != nil {
		return err
	}
	rec, err := decideFailMode(p.Site, *override)
	if err != nil {
		return err
	}
	rec.PackSequence = p.Sequence
	rec.At = time.Now().UTC().Format(time.RFC3339)
	if rec.Source == "override" && rec.Mode != rec.PackMode {
		fmt.Fprintf(e.stderr, "attach: fail %s by the operator's flag; the pack sets fail %s (hold_service armed for %d rules)\n",
			rec.Mode, rec.PackMode, len(rec.HoldServiceRules))
	}
	if *out != "" {
		data, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o640); err != nil {
			return err
		}
	}
	fmt.Fprintln(e.stdout, rec.Mode)
	return nil
}
