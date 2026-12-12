package snapshot

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"web-edge-agent/internal/pack"
)

// RuleFile is an unsigned rule part as packsign reads it: no sequence and no
// expiry, which packsign sets from its flags.
type RuleFile struct {
	Patterns []pack.Pattern      `json:"patterns,omitempty"`
	Profiles []pack.Profile      `json:"profiles,omitempty"`
	Snapshot []pack.SnapshotLine `json:"snapshot,omitempty"`
}

// Merge puts a snapshot file into a rule part. A snapshot line replaces a
// line the rule part already has for the same package and installer. A
// virtual-patch file is taken only after an operator reviewed it: draft is
// false and reviewed_by is filled. The result is unsigned.
func Merge(core pack.RulePart, snap File, reviewed []Draft) (RuleFile, error) {
	if core.Sequence != 0 || !core.Expires.IsZero() {
		return RuleFile{}, errors.New("the rule part must not set sequence or expires; packsign sets them")
	}
	if snap.Format != FileFormat {
		return RuleFile{}, fmt.Errorf("the snapshot file format is %q, expected %q", snap.Format, FileFormat)
	}
	out := RuleFile{Patterns: append([]pack.Pattern{}, core.Patterns...), Profiles: core.Profiles}
	replaced := map[string]bool{}
	for _, l := range snap.Lines {
		replaced[l.Installer+" "+l.Package] = true
	}
	for _, l := range core.Snapshot {
		if !replaced[l.Installer+" "+l.Package] {
			out.Snapshot = append(out.Snapshot, l)
		}
	}
	for _, l := range snap.Lines {
		out.Snapshot = append(out.Snapshot, l.PackLine())
	}
	for _, d := range reviewed {
		if d.Draft || strings.TrimSpace(d.ReviewedBy) == "" {
			return RuleFile{}, fmt.Errorf("the virtual patch for %s is still a draft: an operator must review it, set draft to false and fill reviewed_by", d.CVE)
		}
		prefix := "vpatch." + strings.ToLower(d.CVE) + "."
		for _, p := range d.Patterns {
			if !cveRE.MatchString(d.CVE) || !strings.HasPrefix(p.ID, prefix) {
				return RuleFile{}, fmt.Errorf("virtual patch pattern %q is not named %s<n>", p.ID, prefix)
			}
			out.Patterns = append(out.Patterns, p)
		}
	}
	probe := pack.RulePart{Sequence: 1, Expires: time.Unix(1, 0), Patterns: out.Patterns, Profiles: out.Profiles, Snapshot: out.Snapshot}
	if err := probe.Validate(); err != nil {
		return RuleFile{}, err
	}
	return out, nil
}
