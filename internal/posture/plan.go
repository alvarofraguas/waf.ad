package posture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"strconv"
)

// Risk is who may apply a plan.
type Risk string

const (
	// RiskAuto plans may run without a person: a front-door rule, taking
	// world-write away, a secret file to owner-only.
	RiskAuto Risk = "auto"
	// RiskApprove plans wait for the operator: an ownership change, a
	// configuration edit, anything that reloads or restarts a service.
	RiskApprove Risk = "approve"
)

// PlanType selects which part of a Plan is set.
type PlanType string

const (
	PlanEdge PlanType = "edge"
	PlanPerm PlanType = "perm"
	PlanACL  PlanType = "acl"
	PlanEdit PlanType = "config_edit"
)

// EdgeOp is a front-door change.
type EdgeOp string

const (
	EdgeDenyPath    EdgeOp = "deny_path"
	EdgeStripHeader EdgeOp = "strip_header"
	EdgeAddHeader   EdgeOp = "add_header"
)

// EdgeFix is one rule for the front door. Path comes from a file's place
// under the served directory, or from a location the server configuration
// names. Header and Value come from a fixed list in this package.
type EdgeFix struct {
	Op EdgeOp `json:"op"`
	// Path is the URL path to refuse. With Prefix, everything under it.
	Path   string `json:"path,omitempty"`
	Prefix bool   `json:"prefix,omitempty"`
	// Ext narrows a prefix rule to names with one of these endings.
	Ext []string `json:"ext,omitempty"`
	// Header is stripped from the response, or added when the site did not
	// set it.
	Header string `json:"header,omitempty"`
	Value  string `json:"value,omitempty"`
	// Remove takes the rule out again. It is set on the undo of a plan.
	Remove bool `json:"remove,omitempty"`
}

// Mode is permission bits in the usual octal layout, with setuid 04000,
// setgid 02000 and sticky 01000. It is written in JSON as an octal string.
type Mode uint32

func modeOf(m fs.FileMode) Mode {
	b := Mode(m.Perm())
	if m&fs.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		b |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		b |= 0o1000
	}
	return b
}

func (m Mode) fileMode() fs.FileMode {
	f := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		f |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		f |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		f |= fs.ModeSticky
	}
	return f
}

func (m Mode) String() string { return fmt.Sprintf("%04o", uint32(m)) }

func (m Mode) MarshalJSON() ([]byte, error) { return json.Marshal(m.String()) }

func (m *Mode) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o7777 {
		return fmt.Errorf("posture: mode %q is not octal permission bits", s)
	}
	*m = Mode(v)
	return nil
}

// PermState is the mode and owner of a path.
type PermState struct {
	Mode Mode   `json:"mode"`
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
}

// PermChange moves a path from its recorded state to a new one.
type PermChange struct {
	Path  string    `json:"path"`
	Prior PermState `json:"prior"`
	New   PermState `json:"new"`
}

// ACLChange replaces a Windows DACL, both written as SDDL.
type ACLChange struct {
	Path  string `json:"path"`
	Prior string `json:"prior"`
	New   string `json:"new"`
}

// ConfigEdit replaces one line of one file. It follows the record of SPEC.md
// section 6.2: the file's SHA-256 and the exact line are recorded before the
// edit. The edit happens only when the file still hashes to SHA256 and holds
// Line at LineNo, and the result must hash to AfterSHA256, so the undo ends
// on the recorded bytes or changes nothing.
type ConfigEdit struct {
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	AfterSHA256 string `json:"after_sha256"`
	LineNo      int    `json:"line_no"`
	Line        string `json:"line"`
	Replacement string `json:"replacement"`
	// Service is the unit to reload after the edit, or empty.
	Service string `json:"service,omitempty"`
}

// Plan is one reversible fix. Exactly one of Edge, Perm, ACL and Edit is
// set, named by Type. A plan is valid for the state it recorded: after one
// plan changes a path, scan again before applying another to the same path.
type Plan struct {
	ID   string      `json:"id"`
	Type PlanType    `json:"type"`
	Risk Risk        `json:"risk"`
	Edge *EdgeFix    `json:"edge,omitempty"`
	Perm *PermChange `json:"perm,omitempty"`
	ACL  *ACLChange  `json:"acl,omitempty"`
	Edit *ConfigEdit `json:"edit,omitempty"`
}

// sealed returns the plan with its risk tier checked and its ID set.
func (p Plan) sealed() Plan {
	p.Risk = tier(p)
	p.ID = ""
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	p.ID = hex.EncodeToString(h[:8])
	return p
}

// tier is the floor under the risk a builder chose: a plan that changes an
// owner, edits a file, or does anything this package does not know is never
// auto, whatever the builder said.
func tier(p Plan) Risk {
	switch {
	case p.Type == PlanEdge && p.Edge != nil:
		return RiskAuto
	case p.Type == PlanPerm && p.Perm != nil:
		pr, nw := p.Perm.Prior, p.Perm.New
		if pr.UID != nw.UID || pr.GID != nw.GID {
			return RiskApprove
		}
		// Auto only takes bits away, and only from group and other.
		if nw.Mode&^pr.Mode != 0 || (pr.Mode^nw.Mode)&^0o077 != 0 {
			return RiskApprove
		}
		return p.Risk
	case p.Type == PlanACL && p.ACL != nil:
		return p.Risk
	}
	return RiskApprove
}

// Undo returns the plan that puts back what p changes. Applying p and then
// p.Undo() leaves the path, the file or the front door as it was recorded.
func (p Plan) Undo() Plan {
	u := p
	switch {
	case p.Edge != nil:
		e := *p.Edge
		e.Remove = !e.Remove
		u.Edge = &e
	case p.Perm != nil:
		c := *p.Perm
		c.Prior, c.New = c.New, c.Prior
		u.Perm = &c
	case p.ACL != nil:
		c := *p.ACL
		c.Prior, c.New = c.New, c.Prior
		u.ACL = &c
	case p.Edit != nil:
		e := *p.Edit
		e.Line, e.Replacement = e.Replacement, e.Line
		e.SHA256, e.AfterSHA256 = e.AfterSHA256, e.SHA256
		u.Edit = &e
	}
	return u
}
