package wire

import "encoding/base64"

// The messages below carry a rules update (SPEC.md section 11.6). The root
// agent makes no outbound call, so the notifier reads the published file
// for it:
//
//	rulesget  agent -> notifier   the sequence of the update the agent has
//	rulesgot  notifier -> agent   the published file as it was read, or
//	                              nothing when it could not be read
//
// The question holds one number. The answer is bytes the notifier did not
// judge: the agent verifies the signature and the content, and takes the
// update only then. The answer names no command, no path and no package.
const (
	TypeRulesGet = "rulesget"
	TypeRulesGot = "rulesgot"

	// MaxRules is the largest rules update file an answer carries: the
	// bound of the file format (MaxRules).
	MaxRules = 320 << 10
)

// RulesGet asks for the published rules update. Auto asks for the
// automated one, which is another file with a sequence of its own.
type RulesGet struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	ID   uint64 `json:"id"`
	Have uint64 `json:"have"`
	Auto bool   `json:"auto,omitempty"`
}

// RulesGot answers a RulesGet. Read is false when the file could not be
// read; Data is then empty.
type RulesGot struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	ID   uint64 `json:"id"`
	Read bool   `json:"read,omitempty"`
	Data string `json:"data,omitempty"`
}

func (q RulesGet) check() error {
	if q.Type != TypeRulesGet || q.V != Version || q.ID == 0 {
		return drop("not a version %d rulesget request", Version)
	}
	return nil
}

func (r RulesGot) check() error {
	if r.Type != TypeRulesGot || r.V != Version || r.ID == 0 {
		return drop("not a version %d rulesget reply", Version)
	}
	if r.Read != (r.Data != "") || r.Read && !encoded(r.Data, MaxRules) {
		return drop("a rulesget reply without a file within the bound")
	}
	return nil
}

// EncodeRulesGet returns the line that asks for the published update, or
// with auto for the published automated update.
func EncodeRulesGet(id, have uint64, auto bool) ([]byte, error) {
	q := RulesGet{Type: TypeRulesGet, V: Version, ID: id, Have: have, Auto: auto}
	if err := q.check(); err != nil {
		return nil, err
	}
	return encodeBig(q)
}

// EncodeRulesGot returns the answer: the file, or with nil that it could
// not be read.
func EncodeRulesGot(id uint64, file []byte) ([]byte, error) {
	r := RulesGot{Type: TypeRulesGot, V: Version, ID: id}
	if len(file) > MaxRules {
		return nil, drop("the rules update is too large")
	}
	if len(file) > 0 {
		r.Read, r.Data = true, base64.StdEncoding.EncodeToString(file)
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return encodeBig(r)
}

// Bytes returns the file of an answer.
func (r RulesGot) Bytes() ([]byte, error) { return decodeBytes(r.Data, MaxRules) }
