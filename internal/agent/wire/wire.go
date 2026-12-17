// Package wire is the fixed typed protocol on the local socket between the
// root agent and the unprivileged notifier (SPEC.md section 4).
//
// Each message is one line of JSON with a closed schema. The agent sends
// notices, digests and backlog summaries, each with a queue id, and a status
// heartbeat every minute (heartbeat.go). The notifier
// sends back a hello, the queue ids Telegram took, and taps: a case id and
// the id of the button an allowlisted operator tapped. The agent answers a
// tap with "tapped", so the notifier knows the tap arrived and stops sending
// it again. A line that is too long, is not one
// of these messages, carries an unknown field, or holds a value outside its
// list is dropped. Nothing in a message can name a command, a path or a
// package to act on: the agent acts only on the pending action it already
// holds for that case.
package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/telegram"
)

const (
	// Version is the protocol version carried in every message.
	Version = 1
	// MaxLine is the longest message, in bytes, with its newline.
	MaxLine = 4096
	// maxField bounds one text field. It is the limit the Telegram composer
	// applies to a notice field.
	maxField = telegram.MaxField
	// maxOffer bounds the buttons one notice may offer.
	maxOffer = 4

	TypeNotice = "notice"
	TypeTap    = "tap"
	TypeTapped = "tapped"
)

// ErrDropped is returned for a message that is not accepted. The caller
// counts it and reads the next line.
var ErrDropped = errors.New("wire: message dropped")

// Notice is a case that is new or changed state. The fields are the ones
// section 13 allows in a Telegram message, the two typed fields section 5
// also allows in a summary request (source and destination), and the buttons
// the agent offers for the case's pending action.
type Notice struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	// ID is the queue id the notifier acknowledges. Zero asks for no ack.
	ID          uint64 `json:"id,omitempty"`
	CaseID      uint64 `json:"case_id"`
	Host        string `json:"host"`
	Rule        string `json:"rule"`
	Unit        string `json:"unit,omitempty"`
	Status      string `json:"status"`
	Action      string `json:"action"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	// Item is the one thing a button names: the package or the signing key
	// id. The agent chose it; a tap never carries it back.
	Item string `json:"item,omitempty"`
	// Version is the version an install button installs, shown with the
	// item so the operator sees what the tap approves (S-40).
	Version string `json:"version,omitempty"`
	// Path is the file or directory a posture or code-fix case names, and
	// Detail says in fixed words what was or would be changed there.
	// Neither holds file contents or request text.
	Path   string   `json:"path,omitempty"`
	Detail string   `json:"detail,omitempty"`
	Offer  []string `json:"offer,omitempty"`
	// Auto is true when the case was applied automatically in auto mode.
	// The notifier does not keep reminders for it.
	Auto bool `json:"auto,omitempty"`
	// Count is how many events the case stands for, and First and Last the
	// times of the first and the newest one, in Unix seconds. The agent
	// counted them; zero is unknown.
	Count uint64 `json:"count,omitempty"`
	First int64  `json:"first,omitempty"`
	Last  int64  `json:"last,omitempty"`
}

// Tap is a button an allowlisted operator tapped, as the notifier verified
// it. Button is the id of the button: one of the decision kinds of section
// 13. The agent checks it against the pending action of the case.
type Tap struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	// ID names this tap. The notifier sends a tap again, with the same id,
	// until the agent answers "tapped" with it; the agent applies an id
	// once. Zero: the tap is not sent again and not answered.
	ID     uint64 `json:"id,omitempty"`
	CaseID uint64 `json:"case_id"`
	Button string `json:"button"`
}

// Tapped is the agent's word that the tap with that id reached it and was
// handled: applied, or refused because the button is not the pending action
// of the case. It says nothing else; what the tap changed is told by the
// next notice of the case.
type Tapped struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	ID     uint64 `json:"id"`
	CaseID uint64 `json:"case_id"`
}

func drop(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrDropped, fmt.Sprintf(format, args...))
}

// plain reports whether s is single-line text of at most max bytes, with no
// rune that does not show as itself in a chat (telegram.Hidden).
func plain(s string, max int) bool {
	return len(s) <= max && telegram.Plain(s)
}

// Visible writes out the runes of s that would not show as themselves
// (telegram.Visible). The agent passes every text it read from the host
// through it before it becomes a notice field, so a file name with a
// control byte or a bidi override is reported and not dropped (S-25).
func Visible(s string) string { return telegram.Visible(s) }

// ValidButton reports whether id is a button id of section 13.
func ValidButton(id string) bool {
	for _, k := range telegram.Kinds() {
		if string(k) == id {
			return true
		}
	}
	return false
}

func (n Notice) check() error {
	if n.Type != TypeNotice || n.V != Version {
		return drop("not a version %d notice", Version)
	}
	if n.CaseID == 0 || n.Host == "" || n.Rule == "" {
		return drop("notice without a case id, host or rule")
	}
	for _, v := range []string{n.Host, n.Rule, n.Unit, n.Source, n.Destination, n.Item, n.Version, n.Path, n.Detail} {
		if !plain(v, maxField) {
			return drop("a notice field is not plain text")
		}
	}
	if !cases.ValidState(cases.State(n.Status)) {
		return drop("unknown case state")
	}
	if _, ok := cases.Lookup(cases.Action(n.Action)); !ok {
		return drop("unknown action")
	}
	if len(n.Offer) > maxOffer {
		return drop("too many buttons")
	}
	seen := map[string]bool{}
	for _, id := range n.Offer {
		if !ValidButton(id) || seen[id] {
			return drop("unknown or repeated button id")
		}
		seen[id] = true
	}
	return nil
}

func (t Tap) check() error {
	if t.Type != TypeTap || t.V != Version {
		return drop("not a version %d tap", Version)
	}
	if t.CaseID == 0 || !ValidButton(t.Button) {
		return drop("tap without a case id or with an unknown button id")
	}
	return nil
}

func encode(v any) ([]byte, error) { return encodeMax(v, MaxLine) }

func encodeMax(v any, max int) ([]byte, error) {
	line, err := json.Marshal(v)
	if err != nil {
		return nil, drop("cannot be encoded")
	}
	line = append(line, '\n')
	if len(line) > max {
		return nil, drop("message is longer than %d bytes", max)
	}
	return line, nil
}

// EncodeNotice returns the line for a notice, or an error when the notice is
// not one the notifier would accept.
func EncodeNotice(n Notice) ([]byte, error) {
	n.Type, n.V = TypeNotice, Version
	if err := n.check(); err != nil {
		return nil, err
	}
	return encode(n)
}

// EncodeTap returns the line for a tap that is sent once and not answered.
func EncodeTap(caseID uint64, button string) ([]byte, error) {
	return EncodeTapID(0, caseID, button)
}

// EncodeTapID returns the line for the tap with that id.
func EncodeTapID(id, caseID uint64, button string) ([]byte, error) {
	t := Tap{Type: TypeTap, V: Version, ID: id, CaseID: caseID, Button: button}
	if err := t.check(); err != nil {
		return nil, err
	}
	return encode(t)
}

// EncodeTapped returns the line that answers the tap with that id.
func EncodeTapped(id, caseID uint64) ([]byte, error) {
	if id == 0 || caseID == 0 {
		return nil, drop("tapped without a tap id or a case id")
	}
	return encode(Tapped{Type: TypeTapped, V: Version, ID: id, CaseID: caseID})
}

// strict decodes exactly one JSON object with no unknown member and nothing
// after it.
func strict(line []byte, v any) error { return strictMax(line, v, MaxLine) }

func strictMax(line []byte, v any, max int) error {
	if len(line) > max {
		return drop("message is longer than %d bytes", max)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return drop("not a message")
	}
	if _, err := dec.Token(); err != io.EOF {
		return drop("bytes after the message")
	}
	return nil
}

// DecodeNotice reads one line the agent sent.
func DecodeNotice(line []byte) (Notice, error) {
	var n Notice
	if err := strict(line, &n); err != nil {
		return Notice{}, err
	}
	if err := n.check(); err != nil {
		return Notice{}, err
	}
	return n, nil
}

// DecodeTap reads one line the notifier sent. It is the only message the
// agent accepts.
func DecodeTap(line []byte) (Tap, error) {
	var t Tap
	if err := strict(line, &t); err != nil {
		return Tap{}, err
	}
	if err := t.check(); err != nil {
		return Tap{}, err
	}
	return t, nil
}

// Reader splits a stream into lines of at most MaxLine bytes. A longer line
// is discarded whole, up to its newline, and counted; it never reaches a
// decoder and never grows a buffer.
type Reader struct {
	r *bufio.Reader
	// Oversize counts the lines that were discarded for their length.
	Oversize int
}

// NewReader reads lines from r.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, MaxLine)}
}

// NewBigReader reads lines of at most MaxBig bytes: the reader of the
// socket between the agent and the notifier, where a draft carries one
// file. The decoders still hold every other message to MaxLine.
func NewBigReader(r io.Reader) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, MaxBig)}
}

// Next returns the next line without its newline. The slice is valid until
// the next call. A final line with no newline is not a message and is not
// returned.
func (r *Reader) Next() ([]byte, error) {
	for {
		line, err := r.r.ReadSlice('\n')
		switch {
		case err == nil:
			return bytes.TrimRight(line, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			// Too long: skip the rest of this line.
			r.Oversize++
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.r.ReadSlice('\n')
			}
			if err != nil {
				return nil, err
			}
		default:
			return nil, err
		}
	}
}

// The messages below carry the delivery protocol. Every message the agent
// sends has a queue id. The notifier answers "ack" with that id once Telegram
// took the message, and the agent keeps the message on disk until then. The
// notifier says "hello" when it connects, and whether it has a bot token.
const (
	TypeDigest  = "digest"
	TypeBacklog = "backlog"
	TypeSummary = "summary"
	TypeAck     = "ack"
	TypeHello   = "hello"

	// MaxCounts bounds the rows of a digest or a backlog summary.
	MaxCounts = 24
	// maxName bounds the name of one row.
	maxName = 64
)

// Count is one row of a digest or a backlog summary: a rule category or a
// case state, and how many cases it stands for.
type Count struct {
	Name string `json:"name"`
	N    uint64 `json:"n"`
}

// Digest stands for the contained hits of one source in one digest window.
// It has no field for a request path, a body or a rule's evidence.
type Digest struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	ID     uint64 `json:"id"`
	Host   string `json:"host"`
	Source string `json:"source"`
	// Cases is the number of cases; Requests the requests they rejected.
	Cases    uint64 `json:"cases"`
	Requests uint64 `json:"requests"`
	// First and Last are the times of the first and last case, in seconds
	// since the epoch.
	First      int64   `json:"first"`
	Last       int64   `json:"last"`
	Categories []Count `json:"categories"`
}

// Backlog is one summary of the cases that waited while no notifier was
// sending: counts by state and by rule category.
type Backlog struct {
	Type       string  `json:"type"`
	V          int     `json:"v"`
	ID         uint64  `json:"id"`
	Host       string  `json:"host"`
	Cases      uint64  `json:"cases"`
	States     []Count `json:"states"`
	Categories []Count `json:"categories"`
}

// Summary stands for the notices of one summary window that did not need
// the operator and were not sent one by one: how many, by rule category and
// by case state. It has no field for a source, a request path or a body.
type Summary struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	ID   uint64 `json:"id"`
	Host string `json:"host"`
	// Notices is how many notices were held back.
	Notices uint64 `json:"notices"`
	// First and Last are the times of the first and last of them, in
	// seconds since the epoch.
	First      int64   `json:"first"`
	Last       int64   `json:"last"`
	States     []Count `json:"states"`
	Categories []Count `json:"categories"`
}

// Ack says Telegram took the message with that queue id.
type Ack struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	ID   uint64 `json:"id"`
}

// Hello is the notifier's first line. Sending is false when it has no bot
// token; the agent then keeps its notices queued.
type Hello struct {
	Type    string `json:"type"`
	V       int    `json:"v"`
	Sending bool   `json:"sending"`
}

func checkCounts(rows []Count) error {
	if len(rows) > MaxCounts {
		return drop("too many rows")
	}
	for _, r := range rows {
		if r.Name == "" || !plain(r.Name, maxName) {
			return drop("a row name is not plain text")
		}
	}
	return nil
}

func (d Digest) check() error {
	if d.Type != TypeDigest || d.V != Version {
		return drop("not a version %d digest", Version)
	}
	if d.ID == 0 || d.Host == "" || d.Source == "" || !plain(d.Host, maxField) || !plain(d.Source, maxField) {
		return drop("digest without an id, a host or a source")
	}
	if d.Cases == 0 || d.First <= 0 || d.Last < d.First {
		return drop("digest without cases or times")
	}
	return checkCounts(d.Categories)
}

func (b Backlog) check() error {
	if b.Type != TypeBacklog || b.V != Version {
		return drop("not a version %d backlog summary", Version)
	}
	if b.ID == 0 || b.Host == "" || !plain(b.Host, maxField) || b.Cases == 0 {
		return drop("backlog summary without an id, a host or cases")
	}
	for _, s := range b.States {
		if !cases.ValidState(cases.State(s.Name)) {
			return drop("unknown case state")
		}
	}
	if err := checkCounts(b.States); err != nil {
		return err
	}
	return checkCounts(b.Categories)
}

func (s Summary) check() error {
	if s.Type != TypeSummary || s.V != Version {
		return drop("not a version %d summary", Version)
	}
	if s.ID == 0 || s.Host == "" || !plain(s.Host, maxField) {
		return drop("summary without an id or a host")
	}
	if s.Notices == 0 || s.First <= 0 || s.Last < s.First {
		return drop("summary without notices or times")
	}
	for _, r := range s.States {
		if !cases.ValidState(cases.State(r.Name)) {
			return drop("unknown case state")
		}
	}
	if err := checkCounts(s.States); err != nil {
		return err
	}
	return checkCounts(s.Categories)
}

// EncodeSummary returns the line for a summary.
func EncodeSummary(s Summary) ([]byte, error) {
	s.Type, s.V = TypeSummary, Version
	if err := s.check(); err != nil {
		return nil, err
	}
	return encode(s)
}

// EncodeDigest returns the line for a digest.
func EncodeDigest(d Digest) ([]byte, error) {
	d.Type, d.V = TypeDigest, Version
	if err := d.check(); err != nil {
		return nil, err
	}
	return encode(d)
}

// EncodeBacklog returns the line for a backlog summary.
func EncodeBacklog(b Backlog) ([]byte, error) {
	b.Type, b.V = TypeBacklog, Version
	if err := b.check(); err != nil {
		return nil, err
	}
	return encode(b)
}

// EncodeAck returns the line that acknowledges one queue id.
func EncodeAck(id uint64) ([]byte, error) {
	if id == 0 {
		return nil, drop("ack without an id")
	}
	return encode(Ack{Type: TypeAck, V: Version, ID: id})
}

// EncodeHello returns the notifier's first line.
func EncodeHello(sending bool) ([]byte, error) {
	return encode(Hello{Type: TypeHello, V: Version, Sending: sending})
}

// typeOf returns the type member of a line, or "" when it has none.
func typeOf(line []byte) string {
	if len(line) > MaxBig {
		return ""
	}
	var head struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(line, &head) != nil {
		return ""
	}
	return head.Type
}

// DecodeFromAgent reads one line the agent sent: a Notice, a Digest, a
// Backlog, a Heartbeat, a Tapped, one of the messages of fix.go (a Fix, a
// Draft, a Probe), an Advise, a CVELookup, a RulesGet or a Telemetry. Anything
// else is dropped.
func DecodeFromAgent(line []byte) (any, error) {
	switch typeOf(line) {
	case TypeNotice:
		return DecodeNotice(line)
	case TypeDigest:
		var d Digest
		if err := strict(line, &d); err != nil {
			return nil, err
		}
		return d, d.check()
	case TypeBacklog:
		var b Backlog
		if err := strict(line, &b); err != nil {
			return nil, err
		}
		return b, b.check()
	case TypeSummary:
		var s Summary
		if err := strict(line, &s); err != nil {
			return nil, err
		}
		return s, s.check()
	case TypeHeartbeat:
		return DecodeHeartbeat(line)
	case TypeTapped:
		var t Tapped
		if err := strict(line, &t); err != nil {
			return nil, err
		}
		if t.V != Version || t.ID == 0 || t.CaseID == 0 {
			return nil, drop("not a version %d tapped", Version)
		}
		return t, nil
	case TypeFix:
		return decodeBig[Fix](line, MaxBig)
	case TypeDraft:
		return decodeBig[Draft](line, MaxBig)
	case TypeProbe:
		return decodeBig[Probe](line, MaxLine)
	case TypeOpen:
		return decodeBig[Open](line, MaxBig)
	case TypeAdvise:
		return decodeBig[Advise](line, MaxBig)
	case TypeCVELookup:
		return decodeBig[CVELookup](line, MaxBig)
	case TypeRulesGet:
		return decodeBig[RulesGet](line, MaxLine)
	case TypeTelemetry:
		return decodeBig[Telemetry](line, MaxBig)
	}
	return nil, drop("not a message from the agent")
}

// DecodeFromNotifier reads one line the notifier sent: a Tap, an Ack, a
// Hello, a Drafted, a Probed, an Advised, a CVELooked, a RulesGot or a
// TelemetryResult. None of them can name a command, a path or a package.
func DecodeFromNotifier(line []byte) (any, error) {
	switch typeOf(line) {
	case TypeTap:
		return DecodeTap(line)
	case TypeAck:
		var a Ack
		if err := strict(line, &a); err != nil {
			return nil, err
		}
		if a.V != Version || a.ID == 0 {
			return nil, drop("not a version %d ack", Version)
		}
		return a, nil
	case TypeHello:
		var h Hello
		if err := strict(line, &h); err != nil {
			return nil, err
		}
		if h.V != Version {
			return nil, drop("not a version %d hello", Version)
		}
		return h, nil
	case TypeDrafted:
		return decodeBig[Drafted](line, MaxBig)
	case TypeProbed:
		return decodeBig[Probed](line, MaxLine)
	case TypeAdvised:
		return decodeBig[Advised](line, MaxBig)
	case TypeCVELooked:
		return decodeBig[CVELooked](line, MaxBig)
	case TypeRulesGot:
		return decodeBig[RulesGot](line, MaxBig)
	case TypeTelemetrySent:
		return decodeBig[TelemetryResult](line, MaxLine)
	}
	return nil, drop("not a message from the notifier")
}
