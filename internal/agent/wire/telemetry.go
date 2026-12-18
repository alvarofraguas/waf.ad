package wire

import "encoding/base64"

// The messages below carry a sealed telemetry message (SPEC.md section
// 6.11). The root agent makes no outbound call, so the notifier posts for
// it:
//
//	telemetry      agent -> notifier   one sealed message, as bytes
//	telemetrysent  notifier -> agent   what became of it
//
// The agent seals; the notifier holds no key and sees no record. What it is
// handed is bytes of one of three sizes that begin with the four bytes of a
// sealed message, and it can read nothing else from them. The answer is one
// of three words and names no command, no path and no package.
const (
	TypeTelemetry     = "telemetry"
	TypeTelemetrySent = "telemetrysent"

	// TelemetryMagic is the first four bytes of a sealed message.
	TelemetryMagic = "WAT1"

	// TelemetrySent: the intake took the message. The agent drops its copy.
	TelemetrySent = "sent"
	// TelemetryLater: the message was not taken now (no answer, a busy or
	// failing intake). The agent keeps its copy and hands it over again
	// later.
	TelemetryLater = "later"
	// TelemetryDropped: the intake refused the message for good. The agent
	// drops its copy.
	TelemetryDropped = "dropped"
)

// TelemetrySizes are the sizes a sealed message has, in bytes: a plain text
// of 1, 4 or 16 KiB and what the seal adds (package telemetry/seal). A
// message of any other size is not carried.
var TelemetrySizes = [...]int{2166, 5238, 17526}

// MaxTelemetry is the largest sealed message.
const MaxTelemetry = 17526

// Telemetry hands one sealed message to the notifier.
type Telemetry struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	ID   uint64 `json:"id"`
	Data string `json:"data"`
}

// TelemetryResult answers a Telemetry.
type TelemetryResult struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	ID     uint64 `json:"id"`
	Result string `json:"result"`
}

// TelemetryClass names the size of a sealed message of n bytes as a log may
// say it: "1 KiB", "4 KiB" or "16 KiB", the size of its plain text. ok is
// false for any other size.
func TelemetryClass(n int) (class string, ok bool) {
	for i, size := range TelemetrySizes {
		if n == size {
			return [...]string{"1 KiB", "4 KiB", "16 KiB"}[i], true
		}
	}
	return "", false
}

func (m Telemetry) check() error {
	if m.Type != TypeTelemetry || m.V != Version || m.ID == 0 {
		return drop("not a version %d telemetry message", Version)
	}
	for _, size := range TelemetrySizes {
		if len(m.Data) == base64.StdEncoding.EncodedLen(size) {
			return nil
		}
	}
	return drop("a telemetry message of a size no sealed message has")
}

func (r TelemetryResult) check() error {
	if r.Type != TypeTelemetrySent || r.V != Version || r.ID == 0 {
		return drop("not a version %d telemetry answer", Version)
	}
	switch r.Result {
	case TelemetrySent, TelemetryLater, TelemetryDropped:
		return nil
	}
	return drop("a telemetry answer with an unknown result")
}

// EncodeTelemetry returns the line that hands a sealed message over.
func EncodeTelemetry(id uint64, sealed []byte) ([]byte, error) {
	if _, ok := TelemetryClass(len(sealed)); !ok || string(sealed[:len(TelemetryMagic)]) != TelemetryMagic {
		return nil, drop("not a sealed telemetry message")
	}
	m := Telemetry{Type: TypeTelemetry, V: Version, ID: id, Data: base64.StdEncoding.EncodeToString(sealed)}
	if err := m.check(); err != nil {
		return nil, err
	}
	return encodeBig(m)
}

// Bytes returns the sealed message.
func (m Telemetry) Bytes() ([]byte, error) {
	b, err := decodeBytes(m.Data, MaxTelemetry)
	if err != nil {
		return nil, err
	}
	if _, ok := TelemetryClass(len(b)); !ok || string(b[:len(TelemetryMagic)]) != TelemetryMagic {
		return nil, drop("not a sealed telemetry message")
	}
	return b, nil
}

// EncodeTelemetryResult returns the answer to the message with that id.
func EncodeTelemetryResult(id uint64, result string) ([]byte, error) {
	r := TelemetryResult{Type: TypeTelemetrySent, V: Version, ID: id, Result: result}
	if err := r.check(); err != nil {
		return nil, err
	}
	return encode(r)
}
