package wire

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// sealedOf is bytes with the first bytes and the size of a sealed message.
// Nothing in this package opens one.
func sealedOf(size int) []byte {
	b := bytes.Repeat([]byte{0x5a}, size)
	copy(b, TelemetryMagic)
	return b
}

func TestTelemetryMessages(t *testing.T) {
	for i, size := range TelemetrySizes {
		sealed := sealedOf(size)
		line, err := EncodeTelemetry(uint64(i+1), sealed)
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if len(line) > MaxBig {
			t.Fatalf("%d bytes: a line of %d", size, len(line))
		}
		m, err := DecodeFromAgent(bytes.TrimSpace(line))
		got, ok := m.(Telemetry)
		if err != nil || !ok || got.ID != uint64(i+1) {
			t.Fatalf("%d bytes: %+v, %v", size, m, err)
		}
		if data, err := got.Bytes(); err != nil || !bytes.Equal(data, sealed) {
			t.Fatalf("%d bytes: the bytes came back as %d, %v", size, len(data), err)
		}
		if _, err := DecodeFromNotifier(bytes.TrimSpace(line)); err == nil {
			t.Fatal("the agent's message was read as an answer")
		}
		if class, ok := TelemetryClass(size); !ok || class != []string{"1 KiB", "4 KiB", "16 KiB"}[i] {
			t.Fatalf("%d bytes: class %q", size, class)
		}
	}
	// No id, a size no sealed message has, other first bytes.
	if _, err := EncodeTelemetry(0, sealedOf(TelemetrySizes[0])); err == nil {
		t.Fatal("a message with no id")
	}
	for _, size := range []int{0, 1, 4, 1024, TelemetrySizes[0] - 1, TelemetrySizes[0] + 1, TelemetrySizes[2] + 1, 64 << 10} {
		if _, err := EncodeTelemetry(1, bytes.Repeat([]byte("W"), size)); err == nil {
			t.Fatalf("%d bytes were carried", size)
		}
		if _, ok := TelemetryClass(size); ok {
			t.Fatalf("%d bytes have a class", size)
		}
	}
	if _, err := EncodeTelemetry(1, bytes.Repeat([]byte{0x5a}, TelemetrySizes[0])); err == nil {
		t.Fatal("bytes that do not begin as a sealed message were carried")
	}
	// The decoder holds the same line: a size that is not one of the three
	// is dropped, and so are bytes of the right size that begin otherwise.
	for name, data := range map[string]string{
		"empty":       "",
		"short":       base64.StdEncoding.EncodeToString(sealedOf(TelemetrySizes[0] - 3)),
		"long":        base64.StdEncoding.EncodeToString(sealedOf(TelemetrySizes[2] + 3)),
		"not base64":  strings.Repeat("!", base64.StdEncoding.EncodedLen(TelemetrySizes[0])),
		"other bytes": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, TelemetrySizes[1])),
	} {
		line := `{"type":"telemetry","v":1,"id":3,"data":"` + data + `"}`
		m, err := DecodeFromAgent([]byte(line))
		if err == nil {
			if _, err = m.(Telemetry).Bytes(); err == nil {
				t.Errorf("%s: taken", name)
			}
		}
	}
	if _, err := DecodeFromAgent([]byte(`{"type":"telemetry","v":1,"id":3,"data":"` + base64.StdEncoding.EncodeToString(sealedOf(TelemetrySizes[0])) + `","to":"https://example.org/"}`)); err == nil {
		t.Fatal("a message with a field of its own was taken")
	}
}

func TestTelemetryAnswers(t *testing.T) {
	for _, result := range []string{TelemetrySent, TelemetryLater, TelemetryDropped} {
		line, err := EncodeTelemetryResult(9, result)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeFromNotifier(bytes.TrimSpace(line))
		if r, ok := m.(TelemetryResult); err != nil || !ok || r.ID != 9 || r.Result != result {
			t.Fatalf("%s: %+v, %v", result, m, err)
		}
		if _, err := DecodeFromAgent(bytes.TrimSpace(line)); err == nil {
			t.Fatal("the notifier's answer was read as a message of the agent")
		}
	}
	if _, err := EncodeTelemetryResult(0, TelemetrySent); err == nil {
		t.Fatal("an answer with no id")
	}
	for _, line := range []string{
		`{"type":"telemetrysent","v":1,"id":9,"result":"retry at https://example.org/"}`,
		`{"type":"telemetrysent","v":1,"id":9,"result":""}`,
		`{"type":"telemetrysent","v":1,"id":9}`,
		`{"type":"telemetrysent","v":2,"id":9,"result":"sent"}`,
		`{"type":"telemetrysent","v":1,"id":9,"result":"sent","status":204}`,
	} {
		if _, err := DecodeFromNotifier([]byte(line)); err == nil {
			t.Errorf("%s: taken", line)
		}
	}
}
