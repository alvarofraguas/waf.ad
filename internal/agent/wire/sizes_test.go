package wire_test

import (
	"testing"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/seal"
)

// The sizes the wire carries are the sizes a sealed message has, and its
// first bytes are those of the seal. The wire holds its own copy of both so
// that the notifier links no code of the seal.
func TestTelemetrySizesAreTheSeals(t *testing.T) {
	for i, plain := range []int{batch.Small, batch.Medium, batch.Large} {
		if wire.TelemetrySizes[i] != plain+seal.Overhead || !seal.EnvelopeSize(wire.TelemetrySizes[i]) {
			t.Errorf("size %d is %d, a sealed message of %d bytes is %d", i, wire.TelemetrySizes[i], plain, plain+seal.Overhead)
		}
	}
	if wire.MaxTelemetry != seal.MaxEnvelope || wire.TelemetryMagic != seal.Magic {
		t.Fatalf("largest %d and first bytes %q; the seal has %d and %q", wire.MaxTelemetry, wire.TelemetryMagic, seal.MaxEnvelope, seal.Magic)
	}
}
