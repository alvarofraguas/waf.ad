package batch_test

import (
	"reflect"
	"testing"

	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/seal"
	"web-edge-agent/telemetry/shape"
)

// The whole way of a message: written and padded, sealed to a key made for
// the test, opened with its private half and read again.
func TestABatchSealedAndOpened(t *testing.T) {
	priv, err := seal.KEM().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	v := shape.NewVocabulary([][]byte{[]byte("union select")})
	b := &batch.Batch{Product: "1.0.0", Pack: "u12", Records: []batch.Record{batch.Miss("near", "sqli", "query", "W' UNION SELECT W", 2)}}
	u := &batch.Usage{OS: "linux", Product: "1.0.0", Rules: "update", Server: "caddy", Age: "7"}
	for name, encode := range map[string]func() ([]byte, error){
		"batch": func() ([]byte, error) { return b.Encode(v) },
		"usage": u.Encode,
	} {
		plain, err := encode()
		if err != nil {
			t.Fatal(err)
		}
		env, err := seal.Seal(priv.PublicKey(), 4, plain)
		if err != nil {
			t.Fatalf("%s: what Encode pads, Seal takes: %v", name, err)
		}
		// Both kinds of message are the same size on the way.
		if len(env) != batch.Small+seal.Overhead {
			t.Fatalf("%s: an envelope of %d bytes", name, len(env))
		}
		opened, number, err := seal.Open(priv, env)
		if err != nil || number != 4 {
			t.Fatalf("%s: %v", name, err)
		}
		gotB, gotU, err := batch.Parse(opened, v)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "batch" && !reflect.DeepEqual(gotB, b) || name == "usage" && (gotU == nil || *gotU != *u) {
			t.Fatalf("%s: read back %+v %+v", name, gotB, gotU)
		}
	}
}
