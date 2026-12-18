package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newKey makes a throwaway key pair. No key is kept in the repository.
func newKey(t testing.TB) hpke.PrivateKey {
	t.Helper()
	priv, err := KEM().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func padded(size int, text string) []byte {
	out := bytes.Repeat([]byte(" "), size)
	copy(out, text)
	return out
}

func TestSealAndOpen(t *testing.T) {
	priv := newKey(t)
	if n := len(priv.PublicKey().Bytes()); n != PublicKeySize {
		t.Fatalf("a public key is %d bytes, PublicKeySize says %d", n, PublicKeySize)
	}
	seen := map[string]bool{}
	for _, size := range []int{1 << 10, 4 << 10, 16 << 10} {
		plain := padded(size, `{"v":1,"product":"1.0.0","pack":"u12","records":[]}`)
		env, err := Seal(priv.PublicKey(), 513, plain)
		if err != nil {
			t.Fatal(err)
		}
		if len(env) != size+Overhead || !EnvelopeSize(len(env)) || len(env) > MaxEnvelope {
			t.Fatalf("an envelope of %d bytes for %d of plain text; Overhead is %d", len(env), size, Overhead)
		}
		if string(env[:4]) != "WAT1" || env[4] != 2 || env[5] != 1 {
			t.Fatalf("the envelope starts % x", env[:6])
		}
		if bytes.Contains(env, []byte("product")) {
			t.Fatal("the plain text is in the envelope")
		}
		if n, err := KeyNumber(env); err != nil || n != 513 {
			t.Fatalf("KeyNumber = %d, %v", n, err)
		}
		got, n, err := Open(priv, env)
		if err != nil || n != 513 || !bytes.Equal(got, plain) {
			t.Fatalf("Open: key %d, %v, %d bytes", n, err, len(got))
		}
		// The same plain text is never sealed to the same bytes.
		again, _ := Seal(priv.PublicKey(), 513, plain)
		if seen[string(env)] || bytes.Equal(env, again) {
			t.Fatal("two envelopes are the same")
		}
		seen[string(env)] = true

		// Another key does not open it, and neither does this key once
		// any byte after the key number is changed.
		if _, _, err := Open(newKey(t), env); !errors.Is(err, ErrOpen) {
			t.Fatalf("another key: %v", err)
		}
		for _, at := range []int{6, 6 + 1087, 6 + 1088, 6 + EncapsulatedSize, len(env) - 1} {
			changed := bytes.Clone(env)
			changed[at] ^= 1
			if _, _, err := Open(priv, changed); !errors.Is(err, ErrOpen) {
				t.Fatalf("byte %d changed: %v", at, err)
			}
		}
		// The key number only says which key to try.
		renumbered := bytes.Clone(env)
		renumbered[5] = 9
		if _, n, err := Open(priv, renumbered); err != nil || n != 0x209 {
			t.Fatalf("another key number: %d, %v", n, err)
		}
	}
}

func TestSealRefuses(t *testing.T) {
	priv := newKey(t)
	for _, n := range []int{0, 1, 1023, 1025, 4095, 16385, 32 << 10} {
		if _, err := Seal(priv.PublicKey(), 1, make([]byte, n)); err == nil {
			t.Errorf("a plain text of %d bytes was sealed", n)
		}
	}
	if _, err := Seal(nil, 1, padded(1024, "{}")); err == nil {
		t.Error("sealed with no key")
	}
	// A key of another kind is not a telemetry key.
	other, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(other.PublicKey(), 1, padded(1024, "{}")); err == nil {
		t.Error("sealed to a key of another kind")
	}
	env, _ := Seal(priv.PublicKey(), 1, padded(1024, "{}"))
	if _, _, err := Open(other, env); err == nil {
		t.Error("opened with a key of another kind")
	}
	if _, _, err := Open(nil, env); err == nil {
		t.Error("opened with no key")
	}
}

func TestOpenRefusesWhatIsNotAnEnvelope(t *testing.T) {
	priv := newKey(t)
	env, err := Seal(priv.PublicKey(), 1, padded(1024, "{}"))
	if err != nil {
		t.Fatal(err)
	}
	wrongMagic := bytes.Clone(env)
	wrongMagic[3] = '2'
	for name, data := range map[string][]byte{
		"nothing": nil, "the first bytes only": env[:6], "one byte short": env[:len(env)-1],
		"one byte more": append(bytes.Clone(env), 0), "another format": wrongMagic,
		"no ciphertext": env[:6+EncapsulatedSize], "larger than any": make([]byte, MaxEnvelope+1),
	} {
		if _, _, err := Open(priv, data); !errors.Is(err, ErrEnvelope) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := KeyNumber(data); !errors.Is(err, ErrEnvelope) {
			t.Errorf("%s: KeyNumber: %v", name, err)
		}
	}
	for _, n := range []int{0, 1, Overhead, 1024, 1024 + Overhead - 1, 1024 + Overhead + 1, MaxEnvelope + 1} {
		if EnvelopeSize(n) {
			t.Errorf("EnvelopeSize(%d)", n)
		}
	}
}

func TestKeyFile(t *testing.T) {
	priv := newKey(t)
	key := Key{Number: 7, Public: priv.PublicKey()}
	data, err := FormatKeyFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "waf.ad-telemetry-key-v1 7 ") || !strings.HasSuffix(string(data), "\n") || bytes.Count(data, []byte("\n")) != 1 {
		t.Fatalf("the key file is %.60q...", data)
	}
	path := filepath.Join(t.TempDir(), KeyFileName)
	if err := WriteKeyFile(path, key); err != nil {
		t.Fatal(err)
	}
	got, err := ReadKeyFile(path)
	if err != nil || got.Number != 7 || !bytes.Equal(got.Public.Bytes(), key.Public.Bytes()) {
		t.Fatalf("ReadKeyFile: %v, number %d", err, got.Number)
	}
	// What is sealed to the key that was read opens with the private key.
	plain := padded(1024, `{"v":1}`)
	env, err := Seal(got.Public, got.Number, plain)
	if err != nil {
		t.Fatal(err)
	}
	if opened, n, err := Open(priv, env); err != nil || n != 7 || !bytes.Equal(opened, plain) {
		t.Fatalf("Open: %v", err)
	}
	if _, err := ReadKeyFile(filepath.Join(t.TempDir(), KeyFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}

	line := strings.TrimSuffix(string(data), "\n")
	b64 := strings.Fields(line)[2]
	for name, text := range map[string]string{"no line feed": line, "carriage return": line + "\r\n", "number 0": "waf.ad-telemetry-key-v1 0 " + b64, "number 65535": "waf.ad-telemetry-key-v1 65535 " + b64} {
		if _, err := ParseKeyFile([]byte(text)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	short := make([]byte, 32)
	rand.Read(short)
	for name, text := range map[string]string{
		"empty":             "",
		"another format":    "waf.ad-telemetry-key-v2 7 " + b64 + "\n",
		"no number":         "waf.ad-telemetry-key-v1 " + b64 + "\n",
		"number too large":  "waf.ad-telemetry-key-v1 65536 " + b64 + "\n",
		"negative number":   "waf.ad-telemetry-key-v1 -1 " + b64 + "\n",
		"zero in front":     "waf.ad-telemetry-key-v1 07 " + b64 + "\n",
		"signed number":     "waf.ad-telemetry-key-v1 +7 " + b64 + "\n",
		"two spaces":        "waf.ad-telemetry-key-v1  7 " + b64 + "\n",
		"a fourth word":     line + " more\n",
		"a second line":     line + "\n" + line + "\n",
		"space in front":    " " + line + "\n",
		"key cut short":     line[:len(line)-8] + "\n",
		"key not base64":    "waf.ad-telemetry-key-v1 7 " + strings.Repeat("!", len(b64)) + "\n",
		"key without its =": "waf.ad-telemetry-key-v1 7 " + strings.TrimRight(b64, "=") + "x\n",
		"too large":         line + strings.Repeat(" ", 4096),
	} {
		if _, err := ParseKeyFile([]byte(text)); err == nil {
			t.Errorf("%s: read as a key file", name)
		}
	}
	if _, err := FormatKeyFile(Key{Number: 1}); err == nil {
		t.Error("a key file with no key")
	}
}

// FuzzOpen: Open, KeyNumber and ParseKeyFile never panic on any bytes, and
// nothing but an envelope sealed to the key opens.
func FuzzOpen(f *testing.F) {
	priv := newKey(f)
	env, err := Seal(priv.PublicKey(), 3, padded(1024, `{"v":1,"product":"1.0.0","pack":"u12","records":[]}`))
	if err != nil {
		f.Fatal(err)
	}
	line, _ := FormatKeyFile(Key{Number: 3, Public: priv.PublicKey()})
	f.Add([]byte(nil))
	f.Add([]byte("WAT1"))
	f.Add([]byte("WAT1\x00\x01"))
	f.Add(env)
	f.Add(env[:len(env)-1])
	f.Add(env[:6+EncapsulatedSize])
	f.Add(append([]byte("WAT1\x00\x03"), make([]byte, 1024+Overhead-6)...))
	f.Add(bytes.Repeat([]byte{0xff}, 4096+Overhead))
	f.Add(line)
	f.Add([]byte("waf.ad-telemetry-key-v1 3 AAAA\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		plain, _, err := Open(priv, data)
		if err == nil && !bytes.Equal(data, env) {
			t.Fatalf("%d bytes that were not sealed opened to %d", len(data), len(plain))
		}
		if _, kerr := KeyNumber(data); (kerr == nil) != EnvelopeSize(len(data)) && (len(data) < 4 || string(data[:4]) == Magic) {
			t.Fatalf("KeyNumber and EnvelopeSize do not agree on %d bytes", len(data))
		}
		if key, err := ParseKeyFile(data); err == nil {
			again, err := FormatKeyFile(key)
			if err != nil || !bytes.Equal(bytes.TrimRight(again, "\r\n"), bytes.TrimRight(data, "\r\n")) {
				t.Fatalf("a key file that is read is not written back the same: %v", err)
			}
		}
	})
}
