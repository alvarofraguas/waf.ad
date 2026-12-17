// Package seal closes the plain text of a telemetry message so that only
// the project can read it, and opens it (SPEC.md section 6.11).
//
// A message is sealed with HPKE (RFC 9180, package crypto/hpke) to a public
// key that comes with the release. The key encapsulation is the hybrid of
// ML-KEM-768 and X25519, so a message recorded today stays sealed if one of
// the two is broken later, by a quantum computer or otherwise; the key
// derivation is HKDF-SHA256 and the cipher AES-256-GCM. The info string is
// Info. A host holds the public key only: what it seals it cannot open.
//
// The sealed message, the envelope, is:
//
//	"WAT1"                 4 bytes
//	key number             2 bytes, big endian
//	encapsulated key       1120 bytes
//	ciphertext             the plain text and a 16 byte tag
//
// The plain text is 1, 4 or 16 KiB, padded by package batch, so an envelope
// is 2166, 5238 or 17526 bytes and nothing else.
//
// The package imports nothing of this module.
package seal

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
)

// Info is the HPKE info string of a telemetry message.
const Info = "waf.ad telemetry v1"

// Magic is the first four bytes of an envelope.
const Magic = "WAT1"

const (
	// PublicKeySize is the size of a public key: the ML-KEM-768
	// encapsulation key and the X25519 public key.
	PublicKeySize = 1184 + 32
	// EncapsulatedSize is the size of the encapsulated key of an
	// envelope: the ML-KEM-768 ciphertext and an X25519 public key.
	EncapsulatedSize = 1088 + 32
	// Overhead is what an envelope is larger than its plain text by.
	Overhead = len(Magic) + 2 + EncapsulatedSize + tagSize

	tagSize = 16
)

// plainSizes are the sizes of plain text that are sealed, in bytes: what
// package batch pads to.
var plainSizes = [...]int{1 << 10, 4 << 10, 16 << 10}

// MaxEnvelope is the size of the largest envelope.
const MaxEnvelope = 16<<10 + Overhead

// ErrEnvelope is the error for bytes that are not an envelope: the wrong
// first bytes or a size no envelope has.
var ErrEnvelope = errors.New("telemetry seal: not a sealed telemetry message")

// ErrOpen is the error for an envelope that does not open with the key: it
// was sealed to another key, or it was changed.
var ErrOpen = errors.New("telemetry seal: the message does not open with this key")

// KEM is the key encapsulation of a telemetry key: the hybrid of ML-KEM-768
// and X25519. A key pair is made with KEM().GenerateKey(), a public key is
// read from its bytes with KEM().NewPublicKey and a private key from its
// 32 byte seed with KEM().NewPrivateKey.
func KEM() hpke.KEM { return hpke.MLKEM768X25519() }

func plainSize(n int) bool {
	for _, size := range plainSizes {
		if n == size {
			return true
		}
	}
	return false
}

// EnvelopeSize reports whether n is the size of an envelope. A reader that
// only stores envelopes can refuse any other size without a key.
func EnvelopeSize(n int) bool { return plainSize(n - Overhead) }

// Seal returns the envelope of plain, sealed to pub under keyNumber. plain
// must be 1, 4 or 16 KiB (see batch.Pad), and pub a key of KEM.
func Seal(pub hpke.PublicKey, keyNumber uint16, plain []byte) ([]byte, error) {
	if pub == nil || pub.KEM().ID() != KEM().ID() {
		return nil, errors.New("telemetry seal: the key is not an ML-KEM-768 with X25519 key")
	}
	if !plainSize(len(plain)) {
		return nil, fmt.Errorf("telemetry seal: a plain text of %d bytes is not padded to 1, 4 or 16 KiB", len(plain))
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(Info), plain)
	if err != nil {
		return nil, fmt.Errorf("telemetry seal: %w", err)
	}
	out := make([]byte, 0, len(Magic)+2+len(sealed))
	out = append(out, Magic...)
	out = binary.BigEndian.AppendUint16(out, keyNumber)
	return append(out, sealed...), nil
}

// KeyNumber returns the number of the key an envelope says it was sealed to,
// or ErrEnvelope. The number is not protected by the seal: it only says
// which private key to try.
func KeyNumber(envelope []byte) (uint16, error) {
	if !EnvelopeSize(len(envelope)) || string(envelope[:len(Magic)]) != Magic {
		return 0, ErrEnvelope
	}
	return binary.BigEndian.Uint16(envelope[len(Magic):]), nil
}

// Open returns the plain text of an envelope and the key number it carries.
// It gives ErrEnvelope for bytes that are not an envelope and ErrOpen for an
// envelope that priv does not open. It never panics, whatever the bytes.
func Open(priv hpke.PrivateKey, envelope []byte) (plain []byte, keyNumber uint16, err error) {
	if priv == nil || priv.KEM().ID() != KEM().ID() {
		return nil, 0, errors.New("telemetry seal: the key is not an ML-KEM-768 with X25519 key")
	}
	if keyNumber, err = KeyNumber(envelope); err != nil {
		return nil, 0, err
	}
	plain, err = hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(Info), envelope[len(Magic)+2:])
	if err != nil {
		return nil, 0, ErrOpen
	}
	return plain, keyNumber, nil
}
