package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"time"
)

// This file is the platform-neutral half of "-cert-store" (SPEC.md section
// 6.3): the certificate is read from the Windows certificate store and every
// signature is made inside the store, so the private key is never exported
// and never in this program's memory. The Windows half (certstore_windows.go)
// is the certStore below; a test supplies a fake one.

// thumbprint is the SHA-1 hash of a certificate, the name the certificate
// store and an HTTP.sys binding know it by.
type thumbprint [20]byte

func (t thumbprint) String() string { return hex.EncodeToString(t[:]) }

// parseThumbprint reads 40 hex digits. Spaces, as the certificate dialog
// prints them, are accepted.
func parseThumbprint(s string) (thumbprint, error) {
	var t thumbprint
	raw, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil || len(raw) != len(t) {
		return t, fmt.Errorf("-cert-thumbprint %q is not the 40 hex digits of a certificate thumbprint", s)
	}
	copy(t[:], raw)
	return t, nil
}

// thumbprintOf is the thumbprint of a certificate in DER.
func thumbprintOf(der []byte) thumbprint { return sha1.Sum(der) }

// selfIssued reports whether der is a certificate that names itself as its
// issuer: a root, which a server does not send.
func selfIssued(der []byte) bool {
	c, err := x509.ParseCertificate(der)
	return err == nil && bytes.Equal(c.RawSubject, c.RawIssuer)
}

// storeName is a parsed -cert-store.
type storeName struct {
	machine bool   // LocalMachine, not CurrentUser
	name    string // "My", "WebHosting", ...
}

var reStoreName = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

func parseStoreName(s string) (storeName, error) {
	location, name, ok := strings.Cut(s, "/")
	if !ok {
		location, name, ok = strings.Cut(s, `\`)
	}
	bad := fmt.Errorf("-cert-store %q is not LOCATION/STORE, for example LocalMachine/My", s)
	if !ok || !reStoreName.MatchString(name) {
		return storeName{}, bad
	}
	switch strings.ToLower(location) {
	case "localmachine":
		return storeName{machine: true, name: name}, nil
	case "currentuser":
		return storeName{name: name}, nil
	}
	return storeName{}, bad
}

// padKind is how the store pads an RSA signature. An ECDSA key takes padNone.
type padKind int

const (
	padNone padKind = iota
	padPKCS1
	padPSS
)

// padding is what the store needs to know besides the digest.
type padding struct {
	kind padKind
	hash crypto.Hash // 0 with padPKCS1: the digest is padded as it is (TLS 1.0 and 1.1)
	salt int         // padPSS: salt length in bytes
}

// storeKey is a private key that stays in the certificate store. sign returns
// the signature as the store makes it: for RSA the signature itself, for
// ECDSA the two numbers r and s, each as wide as the curve, one after the
// other.
type storeKey interface {
	sign(digest []byte, pad padding) ([]byte, error)
}

// certStore finds a certificate by thumbprint. chain is the certificate first,
// then what the store knows of its issuers, as DER.
type certStore interface {
	find(t thumbprint) (chain [][]byte, key storeKey, err error)
}

// storeSigner is the crypto.Signer crypto/tls signs handshakes with.
type storeSigner struct {
	pub crypto.PublicKey
	key storeKey
}

func (s *storeSigner) Public() crypto.PublicKey { return s.pub }

func (s *storeSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	hash := crypto.Hash(0)
	if opts != nil {
		hash = opts.HashFunc()
	}
	if hash != 0 && len(digest) != hash.Size() {
		return nil, fmt.Errorf("certificate store key: a %v digest is %d bytes, not %d", hash, hash.Size(), len(digest))
	}
	switch pub := s.pub.(type) {
	case *rsa.PublicKey:
		pad := padding{kind: padPKCS1, hash: hash}
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			if hash == 0 {
				return nil, errors.New("certificate store key: a PSS signature needs a hash")
			}
			pad = padding{kind: padPSS, hash: hash, salt: pss.SaltLength}
			switch pss.SaltLength {
			case rsa.PSSSaltLengthEqualsHash:
				pad.salt = hash.Size()
			case rsa.PSSSaltLengthAuto:
				pad.salt = (pub.N.BitLen()-1+7)/8 - 2 - hash.Size()
			}
			if pad.salt < 0 {
				return nil, errors.New("certificate store key: the key is too short for this PSS signature")
			}
		} else if hash == crypto.MD5SHA1 {
			pad.hash = 0 // TLS 1.0 and 1.1: padded without a digest prefix
		}
		return s.key.sign(digest, pad)
	case *ecdsa.PublicKey:
		raw, err := s.key.sign(digest, padding{})
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 || len(raw)%2 != 0 {
			return nil, fmt.Errorf("certificate store key: an ECDSA signature of %d bytes", len(raw))
		}
		half := len(raw) / 2
		return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:])})
	}
	return nil, fmt.Errorf("certificate store key: %T is not an RSA or ECDSA key", s.pub)
}

// rsaPKCS1Algorithms are the handshake signature algorithms of an RSA key that
// cannot sign PSS (a key of an old provider): TLS 1.2 and lower still work.
var rsaPKCS1Algorithms = []tls.SignatureScheme{tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1}

// storeCertificate builds the tls.Certificate of one store entry and proves,
// with a signature that is checked against the certificate, that the key can
// be used and belongs to it. Nothing is served on trust.
func storeCertificate(chain [][]byte, key storeKey) (*tls.Certificate, error) {
	if len(chain) == 0 || key == nil {
		return nil, errors.New("the certificate store returned no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	signer := &storeSigner{pub: leaf.PublicKey, key: key}
	cert := &tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf}
	digest := sha256.Sum256([]byte("web_agent front door: certificate store key check"))
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("the key of certificate %s cannot be used: %w", thumbprintOf(chain[0]), err)
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return nil, fmt.Errorf("the key in the store does not belong to certificate %s", thumbprintOf(chain[0]))
		}
		pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		sig, err = signer.Sign(rand.Reader, digest[:], pss)
		if err != nil || rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, pss) != nil {
			cert.SupportedSignatureAlgorithms = rsaPKCS1Algorithms
		}
	case *ecdsa.PublicKey:
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("the key of certificate %s cannot be used: %w", thumbprintOf(chain[0]), err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return nil, fmt.Errorf("the key in the store does not belong to certificate %s", thumbprintOf(chain[0]))
		}
	default:
		return nil, fmt.Errorf("certificate %s has a %T key; the front door serves RSA and ECDSA", thumbprintOf(chain[0]), leaf.PublicKey)
	}
	return cert, nil
}

// certSource is where the front door gets the site's certificate for each
// handshake and for the -backend-tls comparison.
type certSource interface {
	get() (*tls.Certificate, error)
}

// storePoll is how often the site's binding is asked which certificate it
// names.
const storePoll = 5 * time.Second

// storeCert serves a certificate of the certificate store. It starts with
// the -cert-thumbprint certificate and then follows the site's own binding:
// when that names another certificate (a renewal), the front door loads it
// from the same store. A certificate that cannot be found or whose key
// cannot be used changes nothing: the one in force stays in force.
type storeCert struct {
	store certStore
	// binding returns the thumbprint the site's binding names now. Nil when
	// there is no binding to follow.
	binding func() (thumbprint, error)
	pinned  thumbprint
	log     io.Writer
	now     func() time.Time

	mu        sync.Mutex
	loaded    *tls.Certificate
	loadedAs  thumbprint
	refused   thumbprint // the last one that could not be loaded, reported once
	checkedAt time.Time
}

func (c *storeCert) load(t thumbprint) (*tls.Certificate, error) {
	chain, key, err := c.store.find(t)
	if err != nil {
		return nil, err
	}
	if len(chain) > 0 && thumbprintOf(chain[0]) != t {
		return nil, fmt.Errorf("the store returned certificate %s for %s", thumbprintOf(chain[0]), t)
	}
	return storeCertificate(chain, key)
}

func (c *storeCert) get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded == nil {
		cert, err := c.load(c.pinned)
		if err != nil {
			return nil, err
		}
		c.loaded, c.loadedAs = cert, c.pinned
	}
	if c.binding == nil || c.now().Sub(c.checkedAt) < storePoll {
		return c.loaded, nil
	}
	c.checkedAt = c.now()
	// No binding at this moment (the host is bypassed and the site is back
	// on its public port) is not a change.
	want, err := c.binding()
	if err != nil || want == c.loadedAs {
		return c.loaded, nil
	}
	cert, err := c.load(want)
	if err != nil {
		if want != c.refused {
			c.refused = want
			fmt.Fprintf(c.log, "frontdoor: the site's binding names certificate %s, which cannot be served; %s stays in force: %v\n", want, c.loadedAs, err)
		}
		return c.loaded, nil
	}
	fmt.Fprintf(c.log, "frontdoor: the site's binding changed; serving certificate %s in place of %s\n", want, c.loadedAs)
	c.loaded, c.loadedAs, c.refused = cert, want, thumbprint{}
	return c.loaded, nil
}
