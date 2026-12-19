package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
)

type fixedCert struct{ c *tls.Certificate }

func (f fixedCert) get() (*tls.Certificate, error) { return f.c, nil }

func ecdsaCert(t *testing.T) *tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "web-fixture-01"},
		DNSNames: []string{"web-fixture-01"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// siteHandshake runs one handshake of a client that offers at most max.
func siteHandshake(t *testing.T, server *tls.Config, max uint16) error {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		s := tls.Server(a, server)
		done <- s.Handshake()
		s.Close()
	}()
	c := tls.Client(b, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: max})
	c.SetDeadline(time.Now().Add(5 * time.Second))
	err := c.Handshake()
	b.Close()
	<-done
	return err
}

// The lowest TLS version is the one of the pack in force at each
// handshake, so a reload that arms or disarms tls.old changes it. With
// tls.old not armed, a handshake below TLS 1.2 is refused; a pack that arms
// tls.old as alert_only keeps old clients and reports them.
func TestTLSMinimumFollowsThePackInForce(t *testing.T) {
	var inForce atomic.Pointer[frontdoor.Config]
	inForce.Store(&frontdoor.Config{})
	cfg := siteTLS(fixedCert{ecdsaCert(t)}, false, inForce.Load)

	if err := siteHandshake(t, cfg, tls.VersionTLS11); err == nil {
		t.Fatal("a TLS 1.1 handshake was accepted with tls.old not armed")
	}
	if err := siteHandshake(t, cfg, tls.VersionTLS13); err != nil {
		t.Fatalf("a TLS 1.3 handshake was refused: %v", err)
	}

	// Reload: a pack that keeps old clients.
	inForce.Store(&frontdoor.Config{Arming: map[string]cases.Action{frontdoor.RuleTLS: cases.AlertOnly}})
	if err := siteHandshake(t, cfg, tls.VersionTLS11); err != nil {
		t.Fatalf("a TLS 1.1 handshake was refused under a pack that arms tls.old as alert_only: %v", err)
	}

	// Reload: tls.old armed to refuse.
	inForce.Store(&frontdoor.Config{Arming: map[string]cases.Action{frontdoor.RuleTLS: cases.Reject}})
	if err := siteHandshake(t, cfg, tls.VersionTLS11); err == nil {
		t.Fatal("a TLS 1.1 handshake was accepted after the reload armed tls.old")
	}
	if err := siteHandshake(t, cfg, tls.VersionTLS12); err != nil {
		t.Fatalf("a TLS 1.2 handshake was refused: %v", err)
	}

	// Reload: tls-min=12 enforces TLS 1.2+ with AEAD+PFS ciphers only (no CBC).
	inForce.Store(&frontdoor.Config{TLSMin: 12})
	if err := siteHandshake(t, cfg, tls.VersionTLS11); err == nil {
		t.Fatal("a TLS 1.1 handshake was accepted under tls-min=12")
	}
	if err := siteHandshake(t, cfg, tls.VersionTLS12); err != nil {
		t.Fatalf("a TLS 1.2 AEAD handshake was refused under tls-min=12: %v", err)
	}
	// A client offering only a non-AEAD CBC cipher is refused under tls-min=12.
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		s := tls.Server(a, cfg)
		done <- s.Handshake()
		s.Close()
	}()
	cbcClient := tls.Client(b, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites:       []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
	})
	cbcClient.SetDeadline(time.Now().Add(5 * time.Second))
	cbcErr := cbcClient.Handshake()
	b.Close()
	a.Close()
	<-done
	if cbcErr == nil {
		t.Fatal("a TLS 1.2 CBC cipher was accepted under tls-min=12")
	}

	// Reload: tls-min=13 enforces TLS 1.3 only (guaranteeing Go 1.26 hybrid PQ X25519MLKEM768).
	inForce.Store(&frontdoor.Config{TLSMin: 13})
	if err := siteHandshake(t, cfg, tls.VersionTLS12); err == nil {
		t.Fatal("a TLS 1.2 handshake was accepted under tls-min=13")
	}
	if err := siteHandshake(t, cfg, tls.VersionTLS13); err != nil {
		t.Fatalf("a TLS 1.3 handshake was refused under tls-min=13: %v", err)
	}
}
