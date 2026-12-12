package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeKey stands in for a key of the certificate store. It signs the way CNG
// does: an RSA signature as it is, an ECDSA signature as r and s side by
// side. The test never hands the private key to the code under test.
type fakeKey struct {
	priv  crypto.Signer
	noPSS bool // a key of an old provider
	signs atomic.Int64
}

func (k *fakeKey) sign(digest []byte, pad padding) ([]byte, error) {
	k.signs.Add(1)
	switch priv := k.priv.(type) {
	case *rsa.PrivateKey:
		switch pad.kind {
		case padPKCS1:
			return rsa.SignPKCS1v15(nil, priv, pad.hash, digest)
		case padPSS:
			if k.noPSS {
				return nil, errors.New("NTE_NOT_SUPPORTED")
			}
			return rsa.SignPSS(rand.Reader, priv, pad.hash, digest, &rsa.PSSOptions{SaltLength: pad.salt, Hash: pad.hash})
		}
		return nil, errors.New("an RSA signature needs a padding")
	case *ecdsa.PrivateKey:
		if pad.kind != padNone {
			return nil, errors.New("an ECDSA signature takes no padding")
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
		if err != nil {
			return nil, err
		}
		size := (priv.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out, nil
	}
	return nil, errors.New("unknown key")
}

type fakeEntry struct {
	chain [][]byte
	key   *fakeKey
}

// fakeStore is a certificate store of fixtures.
type fakeStore struct {
	entries map[thumbprint]fakeEntry
	finds   int
}

func (s *fakeStore) find(t thumbprint) ([][]byte, storeKey, error) {
	s.finds++
	e, ok := s.entries[t]
	if !ok {
		return nil, nil, errors.New("CRYPT_E_NOT_FOUND")
	}
	return e.chain, e.key, nil
}

func (s *fakeStore) add(e fakeEntry) thumbprint {
	if s.entries == nil {
		s.entries = map[thumbprint]fakeEntry{}
	}
	t := thumbprintOf(e.chain[0])
	s.entries[t] = e
	return t
}

var serial atomic.Int64

// fixtureCert makes a self-signed certificate for web-fixture-01.
func fixtureCert(t *testing.T, priv crypto.Signer) fakeEntry {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: "web-fixture-01"},
		DNSNames:              []string{"web-fixture-01"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return fakeEntry{chain: [][]byte{der}, key: &fakeKey{priv: priv}}
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCertStoreFlags(t *testing.T) {
	full := []string{"-listen", ":0", "-backend", "127.0.0.1:1", "-host", "h", "-pack", "p", "-pub", "k", "-state", "s"}
	thumb := strings.Repeat("ab", 20)
	with := func(extra ...string) []string { return append(append([]string{}, full...), extra...) }

	// Off Windows the flags are refused, and the message says what to pass.
	for _, name := range []string{"linux", "darwin", "freebsd"} {
		withGOOS(t, name)
		for _, args := range [][]string{
			with("-cert-store", "LocalMachine/My", "-cert-thumbprint", thumb),
			with("-cert-store", "LocalMachine/My"),
			with("-cert-thumbprint", thumb),
		} {
			_, err := parse(args, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "need Windows") || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "-certkey") {
				t.Fatalf("%s %v: %v", name, args[len(full):], err)
			}
		}
	}

	withGOOS(t, "windows")
	o, err := parse(with("-cert-store", "LocalMachine/My", "-cert-thumbprint", strings.ToUpper(thumb), "-backend-tls"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !o.store.machine || o.store.name != "My" || o.thumbprint.String() != thumb || !o.servesTLS() {
		t.Fatalf("parsed %+v %s", o.store, o.thumbprint)
	}
	o, err = parse(with("-cert-store", `CurrentUser\WebHosting`, "-cert-thumbprint", "ab ab "+thumb[4:]), io.Discard)
	if err != nil || o.store.machine || o.store.name != "WebHosting" || o.thumbprint.String() != thumb {
		t.Fatalf("parsed %+v, %v", o, err)
	}
	for name, args := range map[string][]string{
		"store alone":       with("-cert-store", "LocalMachine/My"),
		"thumbprint alone":  with("-cert-thumbprint", thumb),
		"beside the files":  with("-cert-store", "LocalMachine/My", "-cert-thumbprint", thumb, "-cert", "c", "-certkey", "k"),
		"short thumbprint":  with("-cert-store", "LocalMachine/My", "-cert-thumbprint", thumb[:38]),
		"not hex":           with("-cert-store", "LocalMachine/My", "-cert-thumbprint", "zz"+thumb[2:]),
		"no location":       with("-cert-store", "My", "-cert-thumbprint", thumb),
		"unknown location":  with("-cert-store", "Services/My", "-cert-thumbprint", thumb),
		"store with a path": with("-cert-store", "LocalMachine/My/x", "-cert-thumbprint", thumb),
		"store with quote":  with("-cert-store", `LocalMachine/My"`, "-cert-thumbprint", thumb),
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// -backend-tls is satisfied by neither nothing nor half a pair.
	if _, err := parse(with("-backend-tls"), io.Discard); err == nil {
		t.Fatal("-backend-tls without a certificate was accepted")
	}
}

func TestRunRefusesCertStoreOffWindows(t *testing.T) {
	withGOOS(t, "linux")
	err := run([]string{"-listen", "127.0.0.1:0", "-backend", "127.0.0.1:1", "-host", "h", "-pack", "p", "-pub", "k", "-state", t.TempDir(),
		"-cert-store", "LocalMachine/My", "-cert-thumbprint", strings.Repeat("0a", 20)}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "need Windows") {
		t.Fatalf("run: %v", err)
	}
}

func TestStoreSignerRSA(t *testing.T) {
	priv := rsaKey(t)
	key := &fakeKey{priv: priv}
	var signer crypto.Signer = &storeSigner{pub: priv.Public(), key: key}
	if !priv.PublicKey.Equal(signer.Public()) {
		t.Fatal("Public is not the certificate's key")
	}
	msg := []byte("fixture")
	d256, d384, d1 := sha256.Sum256(msg), sha512.Sum384(msg), sha1.Sum(msg)

	sig, err := signer.Sign(rand.Reader, d256[:], crypto.SHA256)
	if err != nil || rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, d256[:], sig) != nil {
		t.Fatalf("PKCS1 SHA-256: %v", err)
	}
	sig, err = signer.Sign(rand.Reader, d384[:], crypto.SHA384)
	if err != nil || rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA384, d384[:], sig) != nil {
		t.Fatalf("PKCS1 SHA-384: %v", err)
	}
	sig, err = signer.Sign(rand.Reader, d1[:], crypto.SHA1)
	if err != nil || rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA1, d1[:], sig) != nil {
		t.Fatalf("PKCS1 SHA-1: %v", err)
	}
	// TLS 1.0 and 1.1: 36 bytes, padded with no digest prefix.
	old := make([]byte, 36)
	sig, err = signer.Sign(rand.Reader, old, crypto.MD5SHA1)
	if err != nil || rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.MD5SHA1, old, sig) != nil {
		t.Fatalf("PKCS1 MD5+SHA-1: %v", err)
	}
	for _, salt := range []int{rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto, 20} {
		opts := &rsa.PSSOptions{SaltLength: salt, Hash: crypto.SHA256}
		sig, err = signer.Sign(rand.Reader, d256[:], opts)
		if err != nil || rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, d256[:], sig, opts) != nil {
			t.Fatalf("PSS salt %d: %v", salt, err)
		}
	}
	if _, err := signer.Sign(rand.Reader, d256[:5], crypto.SHA256); err == nil {
		t.Fatal("a digest of the wrong length was signed")
	}
	if key.signs.Load() != 7 {
		t.Fatalf("the store signed %d times, want 7", key.signs.Load())
	}
}

func TestStoreSignerECDSA(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		priv := ecKey(t, curve)
		var signer crypto.Signer = &storeSigner{pub: priv.Public(), key: &fakeKey{priv: priv}}
		digest := sha256.Sum256([]byte("fixture"))
		// Many signatures: r or s with leading zero bytes must still encode.
		for range 64 {
			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], sig) {
				t.Fatalf("%s: the signature does not verify", curve.Params().Name)
			}
		}
	}
	bad := &storeSigner{pub: ecKey(t, elliptic.P256()).Public(), key: oddKey{}}
	if _, err := bad.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("an ECDSA signature of odd length was accepted")
	}
}

type oddKey struct{}

func (oddKey) sign([]byte, padding) ([]byte, error) { return make([]byte, 63), nil }

// handshake runs one TLS handshake against the store certificate and returns
// the certificate the client saw.
func handshake(t *testing.T, source certSource, roots [][]byte, version uint16) ([]byte, error) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, der := range roots {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool.AddCert(c)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{
		MinVersion:     tls.VersionTLS10,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return source.get() },
	})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	client := tls.Client(b, &tls.Config{ServerName: "web-fixture-01", RootCAs: pool, MinVersion: version, MaxVersion: version})
	err := client.Handshake()
	if err != nil {
		b.Close()
		<-done
		return nil, err
	}
	if serr := <-done; serr != nil {
		return nil, serr
	}
	state := client.ConnectionState()
	if state.Version != version {
		t.Fatalf("negotiated %x, want %x", state.Version, version)
	}
	return state.PeerCertificates[0].Raw, nil
}

func newStoreCert(store certStore, pinned thumbprint) *storeCert {
	return &storeCert{store: store, pinned: pinned, log: io.Discard, now: time.Now}
}

// The signer is what crypto/tls signs with: a full handshake at each
// protocol version, with the key only ever behind the store interface.
func TestStoreCertHandshake(t *testing.T) {
	for name, priv := range map[string]crypto.Signer{"rsa": rsaKey(t), "ecdsa": ecKey(t, elliptic.P256())} {
		store := &fakeStore{}
		entry := fixtureCert(t, priv)
		source := newStoreCert(store, store.add(entry))
		cert, err := source.get()
		if err != nil {
			t.Fatal(name, err)
		}
		if _, ok := cert.PrivateKey.(*storeSigner); !ok {
			t.Fatalf("%s: the certificate holds a %T, not the store signer", name, cert.PrivateKey)
		}
		if cert.SupportedSignatureAlgorithms != nil {
			t.Fatalf("%s: signature algorithms were restricted for a key that signs everything", name)
		}
		before := entry.key.signs.Load()
		for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
			seen, err := handshake(t, source, entry.chain, version)
			if err != nil {
				t.Fatalf("%s %x: %v", name, version, err)
			}
			if !bytes.Equal(seen, entry.chain[0]) {
				t.Fatalf("%s: the client saw another certificate", name)
			}
		}
		if got := entry.key.signs.Load() - before; got != 2 {
			t.Fatalf("%s: the store signed %d handshakes, want 2", name, got)
		}
	}
}

// An RSA key that cannot sign PSS still serves TLS 1.2.
func TestStoreCertWithoutPSS(t *testing.T) {
	store := &fakeStore{}
	entry := fixtureCert(t, rsaKey(t))
	entry.key.noPSS = true
	source := newStoreCert(store, store.add(entry))
	cert, err := source.get()
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.SupportedSignatureAlgorithms) == 0 {
		t.Fatal("PSS was not ruled out for a key that cannot sign it")
	}
	if _, err := handshake(t, source, entry.chain, tls.VersionTLS12); err != nil {
		t.Fatal(err)
	}
}

func TestStoreCertRefusals(t *testing.T) {
	store := &fakeStore{}
	good := fixtureCert(t, rsaKey(t))

	// Not in the store.
	if _, err := newStoreCert(store, thumbprintOf(good.chain[0])).get(); err == nil {
		t.Fatal("a certificate that is not in the store was served")
	}
	// The key in the store belongs to another certificate.
	for name, other := range map[string]crypto.Signer{"rsa": rsaKey(t), "ecdsa": ecKey(t, elliptic.P256())} {
		entry := fixtureCert(t, other)
		wrong := fixtureCert(t, map[string]crypto.Signer{"rsa": rsaKey(t), "ecdsa": ecKey(t, elliptic.P256())}[name])
		entry.key = wrong.key
		_, err := newStoreCert(store, store.add(entry)).get()
		if err == nil || !strings.Contains(err.Error(), "does not belong") {
			t.Fatalf("%s: a key of another certificate: %v", name, err)
		}
	}
	// The key cannot be used by this account.
	denied := fixtureCert(t, rsaKey(t))
	pinned := thumbprintOf(denied.chain[0])
	deniedStore := storeFunc(func(thumbprint) ([][]byte, storeKey, error) { return denied.chain, deniedKey{}, nil })
	if _, err := newStoreCert(deniedStore, pinned).get(); err == nil || !strings.Contains(err.Error(), "cannot be used") {
		t.Fatalf("a key that refuses to sign: %v", err)
	}
	// The store answers with a certificate that was not asked for.
	if _, err := newStoreCert(storeFunc(func(thumbprint) ([][]byte, storeKey, error) { return good.chain, good.key, nil }), pinned).get(); err == nil {
		t.Fatal("another certificate than the one asked for was served")
	}
}

type storeFunc func(thumbprint) ([][]byte, storeKey, error)

func (f storeFunc) find(t thumbprint) ([][]byte, storeKey, error) { return f(t) }

type deniedKey struct{}

func (deniedKey) sign([]byte, padding) ([]byte, error) { return nil, errors.New("NTE_PERM") }

// The issuers the store knows are sent after the certificate.
func TestStoreCertChain(t *testing.T) {
	store := &fakeStore{}
	entry := fixtureCert(t, ecKey(t, elliptic.P256()))
	issuer := fixtureCert(t, ecKey(t, elliptic.P256()))
	entry.chain = append(entry.chain, issuer.chain[0])
	cert, err := newStoreCert(store, store.add(entry)).get()
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 2 || !bytes.Equal(cert.Certificate[1], issuer.chain[0]) || cert.Leaf == nil {
		t.Fatalf("chain of %d", len(cert.Certificate))
	}
	if !selfIssued(issuer.chain[0]) || selfIssued([]byte("not a certificate")) {
		t.Fatal("selfIssued")
	}
}

// The front door follows the site's binding to a renewed certificate, at the
// poll interval, and keeps what is in force when the new one cannot be served.
func TestStoreCertFollowsBinding(t *testing.T) {
	store := &fakeStore{}
	first, renewed := fixtureCert(t, rsaKey(t)), fixtureCert(t, ecKey(t, elliptic.P256()))
	a, b := store.add(first), store.add(renewed)
	missing := thumbprintOf(fixtureCert(t, ecKey(t, elliptic.P256())).chain[0])

	clock := time.Unix(1_800_000_000, 0)
	bound, bindingErr, asked := a, error(nil), 0
	var log bytes.Buffer
	source := &storeCert{store: store, pinned: a, log: &log, now: func() time.Time { return clock },
		binding: func() (thumbprint, error) { asked++; return bound, bindingErr }}

	serving := func() thumbprint {
		t.Helper()
		cert, err := source.get()
		if err != nil {
			t.Fatal(err)
		}
		return thumbprintOf(cert.Certificate[0])
	}
	if serving() != a || asked != 1 {
		t.Fatalf("start: asked %d", asked)
	}
	// The binding changes. Nothing happens inside the poll interval.
	bound = b
	clock = clock.Add(storePoll - time.Second)
	if serving() != a || asked != 1 {
		t.Fatal("the binding was asked again inside the poll interval")
	}
	clock = clock.Add(time.Second)
	if serving() != b || asked != 2 {
		t.Fatal("the renewed certificate was not picked up")
	}
	if !strings.Contains(log.String(), b.String()) {
		t.Fatalf("the change was not reported: %q", log.String())
	}
	// The same certificate again is not loaded again.
	finds := store.finds
	clock = clock.Add(storePoll)
	if serving() != b || store.finds != finds {
		t.Fatal("an unchanged binding reloaded the certificate")
	}
	// A binding that names a certificate the store does not have: the one
	// in force stays, and the refusal is reported once.
	bound = missing
	log.Reset()
	for range 3 {
		clock = clock.Add(storePoll)
		if serving() != b {
			t.Fatal("a certificate that cannot be served replaced the one in force")
		}
	}
	if strings.Count(log.String(), missing.String()) != 1 || !strings.Contains(log.String(), "stays in force") {
		t.Fatalf("refusal log: %q", log.String())
	}
	// No binding (the host is bypassed) is not a change.
	bindingErr = errors.New("no certificate binding")
	clock = clock.Add(storePoll)
	if serving() != b {
		t.Fatal("a missing binding changed the certificate")
	}
	// The binding comes back with the first certificate.
	bound, bindingErr = a, nil
	clock = clock.Add(storePoll)
	if serving() != a {
		t.Fatal("the binding's certificate was not followed back")
	}
	// The handshake serves what is in force.
	if seen, err := handshake(t, source, first.chain, tls.VersionTLS13); err != nil || !bytes.Equal(seen, first.chain[0]) {
		t.Fatalf("handshake after the changes: %v", err)
	}
}

// -backend-tls compares the web server's certificate with the certificate
// served from the store, also after a renewal.
func TestBackendCheckUsesStoreCertificate(t *testing.T) {
	store := &fakeStore{}
	first, renewed := fixtureCert(t, ecKey(t, elliptic.P256())), fixtureCert(t, ecKey(t, elliptic.P256()))
	a, b := store.add(first), store.add(renewed)
	clock := time.Unix(1_800_000_000, 0)
	bound := a
	source := &storeCert{store: store, pinned: a, log: io.Discard, now: func() time.Time { return clock },
		binding: func() (thumbprint, error) { return bound, nil }}
	check := sameCertificate(source)

	if err := check([][]byte{first.chain[0]}, nil); err != nil {
		t.Fatal(err)
	}
	if err := check([][]byte{renewed.chain[0]}, nil); err == nil {
		t.Fatal("another certificate passed the backend check")
	}
	if err := check(nil, nil); err == nil {
		t.Fatal("no certificate passed the backend check")
	}
	bound = b
	clock = clock.Add(storePoll)
	if err := check([][]byte{renewed.chain[0]}, nil); err != nil {
		t.Fatal(err)
	}
	if err := check([][]byte{first.chain[0]}, nil); err == nil {
		t.Fatal("the replaced certificate still passed the backend check")
	}

	// And over a real handshake: a web server with the store's certificate
	// is accepted, one with another certificate is not.
	for name, tc := range map[string]struct {
		serve fakeEntry
		ok    bool
	}{"same": {renewed, true}, "other": {first, false}} {
		priv := tc.serve.key.priv
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: tc.serve.chain, PrivateKey: priv}}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err == nil {
				c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		err = tls.Client(c, &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: check}).Handshake()
		c.Close()
		l.Close()
		if (err == nil) != tc.ok {
			t.Fatalf("%s: handshake error %v", name, err)
		}
	}
}

func TestOpenCertStoreOffWindows(t *testing.T) {
	if goos == "windows" {
		t.Skip("the certificate store exists here")
	}
	if _, _, err := openCertStore(storeName{machine: true, name: "My"}, "127.0.0.1:1"); err == nil {
		t.Fatal("a certificate store was opened off Windows")
	}
}

// Source-level guards. The Windows half must not hold any call that exports
// a private key, and the installer's key grant must stay read-only, for the
// front door's account only, and removed by the uninstaller.
func TestCertStoreSourceGuards(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	windowsHalf := read("certstore_windows.go")
	for _, export := range []string{"NCryptExportKey", "CryptExportKey", "PFXExportCertStore", "BCryptExportKey", "CryptExportPKCS8", "NCryptImportKey"} {
		if strings.Contains(windowsHalf, export) {
			t.Errorf("certstore_windows.go names %s: the key must stay in the store", export)
		}
	}
	for _, needed := range []string{"NCryptSignHash", "CERT_STORE_READONLY_FLAG", "CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG", "CRYPT_ACQUIRE_SILENT_FLAG"} {
		if !strings.Contains(windowsHalf, needed) {
			t.Errorf("certstore_windows.go no longer names %s", needed)
		}
	}

	install := read(filepath.Join("..", "..", "deploy", "windows", "install.ps1"))
	uninstall := read(filepath.Join("..", "..", "deploy", "windows", "uninstall.ps1"))
	for _, needed := range []string{"$TlsThumbprint", "'-cert-store'", "'-cert-thumbprint'", "key-grants.txt", `Set-SidAccess $keyFile $sid 'Read'`,
		// The grant goes to the account of that port's front door service.
		`$sid = ($doors | Where-Object { $_.Port -eq $port }).Sid`, `Add-Content -LiteralPath $grants -Value "$sid|$keyFile"`} {
		if !strings.Contains(install, needed) {
			t.Errorf("install.ps1 no longer holds %s", needed)
		}
	}
	// One grant on a key file, and it is the read-only one.
	if n := strings.Count(install, "Set-SidAccess $keyFile"); n != 1 {
		t.Errorf("install.ps1 grants on the key file %d times, want 1", n)
	}
	if strings.Contains(install, "icacls.exe $keyFile") {
		t.Error("install.ps1 grants on the key file with icacls, which refuses a service SID before the service exists")
	}
	for _, export := range []string{"Export-PfxCertificate", ".Export(", "ExportParameters", "ExportPkcs8", "ExportRSAPrivateKey", "ExportECPrivateKey"} {
		if strings.Contains(install, export) || strings.Contains(uninstall, export) {
			t.Errorf("an installer script names %s: the key must stay in the store", export)
		}
	}
	// Finding P-O6: the front door no longer runs as LOCAL SERVICE, an
	// account the notifier and other programs shared. Nothing is granted to
	// it, on the key or on the data directory.
	for _, shared := range []string{"/grant '*S-1-5-19", "/grant:r '*S-1-5-19", `/grant "*S-1-5-19`, "NT AUTHORITY\\LOCAL SERVICE"} {
		if strings.Contains(install, shared) {
			t.Errorf("install.ps1 holds %s: no access is given to LOCAL SERVICE", shared)
		}
	}
	for _, needed := range []string{"key-grants.txt", `Set-SidAccess $keyFile $sid -Remove`} {
		if !strings.Contains(uninstall, needed) {
			t.Errorf("uninstall.ps1 no longer holds %s", needed)
		}
	}
}
