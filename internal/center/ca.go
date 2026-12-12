// Package center is the private control center of SPEC.md section 4: it
// enrolls hosts and issues their client certificates, keeps what each host
// reports (OS, services, unit map, pack sequence number, cases), and stores
// and hands out signed packs.
//
// The center holds one private key of its own: the ECDSA key of the
// certificate authority that names hosts. That key authenticates transport
// and nothing else. Packs are signed with ed25519 on an operator workstation
// (SPEC.md section 5). This package never imports the signer and never
// handles an ed25519 private key; guard_test.go fails the gate if it does.
package center

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caCertFile     = "ca.crt"
	caKeyFile      = "ca.key"
	serverCertFile = "server.crt"
	serverKeyFile  = "server.key"

	caLifetime     = 10 * 365 * 24 * time.Hour
	serverLifetime = 825 * 24 * time.Hour
	// ClientLifetime is how long a host certificate lasts. A host enrolls
	// again, with a new one-time token, before it runs out.
	ClientLifetime = 365 * 24 * time.Hour
)

var (
	ErrBadCSR = errors.New("center: the certificate request is not acceptable")
	ErrNoCA   = errors.New("center: the certificate authority is not initialized")
)

// CA is the center's certificate authority. It signs the center's own server
// certificate and one client certificate per enrolled host.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func readPEM(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(bytesTrim(rest)) != 0 {
		return nil, fmt.Errorf("center: %s is not one %s PEM block", filepath.Base(path), kind)
	}
	return block.Bytes, nil
}

func bytesTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// writeNew writes a file that must not exist yet. A second init never
// replaces a certificate authority that hosts already pin.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// InitCA creates the certificate authority and the center's server
// certificate in dir. names are the DNS names and IP addresses agents use to
// reach the center. It refuses to run over an existing authority.
func InitCA(dir string, names []string, now time.Time) error {
	if len(names) == 0 {
		return errors.New("center: at least one server name is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "web-edge-agent center CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	if sn, err = serial(); err != nil {
		return err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(serverLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// Server use only: this certificate can never pass as a host.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			srvTmpl.IPAddresses = append(srvTmpl.IPAddresses, ip)
		} else {
			srvTmpl.DNSNames = append(srvTmpl.DNSNames, n)
		}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return err
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{caKeyFile, pemBlock("EC PRIVATE KEY", caKeyDER), 0o600},
		{caCertFile, pemBlock("CERTIFICATE", caDER), 0o644},
		{serverKeyFile, pemBlock("EC PRIVATE KEY", srvKeyDER), 0o600},
		{serverCertFile, pemBlock("CERTIFICATE", srvDER), 0o644},
	} {
		if err := writeNew(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// LoadCA reads the certificate authority from dir.
func LoadCA(dir string) (*CA, error) {
	certDER, err := readPEM(filepath.Join(dir, caCertFile), "CERTIFICATE")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoCA
		}
		return nil, err
	}
	keyDER, err := readPEM(filepath.Join(dir, caKeyFile), "EC PRIVATE KEY")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoCA
		}
		return nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) || !cert.IsCA {
		return nil, errors.New("center: ca.crt and ca.key do not belong together")
	}
	return &CA{cert: cert, key: key}, nil
}

// CertPEM returns the authority's certificate. It is what the installer
// pins on a host.
func (ca *CA) CertPEM() []byte { return pemBlock("CERTIFICATE", ca.cert.Raw) }

// Pool returns a pool holding only this authority.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// Fingerprint is the hex SHA-256 of a certificate. A host record stores the
// fingerprint of the one certificate that may speak for that host.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// IssueClient signs a client certificate for host from a certificate
// request. Only the request's public key is used. The name in the request is
// ignored: the host name comes from the enrollment token an operator minted.
func (ca *CA) IssueClient(host string, csrDER []byte, now time.Time) (*x509.Certificate, error) {
	if !hostRE.MatchString(host) {
		return nil, ErrBadHost
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: the request is not signed by its own key", ErrBadCSR)
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() {
			return nil, fmt.Errorf("%w: unsupported curve", ErrBadCSR)
		}
	default:
		return nil, fmt.Errorf("%w: the key must be ECDSA P-256 or P-384", ErrBadCSR)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(ClientLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// Client use only: a host certificate can never pass as the center.
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
