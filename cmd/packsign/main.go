// Command packsign signs packs on an operator workstation (SPEC.md section
// 5). It is its own program: the agent, the front door and the center never
// hold the private key and cannot produce a pack the agent accepts.
//
//	packsign keygen -key signing.key -pub signing.pub
//	packsign sign   -key signing.key -rule rule.json -site site.json \
//	                -sequence 7 -expires 2027-06-01T00:00:00Z -out host.pack
//	packsign cosign -key second.key -pub signing.pub -host web-01 \
//	                -pack host.pack -out host.cosigned.pack
//	packsign verify -pub signing.pub -host web-01 -pack host.pack
//	packsign verify -pub signing.pub -pub second.pub -threshold 2 \
//	                -host web-01 -pack host.cosigned.pack
//	packsign sign-release -key signing.key -sha256 HEX -version STAMP \
//	                      -arch linux/amd64 -out agent.sig
//	packsign verify-release -pub signing.pub -sha256 HEX -version STAMP \
//	                        -arch linux/amd64 -sig agent.sig
//	packsign sign-manifest -key signing.key -manifest SHA256SUMS -sig SHA256SUMS.sig
//	packsign verify-manifest -pub signing.pub -manifest SHA256SUMS -sig SHA256SUMS.sig
//
// cosign is for a host whose keyring requires two signatures on each
// part. A second operator, on their own workstation with their own key, reads
// the pack the first operator signed and adds a signature over both of its parts.
// -pub is the first operator's public key; a pack that key did not sign is
// not co-signed.
//
// sign runs pack.Validate first and signs nothing when it reports a problem;
// each problem is printed as "problem: <key>: <reason>". verify prints the
// same lines for a pack whose signatures verify.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

// askPassphrase reads a passphrase from the operator. Tests replace it.
var askPassphrase = defaultAskPassphrase

// maxPassphrase bounds a passphrase read from standard input.
const maxPassphrase = 1024

// defaultAskPassphrase reads one line from standard input. At a terminal
// the echo is off while the passphrase is typed, so it does not show on the
// screen or in a recording of the session, and is put back afterwards.
func defaultAskPassphrase(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	restore, terminal, err := noEcho(os.Stdin)
	if err != nil {
		restore()
		return nil, fmt.Errorf("cannot read passphrase: %v", err)
	}
	if !terminal {
		var buf [maxPassphrase]byte
		n, err := os.Stdin.Read(buf[:])
		if err != nil {
			return nil, fmt.Errorf("cannot read passphrase: %v", err)
		}
		return bytes.TrimRight(buf[:n], "\r\n"), nil
	}
	defer fmt.Fprintln(os.Stderr)
	defer restore()
	var line []byte
	var one [1]byte
	for len(line) <= maxPassphrase {
		n, err := os.Stdin.Read(one[:])
		if n == 1 {
			if one[0] == '\n' || one[0] == '\r' {
				return line, nil
			}
			line = append(line, one[0])
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read passphrase: %v", err)
		}
	}
	return nil, fmt.Errorf("cannot read passphrase: longer than %d bytes", maxPassphrase)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  packsign keygen            -key FILE -pub FILE
  packsign sign              -key FILE -rule FILE -site FILE -sequence N -expires RFC3339 -out FILE
  packsign cosign            -key FILE -pub FILE -host NAME -pack FILE -out FILE
  packsign verify            -pub FILE [-pub FILE ...] [-threshold N] -host NAME -pack FILE
  packsign pci               -host NAME [-site-hosts H1,H2] [-in FILE] [-payment-path /checkout ...]
                             [-scan-html FILE ...] [-scan-url URL ...] [-insecure]
                             [-tls-min 13] [-event-log 1] [-observe] [-out FILE]
  packsign sign-release      -key FILE -sha256 HEX -version STAMP -arch OS/ARCH -out FILE
  packsign verify-release    -pub FILE -sha256 HEX -version STAMP -arch OS/ARCH -sig FILE
  packsign sign-manifest     -key FILE -manifest FILE -sig FILE
  packsign verify-manifest   -pub FILE -manifest FILE -sig FILE
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout, stderr)
	case "sign":
		err = sign(args[1:], stdout, stderr, time.Now())
	case "cosign":
		err = cosign(args[1:], stdout, stderr, time.Now())
	case "verify":
		err = verify(args[1:], stdout, stderr, time.Now())
	case "pci":
		err = pciInit(args[1:], stdout, stderr)
	case "sign-release":
		err = signRelease(args[1:], stdout, stderr)
	case "sign-rules":
		err = signRules(args[1:], stdout, stderr, time.Now())
	case "verify-rules":
		err = verifyRules(args[1:], stdout, stderr)
	case "sign-auto-rules":
		err = signAutoRules(args[1:], stdout, stderr, time.Now())
	case "verify-auto-rules":
		err = verifyAutoRules(args[1:], stdout, stderr, time.Now())
	case "verify-release":
		err = verifyRelease(args[1:], stdout, stderr)
	case "sign-manifest":
		err = signManifest(args[1:], stdout, stderr)
	case "verify-manifest":
		err = verifyManifest(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "packsign:", err)
		return 1
	}
	return 0
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("packsign "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func require(fs *flag.FlagSet, args []string, names ...string) error {
	if err := fs.Parse(args); err != nil {
		return flag.ErrHelp
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, n := range names {
		if fs.Lookup(n).Value.String() == "" {
			return fmt.Errorf("-%s is required", n)
		}
	}
	return nil
}

// writeNew creates a file and refuses to replace one that exists.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// pbkdf2SHA256 derives a key from a passphrase using PBKDF2-HMAC-SHA256.
func pbkdf2SHA256(passphrase, salt []byte, iter, keyLen int) []byte {
	nBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	out := make([]byte, 0, nBlocks*sha256.Size)
	for block := 1; block <= nBlocks; block++ {
		// U_1 = PRF(password, salt || INT_32_BE(block))
		mac := hmac.New(sha256.New, passphrase)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		result := make([]byte, sha256.Size)
		copy(result, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range result {
				result[j] ^= u[j]
			}
		}
		out = append(out, result...)
	}
	return out[:keyLen]
}

type encryptedKey struct {
	Version    int    `json:"v"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"i"`
	Salt       []byte `json:"salt"`
	Ciphertext []byte `json:"ct"`
}

const (
	// encryptIterations is the PBKDF2-HMAC-SHA256 count of a new key file:
	// the OWASP figure for that function. A key file written with the
	// earlier count of 100000 still opens.
	encryptIterations = 600000
	// minIterations and maxIterations bound the count a key file may name.
	// The file is read before the passphrase is asked for, so a file that
	// names a count past the bound is refused before any work is done.
	minIterations = 100000
	maxIterations = 10000000
)

func encryptKeyDER(der, passphrase []byte) ([]byte, error) {
	return encryptKeyDERWith(der, passphrase, encryptIterations)
}

func encryptKeyDERWith(der, passphrase []byte, iterations int) ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	derived := pbkdf2SHA256(passphrase, salt, iterations, 32)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nonce, nonce, der, nil)
	body, err := json.Marshal(encryptedKey{
		Version: 1, KDF: "pbkdf2-sha256",
		Iterations: iterations, Salt: salt, Ciphertext: ct,
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: body}), nil
}

func decryptKeyDER(pemData []byte, passphrase func() ([]byte, error)) ([]byte, error) {
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, errors.New("not an encrypted private key")
	}
	var ek encryptedKey
	if err := json.Unmarshal(block.Bytes, &ek); err != nil {
		return nil, fmt.Errorf("encrypted key: %v", err)
	}
	if ek.Version != 1 || ek.KDF != "pbkdf2-sha256" {
		return nil, errors.New("encrypted key: unsupported version or KDF")
	}
	if ek.Iterations < 1 || len(ek.Salt) == 0 || len(ek.Ciphertext) == 0 {
		return nil, errors.New("encrypted key: missing parameters")
	}
	if ek.Iterations < minIterations || ek.Iterations > maxIterations {
		return nil, fmt.Errorf("encrypted key: %d PBKDF2 rounds is outside %d..%d", ek.Iterations, minIterations, maxIterations)
	}
	if len(ek.Salt) > 1024 || len(ek.Ciphertext) > 64<<10 {
		return nil, errors.New("encrypted key: salt or ciphertext is too long")
	}
	pp, err := passphrase()
	if err != nil {
		return nil, err
	}
	derived := pbkdf2SHA256(pp, ek.Salt, ek.Iterations, 32)
	aesBlock, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ek.Ciphertext) < ns {
		return nil, errors.New("encrypted key: ciphertext too short")
	}
	plaintext, err := gcm.Open(nil, ek.Ciphertext[:ns], ek.Ciphertext[ns:], nil)
	if err != nil {
		return nil, errors.New("encrypted key: wrong passphrase or corrupt data")
	}
	return plaintext, nil
}

func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flags("keygen", stderr)
	keyPath := fs.String("key", "", "file to write the private key to (must not exist)")
	pubPath := fs.String("pub", "", "file to write the public key to (must not exist)")
	unencrypted := fs.Bool("unencrypted", false, "write the private key without passphrase encryption")
	if err := require(fs, args, "key", "pub"); err != nil {
		return err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	var keyPEM []byte
	if *unencrypted {
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	} else {
		pp1, err := askPassphrase("passphrase for the new key: ")
		if err != nil {
			return err
		}
		if len(pp1) == 0 {
			return errors.New("passphrase is empty; use -unencrypted to write a key without a passphrase")
		}
		pp2, err := askPassphrase("confirm passphrase: ")
		if err != nil {
			return err
		}
		if !bytes.Equal(pp1, pp2) {
			return errors.New("passphrases do not match")
		}
		keyPEM, err = encryptKeyDER(keyDER, pp1)
		if err != nil {
			return err
		}
	}
	if err := writeNew(*keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(*pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key id %s\n", pack.KeyID(pub))
	return nil
}

func readPEM(path, blockType string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != blockType || len(rest) != 0 {
		return nil, fmt.Errorf("%s: expected one PEM block of type %s", path, blockType)
	}
	return block.Bytes, nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: the private key is readable by other accounts (mode %04o); chmod 600 it", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	var der []byte
	switch block.Type {
	case "PRIVATE KEY":
		der = block.Bytes
	case "ENCRYPTED PRIVATE KEY":
		der, err = decryptKeyDER(data, func() ([]byte, error) {
			return askPassphrase("passphrase: ")
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
	default:
		return nil, fmt.Errorf("%s: expected PRIVATE KEY or ENCRYPTED PRIVATE KEY, got %s", path, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ed25519 private key", path)
	}
	return key, nil
}

func readPublicKey(path string) (ed25519.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ed25519 public key", path)
	}
	return pub, nil
}

// readPart reads an unsigned part. Unknown fields are refused, so a typo in a
// field name cannot silently drop a setting from a signed pack.
func readPart(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%s: trailing data after the JSON object", path)
	}
	return nil
}

func sign(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("sign", stderr)
	keyPath := fs.String("key", "", "private key file from keygen")
	rulePath := fs.String("rule", "", "unsigned rule part (JSON)")
	sitePath := fs.String("site", "", "unsigned site part for one host (JSON)")
	sequence := fs.Uint64("sequence", 0, "sequence number; must be higher than the pack in force on the host")
	expiresFlag := fs.String("expires", "", "expiry date, RFC 3339, for example 2027-06-01T00:00:00Z")
	outPath := fs.String("out", "", "file to write the signed pack to (must not exist)")
	if err := require(fs, args, "key", "rule", "site", "expires", "out"); err != nil {
		return err
	}
	if *sequence == 0 {
		return errors.New("-sequence is required and must be at least 1")
	}
	expires, err := time.Parse(time.RFC3339, *expiresFlag)
	if err != nil {
		return fmt.Errorf("-expires: %v", err)
	}
	if !expires.After(now) {
		return fmt.Errorf("-expires %s is not in the future", *expiresFlag)
	}
	var rule pack.RulePart
	if err := readPart(*rulePath, &rule); err != nil {
		return err
	}
	var site pack.SitePart
	if err := readPart(*sitePath, &site); err != nil {
		return err
	}
	if rule.Sequence != 0 || site.Sequence != 0 || !rule.Expires.IsZero() || !site.Expires.IsZero() || site.RuleSHA256 != "" {
		return errors.New("the part files must not set sequence, expires or rule_sha256; packsign sets them from its flags")
	}
	// The same check the host's readers make. A pack with an entry they
	// would refuse, clamp or ignore is not signed.
	if n := problems(stderr, pack.Validate(site, rule)); n > 0 {
		return fmt.Errorf("%d problem(s) in the pack; nothing was signed", n)
	}
	key, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	out, err := signer.Seal(key, rule, site, *sequence, expires)
	if err != nil {
		return err
	}
	// Read the result back the way an agent on that host will.
	keys, err := pack.NewKeyring(key.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	p, err := pack.Open(out, keys, site.Host)
	if err != nil {
		return fmt.Errorf("the signed pack does not read back: %v", err)
	}
	if err := writeNew(*outPath, out, 0o644); err != nil {
		return err
	}
	report(stdout, p, now)
	return nil
}

func cosign(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("cosign", stderr)
	keyPath := fs.String("key", "", "the co-signing operator's private key file from keygen")
	pubPath := fs.String("pub", "", "public key file of the operator who signed the pack")
	host := fs.String("host", "", "host name the pack must be for")
	packPath := fs.String("pack", "", "signed pack file")
	outPath := fs.String("out", "", "file to write the co-signed pack to (must not exist)")
	if err := require(fs, args, "key", "pub", "host", "pack", "out"); err != nil {
		return err
	}
	first, err := readPublicKey(*pubPath)
	if err != nil {
		return err
	}
	keys, err := pack.NewKeyring(first)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*packPath)
	if err != nil {
		return err
	}
	// Read the pack the way a host does before adding a name to it.
	p, err := pack.Open(raw, keys, *host)
	if err != nil {
		return err
	}
	if p.Expired(now) {
		return fmt.Errorf("the pack expired on %s; nothing was signed", p.Expires.UTC().Format(time.RFC3339))
	}
	if n := problems(stderr, pack.Validate(p.Site, p.Rule)); n > 0 {
		return fmt.Errorf("%d problem(s) in the pack; nothing was signed", n)
	}
	key, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	out, err := signer.Cosign(key, raw)
	if err != nil {
		return err
	}
	// Read the result back the way an agent that requires both keys will.
	both, err := pack.NewKeyring(first, key.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if err := both.SetRuleThreshold(2); err != nil {
		return err
	}
	if p, err = pack.Open(out, both, *host); err != nil {
		return fmt.Errorf("the co-signed pack does not read back: %v", err)
	}
	if err := writeNew(*outPath, out, 0o644); err != nil {
		return err
	}
	report(stdout, p, now)
	return nil
}

// fileList is a flag that may be given more than once.
type fileList []string

func (l *fileList) String() string     { return strings.Join(*l, ",") }
func (l *fileList) Set(v string) error { *l = append(*l, v); return nil }

func verify(args []string, stdout, stderr io.Writer, now time.Time) error {
	fs := flags("verify", stderr)
	var pubPaths fileList
	fs.Var(&pubPaths, "pub", "public key file from keygen; repeat for every key the host accepts")
	threshold := fs.Int("threshold", 1, "signatures by different accepted keys the host requires on both parts")
	host := fs.String("host", "", "host name the pack must be for")
	packPath := fs.String("pack", "", "signed pack file")
	if err := require(fs, args, "pub", "host", "pack"); err != nil {
		return err
	}
	var pubs []ed25519.PublicKey
	for _, path := range pubPaths {
		pub, err := readPublicKey(path)
		if err != nil {
			return err
		}
		pubs = append(pubs, pub)
	}
	keys, err := pack.NewKeyring(pubs...)
	if err != nil {
		return err
	}
	if err := keys.SetRuleThreshold(*threshold); err != nil {
		return fmt.Errorf("-threshold: %v", err)
	}
	raw, err := os.ReadFile(*packPath)
	if err != nil {
		return err
	}
	p, err := pack.Open(raw, keys, *host)
	if err != nil {
		return err
	}
	report(stdout, p, now)
	// The signatures verify. Problems are printed, not refused: the pack may
	// already be in force on the host, and this is how to see what its
	// readers do not use.
	problems(stdout, pack.Validate(p.Site, p.Rule))
	return nil
}

// problems prints one line per problem and returns how many there are.
func problems(w io.Writer, list []pack.Problem) int {
	for _, p := range list {
		fmt.Fprintf(w, "problem: %s\n", p)
	}
	return len(list)
}

func report(w io.Writer, p *pack.Pack, now time.Time) {
	fmt.Fprintf(w, "host %s\nsequence %d\nexpires %s\nkey id %s\npatterns %d\n",
		p.Site.Host, p.Sequence, p.Expires.UTC().Format(time.RFC3339), p.KeyID, len(p.Rule.Patterns))
	// One line per further signature on both parts that counted.
	for _, id := range p.RuleSigners[1:] {
		fmt.Fprintf(w, "rule co-signed by key id %s\n", id)
	}
	if p.Expired(now) {
		fmt.Fprintln(w, "warning: this pack has expired; a host keeps enforcing it and opens a needs_help case")
	}
}

func signRelease(args []string, stdout, stderr io.Writer) error {
	fs := flags("sign-release", stderr)
	keyPath := fs.String("key", "", "private key file from keygen")
	hash := fs.String("sha256", "", "SHA-256 of the binary, 64 hex digits")
	version := fs.String("version", "", "version stamp of the binary")
	arch := fs.String("arch", "", "OS/ARCH of the binary (e.g. linux/amd64)")
	out := fs.String("out", "", "output file for the detached signature")
	if err := require(fs, args, "key", "sha256", "version", "arch", "out"); err != nil {
		return err
	}
	*hash = strings.ToLower(strings.TrimSpace(*hash))
	if len(*hash) != 64 {
		return errors.New("-sha256 must be 64 hex digits")
	}
	key, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	msg := pack.ReleaseMessage(*hash, *version, *arch)
	sig := ed25519.Sign(key, msg)
	if err := writeNew(*out, sig, 0o644); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fmt.Fprintf(stdout, "signed %s %s %s\nkey id %s\n", *hash, *version, *arch, pack.KeyID(pub))
	return nil
}

func verifyRelease(args []string, stdout, stderr io.Writer) error {
	fs := flags("verify-release", stderr)
	var pubPaths fileList
	fs.Var(&pubPaths, "pub", "public key file from keygen")
	hash := fs.String("sha256", "", "SHA-256 of the binary, 64 hex digits")
	version := fs.String("version", "", "version stamp of the binary")
	arch := fs.String("arch", "", "OS/ARCH of the binary (e.g. linux/amd64)")
	sigPath := fs.String("sig", "", "detached signature file")
	if err := require(fs, args, "pub", "sha256", "version", "arch", "sig"); err != nil {
		return err
	}
	*hash = strings.ToLower(strings.TrimSpace(*hash))
	if len(*hash) != 64 {
		return errors.New("-sha256 must be 64 hex digits")
	}
	var pubs []ed25519.PublicKey
	for _, path := range pubPaths {
		pub, err := readPublicKey(path)
		if err != nil {
			return err
		}
		pubs = append(pubs, pub)
	}
	keys, err := pack.NewKeyring(pubs...)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	id, err := keys.VerifyReleaseSig(*hash, *version, *arch, sig)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "verified %s %s %s\nkey id %s\n", *hash, *version, *arch, id)
	return nil
}

func signManifest(args []string, stdout, stderr io.Writer) error {
	fs := flags("sign-manifest", stderr)
	keyPath := fs.String("key", "", "private key file from keygen")
	manifestPath := fs.String("manifest", "", "SHA256SUMS manifest file to sign")
	sigPath := fs.String("sig", "", "output file for the detached signature")
	if err := require(fs, args, "key", "manifest", "sig"); err != nil {
		return err
	}
	key, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	msg := pack.ManifestMessage(manifest)
	sig := ed25519.Sign(key, msg)
	if err := os.WriteFile(*sigPath, sig, 0o644); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fmt.Fprintf(stdout, "signed manifest %s (%d bytes)\nkey id %s\n", *manifestPath, len(manifest), pack.KeyID(pub))
	return nil
}

func verifyManifest(args []string, stdout, stderr io.Writer) error {
	fs := flags("verify-manifest", stderr)
	var pubPaths fileList
	fs.Var(&pubPaths, "pub", "public key file from keygen")
	manifestPath := fs.String("manifest", "", "SHA256SUMS manifest file")
	sigPath := fs.String("sig", "", "detached signature file")
	if err := require(fs, args, "pub", "manifest", "sig"); err != nil {
		return err
	}
	var pubs []ed25519.PublicKey
	for _, path := range pubPaths {
		pub, err := readPublicKey(path)
		if err != nil {
			return err
		}
		pubs = append(pubs, pub)
	}
	keys, err := pack.NewKeyring(pubs...)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	id, err := keys.VerifyManifestSig(manifest, sig)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "verified manifest %s (%d bytes)\nkey id %s\n", *manifestPath, len(manifest), id)
	return nil
}
