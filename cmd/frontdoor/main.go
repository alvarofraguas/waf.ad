// Command frontdoor is the front door of SPEC.md section 6: a reverse proxy
// on the site's web port that parses HTTP once, applies the signed pack, and
// sends a re-written request to the web server over loopback.
//
//	frontdoor -listen :443 -backend 127.0.0.1:8443 -host web-01 \
//	    -pack host.pack -pub signing.pub -state /var/lib/frontdoor \
//	    -cert site.crt -certkey site.key
//
// On Windows the site's certificate stays in the certificate store (section
// 6.3): "-cert-store LocalMachine/My -cert-thumbprint HEX" in place of the
// two files. The chain is read from the store and every handshake signature
// is made inside the store by CNG; the private key is never exported and
// never in this program's memory. The front door then follows the site's
// own certificate binding on the -backend address: when a renewal makes it
// name another certificate of the same store, that one is served.
//
// On Linux the service unit runs it with -transparent (sections 6.2 and 6.3):
// it accepts the redirected connections on a loopback -listen address and
// connects to the web server with the client's address as the source, so the
// web server's own logs and bans name the client.
//
//	frontdoor -transparent -listen 127.0.0.1:8080 -backend 127.0.0.1:80 ...
//
// Health signal for the supervisor ("attach supervise -probe"): the loopback
// -health listener answers the fixed health request with the fixed response
// (health.go); the supervisor requires that completed exchange, not only an
// accepted connection. The listener is open from the moment the pack is in
// force until the program exits. On Windows the public port answers from the
// site while the host is bypassed; with -wait-for-port the front door keeps
// trying the public port until the binding move frees it. There it runs as
// a Windows service under its own account (package service); a leading
// "-log-file PATH" keeps its messages in a file with a size cap.
//
// After each pack it puts in force it writes "pack-in-force.json" (the
// sequence number and the hash of the pack file) and "pack.prev" (a copy of
// that pack) in the state directory. The agent takes a pack as handed over
// only when that record names it. At start the record's number is the
// lowest the front door accepts, and when the pack file cannot be put in
// force the front door starts on the kept copy and says why. A state file
// it cannot read is moved aside and never keeps it from starting.
//
// Its only configuration is the pack. It holds no signing key, talks to no
// one but the client and the web server, and never waits for the agent: the
// ring and the hit queue are files the agent maps and reads.
//
// One connection cannot end the front door for the others. A fault in the
// front door's own code closes the connection it happened on, is counted,
// raises a "frontdoor.panic" hit for the agent, and leaves its stack in
// "faults.log" in the state directory (at most one entry a minute, at most
// 256 KiB). An accept that fails for want of a descriptor or a buffer is
// tried again. Over the pack's "connections-total" a new connection is
// answered 503.
//
// The operator entry is the one thing the agent can ask of it: a unix socket
// "operator.sock" in the state directory (mode 0600, root only) on Linux, a
// named pipe whose DACL names SYSTEM on Windows. It accepts the closed list
// of package operator: "unblock <source address>" removes that source's
// reject_auth; "refuse" and "admit" start and end the front door's part of a
// block_ip (new connections from that source are closed for one hour, never
// for a trusted hop or network); "deny-path", "strip-header", "add-header",
// their removals and "list" are the edge fixes of the posture layer, kept in
// the front door's state file. Anything else is dropped.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/eventlog"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/service"
)

func main() {
	os.Exit(service.Main("frontdoor", os.Args[1:], os.Stderr, serve))
}

// controls carries the stop and reload requests to run: the signals, and on
// Windows what the service control manager asks (stop, and "sc control NAME
// paramchange" for a new pack, which is what SIGHUP is on Linux).
var controls = make(chan os.Signal, 2)

// serve is the program under package service: as a Windows service, or
// started directly. With a leading -log-file its messages, the reason a
// pack was refused among them, are kept in that capped file.
func serve(ctx context.Context, args []string, stderr io.Writer, reload <-chan struct{}) int {
	go func() {
		for {
			select {
			case <-ctx.Done():
				controls <- syscall.SIGTERM
				return
			case <-reload:
				controls <- syscall.SIGHUP
			}
		}
	}()
	if err := run(args, stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "frontdoor:", err)
		}
		return 1
	}
	return 0
}

type options struct {
	listen, backend, host, packPath, pubPath, stateDir string
	cert, certKey                                      string
	certStore, certThumbprint                          string
	backendTLS, forwardHeader                          bool
	proxyProtocol                                      bool
	transparent, waitForPort                           bool
	h2, h2c                                            bool
	health                                             string

	// Set by parse when -transparent is given.
	listenAddr netip.AddrPort
	upstream   attach.Upstream
	// Set by parse when -cert-store is given.
	store      storeName
	thumbprint thumbprint
}

// servesTLS reports whether the front door has the site's certificate, from
// files or from the certificate store.
func (o *options) servesTLS() bool { return o.cert != "" || o.certStore != "" }

// storeOptions checks -cert-store and -cert-thumbprint: Windows only, both
// together, and not beside the certificate files.
func storeOptions(o *options) error {
	if goos != "windows" {
		return fmt.Errorf("-cert-store and -cert-thumbprint need Windows; on %s pass the certificate and key files with -cert and -certkey", goos)
	}
	if o.certStore == "" || o.certThumbprint == "" {
		return errors.New("-cert-store and -cert-thumbprint go together")
	}
	if o.cert != "" || o.certKey != "" {
		return errors.New("-cert-store replaces -cert and -certkey; pass one or the other")
	}
	var err error
	if o.store, err = parseStoreName(o.certStore); err != nil {
		return err
	}
	o.thumbprint, err = parseThumbprint(o.certThumbprint)
	return err
}

// goos is the platform the program was built for. A test sets it.
var goos = runtime.GOOS

// portRetry is the pause between attempts under -wait-for-port.
const portRetry = 250 * time.Millisecond

// transparentOptions checks -transparent: Linux only, a loopback listener,
// and a loopback web server of the same address family.
func transparentOptions(o *options) error {
	if goos != "linux" {
		return fmt.Errorf("-transparent needs Linux; on %s the front door takes the public port and sets -forward-header", goos)
	}
	la, err := netip.ParseAddrPort(o.listen)
	if err != nil || !la.Addr().IsLoopback() || la.Port() == 0 {
		return fmt.Errorf("-transparent: -listen must be a loopback address and port, not %q", o.listen)
	}
	be, err := netip.ParseAddrPort(o.backend)
	if err != nil {
		return fmt.Errorf("-transparent: -backend must be a loopback address and port, not %q", o.backend)
	}
	la = netip.AddrPortFrom(la.Addr().Unmap(), la.Port())
	be = netip.AddrPortFrom(be.Addr().Unmap(), be.Port())
	up := attach.Upstream{V4: be}
	if be.Addr().Is6() {
		// A second front door on [::1] serves the IPv6 rule of "attach -ipv6".
		up = attach.Upstream{V6: be}
	}
	if err := up.Check(); err != nil {
		return fmt.Errorf("-transparent: %w", err)
	}
	if la.Addr().Is4() != be.Addr().Is4() {
		return fmt.Errorf("-transparent: -listen %s and -backend %s are not the same address family", la, be)
	}
	o.listenAddr, o.upstream = la, up
	return nil
}

func parse(args []string, stderr io.Writer) (*options, error) {
	fs := flag.NewFlagSet("frontdoor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := &options{}
	fs.StringVar(&o.listen, "listen", "", "address the front door listens on")
	fs.StringVar(&o.backend, "backend", "", "loopback address of the site's web server")
	fs.StringVar(&o.host, "host", "", "host name the pack's site part is for")
	fs.StringVar(&o.packPath, "pack", "", "signed pack file")
	fs.StringVar(&o.pubPath, "pub", "", "operator public key file or directory of .pub files from packsign keygen")
	fs.StringVar(&o.stateDir, "state", "", "directory for the state file, the ring, and the hit queue")
	fs.StringVar(&o.cert, "cert", "", "the site's certificate file, where the web server keeps it")
	fs.StringVar(&o.certKey, "certkey", "", "the site's certificate key file, where the web server keeps it")
	fs.StringVar(&o.certStore, "cert-store", "", "Windows: LOCATION/STORE of the site's certificate, for example LocalMachine/My; the key is used through the store and never exported")
	fs.StringVar(&o.certThumbprint, "cert-thumbprint", "", "Windows: SHA-1 thumbprint, 40 hex digits, of the site's certificate in -cert-store")
	fs.BoolVar(&o.backendTLS, "backend-tls", false, "the web server speaks TLS; its certificate must be the one in -cert or -cert-store")
	fs.BoolVar(&o.forwardHeader, "forward-header", false, "set one X-Forwarded-For and remove any the client sent")
	fs.BoolVar(&o.transparent, "transparent", false, "Linux: accept redirected connections on the loopback -listen address and connect to the web server with the client's address as the source")
	fs.StringVar(&o.health, "health", "", "unix socket path (Linux) or loopback address of the listener that answers the supervisor's health request while the front door is up")
	fs.BoolVar(&o.h2, "h2", true, "offer HTTP/2 in the TLS handshake; requests are forwarded to the web server as HTTP/1.1 either way")
	fs.BoolVar(&o.proxyProtocol, "proxy-protocol", false, "every connection starts with a PROXY protocol header (version 1 or 2) from a trusted hop of the pack, which names the client; for a site behind a load balancer that passes TCP through")
	fs.BoolVar(&o.h2c, "h2c", false, "accept HTTP/2 with prior knowledge on a listener that is not TLS, for a site behind a proxy that speaks it")
	fs.BoolVar(&o.waitForPort, "wait-for-port", false, "keep trying -listen until it is free, instead of exiting; for a public port the site holds until the binding move")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	for name, v := range map[string]string{"listen": o.listen, "backend": o.backend, "host": o.host, "pack": o.packPath, "pub": o.pubPath, "state": o.stateDir} {
		if v == "" {
			fs.Usage()
			return nil, fmt.Errorf("-%s is required", name)
		}
	}
	if o.certStore != "" || o.certThumbprint != "" {
		if err := storeOptions(o); err != nil {
			return nil, err
		}
	}
	if (o.cert == "") != (o.certKey == "") || (o.backendTLS && !o.servesTLS()) {
		return nil, errors.New("-cert and -certkey go together, and -backend-tls needs them or -cert-store")
	}
	if o.transparent {
		if err := transparentOptions(o); err != nil {
			return nil, err
		}
	}
	if o.health != "" {
		// Loopback only: the signal is for the supervisor on this host.
		if _, ok := attach.ParseHealthAddr(o.health); !ok {
			return nil, fmt.Errorf("-health must be a loopback address and port or a socket path, not %q", o.health)
		}
	}
	return o, nil
}

// nextProtos is what the TLS handshake offers. The front door serves
// HTTP/2 on a connection that negotiated it and HTTP/1 on every other.
func nextProtos(h2 bool) []string {
	if h2 {
		return []string{"h2", "http/1.1"}
	}
	return []string{"http/1.1"}
}

func readPublicKeysFromFile(path string) ([]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%s: unexpected PEM type %q", path, block.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an ed25519 public key", path)
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no PEM public keys found", path)
	}
	return keys, nil
}

func readPublicKeys(path string) ([]ed25519.PublicKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return readPublicKeysFromFile(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		k, err := readPublicKeysFromFile(filepath.Join(path, e.Name()))
		if err != nil {
			return nil, err
		}
		keys = append(keys, k...)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no .pub files with public keys", path)
	}
	return keys, nil
}

// loadConfig verifies the pack file and builds the configuration. A pack
// that does not verify, or whose sequence number is not higher than
// minSequence, is refused and the caller keeps what is in force.
func loadConfig(o *options, minSequence uint64) (*frontdoor.Config, uint64, error) {
	if minSequence == 1<<64-1 {
		return nil, 0, pack.ErrSequence
	}
	cfg, seq, _, err := openPackFile(o, o.packPath, minSequence+1)
	return cfg, seq, err
}

// openPackFile verifies one pack file and builds the configuration. A pack
// whose sequence number is below lowest is refused. raw is the file as it
// was read.
func openPackFile(o *options, path string, lowest uint64) (cfg *frontdoor.Config, sequence uint64, raw []byte, err error) {
	pubs, err := readPublicKeys(o.pubPath)
	if err != nil {
		return nil, 0, nil, err
	}
	keys, err := pack.NewKeyring(pubs...)
	if err != nil {
		return nil, 0, nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, nil, err
	}
	raw, err = io.ReadAll(io.LimitReader(f, pack.MaxSize+1))
	f.Close()
	if err != nil {
		return nil, 0, nil, err
	}
	p, err := pack.Open(raw, keys, o.host)
	if err != nil {
		return nil, 0, nil, err
	}
	if p.Sequence < lowest {
		return nil, 0, nil, fmt.Errorf("%w: the file holds %d, the lowest accepted is %d", pack.ErrSequence, p.Sequence, lowest)
	}
	cfg, err = frontdoor.FromPack(p)
	if err != nil {
		return nil, 0, nil, err
	}
	// A rules update in the state directory is laid over the pack's
	// patterns. One that does not verify, or that this build cannot load,
	// is left out: the pack alone is then in force, as before.
	if u := readRulesUpdate(o.stateDir); u != nil {
		with, ids := pack.WithRules(p, u)
		if over, oerr := frontdoor.FromPack(with); oerr == nil {
			// A pattern the update brings acts at once: it does not
			// start an observe period of its own.
			for _, id := range rulesArrived(o.stateDir, p, u) {
				over.Promoted[id] = true
			}
			over.RulesSequence = u.Sequence
			over.RulesPublished = make(map[string]bool, len(ids))
			for _, id := range ids {
				over.RulesPublished[id] = true
			}
			cfg, p = over, with
		}
	}
	// The patterns of an automated rules update are added after those:
	// only ids neither the pack nor the release-key update carries, so
	// nothing of either is replaced or removed, whatever the file says.
	// They start on probation (the front door's probation). An update
	// that does not verify with the automation key is left out as a whole.
	if u, digest := readAutoRules(o.stateDir); u != nil {
		with, added := pack.WithAutoRules(p, u)
		cfg.AutoDigest = digest
		if over, oerr := frontdoor.FromPack(with); oerr == nil {
			over.RulesSequence, over.RulesPublished = cfg.RulesSequence, cfg.RulesPublished
			for id := range cfg.Promoted {
				over.Promoted[id] = true
			}
			over.SetAuto(u.Sequence, added)
			over.AutoDigest = digest
			cfg = over
		} else {
			// The agent reads this in the probation record and tells
			// the operator.
			cfg.AutoLeftOut, cfg.AutoLeftOutWhy = u.Sequence, oerr.Error()
		}
	}
	cfg.HTTPS = o.servesTLS()
	cfg.ForwardHeader = o.forwardHeader
	// What the host keeps of the requests that passed is the agent's to
	// say (SPEC.md section 6.11). With no word from it, nothing.
	cfg.Telemetry = frontdoor.ReadTelemetry(o.stateDir)
	return cfg, p.Sequence, raw, nil
}

// readRulesUpdate reads the rules update of the state directory, verified
// with the key beside it. It returns nil when there is none, or when it
// does not verify.
func readRulesUpdate(stateDir string) *pack.RulesUpdate {
	if stateDir == "" {
		return nil
	}
	keys, err := readPublicKeysFromFile(filepath.Join(stateDir, frontdoor.FileRulesKey))
	if err != nil {
		return nil
	}
	f, err := os.Open(filepath.Join(stateDir, frontdoor.FileRules))
	if err != nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, pack.MaxRulesSize+1))
	f.Close()
	if err != nil {
		return nil
	}
	u, err := pack.OpenRules(raw, keys...)
	if err != nil {
		return nil
	}
	return u
}

// readAutoRules reads the automated rules update of the state directory,
// verified with the automation key beside it. It returns nil when there is
// none, or when it does not verify. With the update it returns the
// SHA-256 of the file, in hex.
func readAutoRules(stateDir string) (*pack.AutoRules, string) {
	if stateDir == "" {
		return nil, ""
	}
	keys, err := readPublicKeysFromFile(filepath.Join(stateDir, frontdoor.FileAutoRulesKey))
	if err != nil {
		return nil, ""
	}
	f, err := os.Open(filepath.Join(stateDir, frontdoor.FileAutoRules))
	if err != nil {
		return nil, ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, pack.MaxRulesSize+1))
	f.Close()
	if err != nil {
		return nil, ""
	}
	u, err := pack.OpenAutoRules(raw, keys...)
	if err != nil {
		return nil, ""
	}
	sum := sha256.Sum256(raw)
	return u, hex.EncodeToString(sum[:])
}

// sameRules reports whether two configurations of one pack carry the same
// rules updates and the same level of "telemetry": the release update by
// its sequence, the automated one by its sequence, by the file itself, and
// by whether it was loaded or left out.
func sameRules(cur, next *frontdoor.Config) bool {
	return cur != nil && cur.Telemetry == next.Telemetry && cur.RulesSequence == next.RulesSequence && cur.AutoSequence == next.AutoSequence &&
		cur.AutoLeftOut == next.AutoLeftOut && cur.AutoLeftOutWhy == next.AutoLeftOutWhy && cur.AutoDigest == next.AutoDigest
}

// rulesArrived returns the ids of the update that reached this front door
// by an update before its pack carried them: the ones the pack does not
// carry now, and the ones the record of the state directory holds from
// before, as long as the update still carries them. The record is written
// again when the list changes.
func rulesArrived(stateDir string, p *pack.Pack, u *pack.RulesUpdate) []string {
	path := filepath.Join(stateDir, frontdoor.FileRulesArrived)
	var before []string
	if data, err := os.ReadFile(path); err == nil && len(data) <= pack.MaxRulesSize {
		json.Unmarshal(data, &before)
	}
	in := map[string]bool{}
	for _, pt := range u.Patterns {
		in[pt.ID] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, id := range append(pack.NewRules(p, u), before...) {
		if in[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	if strings.Join(out, "\n") != strings.Join(before, "\n") {
		if data, err := json.Marshal(out); err == nil {
			tmp := path + ".tmp"
			if os.WriteFile(tmp, data, 0o600) == nil {
				os.Rename(tmp, path)
			}
		}
	}
	return out
}

// loadAtStart finds the pack the front door starts with.
//
// The sequence number of the pack last in force is kept in the state
// directory (frontdoor.FileInForce) with a copy of that pack
// (frontdoor.FilePrevPack), so the floor survives a restart: a pack file
// with a lower number is refused at start as it is on a reload. The copy is
// signed, so its own number is a floor too when the record is lost.
//
// When the pack file cannot be put in force (it does not verify, it is
// older than the floor, or this build cannot understand an entry of it) the
// front door starts on the kept copy and says why: a pack it refuses must
// not take the site out of protection at the next restart.
func loadAtStart(o *options, stderr io.Writer) (cfg *frontdoor.Config, sequence uint64, raw []byte, err error) {
	var floor uint64
	rec, ok, rerr := frontdoor.ReadInForce(o.stateDir)
	switch {
	case rerr != nil:
		fmt.Fprintln(stderr, "frontdoor: the record of the pack last in force was not read:", rerr)
	case ok:
		floor = rec.Sequence
	}
	prevPath := filepath.Join(o.stateDir, frontdoor.FilePrevPack)
	prevCfg, prevSeq, prevRaw, prevErr := openPackFile(o, prevPath, 0)
	if prevErr == nil && prevSeq > floor {
		floor = prevSeq
	}
	// The pack at the floor is a known file: one with that sequence number
	// and other contents is refused at start as it is on a reload.
	var floorHash string
	switch {
	case ok && rec.Sequence == floor && rec.PackSHA256 != "":
		floorHash = rec.PackSHA256
	case prevErr == nil && prevSeq == floor:
		floorHash = frontdoor.PackHash(prevRaw)
	}
	cfg, sequence, raw, err = openPackFile(o, o.packPath, floor)
	if err == nil && floorHash != "" && sequence == floor && frontdoor.PackHash(raw) != floorHash {
		err = fmt.Errorf("%w: another pack with sequence %d is in force", pack.ErrSequence, sequence)
	}
	if err == nil {
		return cfg, sequence, raw, nil
	}
	switch {
	case prevErr == nil && prevSeq >= floor:
		fmt.Fprintf(stderr, "frontdoor: pack %s refused: %v. Starting on the previous pack, sequence %d, kept as %s\n", o.packPath, err, prevSeq, prevPath)
		return prevCfg, prevSeq, prevRaw, nil
	case prevErr == nil:
		fmt.Fprintf(stderr, "frontdoor: the previous pack kept as %s has sequence %d, lower than the %d last in force; it is not used\n", prevPath, prevSeq, floor)
	case !errors.Is(prevErr, fs.ErrNotExist):
		fmt.Fprintf(stderr, "frontdoor: the previous pack kept as %s cannot be used either: %v\n", prevPath, prevErr)
	}
	return nil, 0, nil, fmt.Errorf("pack %s refused: %w", o.packPath, err)
}

// recordInForce writes what the front door enforces where the agent reads
// it. The agent takes a pack as handed over only when this record names it.
func recordInForce(o *options, sequence uint64, raw []byte, stderr io.Writer) {
	if err := frontdoor.WriteInForce(o.stateDir, sequence, raw, time.Now()); err != nil {
		fmt.Fprintf(stderr, "frontdoor: pack %d is in force but its record was not written, so the agent cannot see it confirmed: %v\n", sequence, err)
	}
}

// siteCert serves the site's own certificate from where the web server
// keeps it, and reloads it when the files change (section 6.3). The key is
// held in memory only.
const certStatPoll = 5 * time.Second

type siteCert struct {
	mu            sync.Mutex
	cert, key     string
	loaded        *tls.Certificate
	certAt, keyAt time.Time
	checkedAt     time.Time
	// onKey is given the key file each time it is loaded, so the front
	// door knows the key it must not relay.
	onKey func(file []byte)
}

// watchKey sets onKey and gives it the key file now.
func (c *siteCert) watchKey(fn func(file []byte)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onKey = fn
	if file, err := os.ReadFile(c.key); err == nil {
		fn(file)
	}
}

func (c *siteCert) get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.loaded != nil && now.Sub(c.checkedAt) < certStatPoll {
		return c.loaded, nil
	}
	ci, err := os.Stat(c.cert)
	if err != nil {
		return c.loaded, orLoaded(c.loaded, err)
	}
	ki, err := os.Stat(c.key)
	if err != nil {
		return c.loaded, orLoaded(c.loaded, err)
	}
	c.checkedAt = now
	if c.loaded != nil && ci.ModTime().Equal(c.certAt) && ki.ModTime().Equal(c.keyAt) {
		return c.loaded, nil
	}
	pair, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return c.loaded, orLoaded(c.loaded, err)
	}
	c.loaded, c.certAt, c.keyAt = &pair, ci.ModTime(), ki.ModTime()
	if c.onKey != nil {
		if file, err := os.ReadFile(c.key); err == nil {
			c.onKey(file)
		}
	}
	return c.loaded, nil
}

// orLoaded keeps serving the certificate already in memory when the files
// cannot be read for a moment.
func orLoaded(loaded *tls.Certificate, err error) error {
	if loaded != nil {
		return nil
	}
	return err
}

// sameCertificate is the -backend-tls check: the web server must present
// exactly the certificate the front door serves, whether that came from the
// files or from the certificate store.
func sameCertificate(cert certSource) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		want, err := cert.get()
		if err != nil {
			return err
		}
		if len(raw) == 0 || len(want.Certificate) == 0 || !bytes.Equal(raw[0], want.Certificate[0]) {
			return errors.New("the web server did not present the site's certificate")
		}
		return nil
	}
}

// pciTLS12Ciphers limits TLS 1.2 to forward-secret AEAD suites (no CBC or RSA
// key exchange), meeting PCI DSS v4.0.1 requirement 4.2.1.
var pciTLS12Ciphers = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
}

// tlsPolicy returns the TLS minimum version and whether AEAD-only TLS 1.2
// cipher pinning is enforced for the pack in force.
func tlsPolicy(cfg *frontdoor.Config) (minVersion uint16, aeadOnly bool) {
	if cfg != nil {
		switch {
		case cfg.TLSMin >= 13:
			return tls.VersionTLS13, false
		case cfg.TLSMin >= 12:
			return tls.VersionTLS12, true
		case cfg.Arming[frontdoor.RuleTLS] == cases.AlertOnly:
			return tls.VersionTLS10, false
		}
	}
	return tls.VersionTLS12, false
}

// siteTLS is the TLS configuration of the public listener. The policy follows
// the pack in force at each handshake, so a reload that changes tls-min or
// tls.old takes effect without restarting. Each configuration is built once
// so it keeps its session ticket keys.
func siteTLS(cert certSource, h2 bool, inForce func() *frontdoor.Config) *tls.Config {
	base := func(min uint16, ciphers []uint16) *tls.Config {
		return &tls.Config{
			MinVersion:     min,
			CipherSuites:   ciphers,
			NextProtos:     nextProtos(h2),
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.get() },
		}
	}
	strict := base(tls.VersionTLS12, nil)
	aead := base(tls.VersionTLS12, pciTLS12Ciphers)
	tls13 := base(tls.VersionTLS13, nil)
	old := base(tls.VersionTLS10, nil)
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
		NextProtos: nextProtos(h2),
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			minVer, aeadOnly := tlsPolicy(inForce())
			switch {
			case minVer >= tls.VersionTLS13:
				return tls13, nil
			case aeadOnly:
				return aead, nil
			case minVer < tls.VersionTLS12:
				return old, nil
			default:
				return strict, nil
			}
		},
	}
}

// listenPort opens the front door's listener. With wait it tries again until
// the address is free: on Windows the site holds the public port until the
// binding move, and holds it again while the host is bypassed.
func listenPort(open func() (net.Listener, error), wait bool, pause time.Duration, stderr io.Writer) (net.Listener, error) {
	l, err := open()
	if err == nil || !wait {
		return l, err
	}
	fmt.Fprintln(stderr, "frontdoor: waiting for the port:", err)
	for {
		time.Sleep(pause)
		if l, err = open(); err == nil {
			fmt.Fprintln(stderr, "frontdoor: listening on", l.Addr())
			return l, nil
		}
	}
}

// backendHandshakeTimeout bounds the TLS handshake with the web server, as
// the connect before it is bounded.
const backendHandshakeTimeout = 10 * time.Second

// backendTLSDialer wraps connect for a web server that speaks TLS. The web
// server must present the same certificate the front door serves: the one
// in the file, or the one served from the certificate store. A web server
// that accepts and then says nothing fails the dial after the timeout, so
// it cannot hold a client's request and its connection slot.
func backendTLSDialer(connect func(netip.AddrPort) (net.Conn, error), cert certSource, timeout time.Duration) func(netip.AddrPort) (net.Conn, error) {
	return func(client netip.AddrPort) (net.Conn, error) {
		c, err := connect(client)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(c, &tls.Config{
			InsecureSkipVerify:    true, // replaced by the exact comparison
			VerifyPeerCertificate: sameCertificate(cert),
		})
		c.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			c.Close()
			return nil, err
		}
		c.SetDeadline(time.Time{})
		return tc, nil
	}
}

const (
	faultLogName = "faults.log"
	faultLogMax  = 256 << 10
)

// faultLog keeps what the front door writes when a fault in its own code
// ended a connection: the entry with the stack goes to one file in the state
// directory that never grows over max (it is emptied before the entry that
// would), and the entry's first line goes to stderr. The front door writes
// at most one entry a minute.
type faultLog struct {
	mu     sync.Mutex
	path   string
	max    int64
	stderr io.Writer
}

func (l *faultLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if line, _, ok := bytes.Cut(p, []byte("\n")); ok {
		fmt.Fprintf(l.stderr, "%s; the stack is in %s\n", line, l.path)
	}
	// Not O_APPEND: on Windows a file opened for append only cannot be
	// truncated ("Access is denied"), and the log is started over at its
	// bound. One writer, under l.mu.
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if int64(len(p)) > l.max {
		p = p[:l.max]
	}
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	at := fi.Size()
	if at+int64(len(p)) > l.max {
		if err := f.Truncate(0); err != nil {
			return 0, err
		}
		at = 0
	}
	return f.WriteAt(p, at)
}

func run(args []string, stderr io.Writer) error {
	o, err := parse(args, stderr)
	if err != nil {
		return err
	}
	cfg, sequence, packRaw, err := loadAtStart(o, stderr)
	if err != nil {
		return err
	}
	ringMem, unmapRing, err := frontdoor.MapShared(filepath.Join(o.stateDir, "ring"), frontdoor.RingSize(cfg.RingSlots, cfg.CappedBytes))
	if err != nil {
		return err
	}
	defer unmapRing()
	queueMem, unmapQueue, err := frontdoor.MapShared(filepath.Join(o.stateDir, "hits"), frontdoor.RingSize(cfg.QueueSlots, 0))
	if err != nil {
		return err
	}
	defer unmapQueue()

	var cert certSource
	switch {
	case o.certStore != "":
		store, binding, err := openCertStore(o.store, o.backend)
		if err != nil {
			return err
		}
		cert = &storeCert{store: store, binding: binding, pinned: o.thumbprint, log: stderr, now: time.Now}
		if _, err := cert.get(); err != nil {
			return fmt.Errorf("cannot use the site's certificate in store %s: %w", o.certStore, err)
		}
	case o.cert != "":
		cert = &siteCert{cert: o.cert, key: o.certKey}
		if _, err := cert.get(); err != nil {
			return fmt.Errorf("cannot read the site's certificate key: %w", err)
		}
	}
	connect := func(netip.AddrPort) (net.Conn, error) {
		return net.DialTimeout("tcp", o.backend, 10*time.Second)
	}
	if o.transparent {
		// The client's address is the source of the loopback connection.
		connect = o.upstream.Dialer(10 * time.Second)
	}
	dial := connect
	if o.backendTLS {
		dial = backendTLSDialer(connect, cert, backendHandshakeTimeout)
	}
	faults := &faultLog{path: filepath.Join(o.stateDir, faultLogName), max: faultLogMax, stderr: stderr}
	// The event file a log forwarder reads. Nothing is created until the
	// pack turns it on ("event-log").
	events := eventlog.Open(filepath.Join(o.stateDir, frontdoor.EventLogName))
	defer events.Close()
	srv, err := frontdoor.New(cfg, frontdoor.Options{EventLog: events, Dial: dial, RingMem: ringMem, QueueMem: queueMem, StateDir: o.stateDir, H2C: o.h2c, FaultLog: faults, Log: stderr, RejectLog: stderr})
	if err != nil {
		return err
	}
	if sc, ok := cert.(*siteCert); ok {
		sc.watchKey(srv.SetSiteKey)
	}
	recordInForce(o, sequence, packRaw, stderr)
	inForceHash := frontdoor.PackHash(packRaw)

	// The operator entry: root only, the closed list of package operator.
	// "unblock" removes a reject_auth; "refuse" and "admit" are the front
	// door's part of the agent's block_ip. A front door that cannot open it
	// still serves, without the buttons and the refusal, and keeps trying
	// to open it (keepOperatorEntry).
	var inForce atomic.Pointer[frontdoor.Config]
	inForce.Store(cfg)
	refused := newRefusals(func(src netip.Addr) bool {
		c := inForce.Load()
		if c.Trusted(src) {
			return true
		}
		for _, hop := range c.TrustedHops {
			if hop.Contains(src) {
				return true
			}
		}
		return false
	})
	srv.SetRefused(refused.Refused)
	entryDone, entryTried := make(chan struct{}), make(chan struct{})
	defer close(entryDone)
	go keepOperatorEntry(func() (operatorListener, error) { return listenOperator(o.stateDir) }, func(ol operatorListener) {
		serveOperatorEntry(ol, func(r *operator.Request) ([]frontdoor.EdgeFix, bool) {
			switch r.Verb {
			case operator.Unblock:
				srv.Auth().Unblock(r.Source)
			case operator.Refuse:
				return nil, refused.Refuse(r.Source)
			case operator.Admit:
				refused.Admit(r.Source)
			case operator.Stats:
				r.StatsReply = srv.Stats.StatsJSON()
			case operator.MissPath:
				_, err := srv.MissPath(r.Family, r.Fix)
				return nil, err == nil
			default:
				return applyEdgeFix(srv, *r)
			}
			return nil, true
		}, stderr)
	}, operatorRetry, entryDone, entryTried, stderr)
	<-entryTried

	var healthReady atomic.Bool
	if o.health != "" {
		hl, admit, err := listenHealth(o.health)
		if err != nil {
			return err
		}
		defer hl.Close()
		go serveHealth(hl, &healthReady, admit)
	}
	l, err := listenPort(func() (net.Listener, error) {
		if o.transparent {
			return attach.Listen(context.Background(), o.listenAddr)
		}
		return net.Listen("tcp", o.listen)
	}, o.waitForPort, portRetry, stderr)
	if err != nil {
		return err
	}
	healthReady.Store(true)
	// A refused source is closed before the handshake.
	l = refusingListener{Listener: l, list: refused}
	if o.proxyProtocol {
		// The header names the client; it is read before the handshake.
		var told atomic.Int64
		l = &frontdoor.ProxyListener{Listener: l, Refused: refused.Refused,
			Hops:    func() []netip.Prefix { return inForce.Load().TrustedHops },
			Timeout: 10 * time.Second,
			Dropped: func(peer netip.Addr, err error) {
				// At most one line a minute: a balancer that is not a
				// trusted hop of the pack fails every connection.
				now := time.Now().Unix()
				if last := told.Load(); now-last >= 60 && told.CompareAndSwap(last, now) {
					fmt.Fprintf(stderr, "frontdoor: connection from %s closed: %v\n", peer, err)
				}
			}}
	}
	if cert != nil {
		l = tls.NewListener(l, siteTLS(cert, o.h2, inForce.Load))
	}

	signals := controls
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
	go func() {
		save := time.NewTicker(time.Minute)
		defer save.Stop()
		for {
			select {
			case <-save.C:
				if err := srv.SaveState(); err != nil {
					fmt.Fprintln(stderr, "frontdoor: state not saved:", err)
				}
			case sig := <-signals:
				if sig != syscall.SIGHUP {
					l.Close()
					return
				}
				// A new pack. If it does not verify, the pack in
				// force stays in force.
				// The record of the pack in force is not written for a
				// refused pack: the agent sees the old number there and
				// opens a case. The pack in force handed over again is
				// not a new pack; its record is written again, which
				// repairs a record that could not be written before.
				next, seq, raw, err := openPackFile(o, o.packPath, sequence)
				if err == nil && seq == sequence {
					if frontdoor.PackHash(raw) == inForceHash {
						// The same pack with another rules update of
						// either kind over it, or another level of
						// "telemetry", is put in force.
						if !sameRules(inForce.Load(), next) {
							srv.SetConfig(next)
							inForce.Store(next)
						}
						recordInForce(o, seq, raw, stderr)
						continue
					}
					err = fmt.Errorf("%w: another pack with sequence %d is in force", pack.ErrSequence, seq)
				}
				if err != nil {
					fmt.Fprintln(stderr, "frontdoor: pack refused, the previous pack stays in force:", err)
					continue
				}
				sequence, inForceHash = seq, frontdoor.PackHash(raw)
				srv.SetConfig(next)
				inForce.Store(next)
				recordInForce(o, seq, raw, stderr)
			}
		}
	}()
	err = srv.Serve(l)
	if cerr := srv.Close(); cerr != nil {
		fmt.Fprintln(stderr, "frontdoor: state not saved:", cerr)
	}
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
