package notify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// The notifier is the fleet watcher's client (SPEC.md section 13.1). It
// forwards each heartbeat of the agent outbound over mutual TLS and reads
// nothing back but a status code. It enrolls once with the watcher's
// one-time token, as a host enrolls with internal/center, and keeps the
// client key in its own state directory: the key belongs to the notifier's
// account and the root agent never holds it.
const (
	watchKeyFile  = "watch-client.key"
	watchCertFile = "watch-client.crt"

	watchTime = 10 * time.Second
	// watchRetry is the least time between two tries to load or obtain the
	// client certificate.
	watchRetry = time.Minute
	// maxEnrollReply bounds the reply to an enrollment.
	maxEnrollReply = 64 << 10
)

// watchLink is the connection to the watcher. The client is built on first
// use, so a watcher that is down when the notifier starts does not stop it.
type watchLink struct {
	base   string
	client *http.Client
	// retryAt is when the client may next be built after a failure, or
	// renewal next be tried.
	retryAt time.Time
	// renewAt is when the client's certificate is due for renewal: the
	// client is built again from then on, at most once per watchRetry.
	renewAt time.Time
	// refused is set when the watcher refused the certificate (403): with
	// an enrollment token the notifier enrolls again.
	refused bool
	// failing is true after a report failed, so the log has one line per
	// outage and not one per minute.
	failing bool
	// sources holds attacker IP signals waiting for the next report to the
	// watcher, keyed by canonical IP.
	sources map[string]wire.SourceSignal
	// lastFastReport rate-limits immediate out-of-band severe reports.
	lastFastReport time.Time
	// sourcesUnsupportedUntil backs off sending sources when talking to an
	// older watcher that rejects the field with HTTP 400.
	sourcesUnsupportedUntil time.Time
	sourcesWarned           bool
}

const (
	// fastReportGap limits how often severe notices wake an immediate report.
	fastReportGap = 5 * time.Second
	// sourcesBackoff is how long sources are held back after an older watcher
	// refuses them with HTTP 400.
	sourcesBackoff = 10 * time.Minute
)

// canonicalSourceIP validates and normalizes a source IP for watcher ban
// reporting. Loopback, link-local, multicast, and unspecified addresses are
// never reported; private/RFC1918 filtering is enforced by the watcher policy
// (refused by default, opt-in for private labs).
func canonicalSourceIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return "", false
	}
	return addr.String(), true
}

// noteWatchNotice queues an attacker IP signal from a notice for the fleet
// watcher when a watcher is configured. Observe-only and resolved notices are
// ignored. Severe containment actions trigger a rate-limited immediate report.
func (n *Notifier) noteWatchNotice(ctx context.Context, m wire.Notice) {
	if n.watch == nil || m.Source == "" || m.Status == string(cases.Resolved) {
		return
	}
	var severe bool
	switch cases.Action(m.Action) {
	case cases.BlockIP, cases.Quarantine, cases.KillChild, cases.HoldService:
		severe = true
	case cases.Reject, cases.RejectAuth:
		severe = false
	default:
		return
	}
	hits := m.Count
	if hits == 0 {
		hits = 1
	}
	n.queueWatchSource(ctx, m.Source, m.Rule, hits, severe)
}

// noteWatchHeartbeat merges attacker IP signals carried on an agent heartbeat
// into the watcher queue and strips them from hb so Report carries them only
// in Report.Sources (preserving rolling-upgrade compatibility with older watchers).
func (n *Notifier) noteWatchHeartbeat(hb *wire.Heartbeat) {
	if hb == nil || len(hb.Sources) == 0 {
		return
	}
	sources := hb.Sources
	hb.Sources = nil
	if n.watch == nil {
		return
	}
	n.watchMu.Lock()
	w := n.watch
	if w != nil {
		if w.sources == nil {
			w.sources = map[string]wire.SourceSignal{}
		}
		for _, s := range sources {
			ip, ok := canonicalSourceIP(s.IP)
			if !ok || s.Rule == "" || s.Hits == 0 {
				continue
			}
			if prev, exists := w.sources[ip]; exists {
				prev.Hits += s.Hits
				if s.Severe && !prev.Severe {
					prev.Severe = true
					prev.Rule = s.Rule
				}
				w.sources[ip] = prev
			} else if len(w.sources) < wire.MaxSources {
				w.sources[ip] = wire.SourceSignal{IP: ip, Rule: s.Rule, Hits: s.Hits, Severe: s.Severe}
			} else if s.Severe {
				for k, v := range w.sources {
					if !v.Severe {
						delete(w.sources, k)
						w.sources[ip] = wire.SourceSignal{IP: ip, Rule: s.Rule, Hits: s.Hits, Severe: true}
						break
					}
				}
			}
		}
	}
	n.watchMu.Unlock()
}

// noteWatchDigest queues an attacker IP signal from a rejected-hits digest.
func (n *Notifier) noteWatchDigest(ctx context.Context, d wire.Digest) {
	if n.watch == nil || d.Source == "" || d.Requests == 0 {
		return
	}
	n.queueWatchSource(ctx, d.Source, "digest", d.Requests, false)
}

func (n *Notifier) queueWatchSource(ctx context.Context, rawIP, rule string, hits uint64, severe bool) {
	ip, ok := canonicalSourceIP(rawIP)
	if !ok || rule == "" || hits == 0 {
		return
	}
	now := n.cfg.Now()
	fast := false
	n.watchMu.Lock()
	w := n.watch
	if w != nil {
		if w.sources == nil {
			w.sources = map[string]wire.SourceSignal{}
		}
		if prev, exists := w.sources[ip]; exists {
			prev.Hits += hits
			if severe && !prev.Severe {
				prev.Severe = true
				prev.Rule = rule
			}
			w.sources[ip] = prev
		} else if len(w.sources) < wire.MaxSources {
			w.sources[ip] = wire.SourceSignal{IP: ip, Rule: rule, Hits: hits, Severe: severe}
		} else if severe {
			// Evict one non-severe entry so a containment event is not dropped.
			for k, v := range w.sources {
				if !v.Severe {
					delete(w.sources, k)
					w.sources[ip] = wire.SourceSignal{IP: ip, Rule: rule, Hits: hits, Severe: true}
					break
				}
			}
		}
		if severe && now.After(w.sourcesUnsupportedUntil) && now.Sub(w.lastFastReport) >= fastReportGap {
			w.lastFastReport = now
			fast = true
		}
	}
	n.watchMu.Unlock()
	if fast {
		go n.report(ctx, nil)
	}
}

// snapshotWatchSources returns a deterministic copy of queued source signals
// that fit within wire.MaxReport. Returns nil when backed off or empty.
func (n *Notifier) snapshotWatchSources(now time.Time) []wire.SourceSignal {
	n.watchMu.Lock()
	defer n.watchMu.Unlock()
	w := n.watch
	if w == nil || len(w.sources) == 0 || now.Before(w.sourcesUnsupportedUntil) {
		return nil
	}
	out := make([]wire.SourceSignal, 0, len(w.sources))
	for _, s := range w.sources {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severe != out[j].Severe {
			return out[i].Severe
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// drainWatchSources removes or decrements signals that were accepted by the
// watcher, preserving any new hits that arrived while the request was in flight.
func (n *Notifier) drainWatchSources(sent []wire.SourceSignal) {
	if len(sent) == 0 {
		return
	}
	n.watchMu.Lock()
	defer n.watchMu.Unlock()
	w := n.watch
	if w == nil || len(w.sources) == 0 {
		return
	}
	for _, s := range sent {
		cur, ok := w.sources[s.IP]
		if !ok {
			continue
		}
		if cur.Hits <= s.Hits {
			delete(w.sources, s.IP)
		} else {
			cur.Hits -= s.Hits
			if s.Severe {
				cur.Severe = false
			}
			w.sources[s.IP] = cur
		}
	}
}

func readOnePEM(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s is not one %s PEM block", filepath.Base(path), kind)
	}
	return block.Bytes, nil
}

// watchClient returns the mutual-TLS client for the watcher: the pinned
// authority as the only root, and the notifier's client certificate. With no
// certificate in the state directory it enrolls first.
func (n *Notifier) watchClient(ctx context.Context) (*http.Client, error) {
	n.watchMu.Lock()
	defer n.watchMu.Unlock()
	w := n.watch
	now := n.cfg.Now()
	if w.client != nil && !w.refused && (now.Before(w.renewAt) || now.Before(w.retryAt)) {
		return w.client, nil
	}
	if w.client == nil && now.Before(w.retryAt) {
		return nil, errors.New("the watcher client is not ready")
	}
	w.retryAt = now.Add(watchRetry)
	caDER, err := readOnePEM(n.cfg.WatchCA, "CERTIFICATE")
	if err != nil {
		return nil, fmt.Errorf("watcher authority: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("watcher authority: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	base := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}

	key, err := n.watchKey()
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(n.cfg.StateDir, watchCertFile)
	certDER, err := readOnePEM(certPath, "CERTIFICATE")
	enroll := errors.Is(err, os.ErrNotExist)
	if err == nil && n.cfg.WatchToken != "" {
		// A certificate the watcher refused, or one that expired, is
		// replaced by enrolling again when a token is set. If that fails
		// the certificate on disk is kept.
		if old, perr := x509.ParseCertificate(certDER); w.refused || perr != nil || !now.Before(old.NotAfter) {
			enroll = true
		}
	} else if err != nil && !enroll {
		return nil, err
	}
	if enroll {
		if n.cfg.WatchToken == "" {
			return nil, fmt.Errorf("no watcher certificate in the state directory and %s is not set", EnvWatchToken)
		}
		newDER, eerr := n.enroll(ctx, base, key)
		switch {
		case eerr == nil:
			if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newDER}), 0o600); err != nil {
				return nil, err
			}
			certDER = newDER
			n.logf("enrolled with the fleet watcher")
			n.spendToken()
		case certDER == nil:
			return nil, eerr
		default:
			n.logf("enrolling with the fleet watcher again failed; the certificate on disk is kept: %v", eerr)
		}
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("watcher certificate: %v", err)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the watcher certificate does not belong to the notifier's key")
	}
	if !now.Before(cert.NotAfter) {
		return nil, fmt.Errorf("the watcher certificate expired on %s; set %s to a new enrollment token", cert.NotAfter.Format("2006-01-02"), EnvWatchToken)
	}
	if remaining := cert.NotAfter.Sub(now); remaining < 30*24*time.Hour {
		renewCfg := base.Clone()
		renewCfg.Certificates = []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: cert}}
		if newDER, err := n.renew(ctx, renewCfg, key); err == nil {
			// The watcher now knows only the new certificate. If it cannot
			// be saved it is still used from memory.
			certDER = newDER
			cert, _ = x509.ParseCertificate(newDER)
			if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newDER}), 0o600); err != nil {
				n.logf("needs_help: the renewed watcher certificate could not be saved (%v); it is used until the notifier restarts", err)
			}
			n.logf("renewed watcher certificate (was %d days from expiry)", int(remaining/(24*time.Hour)))
		} else if w.client != nil {
			n.logf("watcher certificate renewal failed (%d days left): %v", int(remaining/(24*time.Hour)), err)
			return w.client, nil
		}
	}
	w.renewAt, w.refused = cert.NotAfter.Add(-30*24*time.Hour), false
	cfg := base.Clone()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: cert}}
	w.client = &http.Client{
		Transport:     &http.Transport{TLSClientConfig: cfg, Proxy: nil, IdleConnTimeout: 2 * time.Minute, MaxIdleConns: 1},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return w.client, nil
}

// checkSecret makes sure a file or directory of the state directory is the
// notifier's alone before a secret in it is used. It must not be a
// link, and must be a regular file or, with dir, a directory. On unix a mode
// that lets the group or others in is tightened to want, and the change is
// logged; when that fails, the file is refused. A missing path is not an
// error here.
func (n *Notifier) checkSecret(path string, dir bool, want os.FileMode) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0, dir && !info.IsDir(), !dir && !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file or directory of the notifier's own; it is not used", filepath.Base(path))
	}
	if runtime.GOOS == "windows" || info.Mode().Perm()&0o077 == 0 {
		// On Windows the directory's access list protects it.
		return nil
	}
	if err := os.Chmod(path, want); err != nil {
		return fmt.Errorf("%s can be read by other accounts (mode %o) and could not be tightened: %v", filepath.Base(path), info.Mode().Perm(), err)
	}
	n.logf("%s could be read by other accounts (mode %o); tightened to %o", filepath.Base(path), info.Mode().Perm(), want)
	return nil
}

// watchKey loads the notifier's client key, or makes it on first use. The
// key never leaves the state directory.
func (n *Notifier) watchKey() (*ecdsa.PrivateKey, error) {
	path := filepath.Join(n.cfg.StateDir, watchKeyFile)
	if err := n.checkSecret(n.cfg.StateDir, true, 0o700); err != nil {
		return nil, err
	}
	if err := n.checkSecret(path, false, 0o600); err != nil {
		return nil, err
	}
	der, err := readOnePEM(path, "EC PRIVATE KEY")
	if err == nil {
		return x509.ParseECPrivateKey(der)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if der, err = x509.MarshalECPrivateKey(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(n.cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// enroll spends the one-time token: it sends a certificate request for key
// and returns the client certificate the watcher issued. The reply is kept
// only when it is a certificate for this key, signed by the pinned
// authority.
func (n *Notifier) enroll(ctx context.Context, base *tls.Config, key *ecdsa.PrivateKey) ([]byte, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Token string `json:"token"`
		CSR   []byte `json:"csr"`
		OS    string `json:"os"`
	}{n.cfg.WatchToken, csr, runtime.GOOS})
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: base.Clone(), Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(ctx, watchTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.watch.base+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("watcher: enrollment request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("watcher: enrollment call failed: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxEnrollReply+1))
	if err != nil || len(data) > maxEnrollReply {
		return nil, errors.New("watcher: unreadable enrollment reply")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("watcher: enrollment refused, status %d (the token is one-time: mint a new one with 'watch token')", resp.StatusCode)
	}
	var reply struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return nil, errors.New("watcher: unreadable enrollment reply")
	}
	block, _ := pem.Decode([]byte(reply.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("watcher: the enrollment reply holds no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("watcher: the enrollment reply holds no certificate")
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("watcher: the issued certificate is for another key")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: base.RootCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: n.cfg.Now()}); err != nil {
		return nil, errors.New("watcher: the issued certificate is not signed by the pinned authority")
	}
	return block.Bytes, nil
}

func (n *Notifier) renew(ctx context.Context, tlsCfg *tls.Config, key *ecdsa.PrivateKey) ([]byte, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		CSR []byte `json:"csr"`
	}{csr})
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(ctx, watchTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.watch.base+"/v1/renew", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("watcher: renewal request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("watcher: renewal call failed: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxEnrollReply+1))
	if err != nil || len(data) > maxEnrollReply {
		return nil, errors.New("watcher: unreadable renewal reply")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("watcher: renewal refused, status %d", resp.StatusCode)
	}
	var reply struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return nil, errors.New("watcher: unreadable renewal reply")
	}
	block, _ := pem.Decode([]byte(reply.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("watcher: the renewal reply holds no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("watcher: the renewal reply holds no certificate")
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("watcher: the renewed certificate is for another key")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: tlsCfg.RootCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: n.cfg.Now()}); err != nil {
		return nil, errors.New("watcher: the renewed certificate is not signed by the pinned authority")
	}
	return block.Bytes, nil
}

// spentFile holds the SHA-256 of the enrollment token the notifier spent,
// so a token left in the environment is known as spent at the next start.
const spentFile = "watch-token.spent"

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// spendToken is called once an enrollment took the token: the
// notifier no longer holds it, its hash is recorded as spent, and the env
// file's token line is cleared when the notifier may write that file. The
// caller holds watchMu.
func (n *Notifier) spendToken() {
	token := n.cfg.WatchToken
	n.cfg.WatchToken = ""
	if token == "" {
		return
	}
	if err := writeFileAtomic(filepath.Join(n.cfg.StateDir, spentFile), []byte(tokenHash(token)+"\n"), 0o600); err != nil {
		n.logf("the spent enrollment token could not be recorded as spent: %v", err)
	}
	n.clearEnvToken()
}

// tokenSpent reports whether token is the one recorded as spent in the
// state directory.
func tokenSpent(stateDir, token string) bool {
	if stateDir == "" || token == "" {
		return false
	}
	data, err := os.ReadFile(filepath.Join(stateDir, spentFile))
	return err == nil && strings.TrimSpace(string(data)) == tokenHash(token)
}

// clearEnvToken replaces the enrollment token line in the env file with an
// empty value so the spent token does not persist on disk. The env file is
// usually root's and only readable here: then the line stays, the failure
// is logged, and the token is known as spent from spentFile.
func (n *Notifier) clearEnvToken() {
	if n.cfg.EnvFile == "" {
		n.logf("enrollment token spent; remove %s from the notifier's env file", EnvWatchToken)
		return
	}
	data, err := os.ReadFile(n.cfg.EnvFile)
	if err != nil {
		n.logf("the spent enrollment token could not be cleared from the env file (%v); remove %s from it", err, EnvWatchToken)
		return
	}
	prefix := EnvWatchToken + "="
	var out []byte
	changed := false
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte(prefix)) && string(line) != prefix {
			out = append(out, []byte(prefix+"\n")...)
			changed = true
		} else {
			out = append(out, line...)
			out = append(out, '\n')
		}
	}
	if len(out) > 0 && out[len(out)-1] == '\n' && (len(data) == 0 || data[len(data)-1] != '\n') {
		out = out[:len(out)-1]
	}
	if changed {
		mode := os.FileMode(0o640)
		if info, err := os.Stat(n.cfg.EnvFile); err == nil {
			mode = info.Mode().Perm()
		}
		if err := writeFileAtomic(n.cfg.EnvFile, out, mode); err != nil {
			n.logf("the spent enrollment token could not be cleared from the env file (%v); remove %s from it", err, EnvWatchToken)
		}
	}
}

// report sends one report to the watcher: the heartbeat that just arrived,
// or none, and whether another poller holds the bot. The reply is a status
// code; its body is not read. It reports whether the watcher took it.
func (n *Notifier) report(ctx context.Context, hb *wire.Heartbeat) bool {
	if n.watch == nil {
		return false
	}
	err := n.reportOnce(ctx, hb)
	n.watchMu.Lock()
	was := n.watch.failing
	n.watch.failing = err != nil
	n.watchMu.Unlock()
	switch {
	case err != nil && !was && ctx.Err() == nil:
		n.logf("report to the fleet watcher failed, the next one is tried in a minute: %v", err)
	case err == nil && was:
		n.logf("the fleet watcher takes reports again")
	}
	return err == nil
}

func (n *Notifier) reportOnce(ctx context.Context, hb *wire.Heartbeat) error {
	now := n.cfg.Now()
	sources := n.snapshotWatchSources(now)
	report := wire.Report{Heartbeat: hb, PollConflict: n.conflicted(), Bot: n.BotState(), Sources: sources}
	body, err := wire.EncodeReport(report)
	if err != nil && len(sources) > 0 {
		// Trim sources to fit MaxReport while keeping highest-priority entries.
		for len(sources) > 0 {
			sources = sources[:len(sources)/2]
			report.Sources = sources
			if body, err = wire.EncodeReport(report); err == nil {
				break
			}
		}
	}
	if err != nil {
		return err
	}
	status, err := n.postReport(ctx, body)
	if err != nil {
		return err
	}
	if status == http.StatusBadRequest && len(sources) > 0 {
		// An older watcher with strict JSON decoding does not yet recognize
		// "sources". Back off sources and immediately resend the heartbeat so
		// liveness monitoring is never interrupted during rolling upgrades.
		n.watchMu.Lock()
		n.watch.sourcesUnsupportedUntil = now.Add(sourcesBackoff)
		warn := !n.watch.sourcesWarned
		n.watch.sourcesWarned = true
		n.watchMu.Unlock()
		if warn {
			n.logf("fleet watcher rejected source signals (HTTP 400); upgrade wea-watch to enable perimeter firewall sync")
		}
		if hb == nil {
			return nil
		}
		report.Sources = nil
		body, err = wire.EncodeReport(report)
		if err != nil {
			return err
		}
		status, err = n.postReport(ctx, body)
		if err != nil {
			return err
		}
		sources = nil
	}
	if status == http.StatusForbidden {
		// The watcher no longer takes this certificate (enrolled again
		// elsewhere, revoked): build the client again, enrolling when a
		// token is set.
		n.watchMu.Lock()
		n.watch.refused = true
		n.watchMu.Unlock()
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("watcher: status %d", status)
	}
	n.drainWatchSources(sources)
	return nil
}

func (n *Notifier) postReport(ctx context.Context, body []byte) (int, error) {
	client, err := n.watchClient(ctx)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, watchTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.watch.base+"/v1/checkin", bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("watcher: request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("watcher: call failed: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// watchBase checks the watcher's address: https, a host, and nothing else.
func watchBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%s is not an address such as https://watch.internal:8444", EnvWatchURL)
	}
	return "https://" + u.Host, nil
}

// writeFileAtomic writes a file of the notifier's state directory whole and
// durably: the bytes go to a new file of its own name beside it, are synced,
// and are renamed over the path; then the directory is synced. The key and
// the certificate are written this way because the enrollment token that
// earned the certificate is spent: after a crash the files must be either
// the old ones or the new ones, never a cut one.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(mode); err != nil && runtime.GOOS == "windows" {
		err = nil // the directory's access list is what protects the file there
	}
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename is durable once the directory is. This is best effort: the
	// file is in place either way, and Windows and some file systems have no
	// sync of a directory.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
