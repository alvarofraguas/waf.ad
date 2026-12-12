package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Production-readiness audit P-C8 (WEA-049): the front door records the pack
// it put in force, keeps a copy of it, starts on that copy when the pack
// file it was given cannot be loaded, and keeps its sequence floor across a
// restart.

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// startHost is one front door host directory: the operator key, the pack
// file the agent writes, and the state directory.
type startHost struct {
	t     *testing.T
	key   ed25519.PrivateKey
	o     *options
	state string
}

func newStartHost(t *testing.T) *startHost {
	t.Helper()
	dir := t.TempDir()
	h := &startHost{t: t, key: writeKey(t, dir, "signing.pub"), state: filepath.Join(dir, "state")}
	if err := os.Mkdir(h.state, 0o750); err != nil {
		t.Fatal(err)
	}
	h.o = &options{host: "web-fixture-01", packPath: filepath.Join(dir, "host.pack"), pubPath: filepath.Join(dir, "signing.pub"), stateDir: h.state}
	return h
}

func (h *startHost) put(raw []byte) {
	h.t.Helper()
	if err := os.WriteFile(h.o.packPath, raw, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *startHost) record() frontdoor.InForce {
	h.t.Helper()
	rec, ok, err := frontdoor.ReadInForce(h.state)
	if err != nil || !ok {
		h.t.Fatalf("pack-in-force record: %v, %v", ok, err)
	}
	return rec
}

// unloadable is a correctly signed pack this build's front door cannot
// understand: a workstation with a newer packsign signed it.
func (h *startHost) unloadable(sequence uint64) []byte {
	return sealed(h.t, h.key, sequence, func(s *pack.SitePart) { s.PathMarks["/x"] = []string{"teleport"} })
}

// running is a front door started with run.
type running struct {
	t      *testing.T
	listen string
	stderr *lockedBuffer
	done   chan error
}

// start runs the front door until the test ends. It fails the test when
// run returns before the listener answers.
func (h *startHost) start(backend string) *running {
	h.t.Helper()
	r := &running{t: h.t, listen: freeAddr(h.t), stderr: &lockedBuffer{}, done: make(chan error, 1)}
	args := []string{"-listen", r.listen, "-backend", backend, "-host", h.o.host,
		"-pack", h.o.packPath, "-pub", h.o.pubPath, "-state", h.state, "-forward-header"}
	go func() { r.done <- run(args, r.stderr) }()
	h.t.Cleanup(r.stop)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-r.done:
			r.done <- err
			h.t.Fatalf("run returned: %v\n%s", err, r.stderr.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", r.listen, time.Second); err == nil {
			c.Close()
			return r
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("the front door does not listen\n%s", r.stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (r *running) stop() {
	select {
	case err := <-r.done:
		r.done <- err
		return
	default:
	}
	controls <- syscall.SIGTERM
	select {
	case err := <-r.done:
		r.done <- err
	case <-time.After(10 * time.Second):
		r.t.Error("the front door did not stop")
	}
	signal.Stop(controls)
}

// status sends one request with that Host header and returns the status
// code of the answer.
func (r *running) status(host string) int {
	r.t.Helper()
	c, err := net.DialTimeout("tcp", r.listen, 5*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET /hello HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		r.t.Fatalf("no answer for host %s: %v", host, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// waitFor polls until ok, for what the front door does after a signal.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// siteBackend is the site's own web server: it answers 200 and counts.
func siteBackend(t *testing.T) (addr string, served func() int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	n := 0
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		io.WriteString(w, "site")
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

const prevHost = "previous.fixture.example"

// With an unloadable pack file and a good pack.prev, run starts, enforces
// the previous pack and logs the reason.
func TestFrontDoorStartsOnPreviousPack(t *testing.T) {
	h := newStartHost(t)
	backend, served := siteBackend(t)

	// First start: pack 3 takes force. Its site-hosts name a host only
	// this pack has, so what is enforced can be told apart.
	pack3 := sealed(t, h.key, 3, func(s *pack.SitePart) {
		s.Allowlists["site-hosts"] = append(s.Allowlists["site-hosts"], prevHost)
	})
	h.put(pack3)
	first := h.start(backend)
	if rec := h.record(); rec.Sequence != 3 || rec.PackSHA256 != frontdoor.PackHash(pack3) {
		t.Fatalf("record after the first start: %+v", rec)
	}
	if kept, err := os.ReadFile(filepath.Join(h.state, frontdoor.FilePrevPack)); err != nil || !bytes.Equal(kept, pack3) {
		t.Fatalf("the pack in force was not kept as %s: %v", frontdoor.FilePrevPack, err)
	}
	if got := first.status(prevHost); got != 200 {
		t.Fatalf("a host of pack 3 was answered %d", got)
	}

	// The agent hands over pack 4, which this front door cannot load. The
	// reload is refused: the record still names pack 3.
	h.put(h.unloadable(4))
	controls <- syscall.SIGHUP
	waitFor(t, "the refusal of pack 4", func() bool { return strings.Contains(first.stderr.String(), "the previous pack stays in force") })
	if !strings.Contains(first.stderr.String(), "teleport") {
		t.Fatalf("the refusal does not say why: %s", first.stderr.String())
	}
	if rec := h.record(); rec.Sequence != 3 {
		t.Fatalf("a refused reload changed the record: %+v", rec)
	}
	first.stop()

	// Restart. The pack file on disk is the refused one. Before the fix
	// run exited here and the site stayed bypassed (or closed).
	before := served()
	second := h.start(backend)
	log := second.stderr.String()
	if !strings.Contains(log, "refused") || !strings.Contains(log, "teleport") || !strings.Contains(log, "previous pack, sequence 3") {
		t.Fatalf("the start on the previous pack does not log the reason: %q", log)
	}
	if got := second.status(prevHost); got != 200 || served() != before+1 {
		t.Fatalf("the previous pack is not enforced: its host was answered %d", got)
	}
	if got := second.status("not-a-site.example"); got == 200 || served() != before+1 {
		t.Fatalf("a host of no pack was answered %d and reached the site", got)
	}
	if rec := h.record(); rec.Sequence != 3 || rec.PackSHA256 != frontdoor.PackHash(pack3) {
		t.Fatalf("record after the start on the previous pack: %+v", rec)
	}

	// A good pack 5 arrives: it takes force on the reload and is recorded.
	pack5 := sealed(t, h.key, 5, nil)
	h.put(pack5)
	controls <- syscall.SIGHUP
	waitFor(t, "pack 5 in the record", func() bool { return h.record().Sequence == 5 })
	if rec := h.record(); rec.PackSHA256 != frontdoor.PackHash(pack5) {
		t.Fatalf("record after pack 5: %+v", rec)
	}
	if got := second.status(prevHost); got == 200 {
		t.Fatal("a host only pack 3 named is still served after pack 5 took force")
	}
	// The same pack signalled again is not a refusal and keeps the record.
	controls <- syscall.SIGHUP
	time.Sleep(50 * time.Millisecond)
	if rec := h.record(); rec.Sequence != 5 || strings.Contains(second.stderr.String(), "the previous pack stays in force") {
		t.Fatalf("the pack in force handed over again: %+v\n%s", rec, second.stderr.String())
	}
}

// With no previous pack to fall back to, an unloadable pack still fails
// the start, and says why.
func TestFrontDoorDoesNotStartWithoutAnyUsablePack(t *testing.T) {
	h := newStartHost(t)
	h.put(h.unloadable(4))
	var stderr bytes.Buffer
	if _, _, _, err := loadAtStart(h.o, &stderr); err == nil || !strings.Contains(err.Error(), "teleport") {
		t.Fatalf("start with an unloadable pack and no previous one: %v", err)
	}
	// A kept copy that does not verify is not used.
	if err := os.WriteFile(filepath.Join(h.state, frontdoor.FilePrevPack), []byte("not a pack"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadAtStart(h.o, &stderr); err == nil || !strings.Contains(stderr.String(), "cannot be used either") {
		t.Fatalf("start with an unusable previous pack: %v\n%s", err, stderr.String())
	}
}

// The sequence floor is not only in memory: after a restart the front door
// refuses an older validly signed pack.
func TestSequenceFloorSurvivesRestart(t *testing.T) {
	h := newStartHost(t)
	pack7 := sealed(t, h.key, 7, nil)
	h.put(pack7)
	var stderr bytes.Buffer
	_, seq, raw, err := loadAtStart(h.o, &stderr)
	if err != nil || seq != 7 {
		t.Fatalf("first start: seq=%d, %v", seq, err)
	}
	recordInForce(h.o, seq, raw, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("first start logged: %s", stderr.String())
	}

	// "Restart": nothing is carried in memory. An older pack, signed by
	// the same accepted key, is in the pack file.
	older := sealed(t, h.key, 6, func(s *pack.SitePart) {
		s.Allowlists["site-hosts"] = append(s.Allowlists["site-hosts"], "older.fixture.example")
	})
	h.put(older)
	if _, got, err := loadConfig(h.o, 0); err != nil || got != 6 {
		t.Fatalf("the older pack is validly signed, loadConfig with no floor: seq=%d, %v", got, err)
	}
	cfg, seq, raw, err := loadAtStart(h.o, &stderr)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if seq != 7 || !bytes.Equal(raw, pack7) || cfg.Hosts["older.fixture.example"] {
		t.Fatalf("the front door started on sequence %d; the older pack must be refused", seq)
	}
	if log := stderr.String(); !strings.Contains(log, "refused") || !strings.Contains(log, "lowest accepted is 7") {
		t.Fatalf("the refusal of the older pack is not logged: %q", log)
	}

	// With the kept copy gone, the record alone is the floor: the older
	// pack is refused and the front door does not start on it.
	if err := os.Remove(filepath.Join(h.state, frontdoor.FilePrevPack)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadAtStart(h.o, &stderr); !errors.Is(err, pack.ErrSequence) {
		t.Fatalf("restart with the record and no kept copy: %v", err)
	}
	// With the record gone and the copy kept, the signed copy is the floor.
	recordInForce(h.o, 7, pack7, &stderr)
	if err := os.Remove(filepath.Join(h.state, frontdoor.FileInForce)); err != nil {
		t.Fatal(err)
	}
	if _, seq, _, err := loadAtStart(h.o, &stderr); err != nil || seq != 7 {
		t.Fatalf("restart with the kept copy and no record: seq=%d, %v", seq, err)
	}
	// The same pack and a newer one start as before.
	recordInForce(h.o, 7, pack7, &stderr)
	h.put(pack7)
	if _, seq, _, err := loadAtStart(h.o, &stderr); err != nil || seq != 7 {
		t.Fatalf("restart on the pack in force: seq=%d, %v", seq, err)
	}
	h.put(sealed(t, h.key, 8, nil))
	if _, seq, _, err := loadAtStart(h.o, &stderr); err != nil || seq != 8 {
		t.Fatalf("restart on a newer pack: seq=%d, %v", seq, err)
	}
}

// S-19: at start, a pack file with the sequence number of the pack last in
// force but other contents is refused, as it is on a reload; the front door
// starts on the kept copy of the pack in force.
func TestStartRefusesAnotherPackWithTheRecordedSequence(t *testing.T) {
	h := newStartHost(t)
	pack7 := sealed(t, h.key, 7, nil)
	h.put(pack7)
	var stderr bytes.Buffer
	_, seq, raw, err := loadAtStart(h.o, &stderr)
	if err != nil || seq != 7 {
		t.Fatalf("first start: seq=%d, %v", seq, err)
	}
	recordInForce(h.o, seq, raw, &stderr)

	other7 := sealed(t, h.key, 7, func(s *pack.SitePart) {
		s.Allowlists["site-hosts"] = append(s.Allowlists["site-hosts"], "other.fixture.example")
	})
	h.put(other7)
	cfg, seq, raw, err := loadAtStart(h.o, &stderr)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if seq != 7 || !bytes.Equal(raw, pack7) || cfg.Hosts["other.fixture.example"] {
		t.Fatal("the front door started on another pack carrying the recorded sequence number")
	}
	if log := stderr.String(); !strings.Contains(log, "another pack with sequence 7") {
		t.Fatalf("the refusal is not logged: %q", log)
	}

	// With no kept copy, the record alone names the pack: the other pack
	// is still refused.
	if err := os.Remove(filepath.Join(h.state, frontdoor.FilePrevPack)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadAtStart(h.o, &stderr); !errors.Is(err, pack.ErrSequence) {
		t.Fatalf("restart with the record and no kept copy: %v", err)
	}
	// The pack in force itself still starts.
	h.put(pack7)
	if _, seq, _, err := loadAtStart(h.o, &stderr); err != nil || seq != 7 {
		t.Fatalf("restart on the pack in force: seq=%d, %v", seq, err)
	}
}

func TestFrontDoorMultiKeyDirectory(t *testing.T) {
	dir := t.TempDir()
	pubDir := filepath.Join(dir, "keys")
	os.Mkdir(pubDir, 0o755)

	keyA := writeKey(t, dir, "a.pub")
	keyB := writeKey(t, dir, "b.pub")
	os.Rename(filepath.Join(dir, "a.pub"), filepath.Join(pubDir, "a.pub"))
	os.Rename(filepath.Join(dir, "b.pub"), filepath.Join(pubDir, "b.pub"))

	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o750)
	packPath := filepath.Join(dir, "host.pack")
	o := &options{host: "web-fixture-01", packPath: packPath, pubPath: pubDir, stateDir: state}

	os.WriteFile(packPath, sealed(t, keyA, 1, nil), 0o644)
	_, seq, _, err := openPackFile(o, packPath, 0)
	if err != nil || seq != 1 {
		t.Fatalf("pack from key A with both keys: seq=%d, %v", seq, err)
	}

	os.WriteFile(packPath, sealed(t, keyB, 2, nil), 0o644)
	_, seq, _, err = openPackFile(o, packPath, 0)
	if err != nil || seq != 2 {
		t.Fatalf("pack from key B with both keys: seq=%d, %v", seq, err)
	}

	os.Remove(filepath.Join(pubDir, "a.pub"))
	os.WriteFile(packPath, sealed(t, keyA, 3, nil), 0o644)
	if _, _, _, err = openPackFile(o, packPath, 0); err == nil {
		t.Fatal("pack from removed key A should fail")
	}
}
