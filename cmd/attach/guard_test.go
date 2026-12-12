package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const wantGuard = `table inet wea_attach_guard
delete table inet wea_attach_guard
table inet wea_attach_guard {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iifname != "lo" tcp dport { 80, 443 } drop
	}
}
`

// "attach guard" prints the guard table and starts nothing, on any platform.
func TestGuardPrint(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		h := &host{}
		// The argument list install.sh keeps in attach.env is accepted whole.
		err := run(context.Background(), h.env(goos), []string{"guard", "-map", "443:8443,80:8080", "-fail-closed", "-bypass-rate", "20", "-ipv6"})
		if err != nil {
			t.Fatal(err)
		}
		if got := h.stdout.String(); got != wantGuard {
			t.Fatalf("guard printed:\n%s\nwant:\n%s", got, wantGuard)
		}
		if len(h.cmds) != 0 || len(h.reads) != 0 {
			t.Fatalf("guard started a program: %v", h.lines())
		}
	}
	// A fail-open host has no guard: nothing is printed for the installer
	// to load.
	h := &host{}
	if err := run(context.Background(), h.env("linux"), []string{"guard", "-map", "80:8080"}); err == nil || h.stdout.String() != "" {
		t.Fatalf("guard without -fail-closed: %v, %q", err, h.stdout.String())
	}
	h = &host{}
	if err := run(context.Background(), h.env("linux"), []string{"guard", "-fail-closed"}); err == nil || h.stdout.String() != "" {
		t.Fatalf("guard without a map: %v, %q", err, h.stdout.String())
	}
}

// failing fails the commands whose standard input holds a text.
type failing struct {
	*host
	text string
}

func (f failing) Run(ctx context.Context, c attach.Command) error {
	f.host.Run(ctx, c)
	if strings.Contains(c.Stdin, f.text) {
		return errors.New("refused")
	}
	return nil
}

// A failed attach on a fail-closed host leaves the port closed: the guard
// table is loaded after the failure. On a fail-open host nothing is added.
func TestAttachFailureLoadsTheGuard(t *testing.T) {
	// The redirect table is refused; the guard table loads.
	h := &host{}
	e := h.env("linux")
	e.runner = failing{h, "table inet " + attach.Table + " {"}
	err := run(context.Background(), e, []string{"attach", "-map", "80:8080,443:8443", "-fail-closed"})
	if err == nil || !strings.Contains(err.Error(), "nft -f -") || !strings.Contains(err.Error(), "closed by the table "+guardTable) {
		t.Fatalf("attach: %v", err)
	}
	last := h.cmds[len(h.cmds)-1]
	if last.String() != "nft -f -" || last.Stdin != wantGuard {
		t.Fatalf("after the failure the guard is loaded, not:\n%+v", last)
	}

	// A routing rule fails before any table was loaded: the same.
	h = &host{fail: map[string]error{"ip": errors.New("no netlink")}}
	e = h.env("linux")
	e.runner = failingProgram{h, "ip"}
	err = run(context.Background(), e, []string{"attach", "-map", "80:8080,443:8443", "-fail-closed"})
	if err == nil || !strings.Contains(err.Error(), "closed by the table "+guardTable) {
		t.Fatalf("attach: %v", err)
	}
	if last := h.cmds[len(h.cmds)-1]; last.Stdin != wantGuard {
		t.Fatalf("after the failure the guard is loaded, not:\n%+v", last)
	}

	// nft itself fails: the error says the port may be open.
	h = &host{fail: map[string]error{"nft": errors.New("no nft")}}
	err = run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080", "-fail-closed"})
	if err == nil || !strings.Contains(err.Error(), "could not be loaded either") || !strings.Contains(err.Error(), "MAY BE OPEN") {
		t.Fatalf("attach with no nft: %v", err)
	}

	// Fail open: the failure is reported and no guard is loaded.
	h = &host{}
	e = h.env("linux")
	e.runner = failing{h, "table inet " + attach.Table + " {"}
	err = run(context.Background(), e, []string{"attach", "-map", "80:8080"})
	if err == nil || strings.Contains(err.Error(), guardTable) {
		t.Fatalf("fail-open attach: %v", err)
	}
	for _, c := range h.cmds {
		if strings.Contains(c.Stdin, guardTable+" {") {
			t.Fatalf("a fail-open host got a guard table: %+v", c)
		}
	}
}

// failingProgram fails every command of one program that may not fail.
type failingProgram struct {
	*host
	name string
}

func (f failingProgram) Run(ctx context.Context, c attach.Command) error {
	f.host.mu.Lock()
	f.host.cmds = append(f.host.cmds, c)
	f.host.mu.Unlock()
	if c.Argv[0] == f.name {
		return errors.New("refused")
	}
	return nil
}

// A successful attach removes the guard in the transaction that loads the
// redirect table, before the table's own text, so there is no moment with
// neither.
func TestAttachRemovesTheGuardInOneTransaction(t *testing.T) {
	for _, args := range [][]string{{"-fail-closed"}, nil} {
		h := &host{}
		if err := run(context.Background(), h.env("linux"), append([]string{"attach", "-map", "80:8080"}, args...)); err != nil {
			t.Fatal(err)
		}
		loads := 0
		for _, c := range h.cmds {
			if c.Argv[0] != "nft" {
				continue
			}
			loads++
			if !strings.HasPrefix(c.Stdin, guardRemoval()) || !strings.Contains(c.Stdin, "table inet "+attach.Table+" {") {
				t.Fatalf("%v: the load does not remove the guard with the redirect:\n%s", args, c.Stdin)
			}
		}
		if loads != 1 {
			t.Fatalf("%v: %d nft commands, want one transaction", args, loads)
		}
	}
}

func TestSiteUnits(t *testing.T) {
	got := siteUnits(map[string][]string{
		"shop":  {"nginx.service", "php8.2-fpm.service", "ssh.service", "wea-agent.service", "DefaultAppPool"},
		"blog":  {"nginx.service", "gunicorn@blog.service", "systemd-resolved.service", "bad name.service"},
		"empty": nil,
	})
	want := []string{"gunicorn@blog.service", "nginx.service", "php8.2-fpm.service"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("site units %v, want %v", got, want)
	}

	// The command reads them from the signed pack and from nothing else.
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pubPath, packPath := filepath.Join(dir, "signing.pub"), filepath.Join(dir, "host.pack")
	os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644)
	site := pack.SitePart{Host: "web-01", UnitMap: map[string][]string{"shop": {"nginx.service", "php8.2-fpm.service"}}}
	raw, err := signer.Seal(key, pack.RulePart{}, site, 7, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(packPath, raw, 0o600)
	h := &host{}
	if err := run(context.Background(), h.env("linux"), []string{"site-units", "-pack", packPath, "-pub", pubPath, "-host", "web-01"}); err != nil {
		t.Fatal(err)
	}
	if got := h.stdout.String(); got != "nginx.service\nphp8.2-fpm.service\n" {
		t.Fatalf("site-units printed %q", got)
	}
	if len(h.cmds) != 0 || len(h.reads) != 0 {
		t.Fatalf("site-units started a program: %v", h.lines())
	}
	// A pack that does not verify names no unit.
	raw[len(raw)/2] ^= 1
	os.WriteFile(packPath, raw, 0o600)
	h = &host{}
	if err := run(context.Background(), h.env("linux"), []string{"site-units", "-pack", packPath, "-pub", pubPath, "-host", "web-01"}); err == nil || h.stdout.String() != "" {
		t.Fatalf("a changed pack: %v, %q", err, h.stdout.String())
	}
}
