package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
)

// "attach attach -record" on Linux writes the table as the host lists it
// after the load, and "detach -record" removes the file.
func TestLinuxRuleRecord(t *testing.T) {
	listing := fixture(t, "nft-list-80-443.txt")
	path := filepath.Join(t.TempDir(), "attach.rule")
	h := &host{outputs: map[string]string{"nft": listing}}
	if err := run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080,443:8443", "-record", path}); err != nil {
		t.Fatal(err)
	}
	// The listing is asked for after the table is loaded, and is the only
	// read.
	if len(h.cmds) == 0 || h.cmds[len(h.cmds)-1].String() != "nft -f -" {
		t.Fatalf("commands: %v", h.lines())
	}
	if want := [][]string{{"nft", "list", "table", "inet", attach.Table}}; !reflect.DeepEqual(h.reads, want) {
		t.Fatalf("read commands %v, want %v", h.reads, want)
	}
	got, err := hostrecord.LoadRule(path)
	if err != nil || got != listing {
		t.Fatalf("recorded %q, %v", got, err)
	}
	if info, _ := os.Stat(path); !permIs(info.Mode(), 0o600) {
		t.Fatalf("record mode %v", info.Mode())
	}

	// supervise takes the flag and leaves the file alone.
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(stopped, (&host{up: true}).env("linux"), []string{"supervise", "-map", "80:8080,443:8443", "-probe", "127.0.0.1:8080", "-record", path}); err != nil {
		t.Fatal(err)
	}
	if got, _ := hostrecord.LoadRule(path); got != listing {
		t.Fatal("supervise changed the record")
	}

	h = &host{}
	if err := run(context.Background(), h.env("linux"), []string{"detach", "-map", "80:8080,443:8443", "-record", path}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("detach left the record: %v", err)
	}
	// Detach again: the record is already gone.
	if err := run(context.Background(), (&host{}).env("linux"), []string{"detach", "-map", "80:8080,443:8443", "-record", path}); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxRuleRecordRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attach.rule")
	// The table could not be listed: the host is attached, the command
	// says the record is missing, and no file is left.
	h := &host{}
	err := run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080", "-record", path})
	if err == nil || !strings.Contains(err.Error(), "not recorded") {
		t.Fatalf("attach with no listing: %v", err)
	}
	if _, serr := os.Stat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("a record was written without a listing")
	}
	// A failed attach records nothing and reads nothing.
	h = &host{fail: map[string]error{"nft": errors.New("permission denied")}, outputs: map[string]string{"nft": "x"}}
	if err := run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080", "-record", path}); err == nil || len(h.reads) != 0 {
		t.Fatalf("failed attach: %v, reads %v", err, h.reads)
	}
	if err := run(context.Background(), (&host{}).env("linux"), []string{"attach", "-map", "80:8080", "-record", "relative.rule"}); err == nil {
		t.Fatal("a relative record path was accepted")
	}
}
