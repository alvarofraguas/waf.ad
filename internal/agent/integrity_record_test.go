package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// The rc.17 rollout: upgrade-frontdoor.sh replaced the front door and attach
// programs and the integrity record kept the old hashes. "integrity -accept
// -only NAMES" records the named items as they are now and nothing else, so
// the upgrade scripts can record what they replaced without also accepting
// a change nobody made on purpose.
func TestAcceptIntegrityOnlyNamedItems(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addPack(5, nil)
	env, root, bin := f.installed()

	if _, err := AcceptIntegrityItems(ctx, f.dir, f.cfg, env, []string{"binary:frontdoor"}); err == nil {
		t.Fatal("-only without a record: there is nothing to keep, a full -accept comes first")
	}
	if _, err := AcceptIntegrity(ctx, f.dir, f.cfg, env); err != nil {
		t.Fatal(err)
	}
	units := filepath.Join(root, "etc", "systemd", "system")
	mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "front door build 2")
	mustWrite(t, filepath.Join(bin, "wea-attach"), "attach build 2")
	mustWrite(t, filepath.Join(units, "wea-notify.service"), "[Service]\nUser=root\n")

	for _, bad := range [][]string{nil, {""}, {"binary:nosuch"}, {"frontdoor"}} {
		if _, err := AcceptIntegrityItems(ctx, f.dir, f.cfg, env, bad); err == nil {
			t.Fatalf("-only %q was accepted", bad)
		}
	}
	got, err := AcceptIntegrityItems(ctx, f.dir, f.cfg, env, []string{"binary:frontdoor", "binary:attach"})
	if err != nil {
		t.Fatal(err)
	}
	if got["binary:frontdoor"] != build.HashText("front door build 2") || got["binary:attach"] != build.HashText("attach build 2") || len(got) != 2 {
		t.Fatalf("recorded: %v", got)
	}
	var out bytes.Buffer
	drift, err := PrintIntegrity(ctx, f.dir, f.cfg, env, &out)
	if err != nil || !drift {
		t.Fatalf("the unit change must still be drift: %v\n%s", err, out.String())
	}
	if text := out.String(); strings.Contains(text, "drift: binary:") || !strings.Contains(text, "drift: unit:wea-notify.service changed") {
		t.Fatalf("listing after -only:\n%s", text)
	}

	// An item that is gone from the host leaves the record.
	os.Remove(filepath.Join(bin, "wea-attach"))
	if _, err := AcceptIntegrityItems(ctx, f.dir, f.cfg, env, []string{"binary:attach"}); err != nil {
		t.Fatal(err)
	}
	rec, _, _ := loadIntegrity(f.dir)
	if _, still := rec.Items["binary:attach"]; still {
		t.Fatal("a program that is gone is still recorded")
	}
}

// The running agent read a new record only on its next scheduled pass (15
// minutes by default), so after "integrity -accept" the heartbeat still
// said "failed". It now sees the record change on its next tick.
func TestRunningAgentSeesANewRecordAtOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, bin := f.installed()
	a := f.openWith(env)
	f.pass(a, 0)
	mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "front door build 2")
	f.pass(a, time.Hour)
	if a.Heartbeat(f.host.now).Integrity != wire.IntegrityFailed || len(integrityCases(a)) != 1 {
		t.Fatal("the replaced program is not drift")
	}
	if _, err := AcceptIntegrityItems(ctx, f.dir, f.cfg, env, []string{"binary:frontdoor"}); err != nil {
		t.Fatal(err)
	}
	// One tick, far less than the scheduled pass.
	f.pass(a, 2*time.Second)
	if got := a.Heartbeat(f.host.now).Integrity; got != wire.IntegrityOK {
		t.Fatalf("integrity after the record changed: %s", got)
	}
	if c := integrityCases(a); len(c) != 1 || c[0].State != cases.Resolved {
		t.Fatalf("the case did not end: %+v", c)
	}
	var st runStatus
	if ok, err := readJSON(filepath.Join(f.dir, FileRun), &st); err == nil && ok && len(st.Drift) != 0 {
		t.Fatalf("status still names drift: %v", st.Drift)
	}
	// A tick with no change does not run the check again.
	mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "front door build 3")
	f.pass(a, 2*time.Second)
	if a.Heartbeat(f.host.now).Integrity != wire.IntegrityOK {
		t.Fatal("a tick without a new record ran the whole check")
	}
}

// writeManifest writes SHA256SUMS for the given files (name to content) and
// SHA256SUMS.sig signed with key, and returns the manifest path.
func writeManifest(t *testing.T, key ed25519.PrivateKey, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	for name, text := range files {
		fmt.Fprintf(&b, "%s  %s\n", build.HashText(text), name)
	}
	path := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, pack.ManifestMessage([]byte(b.String())))
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// "agent upgrade" recorded only the agent's own program, so after a release
// upgrade the front door and attach programs stayed drift. With -manifest
// it records each of them whose hash the signed release manifest lists.
func TestUpgradeRecordsSiblingsTheSignedManifestLists(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build 2"
	want := build.HashText(newText)

	t.Run("listed programs are recorded", func(t *testing.T) {
		h, up, bin := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		// upgrade-frontdoor.sh replaced both programs earlier; only the front
		// door is in the release.
		mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "front door build 2")
		mustWrite(t, filepath.Join(bin, "wea-attach"), "attach from nowhere")
		up.Manifest = writeManifest(t, h.f.key, map[string]string{
			"linux-amd64/agent": newText, "linux-amd64/frontdoor": "front door build 2", "linux-amd64/attach": "attach build 2"})
		if err := up.Upgrade(ctx, want, file); err != nil {
			t.Fatalf("upgrade: %v\n%s", err, up.Out)
		}
		rec, _, _ := loadIntegrity(up.Dir)
		if rec.Items[itemAgentBinary] != want || rec.Items["binary:frontdoor"] != build.HashText("front door build 2") {
			t.Fatalf("record after the upgrade: %v", rec.Items)
		}
		if rec.Items["binary:attach"] != build.HashText("attach build 1") {
			t.Fatal("a program the manifest does not list was recorded")
		}
		if !strings.Contains(up.Out.(*bytes.Buffer).String(), "binary:attach") {
			t.Fatalf("the upgrade does not say what it left as drift:\n%s", up.Out)
		}
	})

	t.Run("a manifest that does not verify changes nothing", func(t *testing.T) {
		h, up, bin := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		_, stranger, _ := ed25519.GenerateKey(nil)
		up.Manifest = writeManifest(t, stranger, map[string]string{"linux-amd64/agent": newText})
		if err := up.Upgrade(ctx, want, file); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("upgrade with a stranger's manifest: %v", err)
		}
		entries, _ := os.ReadDir(bin)
		if content(t, h.target) != "agent build 1" || len(h.ran) != 0 || len(entries) != 3 {
			t.Fatalf("something changed: ran %v, %d files", h.ran, len(entries))
		}
	})

	t.Run("a manifest that does not list the new agent changes nothing", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		up.Manifest = writeManifest(t, h.f.key, map[string]string{"linux-amd64/frontdoor": "front door build 1"})
		if err := up.Upgrade(ctx, want, file); err == nil || content(t, h.target) != "agent build 1" {
			t.Fatalf("upgrade: %v", err)
		}
	})

	t.Run("without -manifest the upgrade names the drift it leaves", func(t *testing.T) {
		_, up, bin := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "front door build 2")
		if err := up.Upgrade(ctx, want, file); err != nil {
			t.Fatalf("upgrade: %v\n%s", err, up.Out)
		}
		if out := up.Out.(*bytes.Buffer).String(); !strings.Contains(out, "binary:frontdoor") || !strings.Contains(out, "-only") {
			t.Fatalf("output:\n%s", out)
		}
	})
}
