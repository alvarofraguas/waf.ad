package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// signRelease signs a release binary with the fixture key and writes the
// detached signature file. It returns the sig file path.
func signRelease(t *testing.T, key ed25519.PrivateKey, hash, version, arch, dir string) string {
	t.Helper()
	msg := pack.ReleaseMessage(hash, version, arch)
	sig := ed25519.Sign(key, msg)
	path := filepath.Join(dir, "release.sig")
	if err := os.WriteFile(path, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newSignedUpgrade builds an upgrade fixture whose host reports a version and
// arch for the installed program. The fixture key signs packs and releases.
func newSignedUpgrade(t *testing.T, instVersion, instArch string) (*upgradeHost, *Upgrader, string) {
	h, up, bin := newUpgrade(t)
	h.version = instVersion
	h.arch = instArch
	up.HostArch = instArch
	up.InstalledVer = instVersion
	return h, up, bin
}

// TestUpgradeRefusesUnsignedProgram: when -sig is required (no -sha256), a
// file without a valid signature changes nothing on disk.
func TestUpgradeRefusesUnsignedProgram(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build unsigned"
	hash := build.HashText(newText)

	h, up, bin := newSignedUpgrade(t, "20261201.0001", "linux/amd64")
	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)

	// No -sig at all and no valid -sha256: refused.
	up.Sig = ""
	up.Version = "20261202.0001"
	up.Arch = "linux/amd64"
	err := up.Upgrade(ctx, "", file)
	if err == nil {
		t.Fatal("upgrade accepted without -sig or -sha256")
	}

	// A -sig pointing to a file that does not exist.
	up.Sig = filepath.Join(t.TempDir(), "nosuch.sig")
	err = up.Upgrade(ctx, "", file)
	if err == nil || errors.As(err, new(*UpgradeError)) {
		t.Fatal("upgrade accepted with a missing signature file")
	}

	// A -sig file with the wrong content (wrong key).
	_, stranger, _ := ed25519.GenerateKey(nil)
	up.Sig = signRelease(t, stranger, hash, "20261202.0001", "linux/amd64", t.TempDir())
	err = up.Upgrade(ctx, "", file)
	if err == nil || errors.As(err, new(*UpgradeError)) {
		t.Fatal("upgrade accepted with a stranger's signature")
	}

	// Nothing changed on disk.
	entries, _ := os.ReadDir(bin)
	if content(t, h.target) != "agent build 1" || len(h.ran) != 0 || len(entries) != 3 {
		t.Fatalf("something changed: target %q, ran %v, %d files", content(t, h.target), h.ran, len(entries))
	}
}

// TestUpgradeRefusesRetiredKey: a release signed with a key the operator
// retired changes nothing on disk.
func TestUpgradeRefusesRetiredKey(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build retired-key"
	hash := build.HashText(newText)

	h, up, bin := newSignedUpgrade(t, "20261201.0001", "linux/amd64")
	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)

	// Sign with the fixture key (which is currently accepted).
	sigPath := signRelease(t, h.f.key, hash, "20261202.0001", "linux/amd64", t.TempDir())
	up.Sig = sigPath
	up.Version = "20261202.0001"
	up.Arch = "linux/amd64"

	// Retire the key before the upgrade.
	pub := h.f.key.Public().(ed25519.PublicKey)
	id := pack.KeyID(pub)
	store, err := openStore(h.f.dir, fixtureHost, cases.NewBook())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RetireKey(id, time.Now()); err != nil {
		t.Fatal(err)
	}

	err = up.Upgrade(ctx, "", file)
	if err == nil || errors.As(err, new(*UpgradeError)) {
		t.Fatal("upgrade accepted with a retired key's signature")
	}

	entries, _ := os.ReadDir(bin)
	if content(t, h.target) != "agent build 1" || len(h.ran) != 0 || len(entries) != 3 {
		t.Fatalf("something changed: target %q, ran %v, %d files", content(t, h.target), h.ran, len(entries))
	}
}

// TestUpgradeRefusesWrongArch: a release signed for a different OS/ARCH
// changes nothing on disk.
func TestUpgradeRefusesWrongArch(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build wrong-arch"
	hash := build.HashText(newText)

	h, up, bin := newSignedUpgrade(t, "20261201.0001", "linux/amd64")
	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)

	// Sign for windows/amd64 but the installed program is linux/amd64.
	sigPath := signRelease(t, h.f.key, hash, "20261202.0001", "windows/amd64", t.TempDir())
	up.Sig = sigPath
	up.Version = "20261202.0001"
	up.Arch = "windows/amd64"

	err := up.Upgrade(ctx, "", file)
	if err == nil || errors.As(err, new(*UpgradeError)) {
		t.Fatal("upgrade accepted for wrong architecture")
	}

	entries, _ := os.ReadDir(bin)
	if content(t, h.target) != "agent build 1" || len(h.ran) != 0 || len(entries) != 3 {
		t.Fatalf("something changed: target %q, ran %v, %d files", content(t, h.target), h.ran, len(entries))
	}
}

// TestUpgradeRefusesOlderVersion: a correctly signed build whose version
// stamp is not newer than the installed one is refused without -rollback.
func TestUpgradeRefusesOlderVersion(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build older"
	hash := build.HashText(newText)

	h, up, bin := newSignedUpgrade(t, "20261205.0001", "linux/amd64")
	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)

	for _, ver := range []string{"20261205.0001", "20261204.9999"} {
		sigPath := signRelease(t, h.f.key, hash, ver, "linux/amd64", t.TempDir())
		up.Sig = sigPath
		up.Version = ver
		up.Arch = "linux/amd64"

		err := up.Upgrade(ctx, "", file)
		if err == nil || errors.As(err, new(*UpgradeError)) {
			t.Fatalf("version %s: upgrade accepted an older or equal version", ver)
		}
	}

	entries, _ := os.ReadDir(bin)
	if content(t, h.target) != "agent build 1" || len(h.ran) != 0 || len(entries) != 3 {
		t.Fatalf("something changed: target %q, ran %v, %d files", content(t, h.target), h.ran, len(entries))
	}

	// Versions compare as versions, not as text.
	h2, up2, _ := newSignedUpgrade(t, "v1.10.0", "linux/amd64")
	for _, ver := range []string{"v1.9.0", "v1.10.0-rc.3", "not-a-version"} {
		up2.Sig = signRelease(t, h2.f.key, hash, ver, "linux/amd64", t.TempDir())
		up2.Version, up2.Arch = ver, "linux/amd64"
		if err := up2.Upgrade(ctx, "", file); err == nil || errors.As(err, new(*UpgradeError)) {
			t.Fatalf("installed v1.10.0: %s was accepted", ver)
		}
	}
	h3, up3, _ := newSignedUpgrade(t, "v1.0.0-rc.16", "linux/amd64")
	up3.Sig = signRelease(t, h3.f.key, hash, "v1.0.0", "linux/amd64", t.TempDir())
	up3.Version, up3.Arch = "v1.0.0", "linux/amd64"
	if err := up3.Upgrade(ctx, "", file); err != nil {
		t.Fatalf("v1.0.0 over v1.0.0-rc.16 was refused: %v\n%s", err, up3.Out)
	}

	// A newer version succeeds (the signature is valid and the version is newer).
	sigPath := signRelease(t, h.f.key, hash, "20261206.0001", "linux/amd64", t.TempDir())
	up.Sig = sigPath
	up.Version = "20261206.0001"
	up.Arch = "linux/amd64"
	if err := up.Upgrade(ctx, "", file); err != nil {
		t.Fatalf("a newer version was refused: %v\n%s", err, up.Out)
	}
}
