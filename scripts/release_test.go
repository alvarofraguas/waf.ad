// Package scripts holds the acceptance tests of scripts/release.sh. They run
// the real script on copies of this source tree; nothing is contacted but
// what the go command itself needs when its caches are empty.
package scripts

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const (
	testTag = "v0.0.1-test"
	// The floor: the first toolchain without the standard-library
	// advisories that reach this code.
	minMinor, minPatch = 26, 11
)

var releaseTargets = []string{"linux-amd64", "linux-arm64", "windows-amd64"}

// The public keys of a release: the key telemetry is sealed to, in the
// directory of every target, and the automation key beside the manifest.
var releaseKeyCount = len(releaseTargets) + 1

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(wd)
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found above %s: %v", wd, err)
	}
	return root
}

// pinnedToolchain reads the toolchain line of go.mod.
func pinnedToolchain(t *testing.T, root string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^toolchain (go\S+)$`).FindSubmatch(text)
	if m == nil {
		t.Fatal("go.mod has no toolchain line")
	}
	return string(m[1])
}

// gitEnv keeps the developer's own git settings (signing, hooks, templates)
// out of the scratch repositories.
func gitEnv(extra ...string) []string {
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=release test", "GIT_AUTHOR_EMAIL=release-test@invalid",
		"GIT_COMMITTER_NAME=release test", "GIT_COMMITTER_EMAIL=release-test@invalid",
		"GIT_AUTHOR_DATE=2026-01-02T03:04:05Z", "GIT_COMMITTER_DATE=2026-01-02T03:04:05Z",
	)
	return append(env, extra...)
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

// copySource copies every file git would commit (tracked, or untracked and
// not ignored) from root to dst, so the test builds the tree as it is now.
func copySource(t *testing.T, root, dst string) {
	t.Helper()
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		from := filepath.Join(root, filepath.FromSlash(name))
		to := filepath.Join(dst, filepath.FromSlash(name))
		info, err := os.Lstat(from)
		if os.IsNotExist(err) {
			continue // tracked, deleted in the working tree
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(from)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, to); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, data, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
}

// release runs scripts/release.sh of the checkout in dir.
func release(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(dir, "scripts", "release.sh")}, args...)...)
	cmd.Dir = dir
	cmd.Env = gitEnv(env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func refused(t *testing.T, what, want, out string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: release.sh succeeded, expected a refusal\n%s", what, out)
	}
	if !strings.Contains(out, "release: refused:") || !strings.Contains(out, want) {
		t.Fatalf("%s: expected a refusal mentioning %q, got:\n%s", what, want, out)
	}
}

func hashFile(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashTree returns relative path -> SHA-256 for every file under dir.
func hashTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	sums := map[string]string{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			rel, _ := filepath.Rel(dir, path)
			sums[filepath.ToSlash(rel)] = hashFile(t, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sums
}

func programNames(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func deployFileCount(t *testing.T, root string) int {
	t.Helper()
	names := []string{
		"deploy/linux/install.sh", "deploy/linux/uninstall.sh",
		"deploy/linux/preflight.sh", "deploy/linux/upgrade-frontdoor.sh", "deploy/linux/setup.sh", "deploy/linux/verify-release.sh",
		"deploy/linux/wea-attach.service", "deploy/linux/wea-frontdoor.target", "deploy/linux/wea-frontdoor@.service",
		"deploy/linux/agent/install-agent.sh", "deploy/linux/agent/uninstall-agent.sh", "deploy/linux/agent/upgrade-agent.sh",
		"deploy/linux/agent/wea-agent.service", "deploy/linux/agent/wea-notify.service",
		"deploy/linux/watch/install-watch.sh", "deploy/linux/watch/uninstall-watch.sh", "deploy/linux/watch/upgrade-watch.sh",
		"deploy/linux/watch/backup-watch.sh", "deploy/linux/watch/wea-watch.service",
		"deploy/windows/install.ps1", "deploy/windows/uninstall.ps1", "deploy/windows/upgrade-frontdoor.ps1", "deploy/windows/setup.ps1", "deploy/windows/wea-common.ps1",
		"deploy/windows/agent/install-agent.ps1", "deploy/windows/agent/uninstall-agent.ps1", "deploy/windows/agent/upgrade-agent.ps1",
	}
	n := 0
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			n++
		}
	}
	return n
}

// TestReleaseIsReproducibleAndStamped is the acceptance test of a
// release build: the same commit built in two unrelated places (different paths,
// separate build caches) gives byte-identical files; every file carries the
// pinned toolchain, the commit and the tag; and the script refuses a dirty
// tree, a tag that is not HEAD, an older toolchain, and an output directory
// that already holds another commit.
func TestReleaseIsReproducibleAndStamped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts/release.sh is a bash script; releases are built on Linux or macOS")
	}
	if testing.Short() {
		t.Skip("builds every program for three targets twice")
	}
	root := repoRoot(t)
	pinned := pinnedToolchain(t, root)
	programs := programNames(t, root)

	// "Machine" A: a fresh repository holding the current source.
	a := filepath.Join(t.TempDir(), "machine-a", "checkout")
	copySource(t, root, a)
	git(t, a, "init", "-q", "-b", "main")
	git(t, a, "add", "-A")
	git(t, a, "commit", "-q", "-m", "release test tree")
	git(t, a, "tag", testTag)
	commit := git(t, a, "rev-parse", "HEAD")

	// "Machine" B: a clone of the same commit somewhere else, with a build
	// cache of its own, so nothing compiled for A is reused.
	b := filepath.Join(t.TempDir(), "another", "place", "machine-b")
	if err := os.MkdirAll(filepath.Dir(b), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Dir(b), "clone", "-q", "--no-hardlinks", a, b)
	if got := git(t, b, "rev-parse", "HEAD"); got != commit {
		t.Fatalf("clone is at %s, want %s", got, commit)
	}
	cacheB := "GOCACHE=" + filepath.Join(t.TempDir(), "gocache-b")

	// Refusals that must come before anything is built.
	t.Run("refuses a dirty tree", func(t *testing.T) {
		stray := filepath.Join(b, "stray.txt")
		if err := os.WriteFile(stray, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := release(t, b, nil, testTag)
		refused(t, "untracked file", "not clean", out, err)
		os.Remove(stray)

		readme := filepath.Join(b, "README.md")
		before, _ := os.ReadFile(readme)
		if err := os.WriteFile(readme, append(before, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err = release(t, b, nil, testTag)
		refused(t, "modified file", "not clean", out, err)
		if err := os.WriteFile(readme, before, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(b, "dist")); err == nil {
			t.Fatal("a refused run wrote to dist/")
		}
	})
	t.Run("refuses a missing or malformed tag", func(t *testing.T) {
		out, err := release(t, b, nil, "v9.9.9")
		refused(t, "missing tag", "does not exist", out, err)
		out, err = release(t, b, nil, "1.0")
		refused(t, "malformed tag", "is not vMAJOR.MINOR.PATCH", out, err)
	})

	outA, err := release(t, a, nil, testTag)
	if err != nil {
		t.Fatalf("release in A failed: %v\n%s", err, outA)
	}
	outB, err := release(t, b, []string{cacheB}, testTag)
	if err != nil {
		t.Fatalf("release in B failed: %v\n%s", err, outB)
	}
	distA := filepath.Join(a, "dist", testTag)
	distB := filepath.Join(b, "dist", testTag)

	t.Run("byte-identical in two places", func(t *testing.T) {
		sumsA, sumsB := hashTree(t, distA), hashTree(t, distB)
		want := len(releaseTargets)*len(programs) + releaseKeyCount + 3 + deployFileCount(t, a) // + RELEASE, sbom.cdx.json, SHA256SUMS, deploy scripts
		if len(sumsA) != want {
			t.Fatalf("A holds %d files, want %d: %v", len(sumsA), want, sumsA)
		}
		if len(sumsB) != len(sumsA) {
			t.Fatalf("B holds %d files, A holds %d", len(sumsB), len(sumsA))
		}
		for name, sum := range sumsA {
			if sumsB[name] != sum {
				t.Errorf("%s differs: A %s, B %s", name, sum, sumsB[name])
			}
		}
		// SHA256SUMS lists what is really there.
		listed, err := os.ReadFile(filepath.Join(distA, "SHA256SUMS"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(listed)), "\n")
		if len(lines) != want-1 {
			t.Fatalf("SHA256SUMS has %d lines, want %d", len(lines), want-1)
		}
		for _, line := range lines {
			sum, name, ok := strings.Cut(line, "  ")
			if !ok || sumsA[name] != sum {
				t.Errorf("SHA256SUMS line %q does not match the file (%s)", line, sumsA[name])
			}
		}
	})

	// The two public keys are the files of deploy/keys, where the installers
	// look for them, and the manifest lists each by the name the installers
	// check it under.
	t.Run("both public keys are in the bundle and in the manifest", func(t *testing.T) {
		listed, err := os.ReadFile(filepath.Join(distA, "SHA256SUMS"))
		if err != nil {
			t.Fatal(err)
		}
		lines := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(listed)), "\n") {
			lines[line] = true
		}
		check := func(source, name string) {
			t.Helper()
			want, err := os.ReadFile(filepath.Join(root, "deploy", "keys", source))
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(distA, filepath.FromSlash(name)))
			if err != nil {
				t.Fatalf("the bundle has no %s: %v", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s is not deploy/keys/%s", name, source)
			}
			sum := sha256.Sum256(want)
			if line := hex.EncodeToString(sum[:]) + "  " + name; !lines[line] {
				t.Errorf("SHA256SUMS has no line %q", line)
			}
			if info, err := os.Stat(filepath.Join(distA, filepath.FromSlash(name))); err != nil || info.Mode().Perm() != 0o644 {
				t.Errorf("%s: mode %v, want 0644 (%v)", name, info.Mode().Perm(), err)
			}
		}
		for _, target := range releaseTargets {
			check("telemetry.pub", target+"/telemetry.pub")
		}
		check("rules-auto.pub", "rules-auto.pub")
		// A key is listed under those names and no other.
		for line := range lines {
			if _, name, _ := strings.Cut(line, "  "); strings.HasSuffix(name, ".pub") &&
				name != "rules-auto.pub" && !(strings.HasSuffix(name, "/telemetry.pub") && strings.Count(name, "/") == 1) {
				t.Errorf("SHA256SUMS lists a key as %q", name)
			}
		}
	})

	t.Run("the installers place both keys from a signed bundle", func(t *testing.T) {
		installersPlaceTheKeys(t, root, a)
	})

	t.Run("every file carries the pinned toolchain, the commit and the tag", func(t *testing.T) {
		m := regexp.MustCompile(`^go1\.(\d+)\.(\d+)$`).FindStringSubmatch(pinned)
		if m == nil {
			t.Fatalf("go.mod toolchain %q is not a released Go 1 version", pinned)
		}
		var minor, patch int
		for _, c := range m[1] {
			minor = minor*10 + int(c-'0')
		}
		for _, c := range m[2] {
			patch = patch*10 + int(c-'0')
		}
		if minor < minMinor || (minor == minMinor && patch < minPatch) {
			t.Fatalf("go.mod pins %s, older than go1.%d.%d", pinned, minMinor, minPatch)
		}
		for _, target := range releaseTargets {
			goos, goarch, _ := strings.Cut(target, "-")
			for _, program := range programs {
				name := program
				if goos == "windows" {
					name += ".exe"
				}
				path := filepath.Join(distA, target, name)
				info, err := buildinfo.ReadFile(path)
				if err != nil {
					t.Errorf("%s/%s: %v", target, name, err)
					continue
				}
				if info.GoVersion != pinned {
					t.Errorf("%s/%s built with %s, go.mod pins %s", target, name, info.GoVersion, pinned)
				}
				if info.Main.Version != testTag {
					t.Errorf("%s/%s module version %q, want %s", target, name, info.Main.Version, testTag)
				}
				settings := map[string]string{}
				for _, s := range info.Settings {
					settings[s.Key] = s.Value
				}
				for key, want := range map[string]string{
					"vcs.revision": commit, "vcs.modified": "false", "-trimpath": "true",
					"CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch,
				} {
					if settings[key] != want {
						t.Errorf("%s/%s %s=%q, want %q", target, name, key, settings[key], want)
					}
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(data, []byte(testTag)) {
					t.Errorf("%s/%s does not contain the stamp %s", target, name, testTag)
				}
				// No path of either build place may be left in a file.
				for _, place := range []string{a, b, root} {
					if bytes.Contains(data, []byte(place)) {
						t.Errorf("%s/%s contains the build path %s", target, name, place)
					}
				}
				// A program for this machine is run for its -version line.
				if goos == runtime.GOOS && goarch == runtime.GOARCH {
					out, err := exec.Command(path, "-version").CombinedOutput()
					want := program + " " + testTag + " " + goos + "/" + goarch
					if err != nil || strings.TrimSpace(string(out)) != want {
						t.Errorf("%s/%s -version: %q (%v), want %q", target, name, out, err, want)
					}
				}
			}
		}
		manifest, err := os.ReadFile(filepath.Join(distA, "RELEASE"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"tag " + testTag + "\n", "commit " + commit + "\n", "toolchain " + pinned + "\n"} {
			if !strings.Contains(string(manifest), want) {
				t.Errorf("RELEASE lacks %q:\n%s", want, manifest)
			}
		}
		sbom, err := os.ReadFile(filepath.Join(distA, "sbom.cdx.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"bomFormat": "CycloneDX"`, "pkg:golang/stdlib@v" + strings.TrimPrefix(pinned, "go"), "pkg:golang/golang.org/x/sys@", commit} {
			if !strings.Contains(string(sbom), want) {
				t.Errorf("sbom.cdx.json lacks %q", want)
			}
		}
	})

	t.Run("a second run on the same commit confirms the same bytes", func(t *testing.T) {
		out, err := release(t, a, nil, testTag)
		if err != nil || !strings.Contains(out, "already holds this build, byte for byte") {
			t.Fatalf("second run: %v\n%s", err, out)
		}
		// A file that changed since the build is noticed, not overwritten.
		victim := filepath.Join(distB, "linux-amd64", "frontdoor")
		data, _ := os.ReadFile(victim)
		if err := os.WriteFile(victim, append(data, 0), 0o755); err != nil {
			t.Fatal(err)
		}
		out, err = release(t, b, []string{cacheB}, testTag)
		refused(t, "altered output", "no longer matches", out, err)
	})

	t.Run("refuses another commit", func(t *testing.T) {
		// HEAD moves past the tag: the tag is no longer the checkout.
		git(t, b, "commit", "-q", "--allow-empty", "-m", "one more commit")
		out, err := release(t, b, nil, testTag)
		refused(t, "tag behind HEAD", "points at", out, err)

		// A new tag on the new commit cannot be built into the directory that
		// holds the first commit's files: no release mixes commits.
		git(t, b, "tag", "v0.0.2-test")
		out, err = release(t, b, nil, "v0.0.2-test", "-o", distA)
		refused(t, "output of another commit", "one release is one commit for every OS", out, err)
		if got := hashTree(t, distA); got["RELEASE"] == "" || len(got) != len(releaseTargets)*len(programs)+releaseKeyCount+3+deployFileCount(t, a) {
			t.Fatal("the refused run changed A's output")
		}
	})

	// A release ships both public keys: a tree without one builds nothing,
	// and no option leaves a key out.
	t.Run("refuses a tree without one of the public keys", func(t *testing.T) {
		for i, key := range []string{"deploy/keys/telemetry.pub", "deploy/keys/rules-auto.pub"} {
			tag := []string{"v0.0.5-test", "v0.0.6-test"}[i]
			git(t, b, "rm", "-q", key)
			git(t, b, "commit", "-q", "-m", "without "+key)
			git(t, b, "tag", tag)
			out, err := release(t, b, nil, tag)
			refused(t, "no "+key, key+" is not in the tree", out, err)
			if _, err := os.Stat(filepath.Join(b, "dist", tag)); err == nil {
				t.Fatalf("a release without %s was written", key)
			}
			git(t, b, "reset", "-q", "--hard", "HEAD~1")
		}
		script, err := os.ReadFile(filepath.Join(root, "scripts", "release.sh"))
		if err != nil {
			t.Fatal(err)
		}
		for _, flag := range []string{"--no-key", "--skip-key", "--without-key"} {
			if bytes.Contains(script, []byte(flag)) {
				t.Errorf("release.sh has an option %s", flag)
			}
		}
	})

	t.Run("refuses an older or unpinned toolchain", func(t *testing.T) {
		gomod := filepath.Join(b, "go.mod")
		text, err := os.ReadFile(gomod)
		if err != nil {
			t.Fatal(err)
		}
		older := strings.Replace(string(text), "toolchain "+pinned, "toolchain go1.26.4", 1)
		if err := os.WriteFile(gomod, []byte(older), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, b, "commit", "-q", "-am", "older toolchain")
		git(t, b, "tag", "v0.0.3-test")
		out, err := release(t, b, nil, "v0.0.3-test")
		refused(t, "older toolchain", "older than", out, err)

		none := strings.Replace(string(text), "toolchain "+pinned+"\n", "", 1)
		if err := os.WriteFile(gomod, []byte(none), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, b, "commit", "-q", "-am", "no toolchain")
		git(t, b, "tag", "v0.0.4-test")
		out, err = release(t, b, nil, "v0.0.4-test")
		refused(t, "no toolchain line", "no toolchain line", out, err)
	})
}

// TestEveryProgramPrintsItsStamp builds every program in cmd/ for this
// machine with a version stamp and runs "-version": the line is the stamp,
// never "dev". It covers hosts that cannot run the release files themselves.
func TestEveryProgramPrintsItsStamp(t *testing.T) {
	if testing.Short() {
		t.Skip("links every program")
	}
	root := repoRoot(t)
	out := t.TempDir()
	build := exec.Command("go", "build", "-ldflags", "-X web-edge-agent/internal/build.Version="+testTag,
		"-o", out+string(os.PathSeparator), "./cmd/...")
	build.Dir = root
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, msg)
	}
	for _, program := range programNames(t, root) {
		name := program
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		got, err := exec.Command(filepath.Join(out, name), "-version").CombinedOutput()
		want := program + " " + testTag + " " + runtime.GOOS + "/" + runtime.GOARCH
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Errorf("%s -version: %q (%v), want %q", program, got, err, want)
		}
	}
}
