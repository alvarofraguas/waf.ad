# Building and publishing a release

One script builds a release: `scripts/release.sh`. CI calls it; an operator can call it by hand and must get the same bytes.

## What a release is

Every program in `cmd/` (`agent`, `attach`, `center`, `frontdoor`, `packsign`, `packsnap`, `watch`), for `linux/amd64`, `linux/arm64` and `windows/amd64`, all from one commit, plus the two public keys of the release, the deploy scripts and three text files:

```
dist/v1.0.0/
  linux-amd64/     agent attach center frontdoor packsign packsnap watch telemetry.pub
  linux-arm64/     (the same)
  windows-amd64/   agent.exe attach.exe ... watch.exe telemetry.pub
  rules-auto.pub   the key automated rules updates are verified with
  deploy/          the install and upgrade scripts and the units
  RELEASE          tag, commit, commit time, toolchain, targets, programs
  sbom.cdx.json    CycloneDX 1.5: the Go standard library version, each module with its go.sum hash, each file with its SHA-256
  SHA256SUMS       SHA-256 of every file above
```

`dist/` is ignored by git. A directory of one target is what the install scripts take as `--bin` (Linux) or `-BinDir` (Windows).

## Steps

1. Merge to `main`. CI must be green on that commit.
2. Tag it and push the tag:

   ```sh
   git tag -a v1.0.0 -m v1.0.0
   git push origin v1.0.0
   ```

3. The `ci` workflow runs on the tag: vet (host and `GOOS=windows`), race tests on Linux, tests on Windows, `govulncheck` for both systems, then `scripts/release.sh v1.0.0` on a Linux and a macOS runner. The two `SHA256SUMS` files must be identical. Only then the `release` job builds a third time, checks it against both, and creates a **draft** GitHub release with the Linux archives, `SHA256SUMS` without the Windows lines, `rules-auto.pub`, `RELEASE` and `sbom.cdx.json`. Each archive holds its target's directory, with `telemetry.pub` in it, and `rules-auto.pub` beside `SHA256SUMS`; the job checks that before it uploads. A tag with a `-suffix` is a pre-release. The job never publishes a Windows program: those ship only Authenticode-signed, and the signing key is a hardware token on the operator's machine.
4. On the operator's machine, build the same tag (`scripts/release.sh v1.0.0 -o DIR --sign RELEASE.key`) and sign it: Authenticode-sign the Windows programs, sign `SHA256SUMS` again, build the `.msi` from the signed programs (`scripts/package-windows.sh`) and Authenticode-sign it, build the `.deb` and `.rpm` (`scripts/package-linux.sh`), and sign `SHA256SUMS` once more with the packages in it. Then:

   ```sh
   scripts/publish-windows.sh v1.0.0 DIR CHAIN.pem [RELEASE.pub] --sign RELEASE.key
   ```

   It checks every `.exe` against the code-signing chain, `SHA256SUMS` against `DIR` and its signature against the release key, and that each line of the draft's manifest is the same in `DIR` (the CI build and this one are the same bytes). It unpacks each archive of the draft and checks every file in it against `DIR` by the signed `SHA256SUMS`: a file that differs, is missing or is extra, or an archive the CI job does not make, stops it. It also refuses an unsigned `.msi` or a package the signed manifest does not name. Then it writes `SHA256SUMS.archives` over all archives and packages, signs it with `--sign` (`SHA256SUMS.archives.sig`, checked against `RELEASE.pub` before anything is uploaded), uploads the Windows archive (with both keys in it), the packages, the full signed `SHA256SUMS` with `SHA256SUMS.sig`, `rules-auto.pub` and the two archive files, and publishes the release. On any refusal nothing on GitHub changes.

To build by hand, on the tagged commit:

```sh
make release TAG=v1.0.0      # vet, race tests, govulncheck, then scripts/release.sh
# or only the build:
scripts/release.sh v1.0.0    # add -o DIR to write somewhere other than dist/v1.0.0
```

Compare your `dist/v1.0.0/SHA256SUMS` with the published one. They are the same on any machine.

## What the script refuses

- A tag that is not `vMAJOR.MINOR.PATCH[-PRERELEASE]`, does not exist, or is not `HEAD`.
- A working tree with any modified, staged or untracked file.
- A tree without `deploy/keys/telemetry.pub` or `deploy/keys/rules-auto.pub`. A release ships both, and the script has no option to leave one out.
- A `go.mod` with no `toolchain` line, or one older than `MIN_TOOLCHAIN` in the script (go1.26.12). The build runs exactly the pinned toolchain (`GOTOOLCHAIN` is set to it), never "this or newer".
- Go settings that change the output: `GOFLAGS`, `GOEXPERIMENT`, `GOFIPS140`, `GOAMD64`, `GOARM64`, `CGO_ENABLED`, also when they come from `go env -w`.
- An output directory that holds a build of another commit, or a build of this commit with different bytes. A release never mixes commits between systems: the script has no option to build one target only.
- Any built file whose build record (`go version -m`) does not show the pinned toolchain, this commit with an unmodified tree, `-trimpath`, `CGO_ENABLED=0`, and the tag as module version; or whose `-version` (run for the files this machine can run) prints anything but `PROGRAM TAG OS/ARCH`.

Two version tags on one commit are refused too: the go command stamps the higher one, and the build record would not match the tag asked for.

## Why the bytes are the same everywhere

`-trimpath` removes build-machine paths, `-ldflags "-X web-edge-agent/internal/build.Version=TAG -buildid="` sets the stamp and empties the build id, `CGO_ENABLED=0` leaves out the host C toolchain, and the Go toolchain is the one exact version pinned in `go.mod`. The commit and its time come from git. Nothing else enters a file. `scripts/release_test.go` builds the tree in two places with separate build caches and compares SHA-256; CI does it on two operating systems.

## Publishing a rules update

Between two releases the pattern list reaches hosts as a rules update (SPEC section 11.6). It is signed on the operator's machine with the release key and committed to `main`, where hosts read it once a day:

```sh
packsign sign-rules -key RELEASE.key -rule packs/rules/core.json -sequence N -out packs/rules/core.rules
packsign verify-rules -pub release.pub -rules packs/rules/core.rules
```

`N` is one more than the sequence of the file it replaces (`verify-rules` prints it). The file holds the patterns of `core.json` and nothing else. A host takes it only when the number is higher than the one it has, the signature verifies with the `rules.pub` its installer placed, and its front door can load the patterns. A pattern that needs a front door newer than the host's is refused by that host as a whole, in one case, so a pattern place or a field a release adds goes out with that release, not before it.

## The automated rules update and its key

A second pattern list reaches hosts between two releases: the automated rules update, `auto.rules`, signed with the automation key (SPEC section 11.6). Hosts read it at `https://in.waf.ad/v1/rules-auto` and nowhere else, so that is where the signed file is put; the address serves the same file to every request. Hosts trust that key with less than the release key: its patterns are only added, a bounded number a day, and each starts in observe on every host.

The automation key is a key of its own, made with `packsign keygen`; it is never the release key. Its private half stays with whatever signs the automated list. Its public half is `deploy/keys/rules-auto.pub`, and `scripts/release.sh` ships it with every release (see "The two public keys of a release" below). The agent's install and upgrade scripts place it from the release after the release verified, and refuse a `rules-auto.pub` the signed manifest does not list. A host without the key takes no automated update.

```sh
packsign sign-auto-rules -key AUTO.key -rule auto.json -sequence N \
    -previous auto.rules -out auto.rules.new
packsign verify-auto-rules -pub rules-auto.pub -rules auto.rules.new -previous auto.rules
```

`auto.json` holds `"patterns"`, the whole automated list, and `"withdrawn"`, ids taken back. Every id starts with `auto.` and names the pattern's family next, up to the first `.` or `-` (`auto.cmdi-...`, `auto.sqli-...`): a host matches and describes the pattern as it does that family. No id of `core.json` or of a pack starts with `auto.`, and `sign-rules` and `sign` refuse one that does. A pattern looks for at least 8 bytes as the front door folds them. The update is dated by its day (UTC). The signer checks what every host checks, and with `-previous` the step over the update before: at most 50 new patterns for each day of the calendar (UTC) since it and none on the same date, a sequence at most 1000 higher (a first update: 1 000 000 at most), and a file of 320 KiB at most, which is about 2500 patterns of an ordinary size and never more than 4000. A file a host would refuse is not written. A host also counts the days of the calendar by its own clock since it took the update before, so sign one update a day: a host that asks once a day then takes each of them, at whatever hour it asks, and a host that was away takes as many days of patterns as it missed.

A pattern leaves when the list no longer carries it. `"withdrawn"` may name it, and nothing needs to stay there: a host that missed an update takes the next one, and what it has that the list no longer carries is taken away. An id carried with other bytes is a new pattern to every host: it counts against the 50 and starts in observe. A pattern that moves into `core.json` gets an id of the release list there and is left out of the automated list.

A host that held a pattern keeps it held for 7 days by its content: the same bytes under another id, in another case, a part of them or more around them start held there. Publishing a held pattern again in another spelling does not change that. A host also holds a pattern that matches more than 5 percent of the requests its site serves in an hour, so a pattern meant for every host looks for what ordinary requests do not carry.

A release that ships another `rules-auto.pub` replaces the key on every host that upgrades: the patterns of the key before it leave that host at once, and the host counts the new key's sequence by itself. A host remembers the highest sequence it took from each key, so do not reuse a key with lower numbers. Every release the script builds ships the key and lists it, so the file is always beside the manifest: the installers stop on a release that lists it and does not have it.

## The two public keys of a release

Two public keys are files of the repository, in `deploy/keys/`:

- `telemetry.pub`, the key telemetry is sealed to (SPEC section 6.11). It carries its key number.
- `rules-auto.pub`, the key automated rules updates are verified with (SPEC section 11.6).

`scripts/release.sh` copies them into every release, and nothing is done by hand: `telemetry.pub` into the directory of each target, beside the programs, and `rules-auto.pub` beside `SHA256SUMS`. `SHA256SUMS` lists them by the names the installers check, before it is signed:

```
HASH  linux-amd64/telemetry.pub
HASH  linux-arm64/telemetry.pub
HASH  windows-amd64/telemetry.pub
HASH  rules-auto.pub
```

They are the same bytes on every machine, so the build stays reproducible. Each archive holds both. The `.msi` holds both in its one folder. A `.deb` or `.rpm` holds `telemetry.pub` (`/usr/share/web-edge-agent/telemetry.pub`, which `wea-setup` hands to the installer with the programs); for an install from a package, download `rules-auto.pub` with `SHA256SUMS` and `SHA256SUMS.sig` and keep the three in one directory.

The SHA-256 of each file is pinned in `deploy/keys/keys_test.go`, with the number of the telemetry key. The test fails when a file changes and the pin does not, so a key never changes by accident, and a key file nobody pinned does not ship.

To replace a key:

1. Put the new public half in `deploy/keys/` under the same name. A new telemetry key takes a number that no key before it had.
2. In the same commit, change its SHA-256 in `deploy/keys/keys_test.go` (and `telemetryKeyNumber` for a telemetry key).
3. Build and publish the release as usual. Nothing else names the key.

A host takes the new key when it is upgraded with the release's manifest (`upgrade-agent.sh --manifest`, `upgrade-agent.ps1 -Manifest`), and a new host when it is installed with it. The script verifies the release, checks both keys against the manifest before it places either, writes a key only when it differs from the host's file, and records it in the agent's integrity record. `wea-setup --upgrade --manifest` and `setup.ps1 -Upgrade -Manifest` hand the manifest on to that script, and `wea-setup` checks both keys against the manifest itself before anything on the host changes, on an install and on an upgrade. The upgrade names each key it placed or replaced, and `agent status` says which keys the host has. An upgrade by hash alone (`--sha256`, which is what `wea-setup --upgrade --unverified` runs for the agent) places no key and leaves the host's files as they are. With a new `telemetry.pub`, what the host seals from then on is sealed to the new key and says its number, so keep the private half of the key before it until the hosts have upgraded. With a new `rules-auto.pub`, the patterns of the key before it leave the host at once and the host counts the new key's sequence by itself.

## Verifying a release

The release public key is `release.pub` (a PEM file from `packsign keygen`). Its SHA-256 is pinned in the install scripts (`deploy/linux/verify-release.sh`, `deploy/windows/wea-common.ps1`):

```
6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9  release.pub
```

Check it on any machine with `sha256sum release.pub` before you trust anything it verifies. After a key rotation (`docs/keys.md`) pass the new key's SHA-256 with `--release-pub-sha256 HEX` (`-ReleasePubSha256`).

The archives and packages you download are listed in `SHA256SUMS.archives`, which is signed:

```sh
packsign verify-manifest -pub release.pub -manifest SHA256SUMS.archives -sig SHA256SUMS.archives.sig
sha256sum -c --ignore-missing SHA256SUMS.archives
```

The install scripts verify the release by default; `--unverified` (`-Unverified`) installs a build of your own and says so. With `--manifest SHA256SUMS --release-pub release.pub` (`-Manifest`, `-ReleasePub`):

1. `release.pub` must have the pinned SHA-256.
2. `SHA256SUMS.sig` must verify over `SHA256SUMS`, and the program that checks it never comes from the bundle being installed (a packsign there could say "verified" to anything). On Linux: `--packsign FILE` naming a packsign from elsewhere, else OpenSSL 3 (`openssl pkeyutl -verify -rawin` over `wea-release/1 manifest`, a line feed and the manifest), else a `packsign` on `PATH` outside the bundle; with none of them the install stops. On Windows, which has no Ed25519 of its own: `-Packsign FILE` from elsewhere, else the bundle's `packsign.exe` only when its Authenticode signature is valid.
3. Each program to install must be listed in `SHA256SUMS`; on Windows it must also carry a valid Authenticode signature, made by `-SignerThumbprint` when that is given.
4. The agent's installer and upgrade script also take `telemetry.pub`, the public key telemetry is sealed to (SPEC section 6.11), which every release holds beside the programs. `SHA256SUMS` must list it by that name for the system (`linux-ARCH/telemetry.pub`, `windows-amd64/telemetry.pub`); a file that is there and not listed stops the install with nothing changed, and so does a manifest that lists it for this build while the file is not in the bundle: the installers check both keys of a release, this one and `rules-auto.pub`, before they place either. It is not a program, so on Windows the signed manifest alone vouches for it. An install no manifest vouches for places no key, and that host sends nothing.

## Checking a file on a host

```sh
frontdoor -version                      # frontdoor v1.0.0 linux/amd64 ; a build outside the script says "dev"
go version -m frontdoor | head -n 1     # frontdoor: go1.26.12
sha256sum -c SHA256SUMS
```

## Vulnerabilities

- `govulncheck ./...` and `GOOS=windows govulncheck ./...` run in CI on every push and via `make vuln`. A reachable finding fails the check.
- The `vuln-weekly` workflow checks the last release tag every Monday with the toolchain that tag pins. A finding fails the job and opens an issue.
- The fix for a standard-library finding is a newer `toolchain` line in `go.mod`; raise `MIN_TOOLCHAIN` in `scripts/release.sh` with it, then tag a new release.
