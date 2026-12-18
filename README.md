<p align="center">
  <a href="https://waf.ad">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/waf-ad-wordmark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/waf-ad-wordmark-light.svg" />
      <img alt="WAF.ad — Autonomous Defense at the Web Edge" src="docs/assets/waf-ad-wordmark-light.svg" width="440" />
    </picture>
  </a>
</p>

<h3 align="center">Drop-in autonomous WAF, host containment, and self-healing defense for Linux and Windows web servers.</h3>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPLv3%20%2B%20Commercial-5b4bff?style=flat-square" alt="License: AGPLv3 + Commercial" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" /></a>
  <a href="#supported-platforms"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20Server-17123a?style=flat-square" alt="Platforms: Linux | Windows Server" /></a>
  <a href="packs/README.md"><img src="https://img.shields.io/badge/built--in%20rules-signed%20pack-3d2fd6?style=flat-square" alt="built-in signed rule pack" /></a>
  <a href="#security-model--trust-boundary"><img src="https://img.shields.io/badge/policy-ed25519%20signed%20packs-6c5ff0?style=flat-square" alt="ed25519 signed packs" /></a>
  <a href="https://waf.ad"><img src="https://img.shields.io/badge/web-waf.ad-ff6b5a?style=flat-square" alt="waf.ad" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-wafad">Why WAF.ad</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#security-model--trust-boundary">Security Model</a> ·
  <a href="#license--commercial">License &amp; Commercial</a>
</p>

---

**WAF.ad** is an open-source, host-native web defense system for internet-facing servers on **Linux** and **Windows Server**. It attaches directly to the public ports your web server already serves, blocks hostile HTTP/1.1 and HTTP/2 traffic before application code runs, correlates requests with OS-level telemetry, applies reversible containment and posture fixes, patches vulnerable OS/application packages, and puts one-tap operator controls directly in Telegram.

It works in front of **any web server** — nginx, Apache, IIS, Caddy, Tomcat, LiteSpeed, OpenLiteSpeed, lighttpd, HAProxy, Envoy, Traefik, Kestrel, Gunicorn, Uvicorn, Puma, Node.js, or any other listener — **without loading web-server modules, without opening new public ports, and without editing web-server configuration on Linux**.

All behavior is driven exclusively by offline **ed25519-signed packs**. Nothing received from the network, host logs, or an optional LLM can invent a command, package, path, or action.

> **Release Status & Scope:** WAF.ad is currently in **public beta** ahead of `v1.0.0`. This open-source release targets internet-facing web servers. A commercial licence is available through [waf.ad](https://waf.ad).

---

## Why WAF.ad?

A module WAF inspects HTTP requests inside the web server. A cloud WAF usually terminates your TLS at a provider. An EDR agent watches processes, usually without the request that started them. **WAF.ad** works on the host itself, in front of the web server, with a strict cryptographic trust boundary:

| Capability | **WAF.ad** | Module WAF (e.g. ModSecurity) | Cloud WAF / CDN | Host EDR / IDS |
|---|---|---|---|---|
| **No web-server module, no web-server config edits** | Yes (transparent proxy; `nftables` on Linux) | Loaded as a server module and configured there | DNS or routing change | Yes (separate agent) |
| **Keeps TLS private keys on your server** | Yes (including the Windows CNG store) | Yes | Usually terminated at the provider | Not applicable |
| **One HTTP parser in front of the server (request-smuggling defence)** | Yes (re-writes each request to loopback) | Shares the web server's parser | Yes (re-writes at the edge) | Not applicable |
| **HTTP-to-OS correlation** (`auditd`, Sysmon, DB audit) | Yes (10 s ring-buffer window) | HTTP only | HTTP only | Host events, usually without the request |
| **Automatic containment & reversible posture fixes** | Yes (with exact Undo & rollback) | Not in scope | Blocks at the edge | Process kill / host isolation |
| **Simulated OS/app patching & guardrailed code fixes** | Yes (Approve or Auto + Undo) | Not in scope | Virtual patching at the edge | Varies by product |
| **Offline ed25519-signed policy (no web UI / cloud dependency)** | Yes | Local rule files | Provider console | Usually a vendor console |
| **Fail-closed boot guard & fail-open rate-limited bypass** | Yes (independent supervisor) | Follows the web server | Depends on the provider | Not applicable |

The other columns describe how each category is typically deployed, not any specific product. Individual products differ.

---

## Quick Start

WAF.ad ships native OS packages (`.deb`, `.rpm`, and Authenticode-signed `.msi`) plus a guided setup wizard that installs the three privilege-separated binaries (`frontdoor`, `attach`, `agent`), hardened service units, and deploy scripts **without touching running web servers until you run the wizard**.

### 1. Install & Run the Guided Setup Wizard

**Debian / Ubuntu (`.deb`) or RHEL / AlmaLinux / Rocky Linux (`.rpm`):**

```sh
sudo dpkg -i web-edge-agent_<version>_amd64.deb     # or: sudo dnf install ./web-edge-agent-*.rpm
sudo wea-setup                                      # interactive wizard (or --non-interactive)
```

**Windows Server (`.msi`, elevated PowerShell):**

```powershell
msiexec /i web-edge-agent-<version>-windows-x64.msi /qn
& "C:\Program Files\wea\package\setup.ps1"          # interactive wizard (or -NonInteractive)
```

The wizard automatically:
1. **Detects** installed web servers (`nginx`, `apache2`/`httpd`, `caddy`, `tomcat`, IIS sites + `LocalMachine\My` TLS thumbprints), active HTTP/HTTPS ports, document roots, and TLS certificates (`--detect-only` / `-DetectOnly` inspects without changing anything).
2. **Configures** **Mode 0 (Approve)** vs **Mode 1 (Auto + rollback)**, Telegram notifications, optional Ollama integration, and verifies/imports your signed `host.pack` + `signing.pub`.
3. **Starts cleanly in order**: attaches `frontdoor` + `attach`, writes `agent.json` with loopback health probes, locks down `notify.env` permissions, verifies local HTTP/HTTPS health and self-integrity, and starts `wea-notify` **only after** all checks pass.

> See [Manual Installation & Operations](#manual-deployment--operations) below, or the full guides in [`deploy/README.md`](deploy/README.md), [`docs/runbook.md`](docs/runbook.md), and [`docs/keys.md`](docs/keys.md).

---

## Architecture

WAF.ad enforces a **strict three-way privilege split** so the process parsing untrusted internet bytes never holds credentials or root privileges, and the privileged host agent never parses HTTP or connects to the internet.

```mermaid
flowchart TB
    Client["Remote Client (HTTP/1.1 & HTTP/2)"] -->|"Public port (80 / 443 / ...)"| FD["frontdoor (unprivileged)<br/>Single parser · signed rules · response hardening"]
    FD -->|"Re-written loopback HTTP/1.1"| Web["Web Server (unchanged on Linux)<br/>nginx · Apache · IIS · Caddy · Tomcat · ..."]
    FD -.->|"Read-only shared-memory ring & hit queue"| Agent["agent run (root / LocalSystem)<br/>Case engine · containment · posture · patching · codefix<br/>No HTTP parsing · No tokens · No outbound internet"]
    Attach["attach supervise (independent)"] -.->|"1/s loopback health probe"| FD
    Agent <-->|"Local Unix socket / DACL named pipes<br/>Typed notices out · verified button taps in"| Notify["agent notify (unprivileged)<br/>Sole outbound network process"]
    Notify -->|"Long-poll getUpdates"| TG["Telegram (one bot per host)"]
    Notify -.->|"Optional: summaries & 1-file diff drafts"| LLM["Ollama (zero tool definitions)"]
    Notify -.->|"Optional: 1/min mTLS heartbeats"| Watch["Fleet Watcher (cmd/watch)"]

    subgraph Workstation ["Operator Workstation (Offline)"]
      Inv["agent inventory + advisories"] --> Snap["packsnap (KEV / Debian / USN / CSAF / MSRC)"]
      Snap --> Sign["packsign (offline ed25519)"]
    end
    Sign -->|"Signed host.pack"| Agent
```

### Programs

For backwards compatibility with deployed fleets, the v1.x CLI binaries, systemd units, and package identifiers retain the `wea-*` / `web-edge-agent` prefix:

| Binary | Role |
|---|---|
| `cmd/frontdoor` | Unprivileged transparent reverse proxy (`wea-frontdoor` on Linux; `NT SERVICE\wea-frontdoor-PORT` on Windows). Single HTTP/1.1 & HTTP/2 parser that re-writes every request to loopback, enforces the signed rule pack, path-shape rules, auth/session/response hardening, and connection/rate caps. Never waits on the agent. |
| `cmd/attach` | Attaches and detaches the front door and runs the independent health-probing bypass supervisor (`attach`, `detach`, `print`, `record`, `record-other`, `rerecord-other`, `supervise`, `fail-mode`, `guard`, `site-units`). Invokes `ip`, `nft`, `appcmd.exe`, and `netsh.exe` directly with typed arguments — never through a shell. |
| `cmd/agent` | Single binary with two runtime modes and operator subcommands: `agent run` (privileged host agent), `agent notify` (unprivileged Telegram/Ollama/watcher client), plus `addpack`, `status`, `egress`, `blocks`, `profiles`, `sysmon-config`, `backup`, `restore`, `inventory`, `integrity`, `upgrade`, and `-version`. |
| `cmd/packsign` | Offline workstation ed25519 signing tool (`keygen`, `sign`, `cosign`, `verify`, `sign-release`, `verify-release`, `sign-manifest`, `verify-manifest`). Private keys are encrypted at rest (PBKDF2-SHA256 + AES-256-GCM) and never leave the workstation. |
| `cmd/packsnap` | Offline workstation advisory tool (`build`, `windows`, `vpatch`, `merge`) combining `agent inventory` with CISA KEV, Debian Security Tracker, Ubuntu USN, CSAF, and Microsoft MSRC feeds to build version snapshots and virtual-patch drafts. |
| `cmd/watch` | Optional standalone fleet watcher (`init`, `token`, `serve`, `hosts`, `revoke`) on a dedicated Linux host. Receives per-minute mTLS heartbeats, monitors fleet health and bot liveness, and alerts via its own Telegram bot if a host goes silent. |
| `cmd/center` | Earlier standalone control center, superseded by the host-local engine folded into `cmd/agent`. Retained for mTLS/enrollment internals (reused by `cmd/watch`) and negative security tests proving no runtime component can mint a valid pack. |

---

## Capabilities

### 1. Edge Front Door: Attachment, Detection & Resilience

- **Zero-edit Linux attachment (IPv4 & IPv6):** `cmd/attach` installs a single agent-owned `nftables` table (`inet wea_attach`) redirecting public web ports to loopback while preserving real client source IPs. Automatically inspects IPv6 listeners (`ss -ltn6`) and deploys matching IPv6 front doors (`wea-frontdoor@PORT-v6.service`).
- **Windows Server attachment (IIS / HTTP.sys & non-IIS):**
  - *IIS / HTTP.sys*: Records site and SSL bindings (`record.json`), moves public bindings to loopback, and terminates TLS directly from the Windows certificate store via CNG (private keys are never exported). Detach restores bindings byte-for-byte.
  - *Apache httpd / nginx / Tomcat on Windows*: Uses `-Other` with pack-named `listen-line:<port>` records, hash verification, and `attach rerecord-other` for intentional config updates.
- **Request smuggling defense & dual-pass matching:** Terminates client HTTP/1.1 & HTTP/2, rejects ambiguous framing (`Content-Length` / `Transfer-Encoding` conflicts, mismatched `Host`, decoded CR/LF), and synthesizes a clean HTTP/1.1 request to the backend. Scans both raw and normalized copies (double percent-decoding, form/multipart/JSON unescaping, pack-named base64 decoding, case/whitespace/comment folding preserving MySQL `/*!...*/`), with rolling-window streaming scans for oversized bodies.
- **Built-in detection signatures ([`packs/rules/core.json`](packs/rules/core.json)):** Covers **16 categories** (`sqli`, `traversal`, `ssi`, `ssti`, `cmdi`, `xxe`, `ssrf`, `xss`, `scanner`, `secretfile`, `nosql`, `ldap`, `xpath`, `rfi`, `deser`, `webshell`), including any-header (`*`) patterns for Log4j/JNDI lookups across every request header. Validated against benign and malicious corpora via `go test ./packs/` (see [`packs/README.md`](packs/README.md)).
- **Structural path-shape rules:** Built-in front-door rules (`request.path-dots`, `request.path-cookieless`, `request.path-separator`, `request.path-long`, `request.path-quote`, and `request.field-name` for a field name with white space at an end or a control byte) catch structural exploit shapes (including IIS/ASP.NET path-normalization bugs) without needing CVE-specific regexes.
- **Response hardening & edge controls:**
  - `banner-prod` (reduces `Server` to product name and strips `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`), `nosniff`, clickjacking/HSTS enforcement, open-redirect and unsafe CORS reflection checks, TLS < 1.2 refusal, unexpected third-party script detection, and bulk-extraction thresholds.
  - `csp` (same-origin default policy) and `csp-strict` (enforces signed `csp-script-hashes` and `csp-style-hashes` allowlists without `'unsafe-inline'`).
  - `error-generic`: Detects IIS/ASP.NET detailed error pages (which loopback proxying would otherwise expose) and replaces them with a clean generic status page while preserving local loopback diagnostics.
- **Authentication, session & flood protection:** Tracks failed logins (including ASP.NET custom failure markers), enforces 1-hour `reject_auth` with 30-day known-source memory and `/64` IPv6 bucketing, tracks keyed session-cookie hashes (never raw cookies) for IDOR/fixation/hijack/mass-assignment/missing-MFA rules, and enforces per-source, site-wide, HTTP/2 stream, WebSocket, and OS cgroup/Job-Object memory & CPU caps.
- **Independent supervisor (Fail-Closed & Fail-Open):** `attach supervise` runs a 1/s protocol health check. Fail-closed hosts load a pre-network Linux boot guard (`inet wea_attach_guard`) so ports never leak unfiltered across reboots; fail-open hosts fall back to kernel per-source rate limits (`wea_attach_bypass` / Windows Firewall) and automatically re-attach with exponential backoff once healthy.

### 2. Host Containment, Posture Scanning & Reversible Fixes

Every front-door request enters a per-site shared-memory ring buffer so OS events correlate with candidate HTTP requests inside a 10-second attribution window.

| Action | Behavior |
|---|---|
| `alert_only` | Opens a case and notifies Telegram without modifying host state. |
| `reject` | Front door refuses matching requests before application code executes. |
| `reject_auth` | Front door blocks authentication attempts from the source for 1 hour (removable by tap). |
| `block_ip` | Drops the source on the web port for 1 hour (firewall + front door) when armed; never blocks trusted hops/networks. |
| `quarantine` | Moves a new/modified script out of the site root via root-pinned handles, clears execute bits, and preserves metadata for exact restore. |
| `kill_child` | Terminates unexpected off-baseline shell or DB-client child processes spawned by a site unit. |
| `block_destination` | Pre-installed egress deny rules for cloud metadata endpoints and pack-named loopback admin ports. |
| `hold_service` | Stops the smallest owning unit (systemd unit, IIS app pool, or Windows service) when armed; never stops `sshd`, `agent`, or `frontdoor`. Resumes automatically on `code_fixed`, `permissions_applied`, or `vendor_patch`. |
| `upgrade_package` | Installs a single snapshot-named package version after simulation verification. |

- **Per-site fix modes (Mode 0 Approve vs Mode 1 Auto + Undo):**
  - **Approve mode (default):** Code fixes, approve-tier posture fixes, and package installs wait for a one-time Telegram button tap.
  - **Auto mode (`auto-sites`):** Listed sites apply validated fixes and package updates automatically, run post-install health probes, roll back automatically on failure, and always provide an **Undo** button (`UndoInstall`, `Undo fix`).
- **Posture scanner:** Read-only inspection of site roots and configs (nginx, Apache, IIS, Tomcat, `php.ini`, `.env`, Django, Node) across **10 finding kinds** (exposed secrets, credential permissions, world-writable paths, web-writable code, executable uploads, debug mode, directory listing, version banners, exposed admin consoles, missing headers), producing reversible edge, permission, ACL, and config fix plans.

### 3. Guardrailed AI Code Fixes & Deterministic Vendor Patching

- **One-file code fixes (`codefix-sites`):** When a case points to a baseline-verified source file (PHP, Python, JS/TS, Java/JSP, C#/ASP.NET, Ruby, or Go; ≤ 256 KiB), secrets are masked locally before `agent notify` requests a unified diff from Ollama. The privileged agent deterministically enforces changed-line limits, a per-language static deny-list (blocking added network calls, exec, `eval`, new imports, file writes, or obfuscation), the language's native syntax checker, site health probes, benign-request replay, owner-only file writes, and a monitored rollback window (default 10 minutes) that restores the byte-identical original if errors rise.
- **Vendor patching (`packsnap`):** Ingests `agent inventory` alongside **CISA KEV, Debian Security Tracker, Ubuntu USN, CSAF, and Microsoft MSRC (`packsnap windows`)** advisories. Simulates every `apt`, `dnf`, `winget`, or signed `.msu` (`wusa.exe /norestart`) install first — aborting if any extra package would change — and records prior versions for one-tap `UndoInstall`.
- **Security updates from the host itself:** The agent asks the host's own package manager (`apt`, `dnf`) or Windows Update which security updates are pending and keeps one case for the set. The install is simulated first, names exactly the listed updates, restarts the services that run old code, asks the sites' health probes and rolls back on a failing probe. Updates that fix a vulnerability on the CISA Known Exploited Vulnerabilities catalogue, or one of a kind of attack the host itself is refusing, go first. The host restarts only on the **Restart host** button or inside a window the pack approved beforehand.

### 4. Host Telemetry, Egress Controls & Fleet Watcher

- **Exec feed (`auditd` & Sysmon):** Read-only ingestion of process executions, outbound connections, and file creations mapped against `unit_map` and per-product child baselines (`agent sysmon-config` generates site-scoped Windows XML). Command lines stay on the host.
- **Database audit readers:** Read-only local log tailing for **PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, SQLite, and Oracle** — zero DB credentials held, zero SQL sent off-host.
- **Egress controls & permission profiles:** Linux cgroup-matched `nftables` rules and Windows outbound Firewall rules scoped by app-pool identity or Windows service SID (`-Service`), blocking cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`) and loopback admin ports, plus pack-defined systemd hardening profiles.
- **Scheduled checks:** Detects servable secret files, diagnostic/trace pages, shell-capable service accounts, expiring/mismatched TLS certs, credential/PEM leaks under site roots, web skimmers (first-start hash drift), pack expiry, attachment drift, and host persistence additions (cron, systemd units, scheduled tasks, SSH `authorized_keys`, IIS modules).
- **Optional Fleet Watcher (`cmd/watch`):** Receives 1/min mTLS heartbeats with auto-renewing client certs and alerts via its own Telegram bot if a host goes silent or its host bot stops working.

---

## Security Model & Trust Boundary

Full behavioral specification: [`SPEC.md`](SPEC.md) · Security policy: [`SECURITY.md`](SECURITY.md)

- **Signed packs are the sole authority.** Every pattern, profile, version snapshot, threshold, allowlist, unit map, and per-site fix mode is verified with ed25519 before parsing (`pack.Validate`). Supports monotonic sequence numbers, multi-operator co-signing (`packsign cosign -threshold`), tap-approved key rotation, and key retirement. Expired packs keep enforcing while opening a `needs_help` case.
- **Rules updates are signed files read with a plain `GET`.** Between two packs a host takes the project's rules update, and, when it has `rules-auto.pub`, the automated rules update: the notifier reads the first from `https://in.waf.ad/v1/rules` (and from this repository when that does not give it) and the second from `https://in.waf.ad/v1/rules-auto` and nowhere else. Both addresses are public and serve the same file to every request, which is the project's policy and not something a host can check (what that leaves open, and how to turn the updates off, is in SPEC section 11.6), the request carries nothing of the host, and the agent takes a file only by its signature and its number (SPEC section 11.6).
- **The LLM never chooses actions.** Ollama is optional, runs only from unprivileged `agent notify`, receives zero tool definitions, and sees only typed case fields (or a single secret-masked baseline file). Any summary naming an action, path, package, or command is discarded and replaced with a deterministic template.
- **Root-pinned filesystem operations (`internal/sitefs`).** All reads, quarantines, restores, and posture scans inside attacker-writable site roots use root-pinned handles that refuse symlink escapes and non-blocking FIFO opens.
- **Button-only Telegram approvals.** Plain-text notices only (no Markdown, no link previews; request bodies, SQL, command lines, and secrets never leave the host; with the `telemetry` setting at 2, which it is unless you turn it off, the *shape* of a request value does, sealed: no request, no address; of a value only its punctuation and words of a fixed public list of the keywords and names the published rules look for, where such a word stands as syntax (a word somebody typed that is on that list stays there), with a class in place of every other word and every number; with it go, for each published rule that matched in a day, the range it was seen in and the range of its refusals counted as wrong, your own rules as one record with no name; the agent says so in a case before anything is sent, SPEC section 6.11). One-time callback IDs bind each button to one exact pending action and accept taps only from allowlisted Telegram user IDs. Typed chat messages are ignored.
- **Observe mode by default.** New sites and newly added rules start in a 7-day observe window before blocking; framing rejects and connection caps always enforce.
- **Continuous self-integrity.** `agent run` continuously hashes its own binaries, units, `signing.pub`, audit rules, Sysmon config, and egress tables against `integrity.json` and detects tampering or attachment drift.

---

## Supported Platforms

| Platform | Tested Versions | Architectures | Notes |
|---|---|---|---|
| **Debian** | 12 (Bookworm) | `amd64`, `arm64` | Any web server on public port (`systemd >= 240`, `nftables` tproxy, `iproute2`, `auditd`) |
| **Ubuntu** | 22.04 LTS, 24.04 LTS | `amd64`, `arm64` | Same as Debian |
| **RHEL / AlmaLinux / Rocky Linux** | 9 | `amd64`, `arm64` | Same as Debian |
| **Windows Server** | 2019, 2022, 2025 (build 17763+) | `amd64` | IIS / HTTP.sys (English UI for `netsh` HTTPS parsing) and Apache/nginx/Tomcat (`-Other`); optional Sysmon |

---

## Build, Test & Reproducible Releases

Requires **Go 1.26** (`toolchain go1.26.12` pinned in [`go.mod`](go.mod)). The **sole external dependency** outside the Go standard library is `golang.org/x/sys` (for Windows certificate store and service APIs).

```sh
make vet      # go vet ./... && GOOS=windows go vet ./...
make test     # go test ./...
make race     # go test -race ./...
make vuln     # govulncheck ./... && GOOS=windows govulncheck ./...
```

All tests run offline against local fixtures and recorded corpora without contacting any live server, Telegram, or Ollama.

### Reproducible Release Builds & Native Packages

Production releases are built deterministically with [`scripts/release.sh`](scripts/release.sh) (`-trimpath`, empty build ID, `CGO_ENABLED=0`, pinned Go toolchain) so independent builders produce byte-identical binaries, `SHA256SUMS`, and a **CycloneDX 1.5 SBOM** (`sbom.cdx.json`):

```sh
git tag -a v1.0.0 -m v1.0.0
scripts/release.sh v1.0.0                        # or: make release TAG=v1.0.0
scripts/package-linux.sh --version v1.0.0 --dist dist/v1.0.0
scripts/package-windows.sh --version v1.0.0 --dist dist/v1.0.0   # after Authenticode signing
```

See [`docs/release.md`](docs/release.md) for offline manifest signing (`packsign sign-manifest`), Windows Authenticode signing, and release verification.

For a quick local unsigned development build:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o out/linux/ ./cmd/...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o out/windows/ ./cmd/...
```

---

## Manual Deployment & Operations

<details>
<summary><strong>Manual script-based installation, upgrades, backup &amp; uninstall</strong> (click to expand)</summary>

1. **Preflight check (Linux, read-only):**
   ```sh
   sudo bash deploy/linux/preflight.sh --map 80:8080,443:8443
   sudo bash deploy/linux/preflight.sh --agent
   ```
2. **Generate an offline signing key & sign a host pack (operator workstation):**
   ```sh
   packsign keygen -key signing.key -pub signing.pub
   packsign sign -key signing.key -rule rule.json -site site.json \
       -sequence 1 -expires 2027-06-01T00:00:00Z -out host.pack
   packsign verify -pub signing.pub -host web-01 -pack host.pack
   ```
3. **Install the front door:**
   - Linux:
     ```sh
     sudo deploy/linux/install.sh --host web-01 --pack host.pack --pub signing.pub \
         --bin dist/v1.0.0/linux-amd64 \
         --tls 443:/etc/ssl/site.crt:/etc/ssl/private/site.key --key-group ssl-cert \
         80:8080,443:8443
     ```
   - Windows (IIS / HTTP.sys; pass `-Other` instead of `-Site` for Apache/nginx/Tomcat):
     ```powershell
     .\deploy\windows\install.ps1 -Site "Default Web Site" -HostName web-01 `
         -Map 80:8080,443:8443 -Pack .\host.pack -Pub .\signing.pub `
         -BinDir .\dist\v1.0.0\windows-amd64 -TlsThumbprint 443=THUMBPRINT
     ```
   Release verification is the default: pass `--manifest SHA256SUMS --release-pub release.pub` on Linux or `-Manifest SHA256SUMS -ReleasePub release.pub` on Windows (and for `install-agent`), or `--unverified` / `-Unverified` for a self-built binary. The installers verify that `release.pub` matches the pinned release key SHA-256:

   ```text
   6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9  release.pub
   ```

   and verify `SHA256SUMS.sig` using an independent verifier (OpenSSL 3 on Linux or `--packsign FILE`; on Windows, Authenticode-verified `packsign.exe` or `-Packsign FILE`, with `-SignerThumbprint` to pin the signing certificate). See [`docs/release.md`](docs/release.md).
4. **Install the host agent and notifier:**
   - Linux:
     ```sh
     sudo deploy/linux/agent/install-agent.sh --host web-01 --pub signing.pub \
         --bin dist/v1.0.0/linux-amd64 --pack host.pack site:443:/var/www/site
     ```
   - Windows:
     ```powershell
     .\deploy\windows\agent\install-agent.ps1 -HostName web-01 -Pub .\signing.pub `
         -BinDir .\dist\v1.0.0\windows-amd64 -Pack .\host.pack `
         -Sites 'Default-Web-Site:80:C:\inetpub\wwwroot'
     ```
   Apply new packs with `wea-agent addpack -dir /var/lib/wea-agent host.pack` (Linux) or `agent.exe addpack -dir C:\ProgramData\wea-agent host.pack` (Windows), and inspect state with `agent status`.
5. **Configure Telegram & optional Ollama:** Create one Telegram bot per host with `@BotFather`, add it to your operator chat, and place `WEA_TELEGRAM_BOT_TOKEN`, `WEA_TELEGRAM_CHAT_ID`, `WEA_TELEGRAM_ALLOW_USER_IDS` (and optionally `WEA_OLLAMA_ENDPOINT`, `WEA_OLLAMA_MODEL`, `OLLAMA_API_KEY`) in `/etc/wea-agent/notify.env` (Linux) or `C:\ProgramData\wea-agent\notify.env` (Windows).
6. **Optional Fleet Watcher:** Install on a separate Linux host with `deploy/linux/watch/install-watch.sh`, mint a one-time token per host (`wea-watch token`), copy `ca.crt`, and enroll hosts with `--watch-url` / `--watch-ca`.

### Upgrades, Backup & Uninstall

- **Atomic hash-verified upgrades with automatic rollback:**
  - `deploy/linux/upgrade-frontdoor.sh --sha256-frontdoor HEX [--sha256-attach HEX] --bin DIR` (`--rollback`; `--restart` after a package upgrade; updates the agent's integrity record for `binary:frontdoor,binary:attach`)
  - `deploy/linux/agent/upgrade-agent.sh --sha256 HEX --bin DIR` or `--manifest SHA256SUMS --release-pub release.pub` (`--rollback`, `--restart`); `wea-agent upgrade -manifest SHA256SUMS` also records the front door and attach programs listed in the signed manifest
  - `deploy/windows/upgrade-frontdoor.ps1` / `deploy/windows/agent/upgrade-agent.ps1` (`-Rollback`)
  - `deploy/linux/watch/upgrade-watch.sh --sha256 HEX --bin DIR` (`--rollback`)
- **Backup & restore:**
  ```sh
  agent backup  -dir /var/lib/wea-agent -out /path/to/backup
  agent restore -dir /var/lib/wea-agent -from /path/to/backup
  ```
- **Clean uninstall:** `deploy/linux/uninstall.sh [--purge]`, `deploy/linux/agent/uninstall-agent.sh [--purge]`, `deploy/windows/uninstall.ps1`, and `deploy/windows/agent/uninstall-agent.ps1` restore original web-server bindings and remove firewall/egress rules.

</details>

<details>
<summary><strong>Repository layout</strong> (click to expand)</summary>

```text
cmd/            agent, attach, center, frontdoor, packsign, packsnap, watch
internal/
  agent/        case engine, pack apply, containment, patching, posture/codefix wiring, backup/restore, wire/
  attach/       Linux nftables tproxy/guard plans, Windows IIS/HTTP.sys & listen-line moves, bypass supervisor
  build/        build version stamping
  case/         case state machine, transition table, and action/release catalog
  center/       mTLS certificate authority, one-time enrollment tokens, and store (used by watch)
  checks/       read-only scheduled security, persistence, drift, and script-hash checks
  codefix/      secret masking, unified-diff validation, per-language deny-lists, syntax checks, templates, rollback
  dbaudit/      read-only audit log readers (PostgreSQL, MySQL, MariaDB, SQL Server, SQLite, Oracle)
  egress/       nftables / Windows Firewall egress plans and Linux systemd permission profiles
  execfeed/     read-only auditd (Linux) and Sysmon (Windows) exec/connect/file event readers
  frontdoor/    HTTP/1.1 & HTTP/2 parser/re-writer, normalizer, matcher, caps, auth, sessions, ring & hit queue
  notify/       Telegram long-poll, digest/pacing/escalation, Ollama client wiring, watcher heartbeats
  pack/         ed25519 signed pack format, verify-before-parse, validation, keyring store; signer/ (workstation-only)
  posture/      read-only site/config posture scanner and reversible edge/permission/ACL/config fix plans
  service/      Windows service lifecycle, capped log rotation, and Windows Job Object resource caps
  sitefs/       root-pinned, symlink-safe, FIFO-safe file operations for attacker-writable site trees
  snapshot/     package inventory parsing, advisory feeds (KEV/Debian/USN/CSAF/MSRC), vpatch drafting
  summary/      Ollama summary client and strict output screening
  telegram/     plain-text notice composition and one-time callback button IDs
  watch/        fleet watcher roster, silence detection, and watcher Telegram alerts
packs/          built-in detection rule pack (packs/rules/core.json) and test corpora
deploy/         systemd units, preflight, guided setup wizards (setup.sh/setup.ps1), install/upgrade/uninstall scripts
packaging/      native Linux (.deb/.rpm, nfpm.yaml) and Windows (.msi, wea.wxs for wixl) package definitions
scripts/        release.sh, package-linux.sh, package-windows.sh, publish-windows.sh
docs/           release.md, runbook.md, keys.md, siem.md, load-balancers.md, assets/ (brand wordmarks)
.github/        CI workflows (vet, race tests, Windows tests, govulncheck, reproducible release build, weekly vuln scan)
SPEC.md         behavioral specification
SECURITY.md     security policy and vulnerability reporting
CHANGELOG.md    release history
LICENSE         GNU Affero General Public License v3.0
```

</details>

---

## Documentation

- [`SPEC.md`](SPEC.md) — Complete behavioral and protocol specification
- [`deploy/README.md`](deploy/README.md) — Linux & Windows deployment, native packages, sandboxing, IPv6, and upgrades
- [`deploy/linux/agent/README.md`](deploy/linux/agent/README.md) — Agent installation, auditd rules, and sandbox verification
- [`deploy/linux/watch/README.md`](deploy/linux/watch/README.md) — Standalone Fleet Watcher setup and enrollment
- [`packs/README.md`](packs/README.md) — Detection rule pack format, categories, and test corpora
- [`docs/siem.md`](docs/siem.md) — Event files for a SIEM: fields and forwarder configuration
- [`docs/load-balancers.md`](docs/load-balancers.md) — Behind AWS load balancers, Cloudflare or another proxy: trusted hops, PROXY protocol
- [`docs/runbook.md`](docs/runbook.md) — Day-2 incident response and operator runbook
- [`docs/keys.md`](docs/keys.md) — Secret inventory and signing-key rotation procedures
- [`docs/release.md`](docs/release.md) — Reproducible builds, Authenticode signing, and release verification
- [`docs/BRAND.md`](docs/BRAND.md) — Brand identity, logo usage, color palette, and naming guidelines
- [`SECURITY.md`](SECURITY.md) — Security reporting policy
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — How to build, test, and contribute
- [`CLA.md`](CLA.md) — Contributor License Agreement
- [`CHANGELOG.md`](CHANGELOG.md) — Release history

---

## License & Commercial

### Open Source (GNU AGPLv3)

**WAF.ad** is free and open-source software licensed under the **GNU Affero General Public License v3.0** — see [`LICENSE`](LICENSE) for the full text.

You are free to deploy, study, audit, modify, and contribute to WAF.ad under the terms of the AGPLv3, including on production internet-facing web servers. If you modify WAF.ad and offer it as a hosted or managed network service, AGPLv3 requires making your corresponding source code available under the same license.

### Contributing

Contributions are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) explains how to build, test, and send a change. Because WAF.ad is offered under both the AGPLv3 and commercial licenses, every contribution is made under the [Contributor License Agreement](CLA.md): you keep the copyright in your work and grant the maintainer the right to license it under both.

### Commercial Licensing

If you need:
- **A commercial licence** without AGPLv3 copyleft obligations (e.g., OEM embedding, managed security services, or proprietary integrations), or
- **Support or custom detection packs** from the maintainer, by arrangement,

visit **[waf.ad](https://waf.ad)** to get in touch.
