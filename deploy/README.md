# Deploying the front door

This directory puts the front door of `SPEC.md` section 6 in front of a site's
web port and takes it out again. Two programs do the work:

- `frontdoor` (`cmd/frontdoor`): the reverse proxy. Its only configuration is
  the signed pack.
- `attach` (`cmd/attach`): the redirect, its removal, and the bypass
  supervisor of section 6.4. It runs `ip`, `nft`, `appcmd.exe` and `netsh.exe`
  as separate arguments, never through a shell.

Build both with the release script, on the tagged commit (`docs/release.md`).
It stamps the version, so `frontdoor -version` prints the tag and not `dev`:

    scripts/release.sh v1.0.0
    # dist/v1.0.0/linux-amd64/  dist/v1.0.0/linux-arm64/  dist/v1.0.0/windows-amd64/

Give the directory of the host's target to the install scripts (`--bin`,
`-BinDir`) where the examples below say `out/linux` or `out\windows`.

The operator supplies the signed pack and the public key. Nothing here creates
or holds a signing key.

## Health signal

The supervisor's probe sends the front door's `-health` listener the fixed
health request; **the fixed answer means the front door is up; anything else,
or nothing in time, is a missed probe.** A connection that is only accepted is
not an answer.

| Platform | The supervisor probes | Why |
| --- | --- | --- |
| Linux | the unix socket `-health /run/wea-frontdoor/INSTANCE/health.sock` | The socket is in the front door's runtime directory (mode 0750); the supervisor reaches it through the `wea-frontdoor` group, and the front door serves only root on it. No other local account can hold its connection slots and have the host bypassed. An install of an earlier release keeps its loopback health port until `install.sh` runs again. |
| Windows | the front door's `-health 127.0.0.1:PORT` listener | While the host is bypassed the site itself answers on the public port, so a connection there would say "up" for the wrong program. |

All are local only: `frontdoor` refuses a `-health` or transparent `-listen`
address that is not loopback or a socket path, and `attach supervise` refuses a
`-probe` that is not.

The `-health` listener opens once the pack is verified and in force, and closes
when the program exits. With `-wait-for-port` the front door then keeps trying
the public port every 250 ms. That is how a bypassed Windows host returns: the
front door is up and waiting, the supervisor sees it up for the bypass time,
moves the bindings, and the front door takes the port.

## Support matrix

The front door and agent are tested on these Linux distributions:

| Distribution | Version |
| --- | --- |
| Debian | 12 (Bookworm) |
| Ubuntu | 22.04 LTS, 24.04 LTS |
| AlmaLinux / Rocky Linux / RHEL | 9 |

Windows: Windows Server 2019 or later (build 17763+). HTTPS sites require an
English UI language (the `netsh` output parser reads English labels).

Other distributions with systemd >= 240, nftables with tproxy support, and
iproute2 may work but are not tested in CI.

## Preflight

`deploy/linux/preflight.sh` checks the host before the installer changes
anything. `install.sh` and `install-agent.sh` call it automatically; run it
directly to check a host in advance:

    sudo bash deploy/linux/preflight.sh --map 80:8080,443:8443
    sudo bash deploy/linux/preflight.sh --agent

Checks:

1. **OS and version** against the support matrix above.
2. **Required programs** on PATH: `systemctl`, `nft`, `ip`, `ss`, `awk`,
   `install`, `bash`.
3. **nftables tproxy** support (a scratch table in a temporary network
   namespace; destroyed whether it passes or not).
4. **Ports free**: every front door loopback port in `--map`, plus the health
   ports starting at `--health-port` (default 47100). An active listener on
   the public web port (`80`/`443`) is expected pre-attach state and does not
   fail preflight.
5. **SELinux, firewalld, ufw, Docker** state (warnings, not failures).
6. **systemd version** >= 240 (needed for `StateDirectory` and
   `SystemCallFilter` groups).
7. **auditd** (with `--agent`): checks that `/etc/audit/rules.d` and
   `augenrules` exist.

Exit 0: all checks passed. Exit 1: at least one named failure on standard
error. The script changes nothing on the host.

## Native OS Packages & Guided Setup Wizard

WAF.ad ships native packages for Debian/Ubuntu (`.deb`), RHEL/AlmaLinux/Rocky (`.rpm`), and Windows Server (`.msi`), while preserving the three privilege-separated binaries (`wea-frontdoor`, `wea-attach`, `wea-agent`) underneath.

Installing a package drops the binaries, hardened unit files/scripts, and setup wizard without modifying running web servers or starting services until you run the wizard.

### Building packages

Packages are built from a release directory (`scripts/release.sh`) during
release signing, after the Windows programs are Authenticode-signed; see
`docs/release.md`. Each is also listed in the signed `SHA256SUMS`.

- **Linux `.deb` and `.rpm`** (`scripts/package-linux.sh`, `packaging/nfpm.yaml`).
  nFPM is pinned in the script and run with `go run`, so this works on Linux
  and macOS with only Go installed. Every file carries the tag commit's time,
  so the same tag gives the same bytes:
  ```sh
  scripts/package-linux.sh --version v1.0.0 --dist dist/v1.0.0 [--format deb|rpm|all]
  ```
  A pre-release `v1.0.0-rc.7` is versioned `1.0.0~rc.7`, so `1.0.0` upgrades it.
  The programs go to `/usr/local/bin` (as `install.sh` puts them), the units
  to `/etc/systemd/system`, and the deploy scripts with the wizard and the
  release's `telemetry.pub` to `/usr/share/web-edge-agent`. The signed
  manifest lists `rules-auto.pub` too: download it with `SHA256SUMS` and
  `SHA256SUMS.sig` and keep the three in one directory for `wea-setup`. Installing creates the service accounts and
  directories and starts nothing. Upgrading through the package manager
  replaces the files but restarts nothing: the services keep running the
  previous programs until `sudo wea-setup --upgrade --manifest SHA256SUMS
  --release-pub release.pub`, which verifies the release, restarts the
  front doors one at a time, the supervisor, the agent and the notifier,
  checks each, and records the new programs.
  Removing the package detaches the front door and removes the agent's
  nftables tables; purging keeps `/var/lib/wea-agent` while quarantine or
  hold files remain.

- **Windows `.msi`** (`scripts/package-windows.sh`, `packaging/windows/wea.wxs`),
  built with `wixl` (msitools) on macOS or Linux. The script refuses
  unsigned programs; the `.msi` is then Authenticode-signed itself:
  ```sh
  scripts/package-windows.sh --version v1.0.0 --dist dist/v1.0.0
  ```
  It installs the release into `C:\Program Files\wea\package\` (programs,
  `packsign.exe`, `setup.ps1`, the deploy scripts, the signed
  `SHA256SUMS`, and the release's `telemetry.pub` and `rules-auto.pub`) and starts nothing; `msiexec /i web-edge-agent-1.0.0-x64.msi /qn`
  installs silently. Then run `setup.ps1` from that folder as Administrator:
  it copies the programs to `C:\Program Files\wea\` through `install.ps1`
  and `install-agent.ps1`, which keep their hash records and `.prev`
  rollbacks, so repairing the package never puts an older agent back.
  Windows Installer compares three version fields: `v1.0.0-beta.1` is
  `1.0.1`, `v1.0.0-rc.1` is `1.0.501`, `v1.0.0` is `1.0.999`, and
  `v1.0.1-beta.1` is `1.0.1001`. Each newer
  `.msi` replaces the older one; a full uninstall runs
  `setup.ps1 -Uninstall` first, which detaches and removes the services.

### Guided setup wizard (`wea-setup` / `setup.sh` / `setup.ps1`)

Both `deploy/linux/setup.sh` (installed as `wea-setup`) and `deploy/windows/setup.ps1` support interactive wizard mode and non-interactive automation (`--non-interactive` / `-NonInteractive` plus `--config` / `-ConfigFile`).

The wizard:
1. **Auto-detects** installed web servers (`nginx`, `apache2`/`httpd`, `caddy`, `tomcat` on Linux; IIS sites + `LocalMachine\My` TLS cert thumbprints or Apache/nginx on Windows), active HTTP/HTTPS ports, document roots, and TLS cert/key paths (including `/etc/letsencrypt/live/...`). Run `--detect-only` (`-DetectOnly`) to inspect without making changes.
2. Guides you through **Mode 0 (Approve)** vs **Mode 1 (Auto + rollback)** (while keeping the signed pack's `auto-sites` authoritative), **Telegram** (`WEA_TELEGRAM_BOT_TOKEN`, `WEA_TELEGRAM_CHAT_ID`, `WEA_TELEGRAM_ALLOW_USER_IDS`), optional **Ollama** (`WEA_OLLAMA_ENDPOINT`, `WEA_OLLAMA_MODEL`, `OLLAMA_API_KEY`), and importing `host.pack` + `signing.pub`. Release verification is the default: pass `--manifest SHA256SUMS --release-pub release.pub` (`-Manifest`/`-ReleasePub`), or `--unverified` (`-Unverified`) for a build of your own (see "Verifying a release" in `docs/release.md`).
3. Performs a **quiet, ordered startup**: attaches `frontdoor` + `attach`, writes `agent.json` with loopback HTTP health probes, enforces strict `notify.env` permissions (`0640 root:wea-notify` on Linux; `SYSTEM`/Administrators/`NT SERVICE\wea-notify` on Windows), accepts self-integrity (`integrity -accept`), verifies local HTTP/HTTPS health + `agent status`, and starts `wea-notify` **only after** all checks pass.
4. Supports clean `--upgrade` (`-Upgrade`) and `--uninstall` (`-Uninstall`).

```sh
# Linux (after installing .deb or .rpm):
sudo wea-setup                         # interactive wizard
sudo wea-setup --detect-only --json    # inspect host without changes
sudo wea-setup --upgrade --manifest SHA256SUMS --release-pub release.pub   # verify, restart in order, record
sudo wea-setup --uninstall             # cleanly detach & remove
```

```powershell
# Windows (elevated PowerShell, after installing .msi):
& "C:\Program Files\wea\setup.ps1"                  # interactive wizard
& "C:\Program Files\wea\setup.ps1" -DetectOnly      # inspect host without changes
& "C:\Program Files\wea\setup.ps1" -Upgrade -Manifest .\SHA256SUMS -ReleasePub .\release.pub   # verify, upgrade & record
& "C:\Program Files\wea\setup.ps1" -Uninstall       # cleanly detach & remove
```

## Linux

Prerequisites: systemd, `nftables` and `iproute2`. Minimal and cloud images
often ship without `nftables` (`apt-get install nftables`); both installers
stop with "nft is not installed" until it is present. `ip rule .. ipproto tcp`
reads the protocol name from `/etc/protocols` (package `netbase` on Debian and
Ubuntu, `setup` on RHEL); a container image without it fails the attach with
`Invalid "ipproto" value`.

    sudo deploy/linux/install.sh --host web-01 --pack host.pack --pub signing.pub \
        --bin out/linux --tls 443:/etc/ssl/site.crt:/etc/ssl/private/site.key \
        --key-group ssl-cert 80:8080,443:8443

    sudo deploy/linux/uninstall.sh               # reads the stored map
    sudo deploy/linux/uninstall.sh --purge       # also removes /var/lib/wea-attach, accounts, groups

The map is `PUBLIC:FRONTDOOR[,..]`: each public web port and a free loopback
port for its front door. `attach print -map ...` shows every command and the
nftables ruleset without running anything, on any platform.

Units:

- `wea-frontdoor@PORT.service`: one front door per public port, in transparent
  mode, as the `wea-frontdoor` account. `AmbientCapabilities` and the bounding
  set are `CAP_NET_ADMIN CAP_NET_BIND_SERVICE` and nothing else;
  `NoNewPrivileges`, `ProtectSystem=strict`, state in
  `/var/lib/wea-frontdoor/PORT` (`StateDirectory`). Caps and sandbox: see
  below.
- `wea-frontdoor@PORT-v6.service`: the same unit on `[::1]`, for each public
  port the web server holds on IPv6 (see IPv6 below). State in
  `/var/lib/wea-frontdoor/PORT-v6`.
- `wea-attach.service`: `attach attach` at start (the rules do not survive a
  reboot), then `attach supervise`. Notices are JSON lines in the journal:
  `journalctl -u wea-attach.service -o cat`.
- `wea-frontdoor.target`: groups them. Both services are `PartOf` it.
- `wea-attach-guard.service` and `wea-attach.service.d/10-fail-closed.conf`:
  written by `install.sh` on a fail-closed host only (see "Fail closed at
  boot" below).

`PartOf`, not `BindsTo`: a front door that crashes must not stop the
supervisor, because the supervisor is what acts on the crash.

Operator return from `bypassed_until_operator`: `systemctl restart
wea-attach.service`. It attaches again and gives the front door the bypass time
to answer.

Not done by `install.sh`:

- Reading the key. The front door reads the certificate key where the web
  server keeps it; `--key-group` adds one group that may read it.

### Caps and sandbox

SPEC.md section 16. `wea-frontdoor@.service` has `MemoryMax=512M`,
`MemorySwapMax=0` and `CPUQuota=50%`; `wea-attach.service` has `MemoryMax=128M`
and `CPUQuota=25%`, which `nft` and `ip` share. A front door at its memory cap
is killed by the kernel inside its own group, `Restart=always` starts it one
second later, and the supervisor acts in between as for any crash.

The front door reads what the internet sends, so its unit is fenced more than
the root agent's. Both units carry: `ProtectKernelTunables`,
`ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`,
`ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`,
`RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`,
`MemoryDenyWriteExecute`, `SystemCallArchitectures=native`,
`SystemCallFilter=@system-service` with `SystemCallErrorNumber=EPERM`, and
`RestrictAddressFamilies` (the front door: `AF_INET AF_INET6 AF_UNIX`, no
netlink; the supervisor adds `AF_NETLINK` for `nft` and `ip`). The front door's
filter also refuses `@privileged` and `@resources`.

`systemd-analyze security`, systemd 252 (Debian 12), lower is less exposed:

| Unit | Exposure |
|---|---|
| `wea-frontdoor@80.service` | 1.7 OK |
| `wea-attach.service` | 1.9 OK |
| `wea-agent.service` | 6.3 MEDIUM |

`go test ./deploy/linux` pins each line (`TestUnitSandbox`,
`TestAttachUnitSandbox`); `TestSystemdContainer` reads the scores from a real
systemd and fails when either unit is above the agent.

A line that turns out to stop the front door on some host shows in the journal
as "Operation not permitted" from the program, or as a `SECCOMP` audit line.
Take the one line out with a drop-in
(`/etc/systemd/system/wea-frontdoor@.service.d/`) rather than editing the
unit, and report it.

### Fail closed at boot

The redirect table and the routing rules do not survive a reboot, and the web
server is a unit that starts on its own. Without more, a fail-closed host
would answer unfiltered from the moment the web server is up until
`attach attach` has run, and for good when `attach attach` fails. On a
fail-closed install (`fail-mode.json` says `closed`) `install.sh` therefore
writes:

- `/etc/wea-frontdoor/boot-guard.nft` (`attach guard -map .. -fail-closed`
  prints it): the table `inet wea_attach_guard` with one rule,
  `iifname != "lo" tcp dport { PORTS } drop`, in the prerouting hook before
  every other table. IPv4 and IPv6. Loopback passes.
- `wea-attach-guard.service`: loads that file with `nft -f` before the network
  comes up (`DefaultDependencies=no`, `Before=network-pre.target`,
  `WantedBy=sysinit.target`, after `nftables.service` so a host ruleset that
  starts with `flush ruleset` does not remove it). `install.sh` enables it
  and does not start it: on a running host the attach is what closes or
  filters the port.
- `wea-attach.service.d/10-fail-closed.conf`: `Before=` the service units of
  the pack's `unit_map` (`attach site-units` prints them), so the web server
  starts after the redirect was loaded. Units named `ssh*`, `wea-*`,
  `systemd-*`, `dbus*` and `init*` are never ordered. A pack whose `unit_map`
  names no service unit gets no `Before=` line and the installer says so; the
  guard alone then keeps the port closed.

`attach attach` removes the guard in the nft transaction that loads the
redirect table, so there is no moment with neither. An `attach attach` that
fails with `-fail-closed` loads the guard itself (a first install, or a host
whose tables were flushed) and its error says so:
`fail closed: the public port is closed by the table wea_attach_guard until an
attach succeeds`. If the guard cannot be loaded either, the error says the
port may be open. `wea-attach.service` has no start limit
(`StartLimitIntervalSec=0`): it tries again every second for as long as the
attach fails. `attach detach` and `uninstall.sh` remove the guard, the unit
and the drop-in. A fail-open install removes them too.

What the operator sees on a fail-closed host whose attach fails: the site
does not answer from outside, `systemctl status wea-attach.service` is
`activating (auto-restart)`, and `journalctl -u wea-attach.service` has the
reason. `nft list table inet wea_attach_guard` shows the guard. To open the
port by hand against the fail mode: `nft delete table inet wea_attach_guard`
(the next failed attach loads it again), or reinstall with `--fail-open`.

Limits:

- A unit of `unit_map` that is itself ordered before `network.target` would
  make an ordering cycle with `wea-attach.service`; systemd then drops one
  start job and says so in the journal at boot. The guard still holds the
  port closed.
- Anything that flushes the whole nftables ruleset after boot
  (`nft flush ruleset`, `systemctl restart nftables`) removes the guard and
  the redirect alike. The agent's attachment-drift check reports the missing
  redirect; restarting `wea-attach.service` loads it again.

### IPv6

IPv6 is protected like IPv4, and `install.sh` decides it from the host, not
from a flag. It reads the web server's IPv6 listeners with `ss -ltn6`. nginx,
Apache and Caddy on Debian listen on `[::]` by default.

| The web server holds the public port on | `install.sh` |
| --- | --- |
| `[::]`, `*` (one socket for both families) or `[::1]` | writes `/etc/wea-frontdoor/PORT-v6.env` (`LISTEN=[::1]:FRONTDOOR`, `BACKEND=[::1]:PORT`), enables `wea-frontdoor@PORT-v6.service`, puts `-ipv6` in `ATTACH_ARGS` of `attach.env` and the instance's health listener in `PROBE` |
| no IPv6 address | sets up IPv4 only and says so |
| one IPv6 address that is not `::1`, and not `::1` | stops before anything changes. The front door reaches the web server on loopback; make the web server listen on `[::]`, or on `[::1]` as well |

With `-ipv6` the redirect table carries the IPv6 rule beside the IPv4 one, and
the bypass table limits IPv6 sources as well. On a fail-closed pack a stopped
IPv6 front door leaves the IPv6 port closed, as for IPv4. The supervisor
probes every front door; on a fail-open pack one that stays down bypasses the
host for both families.

`--no-ipv6` is only for a host that has no IPv6 at all. It is accepted when
`ip -6 addr` shows no address, and refused when the host has an IPv6 address
and the web server holds a public port on IPv6, because that port would be
reached unfiltered. A host where the port is held on IPv6 but `::1` is missing
is refused without the flag, for the same reason.

Things to know:

- **Run `install.sh` again when the web server's listen addresses change.** A
  web server that starts to listen on IPv6 after an IPv4-only install is
  reached unfiltered over IPv6 until then (on a fail-closed pack the port is
  closed over IPv6 instead). An install after the web server dropped IPv6
  stops and removes the IPv6 front door.
- A new pack: the agent reloads `wea-frontdoor@PORT.service`. The drop-in
  `wea-frontdoor@PORT-v6.service.d/reload.conf` (`ReloadPropagatedFrom`) makes
  that reload reach the IPv6 front door.
- The IPv6 front door has its own state directory, so its own hit queue and
  operator socket. `deploy/linux/agent/install-agent.sh` names
  `/var/lib/wea-frontdoor/PORT/hits` for a site: **requests refused over IPv6
  are refused at the front door, but the agent does not read that queue yet
  and opens no case for them.**
- `uninstall.sh` runs `attach detach -ipv6` whatever the install set up, checks
  that neither table and no routing rule of either family is left, and stops
  and removes the `PORT-v6` instances with the others.

## Windows

    .\deploy\windows\install.ps1 -Site "Default Web Site" -HostName web-01 `
        -Map 80:8080 -Pack .\host.pack -Pub .\signing.pub -BinDir .\out\windows

    .\deploy\windows\uninstall.ps1

For an HTTP.sys site (IIS). `install.ps1` records, starts the front door and
waits for its health listener, moves the bindings, then starts the supervisor;
its header explains the order. `uninstall.ps1` stops the front door, runs
`attach detach`, and stops with a non-zero status if the host does not match
the record afterwards (`attach detach` exits 3 on drift).

- The front door runs as one Windows service per public port,
  `wea-frontdoor-PORT`, with `-forward-header`. The site must trust loopback
  as a forwarding hop or its own logs name `127.0.0.1` (section 6.3).
- The supervisor runs as the service `wea-attach-supervise`, as SYSTEM, and
  writes its notices to `%ProgramData%\wea\supervisor.jsonl`. It does not
  depend on the front door services: it has to run when they do not.
- `record.json` is the record; `record.json.move` holds the port map while the
  site is attached. `attach record` never overwrites a record.
- The service manager starts a service again one second after it ends by
  itself, every time (see "Windows services, accounts and logs" below). The
  supervisor needs three missed probes, three seconds, to call the front door
  down, so a front door that only crashed is usually back before the host is
  bypassed or closed.

Limits to know before using it on a real site:

- **HTTPS needs the site's certificate**: from the certificate store with
  `-TlsThumbprint 'PORT=THUMBPRINT'` (the key stays in the store, section
  6.3), or as PEM files with `-Tls 'PORT=CERT|KEY'`. Either way `install.ps1`
  gives the account of that port's front door read access to that key and to
  nothing else, lists what it gave (`key-grants.txt`, `tls-file-grants.txt`)
  and `uninstall.ps1` takes exactly that away. An https port without either
  option is refused instead of broken.
- The `netsh` parser reads the English labels. On another display language no
  certificate binding is found and an https site is refused, not half moved.
- Bindings with Server Name Indication or the central certificate store are
  refused by the record's own check.
- A new pack is read on `sc.exe control wea-frontdoor-PORT paramchange`,
  which the front door takes as SIGHUP is taken on Linux: the pack is
  verified and put in force without a restart, and a pack that does not
  verify leaves the one in force. The agent sends it after `agent addpack`.

### Windows services, accounts and logs

`Get-Service wea-*` shows the product on a host: `wea-frontdoor-PORT` (one
per public port), `wea-attach-supervise`, `wea-agent` and `wea-notify`. The
uninstall scripts remove them. There is no `wea-*` scheduled task; the tasks
of an install from before this layout are removed by the install scripts and
by the uninstall scripts.

| Service | Account | May write |
| --- | --- | --- |
| `wea-frontdoor-PORT` | `NT SERVICE\wea-frontdoor-PORT` | `%ProgramData%\wea\state\PORT`, `%ProgramData%\wea\logs\wea-frontdoor-PORT` |
| `wea-attach-supervise` | SYSTEM | the site's bindings, `%ProgramData%\wea` |
| `wea-agent` | SYSTEM | `%ProgramData%\wea-agent`, and what the pack's controls need |
| `wea-notify` | `NT SERVICE\wea-notify`, or the dedicated account of `-NotifierAccount` | `%ProgramData%\wea-agent\logs\wea-notify`, and the directory `WEA_NOTIFY_STATE_DIR` names |

Accounts. `NT SERVICE\NAME` is the account Windows keeps for the service
NAME alone: no password, no profile to manage, and a SID that depends only
on the name. The front door parses what an attacker sends, so its account is
on no access list of the notifier or the agent: not on `notify.env` (bot
token, Ollama key, watcher enrollment token) and not on the agent's pipes.
The notifier's account is on no access list of the front door's data
directory, so it cannot write the hit queue. Nothing is given to LOCAL
SERVICE, which other programs on a host share; the entries an older install
gave it are removed. `install-agent.ps1` refuses a notifier account that is a
front door's (the SIDs are compared), before it changes anything. The front
door and the notifier keep one privilege, the one every process needs to
walk a path (`sc.exe qprivs NAME`).

Recovery. Every service is started again one second after it ends by itself
(`sc.exe qfailure NAME`): the three recovery actions are all "restart after
1000 ms" and the last one repeats, so there is no limit on the number of
restarts, and a service that ends with an error status counts like one that
dies. `-wait-for-port` is unchanged: the front door service is "running" as
soon as its process is up and it keeps trying the public port itself, so a
bypassed host returns as before. `wea-notify` depends on `wea-agent` and
starts after it. Start type and delay are the service manager's to change
(`sc.exe config NAME start= delayed-auto`).

Caps (SPEC.md section 16). A Windows service has no memory or CPU setting.
`install.ps1` writes `WEA_MEMORY_MAX=536870912` and `WEA_CPU_QUOTA=50` to the
`Environment` value of each front door service's registry key, and the front
door puts itself in a job object with them when it starts
(`internal/service/limits_windows.go`): a cap on the memory the process may
commit, and a hard CPU cap of half of one processor. Its log has the line
`resource caps in force`, or `the resource caps are NOT in force` with the
reason, in which case it runs without them. A front door that asks for
memory past the cap is refused, ends with "out of memory" (in
`frontdoor.log.crash`, copied to the log at the next start), and the service
manager starts it again after one second. Check on a host:

    reg query HKLM\SYSTEM\CurrentControlSet\Services\wea-frontdoor-80 /v Environment
    findstr /c:"resource caps" C:\ProgramData\wea\logs\wea-frontdoor-80\frontdoor.log

The supervisor has no cap on Windows. **The job object has been compiled and
vetted for Windows and its arithmetic tested; it has not run on a Windows
host.** The check on a host (a front door forced past 512 MiB is ended and
restarted) is still to be done.

Logs. A service has no console and Windows has no journal for it, so every
program is started with `-log-file`:

| File | Program | Cap |
| --- | --- | --- |
| `%ProgramData%\wea\logs\wea-frontdoor-PORT\frontdoor.log` | the front door of that port | 20 MiB |
| `%ProgramData%\wea\logs\wea-attach-supervise\attach.log` | the supervisor's own messages | 20 MiB |
| `%ProgramData%\wea\supervisor.jsonl` | the supervisor's notices, read by the agent | 2 MiB |
| `%ProgramData%\wea-agent\logs\wea-agent\agent.log` | the agent | 20 MiB |
| `%ProgramData%\wea-agent\logs\wea-notify\notify.log` | the notifier | 20 MiB |

Retention: a log is two files, `NAME` and `NAME.1`, each at most half the
cap. When `NAME` is full it becomes `NAME.1` and the `NAME.1` before it is
deleted. So a log never holds more than its cap on disk, at least the newest
half of the cap is always there, and older lines are gone; nothing is kept
by age. Every line carries the UTC time. `NAME.crash` holds what the Go
runtime printed when the program last died (a panic); it is emptied at each
start after its text was copied into the log, so it holds one run's output
at most. A front door that refuses its pack writes the reason to its log and
ends; the service manager starts it again, and the log says why each time
until the pack is replaced. The service manager's own record of starts and
failures is in the System event log, source "Service Control Manager".

From an install that used scheduled tasks: run `uninstall.ps1`, then
`install.ps1` and `install-agent.ps1` of this release. The record, the pack,
the cases and `notify.env` stay. `install-agent.ps1` moves what `notify.env`
names for the notifier (`WEA_NOTIFY_STATE_DIR`, `WEA_WATCH_CA`) to the new
account. `upgrade-agent.ps1` alone is not enough for that step and says so.

`deploy\windows\test\Test-Services.ps1` is the acceptance test of this
layout, for a test host or a Windows runner after both install scripts. It
starts a process as the front door's account and as the notifier's (through
the service manager, by replacing the service's command line for one start)
and checks what each is denied; checks that `install-agent.ps1` refuses the
front door's account; starts a front door with an unverifiable pack and
reads the reason from its log; kills the front door, measures the time until
it answers its health request again (at most 5 s), and repeats the kill
`-Crashes` times (default 1000). It writes every check and the measured
times to `-Out` as JSON. `-AfterUninstall` checks that no `wea-*` service
and no `wea-*` task is left. It stops services for up to a minute each, so
it is for a test host.

## Upgrading

A new build replaces one program at a time. The pack, the keyring, the cases
and the attachment record are data and are not touched by an upgrade.

On the build host, print the hash of what was built. Carry that value to the
host by another path than the file (read it aloud, paste it into the terminal):
it is what tells the host that the file it received is the file that was built.

    sha256sum out/linux/agent out/linux/frontdoor
    Get-FileHash -Algorithm SHA256 out\windows\agent.exe, out\windows\frontdoor.exe

### The agent and its notifier

    sudo deploy/linux/agent/upgrade-agent.sh --sha256 HEX --bin out/linux
    .\deploy\windows\agent\upgrade-agent.ps1 -Sha256 HEX -BinDir .\out\windows

The script, in order:

1. Hashes the new file and compares it with `HEX`. Another hash: exit 1,
   nothing changed.
2. Copies the file beside the installed program, hashes the copy again, and
   runs the copy once (`status`) to see that it starts on this host.
3. Keeps the installed program as `wea-agent.prev` (`agent.exe.prev`) and puts
   the copy in its place.
4. Restarts the agent, then the notifier (the notifier connects to the
   agent's socket).
5. Checks: both services active, the same main processes before and after the
   settle time (`--settle`, default 10 seconds), and `status` answering.
6. If the check fails: puts the previous program back, restarts both, checks
   again.

| Exit | Meaning |
| --- | --- |
| 0 | Upgraded, or the installed program already has that hash. |
| 1 | Refused before anything changed: wrong or missing hash, a file that does not run here. |
| 3 | The new program failed the check. The previous one is installed and running again. |
| 4 | The previous program does not pass the check either. The journal (`journalctl -u wea-agent -u wea-notify`; Windows: `logs\wea-agent\agent.log` and `logs\wea-notify\notify.log` in the data directory) says why. |

`upgrade-agent.sh --rollback` (`-Rollback`) changes the installed and the kept
program over at a later time, for a fault that shows only after the settle
time. A second `--rollback` changes them back.

The site and the front door do not depend on these two services. While they
restart, front-door hits wait in the hit queue and notices wait in the outbox;
an armed action that would have run in those seconds runs when the agent reads
the queue again.

The script replaces the program only. When a release changes a unit file or
the audit rules, run `install-agent.sh` again with the same arguments: it is
safe to repeat. On Linux the script loads the audit rules again after the
swap, because a rule that names an executable is tied to the file that was
there when the rule was loaded.

### The front door and its supervisor

    sudo deploy/linux/upgrade-frontdoor.sh --sha256-frontdoor HEX [--sha256-attach HEX] --bin out/linux
    .\deploy\windows\upgrade-frontdoor.ps1 -Sha256Frontdoor HEX [-Sha256Attach HEX] -BinDir .\out\windows

Either or both hashes may be given. When only one is given, only that program
is replaced. The front door is in the data path, so its upgrade is a restart
of the front door and nothing else. **Do not detach first, do not stop the
supervisor and do not stop `wea-frontdoor.target`** (the target takes the
supervisor down with it). Detaching would serve the site unfiltered for the
whole upgrade. What a restart costs is what section 6.4 of `SPEC.md` says a
front door failure costs, for the second or two the restart takes:

- A **fail-closed** site is unreachable for that time. Connections are
  refused; nothing is served unfiltered.
- A **fail-open** site is bypassed if the restart outlasts the supervisor's
  missed probes: requests reach the web server unfiltered until the supervisor
  puts the redirect back. The supervisor's journal has a bypass notice and a
  return notice when that happened.

The script, in order:

1. Hashes each new file and compares it with the given `HEX`. Another hash:
   exit 1, nothing changed.
2. Copies each file beside the installed program, hashes the copy again, and
   runs a self-test: `frontdoor -version` must exit 0; `attach print -map …`
   and (when a pack is installed) `attach fail-mode` must exit 0.
3. Keeps each installed program as `.prev` and puts the copy in its place.
4. When the front door program changed, restarts its instances one at a time,
   then the supervisor. When only the attach program changed, restarts only
   the supervisor.
5. Checks: every front door instance active, the same main processes before
   and after the settle time (`--settle`, default 5 seconds), the supervisor
   active, and no unmatched bypass notice in its journal.
6. If the check fails: puts the previous programs back, restarts everything,
   checks again.

| Exit | Meaning |
| --- | --- |
| 0 | Upgraded, or the installed programs already have those hashes. |
| 1 | Refused before anything changed: wrong or missing hash, a file that does not run here. |
| 3 | The new programs failed the check. The previous ones are installed and running again. |
| 4 | The previous programs do not pass the check either. The journal (`journalctl -u 'wea-*'`; Windows: the log directory) says why. |

`upgrade-frontdoor.sh --rollback` (`-Rollback`) changes the installed and the
kept programs over at a later time, for a fault that shows only after the
settle time. A second `--rollback` changes them back.

## Signing-key rotation drill

Run this on test hosts before a real key has to change. It shows that a host
refuses a pack signed by a key it does not know, that one tap accepts the new
key, and where this build stops. The private keys stay on the workstation the
whole time; only `.pub` files go to a host. `N` is the sequence number in
force (`wea-agent status`).

1. **Keygen**, on the workstation:

       packsign keygen -key signing-new.key -pub signing-new.pub

2. **Sign with the new key**: the same rule and site files as the pack in
   force, the next sequence number.

       packsign sign -key signing-new.key -rule rule.json -site site.json \
           -sequence N+1 -expires 2027-06-01T00:00:00Z -out host-new.pack
       packsign verify -pub signing-new.pub -host web-01 -pack host-new.pack

3. **Offer it to the host.** It is refused, and that is the drill's first
   result:

       sudo wea-agent addpack -dir /var/lib/wea-agent host-new.pack
       # pack refused, the pack in force stays in force: ... key <id>
       wea-agent status -dir /var/lib/wea-agent     # sequence still N, one more needs_help

   The key id is the SHA-256 of the public key. A `needs_help` case for the
   waiting key reaches Telegram with the same id on a `signing key:` line,
   above the accept button.

4. **Accept via the button.** Compare the `signing key:` id in the message
   with the id `addpack` printed, then tap. The case resolves. Accepting does not apply
   the pack that brought the key.

5. **Give the front door the new public key, then offer the pack again.** The
   front door keeps one public key in its own file and reads it at every
   reload. Do both commands together and do not restart the front door
   between them: with the new key file and the old pack it would not start.

       sudo install -m 0640 -o root -g wea-frontdoor signing-new.pub /etc/wea-frontdoor/signing.pub
       sudo wea-agent addpack -dir /var/lib/wea-agent host-new.pack
       # pack N+1 is in force

   The agent copies the pack to the front door and reloads it. Check the
   front door's journal for the new sequence number and send one request that
   the pack rejects. On Windows the key file is `signing.pub` in the front
   door's data directory and the reload is
   `sc.exe control wea-frontdoor-PORT paramchange`.

6. **Retire the old key.**

   - Front door: done by step 5. It holds the new key only, so a pack signed
     by the old key no longer loads there. Show it:
     `packsign verify -pub signing-new.pub -host web-01 -pack host-old.pack`
     fails.
   - Agent: tap **Retire signing key** on the old key's `pack.new-signing-key`
     case. The agent moves the key from accepted to retired; a new pack
     signed by the retired key is refused with `ErrRetiredKey`.
   - Workstation: move `signing.key` off the workstation to wherever retired
     keys are kept, and sign from `signing-new.key` from now on.
   - Replace `/var/lib/wea-agent/signing.pub` with `signing-new.pub` too. The
     running agent does not read it again (its state file is the authority
     once it exists), but a reinstall with `--purge` starts from that file.

7. **Negative check.** Sign sequence `N+2` with the old key and offer it to a
   test host. Expected: the agent refuses it (`ErrRetiredKey`) and the front
   door refuses it at reload because the old pub file was removed. Sign
   `N+3` with the new key to verify the full path works end to end.

See `docs/keys.md` for the complete secret inventory and rotation
procedures.

## What has and has not been run

- `go test ./...`: flags, maps, the printed command lists, the Windows parsers
  and the record/attach/detach/supervise flows, all on fixtures and a recorded
  host. No program is started and no connection leaves the test process.
- `cmd/frontdoor` has one Linux-only test of the whole program in transparent
  mode on loopback (`TestTransparentLoopback`). It needs `CAP_NET_ADMIN` and is
  skipped without it. It passed in a local container with no network:

      GOOS=linux CGO_ENABLED=0 go test -c -o /tmp/w/frontdoor.test ./cmd/frontdoor
      docker run --rm --network none --cap-add NET_ADMIN -e WEA_NETNS=require \
          -v /tmp/w:/w:ro -v "$PWD:/src:ro" -w /src/cmd/frontdoor IMAGE /w/frontdoor.test

- `install.sh` and `uninstall.sh` were run in a throwaway container with
  `systemctl`, `nft` and `ip` replaced by stubs: argument checks, files, modes
  and the order of the calls were checked that way.
- `TestSystemdContainer` (`deploy/linux/deploy_test.go`) installs a
  fail-closed pack under a real systemd, with nginx as the web server and a
  client in its own network namespace. It needs docker and is skipped unless
  asked for:

      WEA_SYSTEMD=require go test ./deploy/linux -run TestSystemdContainer -v

  It passed on 2026-12-06 in a local container (Debian 12, systemd 252.39,
  kernel 7.0.11-orbstack, arm64):
  - the front door answers the client from inside the tightened unit (the
    page, and its 403 for the fixture's marked path), with
    `MemoryMax=536870912` and `CPUQuotaPerSecUSec=500ms` in force;
  - `systemd-analyze security`: front door 1.7, supervisor 1.9, agent 6.3;
  - `TestTransparentLoopback` passes when started by systemd in a unit made
    of the front door's own `[Service]` lines (same user, capabilities, caps
    and sandbox);
  - `systemd-analyze dot` has the edge `nginx.service` after
    `wea-attach.service`, and the guard is before `network-pre.target`;
  - a boot with `/usr/local/bin/wea-attach` replaced by a program that
    fails: nginx is up and answers on loopback, the client gets no answer
    on port 80, the guard table is loaded, no redirect table is, and
    systemd is still retrying after more than five failures;
  - a boot with the real program: the guard was loaded before
    `wea-attach.service` started, nginx started after the redirect was
    loaded (`critical-chain nginx.service` goes through
    `wea-attach.service`), the client is answered through the front door and
    the guard table is gone.

  **Note on bare-metal boot ordering:** The container's "boot" is a new
  systemd in a new network namespace; its network is up before systemd
  starts, so the claim that the guard is in place before the first packet
  can arrive rests on the unit's ordering (`Before=network-pre.target`), not
  on a bare-metal measurement. Not tested in containers either: a front door
  driven to its memory cap, on Linux or on Windows.
- `go test ./deploy/linux` runs both scripts against stub programs (`ss`, `ip`,
  `nft`, `systemctl`) and a temporary directory in place of the host's file
  system (`WEA_INSTALL_ROOT`, for these tests only): the IPv6 decision above,
  the `[::1]` env file and `-ipv6` in `attach.env`, and what `uninstall.sh`
  removes. On Linux with root it also runs `TestNetnsInstalledFrontDoorIPv6`:
  in a network namespace, `install.sh` with the real `ss`, `ip` and `nft`, the
  front doors started from the unit's `ExecStart` line and the env files, a
  request over IPv6 refused by a rule of the fixture pack, the IPv6 port
  closed with the IPv6 front door stopped on a fail-closed pack, and both
  tables and the IPv6 routing rules gone after `uninstall.sh`. It is skipped
  without root. It passed in a local container:

      deploy/linux/netns-in-docker.sh

  **The `PORT-v6` instance and its `ReloadPropagatedFrom` drop-in passed
  `systemd-analyze verify` (systemd 252) but have not been started by a real
  systemd, and no host has been installed with IPv6 yet.**
- `install.ps1` and `uninstall.ps1` pass the PowerShell parser and have been
  exercised on Windows Server hosts with services registered, accounts
  created, certificate-store TLS on 443, and supervisor fail-open bypass
  verified byte-identical. `go test ./deploy/windows` checks what the scripts
  hold, the parser, and the account checks of `install-agent.ps1` against
  stubbed host answers. `deploy\windows\test\Test-Services.ps1` is the deeper
  Windows host test. The fixtures in `cmd/attach/testdata` were written to the
  documented output layout (see the README there).

- The agent's deploy files (`deploy/linux/agent`): `go test ./deploy/...`
  checks the unit's sandbox lines, the audit rules for x86-64, aarch64 and
  i686, the access log check on written log lines, and the upgrade script's
  hash check, restart order and rollback against stub programs.
  `wea-agent.service` with its sandbox was loaded by systemd 252 in a
  throwaway local container (Debian 12, and Rocky 9 for `dnf`), with the
  agent built from this tree running in it, and each command the agent
  starts was run inside the same sandbox: see the table in
  `deploy/linux/agent/README.md`. `install-agent.sh`, `upgrade-agent.sh`
  (good, wrong hash, failing program, `--rollback`) and
  `uninstall-agent.sh --purge` were run there too. The audit rules were loaded
  by `auditctl -R` on test hosts (Debian 12, 2026-12-06); they use no
  `exe!=` exclusion, which auditctl 3.0.9 stores as `exe=`. `auditctl -l`
  confirmed `wea_exec`, `wea_net` and `wea_site` keys
  on each host.
  `upgrade-agent.ps1` and `install-agent.ps1` pass the PowerShell parser and
  were run on Windows test hosts on 2026-12-06.

The 2026-12-06 deployment tested the units, the PowerShell scripts, the
audit rules, and the Windows parsers against real output on all five hosts.

## Fleet watcher (SPEC 13.1)

The watcher runs on its own small Linux host, outside the hosts it watches. Its deploy files are in [`deploy/linux/watch`](linux/watch/README.md): a sandboxed unit (`wea-watch.service`: account `wea-watch`, no capability, `ProtectSystem=strict`), `install-watch.sh`, `upgrade-watch.sh` (by SHA-256, with rollback), `uninstall-watch.sh [--purge]` and `backup-watch.sh`.

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o out/linux/ ./cmd/watch
    deploy/linux/watch/install-watch.sh --bin out/linux --listen 10.0.0.6:8444

The install creates the account, `/var/lib/wea-watch` (0700, the certificate authority and the roster), `/etc/wea-watch/watch.env` (0640 root:wea-watch, the watcher's own bot token and chat id, created empty) and makes the certificate authority once. `backup-watch.sh --out FILE` copies the state; the file holds the certificate authority's key and belongs off the host.

Enrolling a host's notifier, per host:

1. Mint a one-time token on the watcher: `runuser -u wea-watch -- wea-watch token -dir /var/lib/wea-watch -host HOSTNAME` (pipe it straight into the host; do not paste it anywhere).
2. Copy the watcher's `ca.crt` (never `ca.key`; the installers refuse a file that holds a key) to the host and give it to the agent's installer with the watcher's address:
   - Linux: `install-agent.sh ... --watch-url https://ADDRESS:8444 --watch-ca ca.crt`, or on a host where the agent is installed `install-agent.sh --enroll-only --watch-url https://ADDRESS:8444 --watch-ca ca.crt`. The file is installed as `/etc/wea-agent/watch-ca.crt` (0644); the notifier's state directory is the unit's `StateDirectory`.
   - Windows: `install-agent.ps1 ... -WatchUrl https://ADDRESS:8444 -WatchCa .\ca.crt`. The file is installed as `C:\ProgramData\wea-agent\watch-ca.crt`, readable by the notifier account, and the notifier's state directory (`-NotifierStateDir`, default `C:\ProgramData\wea-notify-state`) is created, owned by Administrators, with an access list for SYSTEM, Administrators and the notifier account (`NT SERVICE\wea-notify`, or the account of `-NotifierAccount`) only; an entry an older install left for LOCAL SERVICE is gone with the old list. No `icacls` by hand: the installer does both steps.

   Both write `WEA_WATCH_URL` and `WEA_WATCH_CA` (Windows also `WEA_NOTIFY_STATE_DIR`) to the notifier's env file and keep every other line.
3. Put the token in the notifier's env file as `WEA_WATCH_ENROLL_TOKEN=<token>`. It is a secret, so it is not an installer option.
4. Restart the notifier. Its log says "enrolled with the fleet watcher", and `wea-watch hosts` lists the host. A host silent for three heartbeats is reported.

What has and has not been run: `go test ./deploy/linux/watch` runs the watcher's four scripts and `install-agent.sh --enroll-only` against stub programs and a temporary directory, checks the unit's sandbox lines, and runs the env-file function of `install-agent.ps1` under `pwsh`. **`wea-watch.service` has not been loaded by a real systemd, and the new part of `install-agent.ps1` has not been run on Windows.** `TestWindowsInstallWatch` is the Windows check (the whole `install-agent.ps1 -WatchUrl -WatchCa`, then a probe that the service manager starts once as the notifier's own account, `NT SERVICE\wea-notify`, which reads the certificate, writes the state directory and is refused in the agent's data directory); it runs only on Windows with `WEA_WINDOWS_INSTALL_TEST=1`, elevated, on a throwaway machine (CI's Windows job does not set it), and has not run yet.
