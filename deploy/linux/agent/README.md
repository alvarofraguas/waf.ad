# Deploying the host agent

`cmd/agent` is one binary that runs as two processes (`SPEC.md` sections 4
and 5). There is no enrollment, no certificate authority and no HTTP API
between them.

| Process | Account | What it does |
| --- | --- | --- |
| `agent run -dir DIR -config FILE` | root / LocalSystem | Reads the front door's hit queue (mapped read-only), keeps cases and the host record in `DIR`, runs the scheduled checks and the database audit readers, applies the signed pack, serves the local socket. Never parses HTTP, makes no network call, holds no token. |
| `agent notify -socket PATH` | `wea-notify` / `NT SERVICE\wea-notify` or a dedicated local account | The only process that talks to Telegram and Ollama. Long-polls `getUpdates`; no webhook, no listener. |

Build with the release script, on the tagged commit (`docs/release.md`); it
stamps the version the heartbeat reports:

    scripts/release.sh v1.0.0
    # dist/v1.0.0/linux-amd64/agent  dist/v1.0.0/windows-amd64/agent.exe

Give that directory as `--bin` / `-BinDir` where the examples below say
`out/linux` or `out\windows`.

## Linux

    sudo deploy/linux/agent/install-agent.sh --host web-01 --pub signing.pub \
        --bin out/linux --pack host.pack fixture-site:443:/var/www/site

    sudo deploy/linux/agent/uninstall-agent.sh          # removes the egress table

- `wea-agent.service`: root, `MemoryMax=256M`, `CPUQuota=25%`, and the
  sandbox below.
- `wea-notify.service`: `User=wea-notify`, `NoNewPrivileges`,
  `ProtectSystem=strict`, no capability, `SystemCallFilter=@system-service`,
  `MemoryDenyWriteExecute`, `RestrictNamespaces`, `ProtectProc=invisible`,
  `ProtectClock`, `ProtectHostname`, `ProtectKernelLogs`,
  `IPAddressDeny=link-local multicast` (no cloud metadata service),
  `EnvironmentFile=/etc/wea-agent/notify.env` (0640 `root:wea-notify`).
- Socket: `/var/lib/wea-agent/notify.sock`, `root:wea-notify`, mode 0660.
  The directory is 0750 `root:wea-notify`; every file the agent keeps in it is
  0600 root.

Upgrade and rollback: `upgrade-agent.sh --sha256 HEX --bin out/linux`, see
`deploy/README.md`.

### The agent's sandbox

The agent is root and stays root: it loads nftables rules, stops and starts
units, kills a child process, and runs the package installer. The unit fences
off what none of that uses. Every program the agent starts runs inside the
same fences, the package's own install scripts included.

| Line | What it does | Who needs the exception |
| --- | --- | --- |
| `ProtectHome=read-only` | `/home`, `/root` and `/run/user` cannot be written. | The persistence check reads key files there. **Exception:** a site root below one of them is listed in `wea-agent.service.d/10-site-roots.conf` (`ReadWritePaths=`), written by `install-agent.sh` from the `SITE:PORT:ROOT` arguments: quarantine moves a file out of the root and a code fix writes one file in it. |
| `PrivateTmp=yes` | Its own `/tmp` and `/var/tmp`. | The agent writes its temporary files beside their target. `apt-get` and `dnf` use the private one. |
| `ProtectKernelTunables=yes` | `/proc/sys` and `/sys` are read-only. | Nothing the agent starts writes a kernel setting. The cgroup tree stays writable under it (checked in the container). `dnf` on a host with SELinux enforcing has not been tried under it. |
| `ProtectKernelModules=yes` | No module loading; `/usr/lib/modules` is hidden. | `nft` needs none: the kernel loads `nf_tables` itself. |
| `ProtectKernelLogs=yes` | No kernel log. | Nothing reads it. The audit log and the journal are files and are not affected. |
| `ProtectControlGroups=no` | **Exception:** the cgroup tree is left as the host has it. | `kill_child` and the exec feed place a process by its cgroup (`ps -o cgroup`, `/proc/PID/cgroup`), and `systemctl stop` for `hold_service` acts on the unit's group. |
| `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` | No other socket family. | `AF_UNIX`: the notifier socket, the front door's operator entry, `systemctl`, `journalctl`. `AF_NETLINK`: `nft` and `auditctl -s`. `AF_INET`, `AF_INET6`: the agent opens none; `apt-get` and `dnf` download the one package with them. |
| `SystemCallArchitectures=native` | Only the machine's own call table. | A 32-bit program started from an install script fails. |
| `LockPersonality=yes`, `RestrictRealtime=yes` | No change of execution domain, no real-time scheduling. | Nothing uses either. |
| `RestrictNamespaces=yes` | No new namespace of any kind. | Nothing the agent starts makes one: `nft`, `systemctl`, `apt-get` and `dnf` and the install scripts they run. Not yet run in the container above: check it in the lab with a package install. |
| `SystemCallFilter=@system-service` | The allowlist systemd keeps for ordinary services. Refused: mounting, module loading, reboot and kexec, swap, raw port and memory access, setting the clock, ptrace and perf, chroot and pivot_root. | **No call had to be added.** Every command in the list below ran inside the filter. |
| `SystemCallErrorNumber=EPERM` | A refused call fails with "operation not permitted". | **Exception to the default**, which kills the caller: an install script killed half-way leaves the package database for the operator to repair. |

Not set, each because an executor needs what it takes away: `ProtectSystem`
(`apt-get` and `dnf` write below `/usr` and `/etc`; the agent writes unit
drop-ins and the front door's pack), `RestrictSUIDSGID` and `NoNewPrivileges`
(a package installs set-id files and its scripts change user through `su`),
`ProtectProc` and `PrivatePIDs` (`ps` and `kill_child` see every process),
`CapabilityBoundingSet` (there is no fixed list of what an install script
needs). `go test ./deploy/...` fails if one of these is added or a line of
the table changes.

What ran inside this sandbox, under systemd 252 in a throwaway local
container (Debian 12; Rocky 9 for the `rpm` and `dnf` lines), each as the
agent runs it:

- `agent run` from this tree: started, wrote its state, served the socket,
  no restart.
- `nft -f -` (a table with a timeout set and a prerouting chain), `nft add
  element`, `nft delete table`.
- `systemctl show UNIT -p MainPID --value`, `list-units`, `stop`, `start`,
  `reload`, `daemon-reload`; `journalctl -u UNIT`.
- `ps -e -o pid=,ppid=,cgroup=`, reading another unit's `cgroup.procs`, and
  `kill -KILL` of another unit's child.
- `dpkg-query -W`, `dpkg --compare-versions`, `apt-get install --simulate`,
  and `apt-get install --reinstall -y nginx-light` (download, unpack, the
  package's install script, the service restart it asks for).
- `rpm -q`, `dnf install --assumeno`, `dnf install -y`, `dnf reinstall -y
  nginx` (scriptlets with the systemd macros).
- A unit drop-in written below `/etc/systemd/system`; a file written, given
  to its owner, moved out of a site root below `/home`; `python3 -m
  py_compile` on a file in that root.
- Refused, as intended: a write elsewhere in `/home` and in `/root`, a write
  to `/proc/sys`, `mount`, `chroot`, reading the kernel log.

Not run there: `auditctl -s` (that kernel has no audit support), `php -l`,
`node --check`, `ruby -c`, `gofmt`, `dotnet build`, an install on a host with
SELinux enforcing, and a package whose install script loads a kernel module,
writes a sysctl, or creates a home directory below `/home`. Those three kinds
of package fail inside this sandbox, with the installer's own error on the
case. None is expected among the web-facing packages a snapshot names; a
kernel package is not something this agent installs (`SPEC.md`, "general OS
upgrade").

Finding a missing exception in the lab: a refused system call is silent, the
program only sees "operation not permitted". To see which call it was, kill
instead of refuse for one run, and read the audit log or the journal:

    sudo systemctl edit wea-agent.service     # [Service] SystemCallErrorNumber=
    sudo systemctl restart wea-agent.service
    sudo journalctl -k -g SECCOMP             # or: ausearch -m SECCOMP

The program dies with "Bad system call" (tried in the container with
`chroot`). The record names the call number and the program. Add that one call on its
own `SystemCallFilter=` line in the unit, with who needs it in this table,
and remove the edit.

## Windows

    .\deploy\windows\agent\install-agent.ps1 -HostName web-01 -Pub .\signing.pub `
        -Sites 'Default-Web-Site:80:C:\inetpub\wwwroot'
    .\deploy\windows\agent\uninstall-agent.ps1         # removes the egress firewall group

The two programs are Windows services. `wea-agent` runs as SYSTEM.
`wea-notify` runs as its own account, `NT SERVICE\wea-notify` (no password;
it belongs to that service alone), or as the dedicated local account given
with `-NotifierAccount`, and starts after `wea-agent`. The socket is a pair
of named pipes, `\\.\pipe\wea-agent-notices` and `\\.\pipe\wea-agent-taps`,
with a DACL for SYSTEM, Administrators and the notifier account. `notify.env`
has an access list for SYSTEM, Administrators and that account; the notifier
reads the file itself (`agent notify -env-file`).

The notifier's account is never the front door's. Each front door service
runs as its own account, `NT SERVICE\wea-frontdoor-PORT`, which is on none of
those lists: the program that parses what an attacker sends cannot read the
bot token and cannot open the pipes. `install-agent.ps1` refuses a
`-NotifierAccount` that is the account of a front door service or of any
other service, LOCAL SERVICE, NETWORK SERVICE, SYSTEM or an administrator,
before it changes anything. In the other direction the notifier's account is
not on the access list of the front door's data directory, so it cannot
write the hit queue.

Both services are started again by the service manager one second after they
end by themselves, every time. Their messages go to capped log files (20 MiB
each, the oldest lines dropped): `logs\wea-agent\agent.log` and
`logs\wea-notify\notify.log` in the data directory.
`deploy\windows\test\Test-Services.ps1` checks all of this on a host; see
`deploy/README.md`.

## Notifier environment

The notifier has no other configuration.

| Variable | Meaning |
| --- | --- |
| `WEA_TELEGRAM_BOT_TOKEN` | This host's own bot token. Empty: notices are logged locally and nothing is sent. |
| `WEA_TELEGRAM_CHAT_ID` | Chat the messages go to. A tap from another chat is ignored. |
| `WEA_TELEGRAM_ALLOW_USER_IDS` | Telegram user ids whose taps count, separated by commas. Everyone else is ignored. Typed messages are always ignored. |
| `WEA_OLLAMA_ENDPOINT` | Chat completions address. Empty: the endpoint of `SPEC.md` section 14. |
| `WEA_OLLAMA_MODEL` | Model id. Empty or `off`: the fixed template summarizes and no model call is made. |
| `OLLAMA_API_KEY` | The Ollama key. |

## Operator commands

    wea-agent addpack -dir /var/lib/wea-agent [-host NAME] FILE
    wea-agent status  -dir /var/lib/wea-agent
    wea-agent egress  -dir /var/lib/wea-agent [-print] [-remove]
    wea-agent blocks  -dir /var/lib/wea-agent -remove [-print]

`addpack` verifies the pack against `DIR/signing.pub` (signature before
content, then the sequence rule) and stores it atomically. A pack that does
not verify leaves the one in force. The running agent notices the new pack,
copies it to the front door's pack path, signals the reload
(`systemctl reload wea-frontdoor@PORT`; on Windows
`sc.exe control wea-frontdoor-PORT paramchange`, which the front door takes
the same way and without a restart) and loads the egress plan again. `status` prints the pack sequence
number, the case counts and whether the notifier is connected. It prints no
key and no token.

## Host wiring file

`agent.json` names where things are on this host. Everything an operator
chooses is in the signed pack.

    {"host": "web-01", "notifier_group": "wea-notify",
     "front_door_pack": "/etc/wea-frontdoor/host.pack", "front_door_group": "wea-frontdoor",
     "sites": [{"name": "fixture-site", "port": 443,
                "hit_queue": "/var/lib/wea-frontdoor/443/hits", "root": "/var/www/site"}]}

Other members: `notifier_sid` and `pipe` (Windows), `supervisor_log` (the file
`attach supervise -log` writes; on Linux the journal of `wea-attach.service`
is read when it is empty), `host_root`, `checks_every_seconds`, and
`exec_feed` (Linux: the log auditd already writes, normally
`/var/log/audit/audit.log`; the install script sets it when the file exists).

`pack_signatures` (default 1) is how many different accepted operator keys
must sign both parts of a new pack on this host: the first operator signs
with `packsign sign`, each further one adds a signature with `packsign
cosign`. The pack in force keeps enforcing whatever the number. A number
above the accepted keys refuses every new pack until enough are accepted,
and one `needs_help` case says so. `agent addpack -config FILE` applies the
setting before the agent first runs.

## Pack keys the agent reads

Besides the keys of the front door and of `internal/egress`, two allowlist
keys in the site part:

- `db-audit:<engine>:<unit>`: first value the absolute path of the audit log
  that engine already writes on this host; each further value one forbidden
  statement as `name|role|phrase` (role may be empty). The agent does not turn
  a log on and does not install an engine; a missing log is one `needs_help`
  case.
- `restart:<package>`: one unit of the unit map to restart after that
  package's install. The restart waits for its own button.

## Real-time containment

The agent runs `block_ip`, `quarantine`, `kill_child` and `hold_service` by
itself, at once, when the site part arms that action for the rule and the
signal came from a source `cases.MayTrigger` lets trigger it: today the
operating system only. A front-door hit, a pack pattern or any text in a log
never triggers one of them. Each action is recorded on its case with the
commands it ran, and its notice carries the undo button.

Rules the operator arms in `arming`:

| Rule | Signal | Actions |
|---|---|---|
| `unit.shell` | The exec feed: a site unit started a shell, an interpreter (`python`, `perl`), a transfer tool (`curl`, `wget`, `nc`) or a database client that is not on `baseline:<unit>` | `kill_child` (waits for a new file or a denied connection from the same unit inside the attribution window), `hold_service` |
| `unit.secret-read` | The exec feed: a site unit opened a key file or a system secret that the read watches cover and `reads:<unit>` does not name | `hold_service` (only for a read that went through) |
| `site.new-script` | The exec feed: a site unit created a script file under the site root, outside `user-storage:<site>` | `quarantine`, `hold_service` |
| `script_hash_changed` | The scheduled check: a script the site already served changed outside an approved deploy. A hash in `file_hashes` approves the file it is published for, and no other | `quarantine` |

Keys:

- `thresholds`: `block_ip_per_hour` (default 20) and `block_ip_max` (default
  256 addresses at one time). Past either, one `needs_help` case opens and
  no address is added.
  `statement_source_passes` (default 3): the passes in a row one source has
  to be the only source in before it is named as the source of
  `db_forbidden_statement`.
- `allowlists`: `baseline:<unit>` (programs the unit starts in normal use),
  `user-storage:<site>` (directories exempt from the new-script rule),
  `reads:<unit>` (watched files and directories the unit reads in normal
  use),
  `hold-kind:<unit>` (Windows only: `pool` or `service`; a unit the pack does
  not describe is `needs_help` and is not stopped).
- `releases` and `file_hashes`: `code_fixed` is true when every file in
  `file_hashes` (absolute, or relative to the site root) has its published
  hash; `permissions_applied` when the profile of `profile:<unit>` is loaded
  for the unit (the agent writes the drop-in after the hold began);
  `vendor_patch` when every installed snapshot package is at its fixed
  version (arming it pre-authorizes that install). A release that was already
  true when the hold began does not count. Nothing starts a held unit on a
  timer.

What each action runs:

- `block_ip`, Linux: `nft -f -` (the table `inet wea_block`: two sets with a
  per-element timeout and one prerouting chain) and `nft add element inet
  wea_block v4|v6 { ADDR . PORT timeout 3600s }`. Windows: `netsh advfirewall
  firewall add rule name=wea-block-PORT-ADDR dir=in action=block ...`; the
  agent deletes the rule after the hour. Both also ask the front door
  (`refuse ADDR` on its operator entry) to close new connections from that
  source for one hour. A trusted hop, a trusted network and loopback are
  never blocked, by the agent and again by the front door.
- `quarantine`: no program. The file is moved to `DIR/quarantine` (0700,
  root) as `case-N.bin` (0600) with its SHA-256, path, mode and owner on the
  case. Restore refuses to replace a file that is at the original path.
- `kill_child`, Linux: `ps -e -o pid=,ppid=,cgroup=` and `systemctl show UNIT
  -p MainPID --value` to read the tree, then `kill -KILL PID...`. Never the
  unit's main process, process 1, the agent or its ancestors, or a process
  of `ssh*`, `wea-*`, `systemd-*`, `dbus*` units. Windows: no exec feed is
  read in this build; armed, it is one `needs_help` case.
- `hold_service`: `systemctl stop UNIT`; Windows `sc.exe stop NAME` or
  `appcmd.exe stop apppool /apppool.name:NAME`. The release runs the matching
  start.

### The exec feed's audit rules

The agent installs no audit daemon and never loads a rule. `install-agent.sh`
does write the rules: running it is the operator's consent. Where auditd is
installed it writes `/etc/audit/rules.d/wea.rules` and runs `augenrules
--load`; `uninstall-agent.sh` removes the file and loads what is left.
`--no-audit-rules` leaves the file alone, and `--print-audit-rules` prints
what would be written and changes nothing. For an x86-64 host with one site
root:

    -a always,exit -F arch=b64 -S execve,execveat -k wea_exec
    -a always,exit -F arch=b64 -S connect -k wea_net
    -w SITE_ROOT -p wa -k wea_site
    -a always,exit -F arch=b32 -S execve,execveat -k wea_exec
    -a always,exit -F arch=b32 -S connect -k wea_net
    -a always,exit -F arch=b32 -S socketcall -F a0=3 -k wea_net
    -w /etc/shadow -p r -k wea_read
    -w /etc/ssl/private -p r -k wea_read
    -w SITE_KEY_FILE -p r -k wea_read

Why each part is the way it is:

- **The read watches are last.** A watch needs its path to exist, so the
  installer writes only the ones this host has, after every other rule.
- **Every user, root included.** A site unit may run as root, and a worker
  that became root is the case that matters most. There is no `uid` filter.
- **Not `auid!=unset`.** A service started by systemd has no login id. That
  filter would drop the web server, the application server and the database:
  the units the feed is for.
- **No `exe` filter.** auditctl 3.0.9 on Debian 12 stores `-F exe!=X` as
  `-F exe=X`: the rule would record only the agent, and on the lab it made the
  whole rule set fail to load (live finding, 2026-12-06). The agent's own
  programs (`ps`, `nft`, `systemctl`) and the notifier's connects are recorded
  too; they belong to `wea-agent.service` and `wea-notify.service`, which are
  no site units, and the reader passes over them.
- **`connect` without `success=1`.** A non-blocking connect returns "in
  progress", which the audit system counts as a failure. With the filter, the
  usual way a program opens a connection was never logged.
- **Both call tables** on a 64-bit host (`b64` and `b32`), with `socketcall`
  where 32-bit programs connect through it. The 32-bit rules are last, so a
  kernel that refuses them has already loaded the others.
- **One watch per site root** (`-w ROOT -p wa`): the `PATH` records with
  `nametype=CREATE` are what the new-script rule reads.

The cost is audit log volume: one event per program start and per connect on
the host. Size the log in `/etc/audit/auditd.conf` (`max_log_file`,
`num_logs`) for the host's load before arming a rule that depends on it.

If the audit configuration is locked (`auditctl -s` shows `enabled 2`) the
rules load at the next boot, and the script says so. `upgrade-agent.sh` loads
the rules again after it replaces the program, because a rule that names an
executable is tied to the file that was there when the rule was loaded.

**These rules were loaded on the lab hosts (2026-12-06)**: `auditctl -l`
lists `wea_exec`, `wea_net` and `wea_site` on all three Linux guests. The
`exe!=` bug (auditctl 3.0.9 on Debian 12 stores the filter inverted) was
found during that rollout and the rules no longer use an exe filter. One
thing is still open in the agent: `internal/agent/execfeed.go` drops an
audit event whose call did not succeed before it looks at what the event is,
so an unfinished connect is now in the log but is not yet a signal.

### A proxy in front of the site

`install-agent.sh` reads the last 2000 lines of the site's access log
(`--access-log FILE`, repeatable; without it the nginx and Apache logs that
exist) and warns when 200 or more lines carry a source address and nine in
ten carry the same one. That is what a load balancer, a CDN or a tunnel in
front of the site looks like. Unless the pack names that address in
`trusted_hops`, every case, login count, rate limit and `block_ip` would name
the proxy and not the client. `--check-access-log` runs only this check. It
reads the first field of a common or combined log line; a log in another
format is passed over without a warning.

## Buttons

A tap reaches the agent as `{case id, button id}` and is applied only when
the button is the pending action of that case: acknowledge, remove
`reject_auth`, return a bypassed host (a restart of the supervisor,
`wea-attach.service` / service `wea-attach-supervise`), approve the install or
the restart the case already names, accept a signing key, and the undo of
an action the agent ran by itself: remove a `block_ip`, restore a
quarantined file, release a held unit.
