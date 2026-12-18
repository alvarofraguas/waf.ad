# Fleet watcher: deploy files

The fleet watcher (SPEC.md section 13.1) runs on its own small Linux host,
outside the hosts it watches. Each host's notifier sends it a heartbeat a
minute over mutual TLS; the watcher keeps the roster, marks a host silent
after three missed heartbeats and alerts through its own bot. It holds no
pack signing key and no host secret, and sends nothing to a host.

| File | What it is |
|---|---|
| `wea-watch.service` | the unit: account `wea-watch`, no capability, read-only file system but for `/var/lib/wea-watch` |
| `install-watch.sh` | program, account, directories, environment files, certificate authority (first install only), unit |
| `upgrade-watch.sh` | replace the program by SHA-256, check it stays up, roll back if not |
| `uninstall-watch.sh` | remove; `--purge` also removes the state and the account |
| `backup-watch.sh` | copy `/var/lib/wea-watch` to one file, or put one back |

## Build

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o out/linux/ ./cmd/watch
    sha256sum out/linux/watch

Copy `out/linux/watch` and this directory to the watcher host.

## Install

    ./install-watch.sh --bin . --listen 10.0.0.6:8444 [--name watch.internal,10.0.0.6]

`--listen` is the one private address the notifiers reach. It may not be
`0.0.0.0` or `[::]`, and the port must be 1024 or above: the unit has no
capability to bind a lower one. `--name` lists the names and addresses the
server certificate is for; the default is the address of `--listen`. It is
used once: the certificate authority is made at the first install and never
again, because every enrolled host pins it.

What is on the host afterwards:

| Path | Owner, mode | Holds |
|---|---|---|
| `/usr/local/bin/wea-watch` | root, 0755 | the program |
| `/etc/wea-watch/listen.env` | root, 0644 | `WEA_WATCH_LISTEN` |
| `/etc/wea-watch/watch.env` | root:wea-watch, 0640 | `WEA_WATCH_BOT_TOKEN`, `WEA_WATCH_CHAT_ID` (created empty, never overwritten) |
| `/var/lib/wea-watch` | wea-watch, 0700 | `ca.crt`, `ca.key`, the server certificate, enrolled hosts, unused tokens, `roster.json` |
| `/etc/systemd/system/wea-watch.service` | root, 0644 | the unit |

With no bot token a silent host is logged to the journal and nothing is
sent. Put the token and the chat id in `watch.env`, then
`systemctl restart wea-watch.service`.

Run the watcher's own commands as its account, so no file in the state
directory ends up owned by root:

    runuser -u wea-watch -- wea-watch hosts -dir /var/lib/wea-watch

## Enroll a host

1. On the watcher, mint a one-time token for the host:
   `runuser -u wea-watch -- wea-watch token -dir /var/lib/wea-watch -host HOSTNAME`.
   Pass it straight to the host; do not paste it anywhere else.
2. Copy `/var/lib/wea-watch/ca.crt` to the host. Never `ca.key`: the agent's
   installers refuse a file that holds a key.
3. On the host, give the installer the address and the file.
   - Linux, at install: `install-agent.sh ... --watch-url https://10.0.0.6:8444 --watch-ca ca.crt`.
     On a host where the agent is installed:
     `install-agent.sh --enroll-only --watch-url https://10.0.0.6:8444 --watch-ca ca.crt`.
   - Windows: `install-agent.ps1 ... -WatchUrl https://10.0.0.6:8444 -WatchCa .\ca.crt`.

   The installer puts the certificate authority where the notifier's account
   can read it, makes sure the notifier has a state directory it can write
   (Linux: the unit's `StateDirectory`, `/var/lib/wea-notify`; Windows:
   `C:\ProgramData\wea-notify-state` with its access list), and writes
   `WEA_WATCH_URL` and `WEA_WATCH_CA` to `notify.env`. No `icacls` or `chmod`
   by hand.
4. Put the token in the host's `notify.env` as `WEA_WATCH_ENROLL_TOKEN` and
   restart the notifier. Its log says "enrolled with the fleet watcher", and
   `wea-watch hosts` lists the host.

`wea-watch revoke -host HOSTNAME` stops a host's certificate from speaking
for it; the host then needs a new token.

## Upgrade

    ./upgrade-watch.sh --bin . --sha256 HEX
    ./upgrade-watch.sh --rollback

The hash is the one the build host printed, passed by another path than the
file. The new program is run once as `wea-watch` (`hosts`) before the swap,
the installed one is kept as `/usr/local/bin/wea-watch.prev`, and after the
restart the service must stay up for the settle time with the same main
process. If it does not, the previous program is put back. Exit status:
0 upgraded, 1 refused and nothing changed, 3 rolled back, 4 the previous
program does not run either.

While the watcher restarts, heartbeats fail and each notifier sends the next
one a minute later. No watched host depends on the watcher.

## Backup

    ./backup-watch.sh --out /root/wea-watch-2026-12-06.tar
    ./backup-watch.sh --restore FILE

The file holds the certificate authority's key. Whoever has it can make a
certificate the watcher accepts for any host name, so move it off the host
to where keys are kept and remove it there. It does not hold the bot token
(`/etc/wea-watch/watch.env`).

Take one after the first install and after enrolling or revoking hosts.
Without one, a lost watcher host means a new certificate authority, a new
`ca.crt` on every host and a new token for each.

To rebuild a lost watcher: `install-watch.sh` on the new host (same
`--listen` address or a name the old certificate carries), then
`backup-watch.sh --restore FILE`. The state the install made is kept aside
as `/var/lib/wea-watch.before-restore` until you remove it.

## Uninstall

    ./uninstall-watch.sh [--purge]

Without `--purge`, `/etc/wea-watch` and `/var/lib/wea-watch` are kept and a
later install finds the same certificate authority. `--purge` removes them
and the account.

## What has and has not been run

`go test ./deploy/linux/watch` runs the four scripts against stub programs
(`systemctl`, `useradd`, `runuser`, `install`, `chown`) and a temporary
directory in place of the host's file system (`WEA_INSTALL_ROOT`, for these
tests only), with the real `watch` program for the certificate authority,
and checks the unit's sandbox lines. **`wea-watch.service` has not been
loaded by a real systemd, and the scripts have not been run on a host.** The
first watcher was installed by hand before these files existed; its
first reinstall with `install-watch.sh` is the check of the unit.
