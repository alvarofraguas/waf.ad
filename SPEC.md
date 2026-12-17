# WAF.ad

Status: v1.0 specification. This release covers any web server on the site's public port, plus the database protections in section 9. Decisions D1–D7 stay closed.
Date: 2026-12-05

This document is the build contract for web_agent_v1.0. A behavior not written here is out of this release.

This build protects a site served by whatever web server owns that site's public port. The front door sits on that port. The database protections reject a signed injection before the page runs, and they read a statement only from an audit log that engine already writes on this host. Phone systems, call records, extension locks, webmail, and Remote Desktop Web Access stay written in the later sections so they are not redesigned, and no ticket in this build implements them.

## Verify on a live system first

These are facts the design depends on. Ticket 0 (section 17) checks them. Neither check uses a phone system.

- **V1.** On Debian 12, once for nginx and once for Apache, with that server's own files untouched, the server sees the real client address. Removing the agent puts that server back on its own port. Those two prove the one Linux rule. The rule names the port and does not name the program, so every other Linux web server uses it.
- **V2.** On Windows Server, with one IIS site, removal restores both the site binding and the HTTP.sys SSL certificate binding.
- **V3.** Which audit log PostgreSQL, MySQL, MariaDB, SQL Server, and SQLite already write on the lab host. The agent does not turn a log on, and it does not install an engine. A missing log is recorded as blind. Oracle is recorded the same way when an engine is already on the host.

## 1. What it is

Two Go programs on the machine that serves a website to people outside the building: a front door, and an agent. The control center is part of the agent binary: the same program runs as the root agent and, as a second unprivileged process, as the notifier that talks to Telegram and Ollama. Operators receive alerts and make approvals in Telegram. Logs and request bodies stay on the host. The model writes summaries and, under section 11.1, drafts one-file code fixes. It does not choose actions.

## 2. In scope

The agent runs only for a website a remote person is supposed to reach.

| Service | Web edge | Records the agent reads |
|---|---|---|
| Any web server on Linux | That site's web port. Section 6.2. The rule does not name the program. | The site's login, file changes under the site, the one package or runtime the snapshot names, and a database audit log when that engine already writes one on this host |
| Any web server on Windows | That site's web port. Section 6.2. HTTP.sys uses the binding move. Any other Windows web server uses the listen address the pack names. | The same records |

Phone systems, webmail, and Remote Desktop Web Access are not in this build. Their earlier rules remain in sections 8, 10, and 11 and are not tickets.

Failed logins are counted by the front door from the response it relays (section 8). They are not read from a product log.

The web server in this build is the program that serves the mapped site. nginx, Apache, and IIS are examples, not a limit. The same attachment covers Caddy, LiteSpeed, OpenLiteSpeed, lighttpd, HAProxy, Envoy, Traefik, Tomcat, Jetty, WildFly, Kestrel, uWSGI, Gunicorn, Uvicorn, Puma, and a language runtime that is itself the listener. Any other program on that web port is covered by the same rule. An admin console the operator did not map as the site is not a site.

The page behind that server may be PHP, Python, Ruby, JavaScript or TypeScript, Java or another JVM language, C# or Visual Basic, Go, or Perl. The request match is the same for each. A new page or script in the site's language is the new-file rule. The snapshot may name that language's runtime package. The agent does not rewrite the program. A runtime that accepts HTTP itself is the web server for this rule and is attached the same way.

The database protections are in this build. The engines are PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, SQLite, and Oracle. Section 9 says what is seen for each.

## 3. Out of scope

- Proxmox, VMware ESXi, vCenter, MikroTik, other hypervisors, NAS desktops, firewall admin pages, and build servers.
- A MikroTik or VMware integration. Those are other products.
- Installing this program on FortiGate, QNAP, Synology DSM, or any appliance that cannot run it.
- eBPF, packet capture, osquery, Wazuh, and Fleet.
- Reading verbose SIP traces.
- Applying an Exchange cumulative update, a Proxmox `apt full-upgrade`, a SAP support package, or a general OS upgrade.
- Rewriting application source, SQL, or configuration with a model, except the one-file code fixes of section 11.1 under its rules. The model never selects an action, a package, a command, or a target.
- Multi-tenant hosting of the control center. One operator team, one center.
- A module loaded into the web server. An edit to a configuration file the vendor owns.
- `lock_outbound`, and any other change to the call service.
- FreePBX. It is not a service this build leaves exposed.
- Nextcloud. Not in this build.
- Phone systems, including 3CX, call records, and extension locks. Not in this build.
- Webmail and Remote Desktop Web Access. Not in this build.
- A shell-deny profile on Windows: no AppLocker rule and no deny entry on shell binaries.
- Attaching a port the operator did not map as the site's web port. SSH, a database port, and an admin console stay unattached.
- A web page for configuration. Configuration is a signed pack.

A virtual machine that runs an in-scope service is in scope. The hypervisor under it is not.

## 4. Processes

```
remote client  --web port-->  front door  --loopback-->  the site's web server
front door  --shared memory-->  agent
agent (root)  --local socket, typed notices-->  notifier (same binary, unprivileged)  --HTTPS-->  api.telegram.org
               <--verified button taps only--     notifier                            --HTTPS-->  ollama.com
                                                  notifier                            --HTTPS-->  public security data (section 11.2)
                                                  notifier                            --HTTPS-->  the project (sealed telemetry, section 6.11; on unless turned off)
operator workstation  --signed pack (agent addpack)-->  agent
```

The host opens no new public port for this system. The front door receives the web port the service already exposes (section 6.2). The notifier is the only process that talks to Telegram and to Ollama, and the only one that reads the public security data of section 11.2 (the Debian and Ubuntu security advisories and the CISA catalogue of known exploited vulnerabilities). It is also the only one that sends the sealed telemetry of section 6.11, unless the host is set not to send it. It runs as its own unprivileged account and talks to the root agent only over a local socket (a named pipe on Windows) restricted to that account, with a fixed typed protocol: notices go out, and only button taps the notifier verified against the allowlist come back, beside the typed answers to what the agent asked the notifier to fetch for it (a drafted fix, a probe status, the CVE ids of pending updates), none of which can name a command, a path or a package. The agent answers each tap with a typed `tapped` line that carries the tap's id and the case id and nothing else; the notifier keeps a tap and sends it again on the next connection until that answer arrives (section 13). The root agent holds no bot token and makes no outbound internet call. Each host's notifier long-polls Telegram with `getUpdates` using its own bot, because a bot token allows one poller; several hosts' bots may post to the same chat. There is no webhook and no public listener.

Privileges. The front door runs as its own unprivileged account with only the network capability that attachment needs and read access to the site's certificate key. The front door's account and the notifier's account are never the same account, and neither is an account that other programs on the host run as: the front door parses what an attacker sends, so it must not be able to read the notifier's secrets file or open the agent's socket, and the notifier must not be able to write the front door's state. On Linux they are the users `wea-frontdoor` and `wea-notify`. On Windows each program is a service that runs as that service's own account (`NT SERVICE\wea-frontdoor-PORT`, one per public port, and `NT SERVICE\wea-notify`); the installer refuses a notifier account whose SID is a front door's. The agent runs as root on Linux and as LocalSystem on Windows, because it changes firewall rules, moves files, kills processes, and installs packages. The agent never parses HTTP. It reads fixed-size records the front door wrote.

Files under a site root. The site tree can be written by the account an attacker holds after a web compromise, and the agent works in it as root. A name that was checked can lead somewhere else by the time it is used, so the agent does not act on a site path by name. It opens the path through a handle on the site root that refuses to leave the root, without following a link in the file's place and without waiting (a FIFO does not hold the open), looks at the descriptor it got, and reads, changes the mode or owner, or edits through that descriptor. `quarantine` opens the file's directory through the site root and renames between directory handles; what arrived in the quarantine directory must be the regular file that was checked, or it is put back. Restore sets the recorded mode and owner while the file is still in the quarantine directory, which only root can enter, and changes nothing by name after the move back. The scheduled checks and the posture scan read the tree the same way and skip an entry that stopped being a regular file while they ran. On Windows there is no rename between directory handles: the move goes by name and anything that arrives and is not the checked file is put back.

There is no enrollment and no network API between the agent and the center: they are one binary on one host. The agent keeps the host's OS, service list, unit map, pack sequence number and cases on local disk. The Ollama key and the host's bot token are environment variables of the notifier service, in a file readable only by root and the notifier account (SYSTEM and the notifier account on Windows). They are not in the binary and not in source control. A compromised host discloses its own bot token and Ollama key, not another host's; each host's bot is revoked separately. Packs reach a host from the operator workstation (`agent addpack FILE`); the binary holds no signing key.

State files. The agent's state (`cases.json`, `host.json`, `outbox.json`, `run.json`, `pack.state`) and the front door's (`frontdoor-state.json`, `pack-in-force.json`) are read without refusing a field the reader does not know, so the program `agent upgrade -rollback` puts back reads what the newer one wrote, and the program that runs an upgrade can judge the new program's `run.json`. Each file has a schema number (`version` in `cases.json` and `outbox.json`, `schema` in the others; a file without it is schema 1). The number changes only when an older reader could no longer use the file; a new field does not change it. A file with a higher number is refused by name and left in place. `host.json`, `run.json` and `pack.state` do not carry the number while it is 1, because the release before this rule read them strictly. The host wiring given with `-config` is not state: an unknown key there is still an error.

A state file that exists and cannot be read (cut short, not JSON, or cases that cannot be replayed) does not keep a program from starting. The agent moves `cases.json`, `host.json` or `outbox.json` aside as `NAME.corrupt-<UTC time>`, starts without it, and opens one `needs_help` case (`agent_state_unreadable`) that names the file and the copy. After a lost `cases.json` no case id the file still showed is handed out again, the hit queues are read again from their start, and what earlier cases put in force stays in force with no case naming it; the case says so. After a lost `outbox.json` the cases that wait for someone are told again. The front door moves an unusable `frontdoor-state.json` aside the same way (`.newer-<time>` for a higher schema number), logs one line, and starts as a new site with a new key: the file is a cache of hashes, the observe-mode clock and the operator's edge fixes, and none of it may keep the request path from starting. `pack.state` is the exception: it holds the keyring, so its content is checked in full and a file that fails the check still stops the agent rather than bring back a retired key. The notifier writes the watcher key and certificate through a synced file of its own name and a rename, because the enrollment token that earned the certificate is spent.

## 5. Trust

Log text, request bodies, headers, query strings, filenames, and command lines are evidence. They are never instructions.

| Source | May trigger |
|---|---|
| The operating system: auditd, Sysmon, cgroup, the service manager, the package database | A catalog action |
| The front door's own observation: a framing error, a connection count, a byte count, the response it relayed for a login request | `reject`, `reject_auth`, a cap |
| A signed pack pattern matched at the front door | Reject that request |
| Anything else an attacker can write | Attach evidence, or `alert_only` |

The center calls Ollama only for a note on a case that is already classified: what was seen, what it usually means, how serious it looks, and what an operator would look at. The call has no tools. The body is a fixed template plus values the agent chose: rule id, service unit, source, destination, the action already chosen, the case state, the count of events, and the first and last time. It also carries two fixed texts written in this product: what that rule detects, and what that action does. Nothing a visitor wrote is in the call: no path, no query, no body, no raw line. A reply is kept only as a string, shown to the operator under a label that says a model wrote it and that it is not an instruction. It may say the case's own action. It is discarded, and the case is unchanged, if it holds a path or a web address, shell syntax, a command flag, a file or host name, the name of a program, the name of an operator's button, or a catalog action other than the case's own. The log gives the reason and never the reply.

Releases are comparisons, not sentences. `code_fixed` is a hash match. `vendor_patch` is a version match against the snapshot. `permissions_applied` means a profile that was already in the signed pack is in place. An approval is an authenticated Telegram button for that case id. The word "approved" inside a log is not an approval.

The agent builds local commands from operating-system values and from typed pack fields, as separate arguments, never through a shell. The unit name comes from the cgroup or the service table. The package name and version come from the snapshot, or for the security updates of sections 11.2 and 11.4 from what the host's own package manager or Windows Update printed, each checked against the characters such a name and version may hold. The command line itself is not in the pack. Section 11 lists the installers the agent knows.

Packs are signed with ed25519 on an operator workstation with `packsign`. The agent stores the pack it is given. The binary does not hold the private key. The agent has the public key and keeps the last pack that verified. An unsigned pack, or a pack signed by an unknown key, is refused and the previous pack stays in force. A new signing key is `needs_help` until an operator button accepts it. An operator button can retire a signing key. Until that button, a key the operator already accepted still verifies, including a copy of that key.

A pack has two signed parts. The rule part holds patterns, permission profiles, and the version snapshot. The site part holds everything the operator chooses for one host: arming, thresholds, allowlists, trusted hops, trusted networks, path marks, bindings, the unit map, and published file hashes. There is no other configuration channel.

A pack carries a sequence number and an expiry date. The agent refuses a pack whose sequence number is not higher than the one in force. An expired pack keeps enforcing and opens one `needs_help` case. Protection is never dropped because a date passed.

A signature says who wrote a pack, not that this host can run it. `packsign` refuses to sign a pack that `pack.Validate` finds a problem in, and every input the front door refuses has such a problem. A pack signed by a newer workstation build may still hold an entry the host's build does not know: `agent addpack` refuses a correctly signed pack the front door of its own build cannot load, and the pack in force stays. A pack that is in force and that the front door cannot load (it took force under an earlier build) is not handed to the front door and opens one `needs_help` case.

Handing a pack to the front door is confirmed by the front door, not by the reload command, which exits 0 whether the front door took the pack or refused it. After each pack it puts in force the front door writes `pack-in-force.json` (the sequence number and the SHA-256 of the pack file) and `pack.prev` (a copy of that pack, as signed) in its state directory. The agent copies the pack, signals the reload, and reads that record: the host record's `front_door_sequence` is the pack every front door of the host names there, by number and by hash. When a front door does not name the pack within one slow pass (10 seconds), one `needs_help` case opens (`pack.front-door-copy`), `front_door_sequence` stays what the front door reports, and the pack is handed over again every 10 minutes; the case ends when the record names the pack. A front door that writes no record (it is not running, or it is a build from before the record) confirms nothing. On each scheduled pass the agent reads the record again, so a front door that restarted on another pack is noticed.

The front door keeps its sequence floor across a restart: at start the lowest sequence number it accepts is the one of `pack-in-force.json`, or of `pack.prev` when that is higher or the record is lost. When the pack file it was given cannot be put in force at start (it does not verify, it is older than the floor, or the build cannot understand an entry), the front door starts on `pack.prev`, enforces it, and logs the reason; with no usable `pack.prev` it does not start, as before. So a pack the front door refused on reload does not take the site out of protection at the front door's next restart.

The workstation signing key is the highest privilege in the system. A stolen center can approve an action that is already pending (an unlock, the named install, a restart), hide an alert, and read case fields. It cannot create a pattern, an action, a package name, or a command, because those exist only in signed packs. A stolen workstation key can ship a pack.

Evidence shown to an operator is escaped plain text.

## 6. Front door and request path

### 6.1 What it is

The front door is a Go reverse proxy. It is its own service, separate from the agent. It terminates the client connection, parses HTTP once, applies the pack, and sends a re-written request to the web server over loopback. It is the only HTTP parser in this system.

It writes into two fixed buffers that the agent reads. It never waits for the agent. If the agent is dead or behind, the front door keeps filtering and the site keeps serving.

A response is relayed as the web server sends it. The head and each part of the body are sent on as soon as the web server has nothing more waiting, so Server-Sent Events, long polling, and streamed replies reach the client without waiting for a buffer to fill or for the response to end. No clock bounds a whole response: the write deadline covers one write to the client (60 seconds), and the read deadline covers one wait on the web server. A client that stops reading is dropped one write deadline later, and the web server connection working for it is closed.

A fault in the front door's own code ends the one connection it happened on (on HTTP/2, the one client connection). It is counted, raises one `frontdoor.panic` hit so the agent opens a case, and leaves its stack in `faults.log` in the state directory: at most one entry a minute, at most 256 KiB. The hit names the file and line of the fault and nothing of the request. An accept that fails because the process or the system is out of descriptors or buffers is tried again with a pause that grows from 5 ms to 1 second, and raises a `frontdoor.accept-retry` hit; the listener is not given up. The TLS handshake with a web server that speaks TLS has the same 10 seconds as the connect before it; a web server that accepts and says nothing is answered for with 502.

WebSocket upgrades are matched on the upgrade request and then passed through. Frames are not inspected. A site that uses WebSocket depends on this.

### 6.2 Attachment

Linux. The agent adds one transparent-proxy rule, in an nftables table the agent owns, that hands inbound connections for the site's web port to the front door's loopback listener. The rule names the port. It does not name the program, so nginx, Apache, and every other web server on that port use the same rule. No web server file is edited. The web server keeps its port and its configuration. Nothing needs to re-attach after a web server package upgrade, because nothing was attached to that package. Connections that start on the host itself are not redirected. The rule covers both address families: when the web server holds the port on an IPv6 address, the same rule is loaded for IPv6 and a second front door listens on the IPv6 loopback address, so the site is not reached unfiltered over IPv6. The installer reads the web server's listeners to decide this, and stops instead of leaving one family open. Removing the agent puts the web server back on its own port (V1). A port that is not the site's web port is not redirected.

Windows. The agent attaches the site's public web port.

When the listener is HTTP.sys, including a normal IIS site, the agent moves the site's public binding to a loopback port and the front door takes the public port. The agent records both the site binding and the HTTP.sys SSL certificate binding, and restores both on removal (V2). A scheduled check compares both with the record. Drift is one `needs_help` case.

When the listener is any other Windows web server (Apache httpd, nginx, Tomcat and the like), the agent does not load a module into it and does not install a kernel driver. The site part of the pack names, per public port, the one configuration line that sets the listen address (`listen-line:<port>` = file path, the exact line, the Windows service name). Before the move the agent records the file's SHA-256 and the line. It rewrites only that line to the loopback port, restarts the named service, and the front door takes the public port. Removal and bypass write the recorded line back and restart the service; the file must then hash to the recorded value. If the file no longer holds the recorded line exactly once, or its hash changed since the record outside an approved deploy, nothing is edited and one `needs_help` case names the file. A scheduled check compares the file with the record. An operator who changes the file on purpose (hardening the server, say) runs `attach rerecord-other` afterwards: the file as it is now becomes the recorded file. Only the hashes in the record change, nothing is edited or restarted, and the file must still hold each recorded line, or each loopback line, exactly once. A changed listen line is a new attachment, taken by detaching and recording again. If the pack names no listen line, the agent leaves the port where it is. One `needs_help` case names the process and the port. Process, file, and version rules still run. (Operator decision 2026-12-06: a recorded, reversible edit of one named line replaces the earlier rule that no server file is edited on Windows.)

The web server's own log is not the feed.

### 6.3 TLS and source address

The front door serves the same certificate as the site. It reads the certificate and key where the web server keeps them and reloads when they change. On Windows it uses the key through the certificate store without exporting it. The key is not copied into this system's directories. The front door holds the key in its memory. That is accepted. A stolen front door discloses that key.

The front door connects to the web server on its existing port and protocol. If that is TLS, the front door checks the server certificate against the same file.

The source address is the TCP peer. A forwarding header is ignored unless the operator has named that proxy as a trusted hop.

A site behind a load balancer or a content network names its addresses in the pack's `trusted_hops` (`docs/load-balancers.md`). Four things then follow.

- The source of a request from a trusted hop is the last address of `X-Forwarded-For` that is not itself a trusted hop. The hop's own addresses are not counted against the per-source limits.
- A source the front door refuses for the agent (`block_ip`) is closed as it connects. When it comes through a trusted hop it shares the hop's connection, so its request is answered 403 instead and the connection is closed after the answer.
- A connection from a trusted hop may stay open with no request on it for `hop-idle-seconds` (default 120, 1 to 4000), where any other connection has 60 seconds. A balancer sends the next request on a connection it kept, so the front door must not be the first to close it: the threshold is set above the balancer's own idle time.
- Where the front door sets the forwarding header (below), a request from a trusted hop keeps the hop's `X-Forwarded-Proto` and `X-Forwarded-Port`, each only when it is there once and holds a scheme (`http`, `https`, `ws`, `wss`) or a port number. A balancer that ends TLS sets both and replaces what the client sent; the site reads the visitor's scheme from them. Every other forwarding header is removed as before, from a hop too: a hop passes on what the client wrote in them.

With `-proxy-protocol` the listener reads a PROXY protocol header, version 1 or 2, before the first byte of the client, and the source of the connection is the address it names. This is for a balancer that passes TCP through without keeping the client's address. The header is a claim about the source, so every connection must then come from a trusted hop and start with a header; one that does not is closed before anything else is read, as is one whose header names a refused source. A header that names no client (`UNKNOWN`, or the `LOCAL` command a balancer's health check sends) leaves the peer as the source. Extensions of a version 2 header are skipped, up to 4096 bytes. The header is read before the TLS handshake and has ten seconds.

The web server must still see the real client address, or its own bans and logs would name loopback. On Linux the front door opens its loopback connection with the client's address as the source (V1). A web server that sees loopback is a failed spike: the site's own ban would then apply to that one address for every user. On Windows it sets one forwarding header, removes any the client sent, and the site must be configured to trust loopback as a hop. If the site is not, its own logs show loopback, and that is stated on the host record.

### 6.4 Bypass

The front door is in the data path. If it stops, something must happen. The operator chooses per site.

- Fail closed, the default on a site whose pack arms `hold_service` (operator decision 2026-12-06, "mitigate at all costs"). The rule stays and the site is unreachable until the front door answers again; one `needs_help` case opens.
- Fail closed holds at boot and when the redirect cannot be loaded. On Linux the redirect table does not survive a reboot and the web server starts on its own, so a fail-closed install adds two things. A guard table (`wea_attach_guard`, one drop rule for the public ports, loopback excepted) is loaded before the network comes up; loading the redirect removes it in the same transaction. And the redirect unit is ordered before the site's units (`unit_map` of the pack). An attach that fails on a fail-closed host leaves the guard, or loads it, so the port is closed and never open unfiltered; the unit retries every second without a limit. The guard exists only on a fail-closed host.
- Fail open, the default otherwise. The supervisor removes the redirect, or restores the bindings, only after three consecutive missed probes (one per second, each a completed request to the front door's health listener, not only a TCP accept). Traffic then reaches the web server directly. While bypassed, a per-source connection-rate limit stays in the kernel (nftables meter on Linux, a firewall rule on Windows) so the bypass is not an unlimited path. The host is marked `bypassed` and one `needs_help` case opens.
- Return. The supervisor puts the redirect back after the front door has stayed up for the bypass time. After a further failure it tries again with exponential backoff (bypass time doubled per failure, capped at 10 minutes) instead of waiting for an operator button; the operator's Return button still forces it. A crash loop therefore spends most of its time behind a closed port (fail closed) or rate-limited (fail open), never unfiltered without limit.

The supervisor is part of the service manager unit for the front door, not the agent. A dead agent changes nothing here.

### 6.5 Parsing, framing, and normalization

A body over the site's maximum size is rejected. A request with two content lengths, or with both a content length and a transfer encoding, is rejected. A transfer encoding that is not exactly `chunked` is rejected. A `Host` that is not this site is rejected.

The front door never forwards the client's bytes. It writes a new HTTP/1.1 request to the web server with one framing header it computed. An HTTP/2 request is forwarded the same way. This, not the three rejects above, is the smuggling control: the web server only ever sees one parser's output.

A path, a query value, or a header value that contains a carriage return or a line feed after decoding is rejected.

The shape of the path is judged without a pattern, because a fault in how a web server or its framework reads a path is reached with a path no page of the site has, and no pattern names a fault nobody has published. Each shape is its own front-door rule, read from the path decoded once and decoded twice, reported when seen (`alert_only`) and refused when the pack arms it `reject`. `request.path-dots`: a segment that is three or more dots, in the path, or as a whole segment of a query value next to a slash or backslash. `request.path-cookieless`: a segment in the form of an ASP.NET cookieless token, `(S(...))`; a site that uses cookieless sessions does not arm it. `request.path-separator`: U+2028, U+2029 or U+0085. `request.path-long`: a decoded path longer than the site threshold `path-max-bytes` (no limit by default; 260 is what IIS with ASP.NET takes). `request.path-quote`: a typographic quote, U+2018 to U+201F; it is looked for only when the pack names the rule in `arming`, because a page title may hold one. A pack for an IIS site arms the first four.

Before matching, the front door normalizes a copy of the request. Percent-decoding is applied twice. Form fields, multipart parts, and JSON strings are split and unescaped. A field the pack names as base64 is decoded. The normalized copy is then folded: lower case, one space for a run of whitespace or a short inline comment, one `/` for a `/` followed by more `/` or by `./`, and no `^`, which the Windows command line drops. Command patterns (`cmdi`) are matched once more on the folded copy with quotes and backslashes read past, as a command line reads a word. A quoted cookie value is also read with its backslash escapes. Patterns run on both the raw and the normalized bytes. The forwarded request is not changed by normalization.

Each value a held multipart or JSON body carries is also matched written as a form writes it, `=` and the value, so a pattern for the start of a value (`=/etc/`, `=c:\`) finds it in a part and in a JSON string as it does in a form.

Two shapes of a value are judged without a pattern, in the path, the query, a held body and each of its values, decoded as above. Both are refused by default and can be armed, excepted on a path or observed like a pattern.

| Rule | Shape |
|---|---|
| `traversal.short-name` | A Windows short file name such as `REPORT~1.DOC`: two or more name characters, `~`, a digit from 1 to 9, and then the end of the value, a path separator, or an extension of one to three letters or digits with a letter among them. It names a file without one letter of the file's long name, so no pattern for a file name sees it. A version range such as `name~1.2.3` is not that shape. |
| `traversal.rooted-file` | One named value that is a path from the root of the file system to a file a server keeps for itself: it begins with `/` or `\` and a name, has two segments or more, and ends in a file name with the extension of a log, a key or certificate store, a database, a backup, a configuration file, a script of the system or source code. The address of a page or a document (`/account/index.php`, `/default.aspx`, `/docs/report.pdf`) and a URL without its scheme (`//host/…`) are not that shape. |
| `xxe.external-entity` | An XML entity declared with an external identifier: `<!ENTITY`, a name with or without `%`, and `SYSTEM` or `PUBLIC`, in any case and with any white space, whatever the identifier is. An entity with a value of its own is not that shape. |
| `cmdi.address-chain` | One named value that starts with an IPv4 address, `localhost` or a host name and goes on with a command separator and a word: `&` or `&&` after any of them, `|`, `||` or `;` after an address or `localhost`, and then a word with a letter in it that is not the name of a `name=value` pair; or a backquote or `$(` straight after an address. A page that hands a host to a command of the system is sent this, whatever the command is. A list of addresses (`192.0.2.1;192.0.2.2`) is not that shape. |
| `sqli.quote-operator` | One named value in which a single quote that opens no string of the value's own (the first, the third, and so on) is followed by `||` or `&&`, with only white space and comments between: the value ends a string of the page's statement and goes on as an expression. A quoted string of the value's own before an operator (`a=='x'||b`) is not that shape. |

A source that the rules keep refusing is shut out. When more than `source-refused-requests` requests of one source (default 100) are refused with 403 inside `source-refused-seconds` (default 600), every request of that source is refused for `source-shut-seconds` (default 3600), under the rule `cap.refused`, reported once. A source that tries one request after another against the rules has that many tries and no more. A source on the trusted network and a trusted hop are not counted; behind a trusted hop the client's address is the one counted. `source-refused-requests` 0 turns it off. Like the other caps it is not subject to observe mode and cannot be excepted on a path.

Not inspected: an encrypted ASP.NET view state, a compressed request body the front door cannot decode, and WebSocket frames. Those are covered only by side effects on the host. A WebSocket frame is not a case until a file, a process, or a connection says so.

### 6.6 Matching and the buffers

1. Every request is matched against the signed pack. The match covers method, host, path, query, a short header list, and the body. A header pattern names one header, or `*` for the value of every request header (an indicator hostile in whichever header carries it, such as a Log4j lookup). The body match is a fixed rolling window that slides across the whole body. No model call.
2. A body up to the hold limit (section 16) is held until its scan finishes. A match means the web server receives nothing. A larger body is streamed while it is scanned. On a match the front door aborts the connection to the web server. The page handler may have read the first part. Total held memory is fixed. When it is full, a new body of any size is streamed and aborted on a match, the same way. A full hold never refuses a request.
3. Every request is recorded in a fixed shared-memory ring for its site: time, source, method, path, the capped bytes, and the response status. The ring has a fixed number of slots (section 16). A new request overwrites the oldest slot.
4. A hit is copied into a reserved queue. Benign requests are not copied. If the reserved queue is full, the newest hit replaces the oldest and a counter increments.

Identical hits on the same site (same rule, same action, same source) are one case with a count for as long as that case is not `resolved`. Inside the duplicate-hit window (section 16) a further hit only raises the count. The first hit after the window raises the count, starts the next window, and has the operator told of the same case again (as its own notice, or in the source's digest with the hits since the last telling). No second case opens. Once the case is `resolved`, the next identical hit opens a new case.

The connection cap, the header timeout, and the framing checks run in the front door. They still apply when the agent process is down. They do not apply while the host is `bypassed`.

### 6.7 Units and attribution

A site maps to a set of units, not one. The set is whatever serves that site: the web server and its workers, the language runtime, and the database service when it runs on this host. The agent proposes the map at enrollment from the service table. The operator confirms it in the site part of the pack. An OS event from a unit in no map is `needs_help`.

When auditd or Sysmon reports a shell, a forbidden connection, or a new file for a unit, the agent attaches every ring entry for that site inside the attribution window before the event (section 16). The case calls them candidate requests. A worker serves many requests at once and the process that starts the shell is usually not the web server worker, so one entry cannot be named.

The ring may already have overwritten the request by the time the operating-system event arrives. The case still opens. The candidate list is allowed to be empty.

A shell from a site unit that is not on the baseline always opens a case, and that case stays `open` until an operator acknowledges it. `kill_child` may still wait for a second signal. The case does not. While that case is open, further shells of the same unit are counted on it and do not open more cases; the operator is told again once per duplicate window, with the count.

The pack carries a baseline per product: the child processes that unit starts in normal use. A child on the baseline is not a signal.

A request that matches nothing and causes no operating-system event does not become a case.

### 6.8 Sessions

The front door cannot read an application's session store and does not hold its signing secret. It knows only what it saw.

The pack names, per site: the login request, the account field in it, the failure marker, and the session cookie or token the response sets. When a login response has no failure marker and sets that cookie, the front door records a keyed hash of the cookie with the account, the source, and the time. The pack may also name one value to capture from the login response, such as a user id. The table has a fixed size, is saved to disk as hashes only, and survives a front-door restart.

"Has a session" means the cookie's hash is in that table. A cookie the front door never saw issued is not a session. People signed in before the front door was installed sign in once more.

Bindings in section 9 can use only the recorded account and the one captured value. Roles are not known. An admin path is bound to a list of accounts the operator names.

### 6.9 Observe mode

A new site, and a new rule in a later pack, starts in observe mode for the observe period (section 16). In observe mode a rule that would `reject`, `quarantine`, or `kill_child` does nothing and counts. The count goes to one daily `open` case. The operator promotes a rule or a site in the site part of the pack. Framing rejects and caps are not subject to observe mode.

### 6.10 Not chosen

An in-process module for each server. It avoids the second TLS handshake and the bypass question. It was not chosen because it is a codebase per server, none in Go; it runs a new parser on attacker bytes inside the web server; it must match that web server's exact build after every upgrade; and a mismatch stops the web server from starting.

### 6.11 Telemetry

The rules know what they were written for. A request they let through that should have been refused teaches the next rule nothing unless something of it is kept. A host keeps the shape of such a request and sends it to the project, sealed, with a usage record of five words a day. It does both unless it is set not to: one setting turns the sending off, or the recording with it.

- **The setting.** `telemetry`, a threshold of the pack and a host setting (section 11.5). 0: nothing is recorded and nothing is sent. 1: shapes are recorded, kept on the host and written to the operator's own log. 2: they are also sent to the project, with a daily usage record. It is 2 unless somebody sets it: telemetry is on by default, and the paragraphs below say all of what that sends. A pack that names a value sets it for its hosts, the host's own setting stands over the pack's, and a pack that pins the host settings (`host-settings` 0, section 11.5) decides alone. A host with no pack records nothing and sends nothing.
- **When a shape is recorded.** In two cases, and in no other. *Near:* a source was refused by a pattern rule on a path (not by a rate or a session rule), and within 10 minutes the same source has a request forwarded to the same path with a query or body value whose shape is dense. *Proven:* the agent ties an operating-system event of a site unit (a shell, a new file) to a page: the pages of that unit's sites that were sent a command pattern in the hour before, the ones section 7 refuses first on a shell. The dense shapes of the requests that the source of that pattern had forwarded to that page in the 5 minutes before are recorded, under the family of the rule the page was sent. A request of any other source to that page gives no proven record: another visitor of the page is not the one who sent the pattern. The same shape in the same place is one record with a count.
- **Automated patterns.** A pattern of an automated rules update (section 11.6) that does not refuse yet (in observe, waiting or held) refuses nothing, so its match is not a refusal here either: it starts no near record, no shape of the matched value is kept, no page is remembered for it, and no shape is computed because of it. The request it matched is forwarded like any other, and what this section keeps of that match is its count of the day, in a `hits` record (below). Once the pattern refuses, its refusal is that of a pattern rule: the near record of what the source gets through next is under the family the id names after its prefix (`sqli` for `auto.sqli-...`), and the shape of the refused value is kept under the pattern's own id, so the refusal can be reported as wrong like any other. Only a refusal can be reported. A page is remembered for the proven tier by a command pattern of the pack or of a release, the patterns the agent ties a page by, and not by an automated one.
- **What is never read.** A request on a path the pack marks as one that takes credentials (`login`, `payment`, `second_step`, `password_reset`, `account_creation`: the requests whose ring record is flagged as authentication) gives no record of either tier, and the shape of a value refused there is not kept. A field whose name says it holds a secret (the names section 8 keeps out of the ring) is not read on any path, and neither is a value inside it: in a JSON body every key around a value is asked, however deep, so `{"password": {"hint": "..."}}` gives nothing, and a document nested deeper than 64 levels is not read below that. The content of an uploaded file (a multipart part with a file name) is not read; the file name is, as the value it is. The value of `Cookie`, `Set-Cookie`, `Authorization` or `Proxy-Authorization` is never read, nor that of a header whose name says it holds a secret (`X-Api-Key`, `X-Auth-Token`). Of the path and of any other header value, which are read only when a pattern rule refused the request there, the shape is that of what the rule matched (its first 96 bytes) and of the 16 bytes on each side; whatever lies outside is written as one `W` on that side, so the rest of a long path or header leaves no trace. A path or a header value in which no one piece matches by itself, and one longer than 16 KiB, gives no shape. A body is read for its values only when the front door held it whole and split it into fields; a body it streamed gives none.
- **The limits.** At most 8 different shapes are kept for one source and path in an hour, and 8 for one page and source in an hour for the proven tier. One source (an address, or the /64 of an IPv6 address) gives at most 32 new records in a day, whatever paths it uses. A front door keeps at most 200 different records in a day, and the host 200 over all its front doors; 50 of them are left to the proven tier and to refusals marked as wrong, so near records take 150 at most. When there is no room a near record makes it: for a new near record the oldest of those seen once (a shape seen twice is not lost to a run of new ones), for a proven record or a marked refusal the least counted. A count stops at 2^30. Only a request that can give a record costs anything: one whose source was refused on that path in the last 10 minutes, or sent that page a command pattern in the last hour. For such a request at most 64 values of 4096 bytes are looked at in the query and as many in the body (a JSON key is not a value), and a value that cannot have a dense shape (one word, a number, a date, an identifier) is passed over; for every other request the front door looks at one counter, or at two tables. The front door remembers a refused source and path for 10 minutes (longer only while a count of the hour hangs on it), at most 4096 of them, and for a page and the source that sent it a command pattern, for an hour, at most 1024 of them, the dense shapes that source had forwarded to it in the last 5 minutes, at most 16. A full table takes the new entry and lets the oldest go; none is read from end to end while requests wait. Those tables are in memory only: a restart of the front door empties them. They hold the source and the path as keys; nothing that is written does.
- **With the setting at 0.** The front door computes no shape and keeps none of those tables; a request that was on its way when the setting changed adds nothing. Nothing the section kept stays on the host: the front door removes its `misses.json`, and the agent removes it too (so it goes when the front door does not run), with its own `misses.json` (the records of the last days, the shapes of refused values and the takes), the refusals marked as wrong that waited (`wrong.offered`) and, as "Off" below says, the sealed messages that waited. This is done on every pass at 0, so also by an agent that starts at 0 and finds the files of an earlier run. What stays is `telemetry.json`, which says 0; `sending.json` with no message in it (the day of the first run, the day the project last took a message and the minutes drawn for the day); and what is not the section's to take back: the `wafad.miss` lines the operator's own event file already holds, and what was sent.
- **What a shape is.** What is left of one value when everything its sender could have typed about themselves is taken out: its punctuation, with a class in place of each word and each number. The value is a field as the front door read it for matching, decoded once, and it is read as a run of pieces. White space is kept, two bytes of a run at most. A byte of ASCII punctuation is kept. An escape or a character reference (`%XX`, `\xXX`, `\uXXXX`, `&#NNN;`, `&#xHH;`) is kept as it was sent only when it stands for ASCII punctuation, white space or a control byte (`%27`, `%20`, `%00`); one that stands for a letter, a digit or a character outside ASCII is part of the word it is in. A run of digits is the digit `9`. Every other run of letters, digits and bytes outside ASCII is the letter `W`, and when escapes are part of it, it is the first bytes of that kind of escape and the letter `L`, or `N` when it stands for digits only (`%L`, `%N`, `\xL`, `\xN`, `\uL`, `\uN`, `&#L;`, `&#xL;`): `%61%6c%69%63%65` gives `%L`. A run of control bytes is `%00`, whatever the bytes were. A shape is at most 256 bytes: it is the shape of the first pieces that fit.
- **The words a shape keeps.** A run of ASCII letters is kept, in the case it was sent in, in one case only: it is a keyword, and it stands where its language has it. The keywords are a reviewed list in the source (`telemetry/shape/keywords.go`): words of SQL, of markup, of addresses, of shells, of templates and of directory filters, and no word that could name a person, a place, a product or a field of a form. Each is kept only in its place: a function directly before `(`, unless the brackets hold one word and nothing else (`sleep(5)`, not `file(s)`); a tag directly after `<`, `</`, `<!` or `<?`, and inside such a tag, up to `>`, an attribute directly before `=` and the words `system` and `public` after white space; an event handler directly before `=`; a scheme directly before `://` (`javascript`, `data` and `jndi` before `:` and more); a character entity between `&` and `;`; a directory or file of the system directly after `/` or `\`, when what is before that separator is nothing, white space, punctuation or a kept directory (`/etc/passwd`, `../etc`, not `and/etc` or `/home/maria/etc`); a command after `;`, `|`, a backquote, `$(`, `&&`, or `&` with no white space before it, when no `=` or `:` follows it and no word that is not kept does, unless that word is a file with its extension or a drive (`;uname -a`, `&type notes.txt`, not `; ping me later`), and `net` only with its second word; a template word after `{{`, `{%`, `${` or `#{`; a word between two `__`; an attribute of a directory filter between `(` and `=`; an object of a page directly before `.` and one of its properties (`document.cookie`, not `document.pdf`); a directive directly after `<!--#`. The words of a query (`select`, `union`, `or`, `and`, `from`, `where` and the like) have no place of their own, so they are kept all together or not at all: all, when the value is written as a query and not as a sentence. It is written as a query when it has one of these forms: a query word, a value and then `=`; a quote, then a joining word, then a quote, a bracket, a number or a query word; a joining word directly before `(` with more than one word inside; `(` and then `select`; `;` and then two query words; a comment mark (`/*`, or `--` or `#` at the end); or one of a few runs of words no sentence has (such as `union select`, `waitfor delay`, `into outfile`, `select null`, `is null`). It is written as a sentence when two words that stay `W` stand side by side with only white space between them. A query word directly before `=` or `:` is a name and is never kept. Besides the keywords, a word of the patterns of the rule part published with the version (`packs/rules/core.json`; the list `telemetry/shape/words.txt` is generated from it, and a test fails when it is not current) is kept in one place: directly before `(` when no word is first inside (`version()`, not `page(two)`). A value that starts as a JSON document (`{` and a quote, `[` and a quote or a bracket) keeps no word at all, and what each of its quoted strings holds is one `W`: its names are the names of fields. So `x' OR TRUE OR username='y` gives `W' OR TRUE OR W='W`, `/var/../etc/motd` gives `/var/../etc/W`, `<img src=x onerror=alert(1)>` gives `<img src=W onerror=alert(9)>`, and `{"name":"Maria","from":"web"}` gives `{"W":"W","W":"W"}`. The keywords and the list are fixed for a version of the product and are the same on every host of that version. They do not depend on the pack in force: a pattern of the operator's own pack adds no word, and neither does a rules update, whose words join the list with the next version. So the product version a message carries names the vocabulary its shapes were made with, and a host with patterns of its own makes the same shapes as any other.
- **Dense.** Only a dense shape is recorded as a miss. A shape is dense when it holds syntax a value does not have in normal use: a kept word (a character entity does not count, and the scheme of a web address counts only when the host is a number or the address ends in `?`), or three marks that are not the ordinary ones of a form, a name, an address or a sentence (`= & . , - _ / : @ + ? !`) and more than three of them for each pair of words side by side. Two dots in a row count as one such mark, and as two beside a path separator; a kept escape of such a mark and a control byte count as one; `--` at the end counts as two; the root of a drive counts as one. A value that is not dense gives no record: `alice@example.com`, `Thanks, see you on the 3rd!`, `I would like to delete my order and update the file from this system if not too late`, a web address, a token of letters and digits and a list with numbers and brackets give nothing.
- **A shape can be checked.** The shape of a shape is that shape, and the shape of anything else is something else. So a shape is valid exactly when reducing it changes nothing (`shape.Valid`), and whoever reads one can check, with the code and the list of the version, that it holds nothing the reducer would not have kept: no letter and no digit of a value, no escape that stands for one, no keyword out of its place.
- **What a shape is not.** It is not the request and the request cannot be rebuilt from it. No letter and no digit of the value is in its shape but those of a keyword in its place and those of an escape that stands for punctuation: so no name, no account, no number, no address, no token, no word of a sentence, no file name, no name of a field, a header or a cookie, and no letter or digit of a password. What is in a shape, and what a reader of one learns: the punctuation of the value, in order, so a value that is written with punctuation shows which (a secret made partly of punctuation shows that part, and a path shows how many directories it has); how many words and numbers stand between the punctuation, but not how long they are; and the keywords above where they stand. Two limits of the rule are known and accepted. A value written as a query with no two ordinary words side by side keeps its query words, whoever wrote it and why: `"yes" or "no"` gives `"W" or "W"`. And a tag of the list (`body`, `form`, `link`, `input` and the like) is kept directly after `<` in whatever document it stands. A record holds no path, no source address, no host name, no site name, no field name, no header, no cookie, and no time finer than the day.
- **The records.** A batch is one JSON object: the format version, the product version, the project's rules update in force (`pack`: the letter `u` and the sequence number of the published update of section 11.6, `u0` when none is in force), and a list of records of three kinds. Nothing in a message comes from the operator's own pack: not its sequence number, not its name, not a word of its patterns. `miss`: tier (`near` or `proven`), the family of the rule that had refused the source (the part of its id before the first dot: `sqli`, `xss`, `traversal` and so on), the place (`query` or `body`), the shape, and a count. `wrong`: a refusal the operator marked as wrong, as the id of the pattern, the place (`query`, `body`, `path` or `header`) and the shape of the refused value. `hits`: the day's count for one pattern that an automated rules update brought (section 11.6): the id of the pattern, what the host does on its hits (`observe`, `waiting`, `refuse` or `held`), and how many requests it matched that day over all front doors of the host. There is one such record for each pattern of the update in force and each day, also for a pattern that matched nothing, with the count 0. The usage record is its own message: operating system (`linux` or `windows`), product version, rules update in force (as in a batch), kind of web server (`nginx`, `apache`, `caddy`, `iis`, `tomcat` or `other`), and how long ago the product was installed as one of four buckets (`7`, `30`, `90` days or `more`). No message has any other field, and none has an identifier of the host. A reader refuses a message with a field it does not know, a value outside its set, a `pack` that is not `u` and a number, or a shape that is not valid with the keywords and the list of the version (`telemetry/batch`).
- **On the host.** The agent decides the level from the pack and the host setting and writes it into each front door's state directory as `telemetry.json`, then signals the front door, as it does for a rules update; a front door with no such file runs at 0. The front door writes the day's records, and the shapes of the values its patterns refused, to `misses.json` in that directory, and for one day more the records of the day before as they stood when it ended, so that what was counted in the last minutes of a day is not lost; the file is at most 502016 bytes, which is what it holds when every table is full of the longest entries. The agent reads the file as it reads the front door's other files and checks every entry. A count that is lower than the one the agent holds means the front door began to count that record again, and is added whole. The front door's account can write that directory and the agent runs as root, so the agent reads and writes there without following a link and without waiting on a FIFO put in a file's place: it writes `telemetry.json`, and the rules files of section 11.6, to a new file of a random name, opened so that the open fails if anything is there, sets the mode on the open file and renames it into place. The agent keeps the last 7 days of records in `misses.json` in its own directory. The counts for the `hits` records come from each front door's probation record (`rules-probation.json`, section 11.6), which the agent reads the same way. It takes them once for each day, 5 minutes after the day ended (UTC), with the state each pattern has at that time, and asks again for an hour when no front door's record could be read; the days of an agent that did not run are taken as days of their own, up to 3. Only a day the agent's store saw from its start is counted, so the day the level leaves 0 and the days before it give no `hits` record. They are kept beside the day's other records, at most one for each pattern an update may carry, and they are not among the 200 records of a day. `agent misses -dir DIR` prints all of them, for each day, as the plain text of the batches that would hold them. With the event file on (section 13.2) each record is also a `wafad.miss` line: tier, family, place, shape and count.
- **A refusal that was wrong.** When a pattern refuses a request while the setting is 1 or 2, the front door keeps the shape of the refused value (the path, the header value or the one field the pattern matches by itself) and the hit names it; the value is not kept. `agent report -dir DIR CASE` prints, for the case of a refusal, the rule, the place, the product version, the rules update in force and that shape, and the address of a new issue in the public repository with those fields filled in. The agent opens nothing: the operator does. `agent report -dir DIR -wrong CASE` also keeps the refusal as a `wrong` record with the day's: it leaves the record in `wrong.offered` for the running agent, which takes the file by renaming it and removes it only once the records are in its store on disk. A record the day has no room for waits in that file for the next day, and one offered twice is kept once. In the chat, the notice of such a case offers **Refused wrongly** (`refused_wrongly`) beside Acknowledge while the shape is kept: the tap keeps the same record, once, and changes nothing else on the host; it is not an approval, so the case is not one the operator is reminded of. With the setting at 0 no shape was kept: the report says so, the button is not offered, and there is no record to keep.
- **Sealing.** A message is padded with spaces to 1, 4 or 16 KiB, and nothing larger is made. It is then sealed with HPKE (RFC 9180) to a public key that comes with the release: the key encapsulation is a hybrid of ML-KEM-768 and X25519, so that a message recorded on its way today stays sealed if one of the two is broken later; the key derivation is HKDF-SHA256 and the cipher AES-256-GCM. The envelope is the four bytes `WAT1`, the number of the key, the encapsulated key and the ciphertext: 2166, 5238 or 17526 bytes. The agent's installer and its upgrade script put the public key in the agent's directory as `telemetry.pub` when the signed manifest of the release lists it, as they do `rules.pub`, and the agent's integrity record covers it (`key:telemetry.pub`). They check it with the automation key of section 11.6, before either is placed: a key file the manifest does not list, and a manifest that lists a key for this build whose file is not in the bundle, stop the install with nothing changed. An install no manifest vouches for places none. A host holds no private key, so it cannot open what it sealed, and neither can anything that carries or stores the envelope. A host with no `telemetry.pub` sends nothing (`telemetry/seal`).
- **Sending.** The root agent makes no outbound call, here as everywhere. It builds each message, seals it, and hands the sealed bytes to the notifier over their connection: a `telemetry` line with a number and the envelope, answered by a `telemetrysent` line with that number and one of `sent`, `later` or `dropped`. The notifier holds no key and no record and cannot open what it carries. For each message it makes one HTTPS `POST` to `https://in.waf.ad/v1/batch` with `Content-Type: application/octet-stream`, the fixed `User-Agent: waf.ad`, no cookie and no other header of its own; it follows no redirect, and it reads at most 4 KiB of the reply and uses none of it. A 2xx status is `sent`; any other 4xx status than 429 is `dropped`; 429, a 5xx status, a redirect and a connection that failed are `later`. Its log says that a message of 1, 4 or 16 KiB was posted or was not, and nothing more.
- **When a message leaves.** There are three kinds of message and none holds two kinds of content: the batch of `miss` and `hits` records, the batch of `wrong` records, and the usage record. Each has a minute of the day (UTC) of its own, drawn anew each day from the system's random source and at least two minutes from the others, and no kind is handed to the notifier in the same minute as another or the one after, so that they cannot be tied together by their time. A batch that is full, or that holds a `proven` record, leaves earlier: after a random delay of 5 to 60 minutes. At most 12 batches are sealed in a day and at most 12 are posted; what does not fit waits, the most counted first. The `hits` records wait in that same order among the misses, so a pattern that matched much leaves before one that matched nothing, and each is taken once. One message is on its way at a time. Nothing is sent in the first 24 hours after the setting first reads 2: the time is kept across restarts, and a setting that leaves 2 and comes back starts the 24 hours again and drops what waited.
- **Nothing lost, nothing twice.** The agent notes the records it takes for a batch under a number in `misses.json`, seals them, writes the sealed message with that number to its spool (`sending.json`), and only then counts the records as gone. After a restart at any point it finds the take: one whose message is in the spool is counted as gone, one whose message is not is sealed again from the same records. A message the notifier answered `later` for, or did not answer for within 3 minutes, is handed over again after 5 minutes, then after twice as long each time, up to 6 hours. The spool holds at most 40 messages and 768 KiB, and while it is full nothing new is sealed: the records wait in the agent's store, which keeps 7 days. A message is kept for at most 3 days, and a usage record only until its day ends, and is then dropped. A `POST` the project received whose answer did not reach the host is sent again, so the project may receive the same envelope twice and can tell by its bytes.
- **What the agent checks.** Every record is checked with the vocabulary of the product when it enters the agent's store and again when it is taken for a batch, a record of a wrong refusal included. One that does not pass is not kept or not sent, and is counted; `agent status` prints the count.
- **What the operator sees.** `agent status` says the level in force, whether `telemetry.pub` is there, from when the first message may leave, the day of the last message the project took, and how many wait. The installer and the upgrade script print a short notice when the level in force is 2: what is sent (the shapes, the day's counts of the automated patterns and the usage record), and the commands that print it, keep it on the host, or turn it off.
- **What leaves the host.** With `telemetry` 0 or 1, nothing of this section. With 2, the sealed messages above and nothing else: shapes, rule families and pattern ids, places, counts, the state of each automated pattern, the product version and the number of the rules update in force, and the five fields of the usage record. No request, no part of one that is not a shape, and nothing that names the host, the site or a visitor. The address the connection comes from is seen by whoever receives it, as with any connection; it is not in the message.
- **Off.** `agent settings -dir DIR telemetry 0` on the host, or `telemetry` 0 in the pack, stops the recording and the sending; the front doors drop what they held and the sealed messages that waited are dropped. 1 keeps the recording and stops the sending. A host that was never set runs at 2 and still sends nothing in its first 24 hours, so an operator who turns it off in the first day has sent nothing; and a host without `telemetry.pub` (an install no manifest vouched for) sends nothing at any level.
- **The same code on both sides.** What makes a shape, checks one, writes and reads a message and seals it is in public packages of this repository that import nothing else of it (`telemetry/shape`, `telemetry/batch`, `telemetry/seal`), so a reader uses the code the host used. `telemetry/check` says which patterns of a rule part a value matches, with the front door's own matcher (`rulematch`). That package also holds the one fold of a pattern's bytes and the one reading of a family from an id: the pack reader checks the size of an automated pattern and names its content with them (section 11.6), so a pattern is checked, held and matched by one reading.

## 7. Actions

The operator chooses the action per rule at configuration time. The defaults below are what runs when they do not choose.

| Action | Meaning | Default for |
|---|---|---|
| `alert_only` | Case on the board and in Telegram. Nothing changes on the host. | Fraud, misconfiguration, a success after failed logins |
| `reject` | The front door refuses that request. The service stays up. | A signed injection or probe pattern, after observe mode |
| `block_ip` | Firewall drop of that source on the web port only, for one hour. Not available for a source that arrived through a trusted hop. | Off unless the operator arms it for that site. See section 8. |
| `reject_auth` | Further authentication attempts from that source, or for that account, are refused. The rest of the port stays open. | Web-client and Web Forms login abuse |
| `quarantine` | The new file is moved aside and cannot be executed. | A new script under the site |
| `kill_child` | The unexpected child process is killed. The service stays up. This limits what the child does next. It does not undo what the child already did. | A shell or database client started by a site unit, off the baseline, when a new file or a forbidden connection from the same unit falls in the attribution window |
| `block_destination` | An egress deny for that site's units, installed when the pack is applied, before any request. Linux: an nftables rule matched on the unit's cgroup. Windows: an outbound firewall rule for the pool identity, or for the service SID of a Windows service. A service rule matches only while the service's SID type is unrestricted or restricted; a service without one is a `needs_help` case, and its connections are open alerts, not contained. | Cloud metadata addresses and the loopback admin ports the pack names |
| `hold_service` | The web unit stays stopped until a release is true. | Off unless the operator arms it |
| `lock_extension` | Not in this build. Kept for a later phone build: authentication for that extension is refused from sources that have not succeeded for it. Known sources and the trusted network keep working. | Not used |
| `upgrade_package` | Install the one named package at the fixed version, then wait. | Only when `vendor_patch` is armed and the snapshot names the package |

`lock_outbound` is not an action in this build.

`sshd`, the service manager, the agent, and the front door are never stopped by a web rule.

`hold_service` stops the smallest unit that owns the worker: the systemd unit, the IIS application pool, or the Windows service the site map names. If the owner cannot be mapped, the case is `needs_help` and nothing is stopped.

For a shell, `hold_service` first takes the narrow step when it can. The agent remembers, in memory only and for one hour, the pages of each site that the front door refused a `cmdi` pattern for. When a shell starts from a unit and such a page is known for a site of that unit, the agent has the front door refuse those pages (`deny-path`, at most eight, on every site the unit stands behind), makes each a candidate for the `guard-command` code fix (section 11.1), and leaves the unit running: every other page is served. The case is `held` like any hold and names the pages. A page path becomes a rule only when it is made of plain segments of letters, digits, `.`, `_`, `~` and `-`; a trailing part after a page's file name is dropped. The pages are served again when each has its applied `guard-command` fix, or on the operator's release. The unit itself is stopped when the page already has its fix, when the front door does not take the rule (rules already placed are removed), or when another shell starts from the unit more than five seconds after the pages were closed; a shell inside those five seconds belongs to a request that was already in progress and is counted on the case. When no such page is known, as after a restart of the agent, the steps below decide.

A unit whose pages start a program in their normal work names each such start in the pack, as `shells:<unit>`. An entry is the shape of one command line: the file name of the program, then the words of its command line in order, for example `cmd.exe /c ping -n 1 {value}` or `dash -c ping -c 1 {value}`. A word is literal, or is `{value}`: exactly one word of letters, digits, `.`, `_`, `:` and `-`, at most 253 bytes, that does not begin with `-`. A start matches an entry when the program has that file name and its command line has those words and no others; each argument is split at white space first, so the text a shell is handed after `-c` is held to the same words, and nothing is unquoted or expanded. A command line with a second command, a quote, a redirect, a variable, an option or a path in a value's place therefore does not match, nor does one with the value missing, nor one that was cut. On Windows the comparison ignores case. A matched start raises no signal: no case, no hold, and the agent's log counts it once an hour for the unit and entry. Every other start is judged as before, and so is each program the matched one starts. The pack validator refuses an entry that is a program alone, a program given by path, and a `{value}` before the first word that is not an option (`sh -c {value}` would name the command itself). The list is written by the operator; the agent learns none of it.

For a shell, `hold_service` answers in steps, because a shell shows that a page ran a program and not yet that the host was breached, and stopping the unit takes the whole site away.

The shell alone is contained. The process is ended with everything it started: on Linux the processes of the unit's control group below it, never the unit's main process or the agent; on Windows the process tree, and only while the process id still runs the program the feed named. One case, action `kill_child` and state `contained`, counts the processes ended for a unit in an hour. A process that had already exited is nothing to end. The pages are closed as above when one is known. The shell also opens its case, which stays `open` until an operator acknowledges it. The unit keeps running.

The unit is stopped when a second fact says the shell was not the page's own work:

- the command line is an entry of `shells:<unit>` with more in the value's place than one value: the words before the value are the entry's, and a request put text of its own into the command;
- a new script under the site, or a connection to a destination the egress plan denies, from the same unit inside the attribution window of the shell, before or after it;
- another shell more than five seconds after the pages were closed;
- the process was found and could not be ended;
- a signal that names no unit.

A connection the egress deny refused was contained by the deny: alone it is a `contained` case and stops nothing. A connection that nothing refused stops the unit by itself.

The pack threshold `hold-second-signal` chooses this. 1, the default, is the steps above. 0 stops the unit on the shell alone, or closes its pages where they are known, as in the paragraph on pages.

A held unit starts again when the first armed release becomes true after the hold began. A unit that an administrator starts again on the host is taken as released too: from thirty seconds after the hold the agent asks the service manager whether the unit runs, and a unit seen running on two looks at least ten seconds apart resolves the case, with `host` as the release. A release that was already true before the hold does not count.

| Release | Condition |
|---|---|
| `code_fixed` | A file the operator named matches a hash the operator published in the site part of a signed pack. |
| `permissions_applied` | The agent applied the pack's profile to the unit after the hold began, and a check confirms the unit's account cannot start a shell and can write only in the unit's directories. Linux: a systemd drop-in for that unit. Windows: not in the first build. |
| `vendor_patch` | The snapshot names a fixed version, and the installed version now equals it. See section 11 for who approves the install. |

Choosing `vendor_patch` pre-authorizes that one install for a Linux site package, including the service restart that package performs by itself. A reboot is never pre-authorized. A phone-system or webmail package is not in this build.

Adding a frame-denial header, adding strict transport security, adding `X-Content-Type-Options: nosniff` to a response that has none, stripping a reflected cross-origin header, cutting the `Server` header to its product name and removing `X-Powered-By`, `X-AspNet-Version` and `X-AspNetMvc-Version`, or adding a same-origin `Content-Security-Policy` to a response that has none is a front-door change armed in the pack (`frame-deny`, `hsts`, `nosniff`, `cors-strip`, `banner-prod`, `csp`). `error-generic` replaces a web server's detailed error page (IIS "Detailed Error Information", the ASP.NET "Server Error in ... Application" page) with a page of the front door's own that carries the same status and nothing else: behind the front door every request is local to IIS, so the pages it keeps for local requests would reach every client. `csp-strict` adds the same policy without inline script; the inline scripts a site needs are allowed by the hashes the pack lists in `csp-script-hashes`. With hashes in `csp-style-hashes`, it drops inline style too: only the style blocks and `style` attributes whose hashes are listed apply (`'unsafe-hashes'` lets a listed hash match an attribute). With none, inline style stays allowed. The front door never hashes what the web server sends: a hash of an injected style would allow it. An edge fix does not loosen a frame denial the pack's `frame-deny` change added. It is not chosen per case, and the model cannot turn it on.

## 8. Authentication abuse

The counter lives in the front door. The agent hears about it when a threshold is crossed. Passwords are not written to the ring, the case, or Telegram. On every other path the ring keeps the first bytes of the query and the body with the values of secret fields taken out: a field whose name says it holds a password, a token, a key, a session, a one-time code or card data, in a form, in JSON or in a multipart body, and any run of digits that is a valid card number. The field name stays, so a case still shows what was sent. The request the web server gets is not changed. The count is of the site's own login responses. It is not read from a product ban list.

Numbers are the defaults from section 16.

| Pattern | Default |
|---|---|
| One source, 10 failed web logins in 5 minutes | `reject_auth` for that source for 1 hour |
| 5 or more sources failing the same account, 20 failures accumulated in 24 hours | `alert_only`. An account lock is not in this build |
| A login for that account succeeds after those failures | `alert_only` |
| 20 or more sources each staying under the per-source count, against 10 or more accounts, in 1 hour | `alert_only` |

A known source for an account is one that succeeded for that account in the last 30 days, or any address on the trusted network.

A trusted network configured by the operator is never removed from the web port and is exempt from the per-source caps in section 9.

An IPv6 source is counted by its /64.

ASPX logins usually return the login page with a failure message, not HTTP 401. The pack for that site names the login request and the failure marker. The same thresholds apply.

A password-reset request uses those same counters. A token whose header names no signature algorithm is a signed pattern and is rejected.

A sign-in on a marked login path that names an account and carries a password field with nothing in it, or only white space, is `login.empty-password`: `alert_only`, and `reject` when armed. A password field is one whose name, or the last part of a name a framework builds from several, holds `passw`, `pwd` or `passphrase`, or has `pass` or `secret` as a word. A form with another password field that has a value is not one. Some sites ask for the account first and the password on the next page with one form; that is why the rule is not armed by default. A sign-in sent as a body on a marked login path that names an account and has no password field at all, in the body or in the query, is `login.no-password`: `alert_only`, and `reject` when armed. It is a rule of its own because a site that asks for the account alone on its first page sends exactly this, and such a site arms neither or only the first.

A sign-in on a marked login path whose account field holds a `*` or a parenthesis is `login.pattern-account`: `reject`. Such a value is a search pattern, which a directory or a database reads as "any account", and no account name is written with one. The password field is not read for this.

The front door records a keyed hash of the session cookie, not the cookie (section 6.8). The same hash seen from a second source inside the operator's window is `alert_only`. A session hash that existed before a successful login and is unchanged after it is `alert_only`. A successful login from a source that has never succeeded for that account is `alert_only`. None of these lock the account on their own.

Many people can share one source address. `reject_auth` on that address applies to all of them. This build does not lock the account.

A path the operator marks as account creation or payment uses the same counters. A login the operator marks as having a second step is `alert_only` when the first step succeeds and the second step does not arrive inside the operator's window. The agent does not add a second factor of its own.

## 9. Injection and server-side requests

A signed pattern is `reject` before the page runs, for a body up to the hold limit. Section 6.6 says what happens above it. The language does not change this.

A request that matches nothing still becomes a case if, for that site's units, the operating system then sees any of these:

- A site unit starts a shell or a database client that is not on the baseline.
- A web worker of a site unit starts, off the baseline, a tool that says who the process runs as and what the host runs: `id`, `whoami`, `uname`, `ps`, `ss`, `netstat`, `ifconfig`, `getent`, `last`, `lastlog`, and on Windows `systeminfo`, `ipconfig`, `tasklist`, `quser`, `nltest`, `net`. It is the shell rule, with the class `host_survey`. The same tool started by a shell is not counted again: the shell already was.
- A new file appears under the site, or a dump file appears outside the database directories.
- On Linux, a site unit opens a key file or a system secret (`unit.secret-read`): `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, the private key directories, `/root/.ssh`, and each site's own TLS key file. The installer's audit rules log the open, and a read the system refused is a case too. One case stands for a unit and a file for an hour and names the file, never what is in it. The default is `alert_only`; `hold_service` may be armed and acts only on a read that went through. A file a unit reads in normal use is named in the pack as `reads:<unit>`. Without the rules, the exec-feed `needs_help` case names the missing key `wea_read`.
- The database audit log named below has a statement the database role must not run.
- Linux only: a site unit opens a path the pack names as sensitive. The agent sets an auditd watch on those paths. Windows has no such rule in the first build.

The default is `quarantine` for the file and `kill_child` for the unexpected process. Both happen after the event. Prevention is the shell profile and the egress deny, which are installed in advance when armed. `hold_service` runs only when armed. The page is fixed by `code_fixed`. The agent does not rewrite the query.

The database engines are PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, SQLite, and Oracle. A signed pattern in the request is rejected before the page runs, on every engine. A database client started by a site unit and not on the baseline is the shell rule. When an engine already writes an audit log on this host, the pack names that log and the statements the database role must not run. A matching new line opens one case, and one case stands for a unit and a statement rule until it is resolved: a further statement raises its count, and the operator is told again once per duplicate-hit window, with the count. The statement text stays on the host and is not sent to Telegram or the model. The audit log names the database role, not the visitor. The agent names the source from the front door's ring: of every pass that read a statement, it takes the sources that sent the site a request since the pass before, less the attribution window, and leaves out trusted hops and trusted networks. A source that is in three such passes in a row, with no other source in all of them, is written on the case. When the pack arms `block_ip` for `db_forbidden_statement`, that source is dropped as in section 7. While two sources both last, neither is named; a pass the ring no longer holds says nothing; a statement that is only text the application stored never counts. The agent reads the time and the address of a ring entry and no request field. The agent does not turn the audit log on and does not install the engine. If the log is missing, one `needs_help` case says the host is blind to statements, and that rule does not pretend to run. A database on another machine, whose audit log is not on this host, is a case only when the byte threshold trips. A database package that belongs to the website follows the Linux site rule in section 11.

A directory the operator marks as user storage is exempt from the new-script rule unless the web server would execute a file there.

A connection from a site unit to cloud metadata, or to a loopback admin port the pack names, is refused by the `block_destination` rule that is already installed. The attempt opens a case. Any other destination not on that unit's allowlist is `alert_only`. Each new destination is reported once per unit. For the observe period the agent only collects destinations and proposes an allowlist. With an empty allowlist, the agent reports the connection and does not stop the service.

Section 18 is the one coverage table.

Bulk extraction is covered by volume and by paths the operator marks, not by reading the response.

The front door counts bytes sent and successful requests per source and per path. It does not copy the response into the agent. One case opens when a source exceeds the byte threshold or the request threshold the operator set for that site. The default action is `alert_only`. The operator can select `reject` for further requests from that source to that path. The service stays up. Other sources keep using it.

A path the operator marks as requiring a session is `reject` when the request has no session as section 6.8 defines it. This is how an unprotected export, backup, or dump endpoint is stopped. A path that is not marked, and that stays under the byte threshold, is not seen. One record returned to a signed-in user is not a case.

The thresholds are per site, because a file download is a legitimate large response. The case carries the source, the path, the byte count, and the request count. The response body stays on the host.

A browser request whose `Origin` or `Referer` is another site is `alert_only` on a state-changing method. Requests with no `Origin` are not failed for that reason. The operator can arm `reject` for a foreign `Origin`.

An operator may bind a path template to the recorded account or the captured value of the session. A request whose id does not match is `reject`. With no binding, one user reading another user's record is not seen. An operator may mark a path as an admin path and name the accounts allowed on it. A request from a session for another account is `reject`. With no mark, a normal user calling an admin path is not seen. An operator may name fields that must not appear on a path. A request that contains one is `reject`. With no list, extra fields are not seen. An operator may cap a named path at one in-flight state-changing request per session. A second overlapping request is `reject` when that cap is armed. Price, coupon, and other business values are covered only when the operator adds a path rule for them. The agent has no other way to know them.

On each response the front door checks headers and the handshake, once per change rather than once per request:

| Condition | Default |
|---|---|
| `Location` points at a host outside the site and outside the redirect allowlist | `alert_only`. `reject` when armed |
| `Access-Control-Allow-Origin` is `*` together with credentials, or it reflects an origin that is not on the allowlist | `alert_only`. Strip or `reject` when armed |
| No frame-denial header and no frame policy in the content-security policy | `alert_only`. The front door adds a frame denial when armed |
| No strict transport security header on an HTTPS site | `alert_only`. The front door adds one when armed |
| The handshake negotiates below TLS 1.2 | Refused, unless the pack arms `tls.old` as `alert_only`: then the handshake is served and reported. A site with clients that need an older handshake arms it so. The minimum follows the pack in force, also across a reload |

For a response whose content type is HTML or text, the front door scans through the same fixed window and does not store the body. A script host that is not on the site's script allowlist is `alert_only`. Each new host is reported once. An empty allowlist does not block. A match of a signed error-disclosure pattern is `alert_only`. An error response (status 400 or above, text, at most 64 KiB, gzip or deflate decoded) is held before it is sent and looked at for a web server's detailed error page; one is `alert_only` as `response.error-detail`, reported once per kind (`iis`, `aspnet`). A larger error response is relayed as it comes. Strip and reject of these responses run only when armed.

A request value that holds an element with text in it (`<q>some words</q>`), in the query or in a held body, is remembered for the length of that request, up to eight elements of 64 bytes. A value that writes its markup as character references is read both ways. When the HTML that answers holds the same element byte for byte, the page wrote the value out without encoding it. From the query this is `xss.reflected-markup`: `reject`, and the rest of the response is not sent. From a body it is `xss.reflected-markup-body`: `alert_only`, reported once for a path, and `reject` when armed, because a page that shows an editor what they just saved does the same. A page that encodes what it writes answers with `&lt;`, and nothing is found. Both rules are of the `xss` family, so the page is a candidate for the `escape-output` fix of section 11.1. For such a request the front door asks the web server for an unencoded response.

A response of any content type is read for a private key as it is relayed, and the part that holds one is not sent. Two rules judge it. `response.site-key`: the response carries a piece of the site's own TLS key, as a line of the key file or as the bytes the file encodes. The front door knows those pieces from the key file it was started with and learns them again when the file changes; no page of a site sends them, so the rule is `reject` by default. `response.private-key`: the response carries a PEM private key block with key material after its first line, whoever's key it is. A site may hand a user a key it made for them, so this rule is `alert_only` until the pack arms it, and a page or script that only names the first line is not a match. A gzip or deflate response is decoded to be read, up to its first 64 KiB and a fixed amount of decoding for one response; past that it is relayed unread. Where one of the two rules would reject, the request is forwarded asking only for the codings the front door reads. With `-cert-store` there is no key file and only `response.private-key` applies.

The front door caps concurrent connections, the rate of new connections, and concurrent HTTP/2 streams per source. Upgraded WebSocket connections are counted under their own cap. A source over the cap is rejected. The front door also counts the requests of each source, on every connection and protocol, in a short window: past the site's number (section 16) a request is answered 429 and does not reach the web server, until the window ends (`cap.request-rate`). A second, longer limit bounds a source that stays under the short one. It is an allowance of requests that refills evenly over its window: a source that has used it up is answered 429 for each request the refill does not cover, so it is held to the steady rate of the allowance and is not shut out until a window ends. The report names the window, and is made once in it. The short window is reported once. The source is the client address the front door resolved, so clients behind a trusted hop are counted one by one; an IPv6 source is counted by its /64; a trusted network is not counted; `source-rate-requests` 0 turns the limit off. The site also has a total connection limit (section 16), counted over every source that is not a trusted network or a trusted hop: at the limit a new connection is answered 503 with `Retry-After` (on HTTP/2, on its first stream) and closed, under the rule `cap.total-connections`, as one case for the site and not one per source. At most 64 such answers are in progress at a time; past that the connection is closed with no answer. A connection that does not finish its headers within the operator's timeout is closed. Traffic that fills the network link before it reaches this process is not contained here. A cache this process does not run is not seen.

## 10. Phone fraud

Not in this build. No ticket reads call records.

The feed is the call record file. On 3CX that is the CDR directory named in the earlier phone scope, and it exists only when an administrator has enabled CDR output to file. Verbose SIP logs are not read.

A call record is written when the call ends. Every rule here fires after the call. That later build detects fraud. It does not interrupt a call.

A case is opened for an extension that completed an outbound call to a destination prefix outside the allowlist the operator configured, whose records show more overlapping outbound calls than the operator allowed, or that completed a burst of short outbound calls outside the hours the operator set.

The case carries the extension, the destination prefix, the count, and the time. The full record stays on the host. The action is `alert_only`. There is no other action for fraud in the first build. The operator locks the extension in the PBX.

## 11. Versions and patches

The snapshot is a list of typed lines: product, installed version older than fixed version, package name, and installer kind. It is in the rule part of the signed pack. The agent does not invent a fixed version.

Installer kinds are a fixed list inside the agent: `apt` and `dnf`. Each is one argument template. The pack supplies only the package name and the version. Before installing, the agent runs the installer's simulation. If the simulation would change any package other than the named one, the case is `needs_help` and nothing is installed. The named package may be the language runtime or a database engine that belongs to the website.

| Product | Version source | Install |
|---|---|---|
| Linux site | The package that owns the vulnerable component | One package, the fixed version, `apt` or `dnf` kind. Pre-authorized when `vendor_patch` is armed. |
| ASP.NET site | File hashes, and the .NET Framework version when the snapshot names a KB | Application files wait for `code_fixed`. A Framework KB is a case. Windows is not rebooted for a snapshot line; section 11.3 has the restart after security updates. |

Windows lines come from the Microsoft Security Response Center's monthly documents. On the workstation, `packsnap windows` reads each host's inventory (the build of Windows and its revision, the installation type, the .NET Framework versions, the installed updates) and writes one `msu` line for each update a document names for a product the host runs and the host does not have. A host has an update when it is installed, when an installed update replaces it (the documents name what each update replaces), or, for an update of Windows itself, when the host's build is at the build the update brings. A hotpatch and a servicing stack update get no line. The line's fixed version is the build the update brings. The agent still downloads nothing: the operator puts the package in the updates directory.

A product with no fixed version in the snapshot stays a case. Containment is whatever action is armed. Nothing is installed.

**Auto mode (per-site).** The pack's site part may list site names in the `auto-sites` allowlist. Each name must be a key of the unit map. A site in `auto-sites` is in auto mode: package installs, code fixes, and approve-tier posture plans are applied without waiting for the operator's tap. A host-level action (a package install) runs automatically only when every site whose units it touches is in auto mode; when the package's restart unit cannot be attributed to a site, all sites in the pack must be in auto mode. After an auto install (and its restart, when the pack names one) the agent sends the site's health probe; a failure rolls back to the previous version. Every auto-applied action carries an Undo button. The notifier does not send reminders for auto-applied cases.

### 11.1 Code fixes (operator decisions 2026-12-06, revised after review)

A code mistake that a case points at (the page a signed pattern matched, the script under a held service, a file a posture finding names) may be fixed by a model-drafted patch. The model call is made by the notifier process, not by the root agent, which still makes no outbound call. One file is sent, with secret values masked (keys, passwords, tokens, connection strings replaced by placeholders and restored locally), plus the typed case fields, to the configured Ollama model. Source code of that one file therefore leaves the host; nothing else does.

What a fix may and may not be is decided by the agent, from the file and the diff, never from what the model says about them:

- **A rule must name a mistake a fix answers.** The rule's family names the kind of fix: `sqli` is answered by `parameterize-sql`, `xss` by `escape-output`, `traversal` and `rfi` by `canonicalize-path`, `cmdi` by `guard-command`, `ssti` by `guard-expression`, and a debug-mode posture finding by `debug-off`. The page a rule of another family matched is not sent. A held script or another posture finding names a file and not a mistake: the agent looks for each kind in turn.
- **The request path selects the file, and only selects it.** The file is the one the path names below the site that took the request. When there is none, it is the file the path names below another site of the host whose `url_base` the path starts with: an application the first site hands the request on to. When the path names no file at all (a route of an application), it is the one file of the site's first-start baseline that holds the path as a quoted string, where a framework declares the route; a path that is not plain segments, or that no file or more than one file holds, selects nothing. The file found is then judged as any other: by its hash, and by the weak code written in it.
- **The mistake must be written in the file.** Before anything is sent the agent reads the file for the weak code of that kind: an SQL statement built from a value, a value written into a page with no encoder around it, a file opened by a name that is not fixed text with no canonicalization before it, a process started with a value joined into its command line with no test of the value before it and no shell quoting, a value evaluated as an expression or as code with no test of the value before it, a debug flag that is on. A file in which it finds none is not sent: the request was refused at the door and there is nothing a fix would repair. The kind the agent expects goes to the model with the file.
- **Some files are never changed.** Third-party code (`vendor`, `node_modules`, `site-packages`, a content system's own directories), version-control data, generated files, and settings files. A settings file is open to `debug-off` only.
- **Some lines are never changed.** A diff that adds, removes or changes a line that signs a visitor in, checks what a visitor may do, handles the session, or does cryptography is dropped, in every mode and whoever taps.
- **The mistake must be gone.** The patched file must hold fewer lines of the weak code than the original. A diff that leaves it is dropped.
- **Only the expected kind applies by itself.** A diff the agent recognizes as the kind the case called for may apply without a tap (an armed template, or auto mode). A checked diff of another kind, or of no known kind, waits for the operator in every mode, and the case says so.
- **The site must answer before the fix.** A fix applies by itself only when every probe answered without a server error before it; otherwise nothing after the fix could be laid at its door, and it waits for the operator.

Testing is part of every fix. The case the operator reads lists what the agent checked: the file is the approved one, how many lines of weak code were found and how many are left, which template the diff is, whether a syntax check ran, and how many addresses are asked before and after. When the file is a page of the site, the page itself is asked with the site's probes, by a plain GET with no query, before the fix and through the rollback window. A recorded attack request is never replayed against the site.

A file whose hash differs from the agent's first-start baseline or the last approved deploy is not sent and not patched: an attacker may have written it, and its content could steer the fix. That file is a quarantine candidate instead.

The reply is accepted only as a unified diff that touches that one file. The agent enforces: the changed-line cap the pack sets; the per-language static deny-list (no added network call, process execution, eval, new include or require, new file write, or obfuscated literal); the language's own syntax check; the site's health probe and a replay of recorded benign requests.

Application:
- By default a validated diff is sent to Telegram with Apply and Discard buttons and applied only on the operator's tap.
- A small closed set of typed fix templates may be armed in the pack to apply automatically: parameterizing a string-built SQL query, escaping output with the framework's own encoder, adding a path-canonicalization check before a file open, adding a test of a value before the process it is handed to, adding the same test before a value is evaluated as an expression or as code, and turning off a debug flag. The test of `guard-command` and of `guard-expression` is recognized only when it is strict: a pattern anchored at both ends that lets through letters, digits, `.`, `_`, `:` and `-` and nothing else, not read line by line, or a test that the value is digits or letters and digits only; the request that does not pass is refused, and nothing is removed. A template fix is recognized structurally, not by the model's description.
- When the site is in auto mode, a validated diff of the expected kind is applied automatically whether or not the pack arms its template. The same checks, rollback window, and Undo button apply. Auto mode lifts the pack's template list and the local syntax-check requirement only: a diff for a language with no syntax check, a diff over the changed-line cap (`codefix-max-lines`, 40 lines when the pack sets none), or a site with no health probe waits for the operator's tap in every mode.
- Every fix is written as the site file's owner, never as root, keeps the original, carries an Undo button, and is watched for the rollback window. A check fails when an address answers with a server error, or not at all, that it did not answer before the fix. A failed check is asked again on the next pass, and three failed checks in a row restore the original byte-identical: a server that reloads a changed page fails a request or two and is not rolled back for it. A restored original is told once, as a case that asks nothing of the operator; an original that could not be restored opens one `needs_help` case. While a `hold_service` of the agent is in force on a unit of the site the window stands still: no probe is sent or counted, and the window goes on when the hold ends, for the time it had left and never less than one whole check. A fix is kept only after a probe that was answered since the hold ended; with none, the original is restored. An applied fix satisfies `code_fixed` for that file.

### 11.2 Security updates from the package manager

Linux hosts. Beside the snapshot, the host's own package manager says which security updates are pending, and the agent installs them. Nothing here needs a snapshot line. A Windows host gets the same case from Windows Update: section 11.3 says what differs there.

**Scan.** Once two minutes after the agent started and then at most every 6 hours, unless the pack threshold `security-updates` is 0. The package manager is chosen from `/etc/os-release`: `apt` for Debian, Ubuntu and their derivatives, `dnf` for AlmaLinux, Rocky Linux, RHEL and their relatives.

- apt: `apt-get -q update` (a failure is logged and the scan goes on with the lists the host has), then `apt-get -s upgrade` read in the C locale. A security update is a line `Inst name [installed] (candidate Origin:Suite [arch])` whose origin is `Debian-Security` or whose suite ends in `-security`. The source package of each comes from `dpkg-query`.
- dnf: the set is dnf's own plan: `dnf upgrade --security --setopt=install_weak_deps=False --assumeno` read in the C locale. Every package the plan upgrades is in the set at the version the plan names, and every package it installs new (a kernel build, a dependency of an update) is in the set as a new package. `rpm -q` gives the installed versions and `dnf -q updateinfo list --updates --security --with-cve` the CVE ids, from the repository's signed metadata. The advisory list is not the set: an advisory names the build it was issued for, and the repository may hold only a later one.

Every name and version is checked against the characters a Debian or RPM name and version may hold, and must start with a letter or a digit; anything else is left out and never reaches a command line. A scan keeps at most 512 packages.

**Limits of the set.** On Debian and Ubuntu only upgrades of installed packages are listed, and an update that needs a package that is not installed yet is kept back by apt unless the new package comes from a security archive (below). The case counts what is kept back and leaves it to the operator. Under dnf the set is the whole plan, weak dependencies left out.

**Which CVE ids, and are they exploited.** The agent makes no outbound call. It sends the notifier one typed question (`advise`): for Debian and Ubuntu the distribution and the release codename (`VERSION_CODENAME`), and for each pending update the source package name, the installed version and the candidate version; for a dnf host the CVE ids dnf already gave. The notifier answers (`advised`) with one entry per package, in the order asked: the CVE ids the update fixes, which of them are known to be exploited, and whether the package could be looked up. The answer names no package and no command, and the agent takes it only for its own question id and only with one entry for each package it asked about.

The notifier reads these sources and no other, over HTTPS only, each reply bounded in size, kept in memory for 12 hours, and treated as untrusted input (every id must match `CVE-YYYY-NNNN`, at most 64 ids per package):

| What | Source | What is sent |
|---|---|---|
| CVE ids, Debian | The security team's advisory lists: `https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list` and the same path with `DLA/list` | Nothing: both are plain file downloads |
| CVE ids, Ubuntu | The security notices API, `https://ubuntu.com/security/notices.json` (read against the service's own answers; not yet run on a live Ubuntu host) | The release codename and one source package name per call, at most 64 calls per question |
| CVE ids, dnf hosts | None: `dnf updateinfo` on the host | Nothing |
| Known exploited | The CISA Known Exploited Vulnerabilities catalogue, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Nothing: a plain file download |

So package names and a release codename leave the host, to the Ubuntu service only, and installed and candidate versions go from the agent to the notifier and no further. No host name, address, site name or path is in the question. A Debian advisory matches an update when it names the update's source package for the host's release with a fixed version above the installed version and at or below the candidate (Debian version order, implemented in `internal/updates`); an Ubuntu notice the same way. Both Debian lists must be read, or no Debian package counts as looked up. When the catalogue cannot be read nothing is marked exploited; when a package cannot be looked up it is not marked exploited; in both cases the case says that the exploited check did not run (for all, or for how many). No answer within 6 minutes is the same as a check that did not run.

**Case.** One case for the pending set: rule `version.security-updates`, action `upgrade_package`, state `patching`. Its detail lists the package names (as many as fit) and the exploited CVE ids. A later scan with another set changes the same case. When nothing is pending any more the case is resolved.

**Install.** The command is a fixed template for exactly the listed packages at the listed versions: `apt-get install --only-upgrade --no-install-recommends -o Dpkg::Options::=--force-confold -y name=version ...`, or, under dnf, the command of the scan with `-y` in place of `--assumeno`, which names no package. Before it the agent runs the same command as a simulation and requires that nothing is removed, and that every package that changes, and every package that comes new, is in the set and goes to its listed version. Under dnf the simulation must show the listed set exactly; when the repository moved since the scan the agent lists again, at most once an hour, and the install waits for the new set and for its own permission.

A security update can bring a package that is not installed yet: a kernel comes as a package of its own beside the one that runs. On Debian and Ubuntu the agent reads `apt-get -s upgrade --with-new-pkgs` when the plain simulation keeps packages back, and takes its result only when every new package comes from a security archive; the new packages are then part of the set, at their versions, the install runs without `--only-upgrade`, and afterwards they are marked as installed automatically (`apt-mark auto`), so the package manager may clean them up with the package that brought them. With one new package from any other archive the agent keeps to the upgrades that need none, counts the rest, and leaves them to the operator. On AlmaLinux, Rocky Linux and RHEL a package installed in more than one build is in the set as a new build; the simulation may then remove an older build of that same package, which is how dnf bounds the number of kernels, and nothing else. A rollback returns the upgraded packages to their versions and leaves a package that came new installed. Otherwise nothing is installed and one `needs_help` case says so. The versions before the install are recorded. The install runs beside the agent's pass. When the agent is a systemd service, the install and the rollback run in a transient unit of their own (`systemd-run --wait --pipe`): the scripts of a package write where the agent's unit may not, as a kernel package does under `/lib/modules`. The simulations stay in the agent's unit.

Who may start it without a tap: the rule of "Auto mode" above (every site of the pack in `auto-sites`), or `security-updates` = 2 and a set that holds a CVE that counts as exploited (one on the catalogue, or one of section 11.3), whatever the sites' mode. Otherwise the case offers the install button. A set whose install was refused, failed or was rolled back is not started again without a tap.

**After the install.** Services that still run old code are restarted with `systemctl try-restart`: the ones `needrestart -b` names (Debian, Ubuntu) or `needs-restarting -s` names (dnf) when that tool is installed, otherwise only the units of the pack's unit map. Never restarted: a unit with a protected prefix (`ssh`, `wea-`, `systemd-`, `dbus`, `init`), a unit that carries logins or the network (`user@`, `getty@`, `serial-getty@`, `networking`, `NetworkManager`, `network-manager`), and a unit a `hold_service` keeps stopped. Then the first health probe of each site is asked of the notifier, as after an auto install. A failing probe installs the recorded previous versions again under the same simulation rule and opens `needs_help`; when the rollback's simulation is refused or it fails, the new versions stay and `needs_help` says so. With no failing probe and no restart of the host needed, the case is resolved.

**Restart of the host.** The host needs one when `/run/reboot-required` exists, `needrestart` reports a newer installed kernel, or a kernel under `/boot` is newer than the one that runs (Debian, Ubuntu; the last needs no tool on the host), or `needs-restarting -r` says so (dnf). A host that already needs one when the scan runs gets the same case. The agent restarts the host only with permission:

- `reboot-preapproved` = 0 (default): the case offers the **Restart host** button (`reboot_host`). The tap restarts at once.
- `reboot-preapproved` = 1: the host restarts by itself, at once when the installed set held a known exploited CVE, otherwise at the first pass inside the window `reboot-window-start-hour` (0 to 23, default 3) for `reboot-window-hours` (1 to 24, default 2), host local time. The agent starts at most one restart by itself in 20 hours. The button is still offered.

Before the restart the case says "The host is restarting to finish security updates"; the command (`systemctl reboot`) runs once the notifier took that notice or after one minute, and after the agent saved its state. After the boot the agent sees another boot id (`/proc/sys/kernel/random/boot_id`), checks that the host no longer says it needs a restart, asks the health probes, and resolves the case. When the host still needs a restart, a probe fails, the restart command fails, or the host is still on the same boot after 15 minutes, it is `needs_help`. A restart of the host by the operator's own hand ends the wait the same way.

| Threshold | Values |
|---|---|
| `security-updates` | 0 off; 1 on (default); 2 on, and a set with a known exploited CVE installs without a tap |
| `reboot-preapproved` | 0 (default) or 1 |
| `reboot-window-start-hour` | 0 to 23, default 3 |
| `reboot-window-hours` | 1 to 24, default 2 |

These four can also be set on the host (section 11.5).

A second exploited signal, the attacks this host itself sees, is section 11.3. Windows hosts are section 11.4. Not done: updates that are not from a security archive.

### 11.3 Known vulnerabilities of the attacks this host sees

The second exploited signal of section 11.2: not what is exploited somewhere, but what this host is being attacked with. The agent connects the kinds of attack the front door refuses with the known vulnerabilities of what the host runs. No model takes part, and a model writes none of the text.

**From a refused request to a weakness class.** The family of a front-door rule names a kind of attack. One fixed table in `internal/updates` gives each kind its weakness ids (CWE):

| Rule family | Weakness ids |
|---|---|
| `sqli` | CWE-89 |
| `nosql` | CWE-943 |
| `ldap` | CWE-90 |
| `xpath` | CWE-643 |
| `traversal`, and the rule `request.path-dots` | CWE-22, CWE-23, CWE-36 |
| `rfi` | CWE-98, CWE-829 |
| `cmdi` | CWE-77, CWE-78 |
| `xxe` | CWE-611 |
| `ssrf` | CWE-918 |
| `xss` | CWE-79, CWE-80 |
| `ssti` | CWE-94, CWE-1336 |
| `ssi` | CWE-97 |
| `deser` | CWE-502 |

Every other family (`scanner`, `webshell`, `secretfile`, `cap`, `login`, `session`, `request` and the rest) names no weakness of a product and maps to nothing. A pack cannot add to the table.

**What counts as an attack.** Per site and kind, the agent counts the requests the front door refused (`reject`) in the last 24 hours, from the hit records it already reads: the rule, the time and the count, nothing else of a request. A kind counts for a site once 3 requests of it were refused in that time; one stray request is not an attack. A rule in observe mode refuses nothing and counts for nothing.

**Which products.** The agent reads nothing new of the host for this. A product is a package it already knows with its installed version, and only one that is in the second fixed table of `internal/updates`, which gives a package name its vendor and product name in the NVD product dictionary (nginx, Apache httpd, PHP, Tomcat, Jetty, Node.js, Python, Ruby, uWSGI, HAProxy, libxml2, OpenSSL, MariaDB, MySQL, PostgreSQL):

- Linux: the packages of the pending security updates of section 11.2, by source package name where the package manager gives one, and only a package the distribution's security data names at least one CVE id for.
- Windows: the lines of the pack's snapshot that the Windows package manager installs (`winget`), at the version it lists.

The version asked about is the publisher's: the package version without its epoch, its revision and what a distribution adds (`1:2.4.57-2+deb12u1` is `2.4.57`). A package that is a module, a binding or an extension has a version of its own and is not a product. Products belong to the host, not to one site: a product is looked at for every site of the host that is attacked.

**The question.** One typed question to the notifier (`cvelookup`), strict like `advise`: the weakness ids of the kinds that count, and for each product its vendor, its name and its version, at most 32 products. Every token is checked (a weakness id is `CWE-` and a number; a vendor and a name are lower-case letters, digits, `.`, `_` and `-`; a version is numbers and dots with at most a short suffix). The question has no member for anything else: no site, path, address, host name, rule or request content. It is asked when the kinds or the products change, and otherwise at most every 6 hours; an answer is waited for 10 minutes and a question that was not answered is asked again after 30 minutes.

**The lookup.** The notifier reads the National Vulnerability Database of NIST through its CVE API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0`), one call per product: `cpeName=cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*`, 100 entries per call, at most 8 calls per product and 48 per question. The weakness ids are not sent. The reply is untrusted input, at most 32 MiB per call, and the service's own match is not taken on trust: an id is kept only when its entry names the product as vulnerable (`vulnerable: true`) in one version or a range that holds the asked version, the entry is not rejected, and it is filed under an asked weakness id. Which of the ids are known to be exploited comes from the CISA catalogue of section 11.2. No other source is read: no aggregator and no third-party database.

No API key is configured. The calls are at least 7 seconds apart (the service allows a client without a key 5 requests in 30 seconds), an answer for one product and version is kept in memory for 6 hours, and after a reply of 403, 429 or 503 nothing is asked for 15 minutes, doubling up to 4 hours. A product that could not be looked up is said so in the answer and in the notifier's log; the agent asks again later.

The answer (`cvelooked`) has one entry per product, in the order asked: the CVE ids, each with the asked weakness id it is filed under and whether it is known to be exploited, at most 64 per product. It names no product, package or command. The agent takes it only for its own question id, only with one entry for each product, and only ids of a weakness id it asked.

**Backported fixes.** Debian, Ubuntu and the RHEL family carry fixes back into the version they ship, so the publisher's version alone does not say that a host has a vulnerability. For a package of such a host an id is named only when the distribution's own security data, as read for section 11.2 (the Debian advisory lists, the Ubuntu notices, `dnf updateinfo`), says a pending security update fixes it. An id the database lists for the version and no pending update fixes is not named. On Windows the version the package manager lists is the publisher's own; an id is named by it, and the case says "named by the version alone". The conditions an entry of the database puts beside a product (the platform it runs on, another product it runs with) are not read.

**What the agent does with the answer.**

- One case per site and kind: rule `version.attacked-cve`, state `needs_help`, unit the site. Its detail reads "Requests of class *kind* were refused *N* times in 24 hours. *package* *version* has known vulnerabilities of that class: *ids*.", with "(known exploited)" on an id of the CISA catalogue and "A pending security update fixes them." where that is why they are named. At most three ids per product and two products are written out. The count is that of the first telling: more refusals alone do not have the operator told again; another set of ids does. The case ends by itself when nothing is left to name: the update was installed, or the kind was not refused for 24 hours.
- **An id that a pending security update fixes and whose kind is refused on this host counts as exploited** for section 11.2, exactly like an entry of the catalogue: with `security-updates` = 2 the set installs without a tap, and with `reboot-preapproved` = 1 the restart does not wait for the window. The security-updates case says why an id counts: "Known exploited: *ids*." for the catalogue, "Of a kind of attack refused on this host: *ids*." for this signal, and an id that is both is in both. While the set waits for its install the ids follow what is refused; once it is installed they stay as they were until the case ends.
- No vulnerability to name: nothing is said. No case is opened to report that nothing was found.

| Threshold | Values |
|---|---|
| `cve-lookup` | 0 off: nothing is asked, the cases of this section end, and only the catalogue counts as exploited; 1 on (default) |

Limits. The mapping is by class, not by request: the agent does not say that a refused request was an attempt on a named CVE, only that requests of that kind are refused and that the product has known vulnerabilities of that kind. The dictionary names in the product table were read from the NVD; the ids of the Windows package manager in it were written from its public catalogue and not yet checked on a live host. A product outside the table is not asked about.
### 11.4 Security updates from Windows Update

Windows hosts. The case, the rule (`version.security-updates`), the record, the thresholds, the install and **Restart host** buttons and the `advise` and `advised` messages are those of section 11.2. This section says what differs. Nothing here needs a snapshot line, and the snapshot's `winget` and `msu` installs above are not changed: a snapshot line and its case are settled by the snapshot's own check of the installed updates, whoever installed them.

**Source.** Windows Update itself: the Windows Update Agent of the host, asked through its own interface (`Microsoft.Update.Session`) by fixed PowerShell scripts, run as `powershell.exe -NoProfile -NonInteractive -Command` from its full path below the Windows directory. Windows Update searches, downloads and installs from the update source the host is configured for, Microsoft Update or the organisation's own server. The agent downloads nothing, and it changes neither the update policy of the host nor its update source. The Windows Update Agent has no command-line program for this, so Windows PowerShell is how its interface is called. Each script is one argument of fixed text with no double quote in it (`internal/updates/wua`); the only parts that vary are the update ids and revision numbers of the case, each checked as a GUID and as digits before it is written in.

**Scan.** On the schedule of section 11.2. The script searches for what is not installed, software only, nothing the operator hid, and prints one JSON document of a fixed shape: for each update its id and revision, title, KB article numbers, the rating of the Microsoft Security Response Center, the ids of its classifications, its products, whether it may need a restart, and whether Windows says it can be uninstalled; and for the host the build of Windows with its revision and whether Windows already asks for a restart. A document with another field, another version or anything after it is not used at all. In an entry every field is checked (the id is a GUID, a KB number is 6 to 8 digits, a title or product is plain text of bounded length); an entry that does not pass is left out and never reaches a script, the wire or a case. A scan keeps at most 512 updates.

A security update is an update filed under the classification "Security Updates" (told by the id of the classification, which is the same in every language) or one that carries a rating. The monthly cumulative update of Windows is one of these. Never in the set, whatever else they are filed under: a driver, a feature upgrade, a feature pack or a service pack, an optional update, a preview (the word "Preview" in the title), an update that may ask a question, and an update with no KB article. They are left to Windows and the operator.

**Which CVE ids, and are they exploited.** The same question to the notifier, with the distribution `windows` and no release: for each update its KB article as the name, the build of Windows the host runs as the installed version, and the revision of the update as the candidate. The wire takes nothing else under that distribution. The notifier reads one more source, under the same rules as the others:

| What | Source | What is sent |
|---|---|---|
| CVE ids, Windows | The monthly documents of the Microsoft Security Response Center, `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/` followed by the month, such as `2026-Dec` (the JSON form) | Nothing: a document is a plain download named by its month |

The ids of an update are those the documents name for its KB article. The cumulative update of Windows also carries the fixes of earlier months: when the article brings a build of the host's Windows above the build the host runs, the articles it replaces are followed, each as far as its build is still above the host's, and their ids are added. Documents are read newest first, as many as the question needs and at most 12; the document of a month that is not published yet is passed over, and after any other document that cannot be read the reading stops. A KB article that no document read names counts as not looked up, and the case says for how many the exploited check did not run. One update carries at most 64 ids, the known exploited ones first. Known exploited is the CISA catalogue, as for the other hosts. No KB article, build or host name is in any request.

**Install.** Exactly the update ids of the case, each at its revision. The script takes them from what Windows offers at that moment and stops before any change when one of them is no longer offered at that revision; the next scan then lists what is pending. The licence terms are accepted for the updates of the set only. Who may start the install without a tap is the rule of section 11.2. The exit of the script alone settles nothing: afterwards the agent asks Windows for the newest entry of the update history of each id and for what it still offers, and an update counts as installed when its newest entry is an install that succeeded or Windows no longer offers it. Otherwise the install failed and `needs_help` says so. What was installed is recorded by id and revision.

No service is restarted after the install. An update that replaces code in use makes Windows ask for a restart of the host, which is handled below.

**Probes and rollback.** After the install the first health probe of each site is asked of the notifier. A failing probe starts the uninstall of exactly the updates that were installed, through Windows Update, for those Windows says can be uninstalled. The agent then reads the update history again, and says that an update was uninstalled only when Windows recorded its uninstall as succeeded. The `needs_help` case that follows says which of three things happened: all were uninstalled; some were, and the others stay installed; or none could be, because Windows says they cannot be uninstalled or the uninstall failed, and the updates stay installed. A set that was rolled back is not installed again without a tap. A failing probe after the restart of the host is `needs_help` and nothing is uninstalled, as in section 11.2.

**Restart of the host.** The host needs one when Windows says so (`Microsoft.Update.SystemInfo`, after the install and at every scan). The permission, the window, the limit of one restart in 20 hours and the notice before the restart are those of section 11.2. The command is `shutdown.exe /r /t 30 /d p:2:18 /c "Restart to finish security updates"`. The agent tells one boot from the next by the time the first process of the boot was made, which Windows is asked once each time the agent starts. An update that is installed and waits for the restart is not listed as pending again.

Checked on Windows Server 2025: the scan, the state, the restart and the boot scripts, run as the local system account, and the reading of their output and of the monthly documents. Not checked on a live host yet: the install and the uninstall scripts, which were written from the documentation of the Windows Update Agent interface. A host whose Windows Update service is disabled answers no scan; the agent's log says so and no case is opened.

### 11.5 Host settings

A short, closed list of thresholds says how the agent runs the host's own upkeep. Those can be set on the host, over the pack: the pack's value is the default, and the host's value is the one in force.

| Setting | Values |
|---|---|
| `security-updates` | 0, 1 or 2, as in section 11.2 |
| `reboot-preapproved` | 0 or 1 |
| `reboot-window-start-hour` | 0 to 23 |
| `reboot-window-hours` | 1 to 24 |
| `cve-lookup` | 0 or 1, as in section 11.3 |
| `rule-updates` | 0 or 1, as in section 11.6 |
| `telemetry` | 0, 1 or 2, as in section 6.11; 2 unless somebody sets it |

Nothing else is on the list. What the front door refuses, what the agent contains and every limit of the site stay in the signed pack only, so an account on the host cannot loosen them through this file.

- **On the host:** `agent settings -dir DIR` prints each setting, the value in force and where it comes from (`host`, `pack` or `default`). `agent settings -dir DIR NAME VALUE` sets one; `agent settings -dir DIR -unset NAME` gives it back to the pack. A name off the list and a value outside the range are refused and nothing is written.
- **From the chat:** a case that waits for a restart of the host offers **Restart by itself from now on** (`preapprove_reboot`) next to **Restart host** while `reboot-preapproved` is 0. The tap sets `reboot-preapproved` to 1 on the host. The restart of that case then follows the rule of a pre-approved one (section 11.2).
- **The file:** both write `DIR/settings.json`, owner-only like the other state files. The agent reads it on every pass. An entry that is not on the list or is outside its range is ignored and the log says so.
- **No silent change:** a value that differs from the one the agent last took opens one `alert_only` case of rule `host.setting-changed` that names the setting, the old value and the new one. The operator's own button opens no such case: the case the button is on records it.
- **Pinned by the pack:** a pack that sets the threshold `host-settings` to 0 pins every setting to the pack. The file is still read and a change is still told, the case says the pack's values stay in force, and the button is not offered.

### 11.6 Rules updates

The pack's patterns are as new as the pack. Between two packs, the project publishes the pattern list of this repository as a rules update, and a host takes it by itself.

- **What it is.** One file: the pattern list, a sequence number, a date, and one ed25519 signature. It carries patterns and nothing else: no action, no threshold, no allowlist, no profile, no snapshot line. What a host does about a pattern stays in the operator's signed pack.
- **The key.** A rules update is signed with the release key, the one that signs the release manifest. The installer puts its public half in the agent's directory as `rules.pub`. It is not an operator key: no pack verifies with it, and an update is not a pack (another format, another signature domain). A host with no `rules.pub` takes no update.
- **How it arrives.** The agent makes no outbound call. Once a day it asks the notifier for the published file (`rulesget`), and the notifier reads the file over HTTPS and hands the bytes back unjudged (`rulesgot`), within the 320 KiB the format allows. It asks the project's own name first (`https://in.waf.ad/v1/rules`) and, when that does not answer with the file, reads `packs/rules/core.rules` of this repository. Either request is a plain `GET` with nothing of the host in it, and where the bytes came from decides nothing: the agent takes a file only by its signature and its number. A question that gets no answer is asked again after an hour. A day with no new update changes nothing and says nothing.
- **How it is checked.** The agent verifies the signature with `rules.pub`, checks the patterns as it checks those of a rule part, and takes the update only when its sequence number is higher than the one in force and the front door of this build can load it over the pack in force. A file that fails any of these is refused in one `alert_only` case of rule `rules.update`, and the rules in force stay in force.
- **How it takes force.** The agent keeps the file, writes it and `rules.pub` into each front door's state directory and signals the front door. The front door verifies the file again by itself and lays its patterns over those of the pack: a pattern with the id of a pack pattern takes its place, the others are added. A pattern the update brings acts at once and starts no observe period of its own; the pack's arming and exceptions apply to it by id as to any other. A front door that cannot verify or load the file runs on the pack alone, as before. A new pack keeps the update laid over it.
- **What the operator sees.** One `alert_only` case of rule `rules.update` per update that took force: its number, its date, how many patterns it holds, and which of them the host's pack did not carry.
- **Without a network.** `agent rules -dir DIR FILE` verifies a file with `rules.pub` and leaves it for the running agent. `agent rules -dir DIR` prints the update in force.
- **Off.** `rule-updates` 0, in the pack or as a host setting (section 11.5), turns the updates off: the agent asks for none and takes none. The update already in force stays in force.
- **Publishing.** `packsign sign-rules -key KEY -rule packs/rules/core.json -sequence N -out packs/rules/core.rules` writes the file and reads it back the way a host does; `packsign verify-rules` does the same for any file.

**Automated updates.** Patterns also reach a host between two releases with no person signing each one. They come as a second update, signed with a second key, and a host gives that key less than it gives the release key.

- **The automation key.** Its public half is `rules-auto.pub` in the agent's directory. The installer places it from a release that has one: the file beside the manifest, listed in the signed manifest as `rules-auto.pub`. It is optional, and a host without it takes no automated update. It is recorded in the agent's integrity record like `rules.pub`. It signs automated updates only: no pack and no release-key update verifies with it, and an automated update is another format and another signature domain, so a file signed with one key is never read as a file of the other. An install or an upgrade checks every key of the release before it places one: a `rules-auto.pub` the signed manifest does not list, or one the manifest lists that is not beside it, stops it with nothing changed.
- **The key file decides.** The front doors hold an automated update only while the agent's directory has the key and an update that verifies with it. The agent checks this on every pass, also with `rule-updates` 0:
  - an upgrade from a release that ships another key replaces the file. The patterns of the key before it leave every front door on the agent's next pass, with their probation states;
  - an upgrade from a release that ships no key leaves the host's file as it is;
  - an operator who wants no automated patterns removes the file. On the agent's next pass the update and the key are taken from every front door's state directory, the front door is told to read again, and the patterns and their states are gone. The same key put back brings the same update back, and nothing older than it;
  - the same happens when the update the agent keeps no longer verifies with the key.

  The sequence is counted per key. A key is known by what it is, not by the bytes of its file: the same key written with another line break is the same key. The agent remembers, for the 16 keys it had last, the highest sequence it took from each, so a key that comes back after another takes nothing older than the host took from it before.
- **What it is.** One file, `packs/rules/auto.rules` of this repository: a sequence number of its own, a date, the whole list of automated patterns in force, a list of withdrawn ids, and one signature. The agent asks for it once a day with a question of its own, beside the one for the release-key update, each with its own sequence, within the same 320 KiB. The notifier reads it as it reads the release-key update: from the project's own name first (`https://in.waf.ad/v1/rules-auto`) and, when that does not answer with the file, from the repository, each with a plain `GET` that carries nothing of the host. The release-key update is taken exactly as before, whether or not a host has the second key. A notifier of an earlier version does not know the automated question and gives it no answer. The agent then asks it again once a day, writes one line to its log each time and opens no case; the release-key question is answered as before.
- **What a host accepts from it.** The agent checks this on the host, whatever the file says:
  - it holds patterns and withdrawn ids and nothing else. Any other field, in the file or on a pattern, has the file refused;
  - every id it names, carried or withdrawn, starts with `auto.`. No pattern of a pack or of a release-key update may have such an id (both are refused with one), and no rule of the front door has one. An automated pattern is therefore never the pattern or the rule of anything else, now or after a later release;
  - a pattern looks for at least 8 bytes, counted as the front door folds them for matching (letters in one case, a run of whitespace as one space, and the rest of the folding of section 6.5);
  - the size of the file is the bound of the list: 320 KiB hold about 2500 patterns of an ordinary size (an id that names family and place, 24 bytes to look for) and 4000 of the shortest there can be, and 4000 is the most a host reads;
  - it adds at most 50 patterns over the automated update in force for each day between the two dates. Days are days of the calendar (UTC): from one date to the next is one day, at whatever hour, and an update with the date of the one in force adds nothing and may take patterns away. The host counts the same way by its own clock, from the date it took the update in force to the date of now, and the smaller of the two numbers counts. A host that asks once a day takes each day's update, whether it asks earlier or later than the day before; a host that was away for N days takes N days of patterns and no more; and no host adds patterns twice on one date of its clock. A date more than a day after the host's clock is refused, and so is an addition while the host's clock is before the date it took the update in force. An agent that lost its state and finds an update kept beside it counts that update as taken at that moment;
  - its sequence is higher than the one in force and not lower than the highest the host took from that key, by 1000 at most. The first update a host takes from a key stands by itself, with a sequence of 1 000 000 at most;
  - what the update in force carried and the new one does not carry is taken away, whether the new one names it in its withdrawn list or not: a host that missed an update takes the next one. An id that comes with another place or other bytes is a pattern taken away and a pattern added: it counts against the 50 a day and starts in observe. The withdrawn list says in words what the list of patterns already says.

  A file offered by hand (`agent rules -dir DIR FILE`) is held to the same rules.

  A file that does anything else is refused as a whole in one `alert_only` case of rule `rules.update`, as a file with a bad signature is, and the rules in force stay in force.
- **How it takes force.** The agent keeps the file, writes it and `rules-auto.pub` into each front door's state directory and signals the front door. The front door verifies the file again by itself and adds its patterns after those of the pack and of the release-key update. Nothing of either is removed or replaced. Told to read again with the pack it has, the front door takes the new configuration unless everything is as it was: the sequence of each update, the automated file itself (by its SHA-256), and whether it was loaded or left out and why. A front door that cannot load the update over its pack leaves it out as a whole, says so in its probation record, and the agent opens one `alert_only` case for that site.
- **Its family.** An automated pattern names its family in its id after the prefix, up to the first `.` or `-`: `auto.cmdi-...` is of family `cmdi`. Wherever the family of a pattern decides something, it is read that way, by one function of the matcher's package (`rulematch.Family`): the command line view of the matcher (section 6.5), the words a notice describes a rule with, the class of weakness a rule is matched to installed packages by (section 11.3), and the family a near record names after a refusal by the pattern (section 6.11). One thing it does not decide: no page is sent for a code fix (section 11.1) because of an automated pattern, and no page is remembered for the proven tier of section 6.11 by one. A change to the site's own code follows only a pattern of the pack or of a release.
- **Probation.** A pattern of the automation key does not act at once. In each front door it starts in **observe**: a match refuses nothing. For each source the pattern matches, the front door notes whether a pattern or a shape rule of the pack refused a request of that source within 10 minutes before or after the match. A rate, sign-in or session rule does not count, and neither does another pattern of the automation key. Probation applies to the matches of automated patterns only: a rule of the front door, a pattern of the pack and a pattern of the release-key update act as they do whatever an automated update holds.
  - **refuse:** after 24 hours, when the pattern matched and every source it matched was such a source. A pattern that matched nothing moves after 7 days. From then on it refuses and reports like a pattern of the pack. A site's pack may set it to `alert_only` by its id: the arming list takes an `auto.` id with that action and no other, and nothing else in a pack names one. The pattern then refuses nothing on that site, whatever its state.
  - **held:** the pattern matched 3 different sources that no such rule refused. It refuses nothing on this host. A hold lasts 7 days; then the pattern starts in observe again, with a new age and no sources noted. The record says why a pattern is held: such sources, shared sources, breadth, or a hold that covers its content (below).
  - **waiting:** with one or two such sources, or one or two matched requests from shared sources, the pattern stays in observe and does not move to refuse. The agent shows it as waiting. When 7 days pass with no further such source or request, what was noted lapses and the pattern goes on as a pattern in observe does.
  - **A shared source.** Where many visitors reach the site through one address that is no trusted hop, the refusal of one says nothing of another. Two kinds of source are shared sources. A **relay** is a source that is no trusted hop and whose request carries a header a proxy adds (`Via`, `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` and the other headers of that kind, which the front door keeps in one list), or a source behind a trusted hop whose `X-Forwarded-For` names further addresses before it; it is a shared source from that request for an hour, whatever its share. And a source that sent more than 30 percent of the site's requests of the last hour, when the site had 200 at least, is one. A refusal of a shared source answers no match, a match from it is never answered, and 3 matched requests from shared sources hold the pattern. There the requests are counted, not the sources. The hour is the four full quarter hours before now and the current one. The front door counts requests per source for 8192 sources at most; past that a source with few requests makes room, one that is no relay first.
  - **Breadth.** Whatever the sources and whatever refused them, a pattern that matches a large part of what the site serves is held: more than 5 percent of the requests the front door forwarded to the site in the last hour, when at least 20 of the forwarded ones matched it. A request a rule refused is not counted on either side.
  - **Proxies are declared.** A decision by source means what it says when the front door sees the visitors' addresses. A proxy in front of the front door is therefore named as a trusted hop in the pack, for probation as for the rate limits (section 6.3). When one is not, the front door does what is written above: it takes the proxy for a relay by the headers it adds, or for a shared source by its share of the requests, and holds a pattern that matches broadly. Several proxies that add no forwarding header and each stay under 30 percent are sources like any other to it, and a pattern that matches few of their requests is decided by them.
  - **A hold follows the content.** The front door keeps what it holds by content: the place, the header name as the matcher files it (lower case, `_` as `-`) and the bytes as the matcher folds them. It keeps up to 10 000 entries and 4 MiB of bytes, each entry for the 7 days of its hold; past either bound the hold that ends first makes room. The list outlives a withdrawal. A new pattern starts held, for the time that remains, when its place overlaps that of an entry (the same place; for a header the same name, or `*` on either side) and its folded bytes hold the entry's or are held in them: the same pattern under its id or another, spelled in another case, a part of it, or it with more around it.
  - **What was noted stays.** The sources a pattern matched in observe that no such rule refused, those whose answer was still open, and its count for shared sources are kept by its content when the pattern leaves, until 7 days after the last of them was noted. A pattern that comes back with the same content, under its id or another, has them still.
  - **Between two configurations.** A request is judged with the configuration it arrived under. An automated pattern of that configuration which the probation states do not know, or know with other content, observes and does not refuse.

  The states are kept per pattern id in the front door's state directory (`rules-probation.json`, next to the hit queue) and survive a restart. The front door and the agent open the record as they open every file of a state directory: a regular file, no link followed, 16 MiB at most. A pattern that an update takes away loses its state, and all states go when the front door has no automated update.
- **Counts.** The front door keeps, per automated pattern and day, how many requests it matched. A match that refuses nothing is counted there and nowhere else: it writes no record to the hit queue and no line to the event log, and it is not the rule the reject log names for the request. A pattern that refuses reports like any pattern. The agent reads the pattern id, the state (observe, waiting, refuse or held) and the number, and nothing of a request. It reads them for the ids of the automated update in force and for no other id; a record with more ids than an update may carry is not read. With `telemetry` at 1 or 2 the agent keeps them, once for each day that ended, as the `hits` records of section 6.11 (`agent misses` prints them), and at 2 they leave in the day's batches; at 0 none is kept. The agent reads the record, and every other file of a front door's state directory, without following a link and without waiting on what stands in the file's place, and writes the update and the key there the same way (section 6.11).
- **What the operator sees.** One `alert_only` case of rule `rules.update` per automated update that took force (its number, its date, how many patterns it holds, how many are new and how many were taken away), one per file that was refused, one per update for the patterns held on this host (it names the first 5, says how many more there are and why they are held, by the reason the front door recorded, and its detail follows the list), and one per site whose front door left the update out. `agent rules -dir DIR` and `agent status -dir DIR` print the automated update's sequence and how many of its patterns are in observe, waiting, in refuse and held. `agent rules -dir DIR FILE` takes a file of either kind.
- **Off.** `rule-updates` 0 turns both kinds off. There is no setting for one kind alone: a host that wants only release-key updates has no `rules-auto.pub`.
- **Publishing.** `packsign sign-auto-rules -key KEY -rule FILE -sequence N -previous OLD -out packs/rules/auto.rules` writes the file, dated by its day (UTC), reads it back the way a host does and checks the step over `OLD` the way a host does; `packsign verify-auto-rules` does the same for any file.

## 12. Scheduled checks

These raise `alert_only` unless a permission profile is armed:

- `web.config`, `.env`, or `.git` can be fetched through the site.
- A trace or diagnostic page is enabled.
- The service account can execute a shell.
- A certificate used by the in-scope listener is expired.
- A private key or a credential file appears under the site. The case names the path. The secret value is not sent to Telegram or the model.
- A file the site can serve contains a private-key header. The case names the path. The file contents are not sent.
- The certificate name does not match the site, or a public listener uses a certificate with no issuer the operator trusts. The agent does not replace the certificate.

On first start the agent records hashes of the script and page files under each in-scope site. A later change to one of those files, outside an approved deploy, is `alert_only`. It is quarantined only when that action is armed. This is the control for a skimmer written into a file the site already served. An approved deploy is a set of hashes in the site part of the pack, or a change made by an updater the operator named there, such as the package manager or the application's own updater.

The shell and connection rules require an exec feed: auditd on Linux, Sysmon on Windows. If that feed is missing, one `needs_help` case says the host is blind to shells, and those rules do not pretend to run. The agent does not install the feed by itself.

These raise one `needs_help` case each, and the rules that depend on them do not pretend to run:

- The redirect rule, the IIS site binding, or the HTTP.sys SSL certificate binding no longer matches the agent's record. The host may be unfiltered.
- The front door cannot read the site's certificate key.
- The pack in force has expired.
- A database audit log named by the pack is missing. Statement rules do not pretend to run. The agent does not turn the log on.

On Linux the posture scan also looks at the private key file each site is served with (`tls_key` in the host wiring; setup writes it). A web server reads its key before it gives up root, so the account its workers and the application run as has no need of the file. When that account can read it, as its owner, through one of its groups, or because every account can, and can pass through every directory above it, the case `posture.tls_key_readable_by_web_account` says which. A key every account can read comes with a plan that takes that away, and the plan waits for approval. A key read through a group has no plan: who belongs in the group is the operator's to say.

A new scheduled task, a new systemd unit, a new cron file, a new SSH authorized-key line, or a new IIS module is `alert_only`. The agent does not delete it. Removing an authorized key or a task waits for an operator button.

## 13. Telegram

One message when a case needs the operator: a `needs_help` case, a case that offers a button, and the first case from a source inside the digest window. Hits whose action already ran (contained rejects) from the same source inside the digest window (10 minutes by default) are told in one digest message per source: counts per rule category, first and last time, requests refused. Notices that existed before the notifier first connects are told as one backlog summary; each `needs_help` case still gets its own message. Sends are paced (one per 3 seconds per chat by default) and Telegram's `retry_after` is honoured. An undelivered notice stays queued on the host until the notifier acknowledges it; `needs_help` and approval notices are never dropped. A text longer than Telegram takes in one message (4,096 characters) is cut to that length, with a last line that says so; the case id and the fields come first and are kept. A network failure, a 429 and a 5xx are tried again. A message Telegram refuses for good (HTTP 400 or 403) does not hold up the messages behind it: the notifier logs it with its case id, sends a short fixed-text notice in its place that names the case and the host, and acknowledges it once Telegram took that short notice. When Telegram refuses the short notice as well, the chat takes nothing from this bot: nothing is acknowledged, the queue waits, and the heartbeat report says `chat_refused` (section 13.1). When Telegram answers the bot token with HTTP 401, nothing is acknowledged and the report says `token_rejected`. Plain text. No Markdown and no link previews. Fields: host, rule, service unit, status, and the action already chosen. Bodies, log lines, and passwords are not included.

Each decision button carries a one-time id of at most 64 bytes. The center maps that id to the case and to the exact pending action. The tap counts only when the Telegram user id is on the allowlist. At most 4,096 buttons wait for a tap; when a new notice needs a button beyond that, the oldest waiting button is forgotten, a tap on it is ignored, and the reminder of its case (section 13.1) issues a new one. A tap is not lost between Telegram and the agent: the notifier keeps a verified tap until the agent answers `tapped`, sends it again when the connection comes back (for up to 10 minutes; the agent applies a tap id once), and the case keeps its reminders until that answer. A tap that arrives while the agent is not connected is not applied and not spent: the operator's client shows a fixed "not applied, tap again" text and the same button still counts. Typed messages are ignored. The button acknowledges a case, removes a `reject_auth`, approves an install, approves a restart, undoes an install, restarts the host to finish security updates (section 11.2), accepts or retires a signing key, removes a named persistence item, or puts a `bypassed` host back behind the front door. It cannot name a new command.

What leaves the building. Telegram receives the fields above. Ollama receives the values and the fixed texts of section 5. Both include host names and source addresses. For the security updates of sections 11.2 and 11.4 the notifier downloads public files (the Debian advisory lists, the monthly documents of the Microsoft Security Response Center, the CISA catalogue) and, on an Ubuntu host, asks the Ubuntu security notices API by release codename and source package name; no host name or address is in those requests. For the known vulnerabilities of section 11.3 the notifier asks the NVD CVE API by the dictionary name of a product and its version, one product per call; no weakness id, site name, path, host name or address is in those requests. Nothing else leaves. The operator can turn the model off in the center. A case is then summarized by a fixed template, as it is when a reply is discarded.

### 13.1 Fleet watcher, escalation, and the Telegram channel

Each host's notifier sends a heartbeat every minute to the fleet watcher, outbound over mutual TLS: host, binary version and hash, pack sequence, exec-feed and audit-rule status, database-audit status, bypass state, open case counts by state, the agent's own integrity check, and what Telegram says of the host's bot (`token_rejected` after HTTP 401, `chat_refused` when the host's chat refuses its messages). The watcher alerts through its own bot when either starts and when it ends, because such a host cannot alert by itself. The watcher holds no signing key and no host secret. It marks a host `silent` after three missed heartbeats and alerts through its own bot; it shows the fleet roster. Nothing in the heartbeat is an instruction to the host.

A `needs_help` or approval case that has had no operator tap is notified again after 15 minutes and then every hour, and after the escalation delay is also sent to the escalation chat the notifier names. Auto-applied cases (auto mode) are not reminded: they carry only Undo and Acknowledge buttons, neither of which is an approval. A notifier that receives HTTP 409 from `getUpdates` (another poller holds its bot) raises one local `needs_help` case and tells the watcher, so stolen polling does not silently stop approvals.

### 13.2 Event files for a SIEM

The product can write its events to files a log forwarder reads, one JSON object per line. It opens no connection to a SIEM: the forwarder is the site's own, and neither the front door nor the root agent makes an outbound call for this.

The files are off unless the pack's site part sets the threshold `event-log`: `1` writes each case and each hit, `2` writes every request the front door answered as well. `event-log-megabytes` (1 to 4096, default 64) is the size at which a file is rotated; three rotated files are kept.

- The front door writes `events.jsonl` in its state directory, one file per public port: a `wafad.hit` line for each request or condition a rule matched (also one the hit queue folds into an earlier record), and with `2` a `wafad.request` line for each request, with the status it was answered with.
- The agent writes `events.jsonl` in its own directory: a `wafad.case` line when a case opens and each time its state or its detail changes, whether or not a message is sent for it; and, while `telemetry` is 1 or 2 (section 6.11), a `wafad.miss` line for each record of a shape that passed, when it is first kept and when its count grew: the tier, the rule family, the place, the shape and the count, with no source and no path. Its `@timestamp` is the day of the record and nothing finer. Like every line of the operator's own file it has `host.name`; a record and a message have none.

A line holds what the front door's request record holds and no more: the request line, the client address, the status and the rule. It holds no header, no body, and no value of a secret field. A `wafad.miss` line holds a shape and nothing of the request. Field names follow the Elastic Common Schema where it has one; the product's own fields are under `wafad.`.

The front door never waits for the disk. An event goes to a bounded buffer and a writer of its own; an event that finds the buffer full is counted and dropped, and the request is answered as usual. `docs/siem.md` has the fields and the forwarder configuration.

### 13.3 Summary of notices that need no action

By default every case is told as section 13 says. A site that takes many hits may ask for a summary instead: the pack's site part sets the threshold `notice-summary-minutes` (1 to 1440; 0 or no setting is off).

With the setting, a notice that does not wait for the operator (it offers no button and its case is not `needs_help`) is not sent on its own. The agent counts it, and when the window ends it sends one message: how many notices were held back, the first and last time, and the counts by case state and by rule category. A window with nothing in it sends nothing. A summary names no source, no path and no case.

A case that waits for the operator is sent at once, with its buttons, as without the setting. Every case is still in the case book, in `agent status`, and in the event file of section 13.2 when that is on; the summary changes only what Telegram is sent. The open window is kept in the outbox file, so a restart loses no count, and a pack without the setting ends the window and sends what it counted.

## 14. Model

Endpoint: `https://ollama.com/v1/chat/completions`.
Credential: `OLLAMA_API_KEY` in the notifier's environment file on each host.
Model id: `deepseek-v4.1-flash:1017-cloud`. A successor is a configuration change in the notifier's environment. The agent binary does not contain the model id.

The call is made only for a note on an already classified case, or when an operator asks for one. A note is at most 900 bytes of plain text. Thinking text returned with the reply is discarded.

## 15. Case states

| State | Meaning |
|---|---|
| `watching` | One signal. Waiting for a second where the rule requires it. |
| `open` | An alert was raised and nothing changed on the host. Waiting for an operator to acknowledge. Every `alert_only` case, and every case whose stronger action is not armed, is here. |
| `containing` | An action is in flight. |
| `contained` | The action succeeded. |
| `held` | The web unit is stopped and a release is still open. |
| `needs_help` | The owner could not be mapped, the command failed, a feed or an attachment is missing, or a new signing key is waiting. |
| `patching` | A fixed version is known and the install or the restart is waiting. |
| `resolved` | The action finished, or an operator acknowledged, and any required restart was approved or was not required. |

| From | To | When |
|---|---|---|
| `watching` | `open` or `containing` | The second signal arrives. Without it the case closes silently after the attribution window. An off-baseline shell is never `watching`. It is `open` from the first signal |
| `open` | `resolved` | An operator acknowledges |
| `containing` | `contained` | The action succeeded |
| `containing` | `held` | The action was `hold_service` |
| `containing` | `needs_help` | The command failed |
| `contained` | `resolved` | A timed action ran out, or an operator acknowledges |
| `held` | `resolved` | A release became true and the unit started |
| `patching` | `resolved` | The version matches and no restart is pending |
| `needs_help` | any | An operator acts |
| `needs_help` | `resolved` | The agent observes that the reported condition cleared (the exec feed is back, the pack entry is usable, the audit log is readable, the front door is in the request path again). The step is recorded in the case history |

`needs_help` stays until an operator acts or the agent observes that its condition cleared. A patch that still needs an approval stays in `patching` until it arrives. Nothing in those two states runs itself because time passed, with one exception the pack must ask for: with `reboot-preapproved` set, the restart of the host that finishes security updates runs inside its window (section 11.2). Timed actions such as `reject_auth` end on their own clock, as their rule says.

Retention. The case book is bounded (limits in section 16). A finished case leaves the book and the cases file once its last step and its last hit are the retention time old. Finished means `resolved`, or the `contained` record of a request the front door refused (`reject`): that action left nothing in force on the host. A case that waits for someone or something (`open`, `containing`, `held`, `needs_help`, `patching`, and a `contained` case whose action is still in force or still watched) never leaves on a clock. The id of a case that left is not handed out again; the cases file records the highest id handed out, and ids with no saved case are not replayed at start. A keyed condition whose case left opens a new case if it is seen again.

Case limit. When the book holds the hit limit of cases, the oldest `resolved` cases leave early (not the case of a keyed condition, which leaves only by age). If that makes no room, a hit that has no case yet is not filed: it is counted, the count is shown by `agent status`, and one `needs_help` case (`case_limit_reached`) says so. The front door has already refused what its rules refuse, a `block_ip` the pack arms still runs, and a hit for a case that exists is still added to it. The `needs_help` case ends by itself when the book is back under seven eighths of the limit. Cases that do not come from front-door hits (the exec feed, the checks, the agent's own conditions) have room reserved above the hit limit.

Writes. The cases file is written when a case changed. A change of counters alone (a hit count, a queue position, the dropped-hit count) is written at most every 30 seconds and when the agent stops; after a crash the same hits are read again and raise the same counts. A pass with no change writes nothing.

A host has its own state, separate from cases: `ok`, `silent` (the agent stopped checking in), or `bypassed` (section 6.4). After a second front-door failure, `bypassed` ends only by an operator button.

## 16. Resource limits

The agent and the front door are separate services, each with a fixed memory cap and a fixed CPU cap. The front-door buffers do not grow. A crash of the agent restarts the agent and does not restart the front door, the web site, or the PBX. A crash of the front door follows section 6.4. On startup the agent resumes from the last ring slot it acknowledged.

Defaults. They are a starting point, not measurements. Each is a field in the site part of the pack.

| Setting | Default |
|---|---|
| Rolling window | 4 KiB. A pattern is at most 1 KiB |
| Capped bytes stored per request | 2 KiB |
| Ring slots per site | 4096: the 10-second attribution window at about 400 requests a second |
| Reserved queue | 256 hits |
| Body hold limit | 1 MiB per request, 64 MiB in total. When the total is full, bodies are streamed, not refused |
| Attribution window | 10 seconds before the OS event |
| Passes before a statement source is named | 3 (`statement_source_passes` in the site part of the pack) |
| Duplicate-hit window | 60 seconds. It sets how often the operator is told again of a case that keeps taking hits, not how many cases open |
| Case retention | 7 days after the last step or the last hit of a finished case (section 15) |
| Case limit | 8192 cases for front-door hits, and room for 2048 more that hits cannot take. Fixed in the agent, not a pack field |
| Cases file writes | At once when a case changed; at most every 30 seconds when only counters changed |
| Concurrent connections per source | 100 |
| Concurrent connections in total (`connections-total`) | 4096, trusted networks and trusted hops not counted. Set it under what the descriptor limit and the memory cap of the service allow: a connection takes two descriptors while a request is in progress |
| New connections per source | 50 per second |
| HTTP/2 streams per connection | 100 |
| WebSocket connections per source | 200 |
| Requests per source | 1000 in 10 seconds (`source-rate-requests`, `source-rate-seconds`) |
| Requests per source, long window | An allowance of 20000 that refills over 600 seconds, about 33 a second (`source-long-rate-requests`, `source-long-rate-seconds`; 0 requests is no limit) |
| Header timeout | 10 seconds |
| Observe period | 7 days |
| Known-source memory | 30 days |
| Bypass time | 5 seconds to remove the redirect after a failure. The same time of steady running before it returns |
| Front-door memory and CPU | 512 MiB, 50% of one core. The pack can raise it. Enforced by the unit on Linux (`MemoryMax`, no swap, `CPUQuota`) and by a job object the front door puts itself in on Windows; past the memory cap the front door is ended and restarted, and section 6.4 covers the gap |
| Supervisor memory and CPU (Linux) | 128 MiB, 25% of one core, `nft` and `ip` included. No cap on Windows |
| Agent memory and CPU | 256 MiB, 25% of one core |
| Added latency at the front door | 2 ms at the 99th percentile. This is a gate on the fixture server. It is not a claim about a live site |

## 17. Repository layout and verification

One Git repository. Front door, agent, attach helper, fleet watcher, `packsign`, and `packsnap` are all Go. Tests run with `go test ./...` on recorded fixtures without live sites, `OLLAMA_API_KEY`, a bot token, or a signing key. Phone systems, call records, webmail, and Remote Desktop Web Access are out of scope for this release.

Core subsystems verified by fixture tests:

1. Case machine with the transition table, catalog, signed pack with sequence number and expiry, and `packsign`. An unsigned pack is refused and the previous pack stays in force.
2. Front-door core: parser and re-writer, normalizer, matcher, hold buffer, ring, login counter, session table, caps, response-header checks, and observe mode. Fixtures include a login failure page, an ASPX failure page, ambiguous framing, an encoded pattern, a foreign Origin, and a WebSocket upgrade.
3. Call-record rules stay in section 10 for a future release.
4. Center (folded into the agent binary, section 5): cases, pack storage. Tests prove it cannot produce a pack the agent accepts. Its check-in endpoint is reused by the fleet watcher (section 13.1).
5. Telegram button ids on recorded updates.
6. Ollama note client on a recorded response. A reply that names another action, a path, a command or a button is discarded.
7. Attachment. Linux: the redirect rule, the client source address, and bypass, tested in a network namespace. Windows: IIS binding move and non-IIS listen-line move, tested on recorded fixtures.
8. Scheduled checks on fixture files: script hashes, a secret-file path, a missing exec feed, an attachment drift, and a new persistence location. The agent does not install auditd or Sysmon.
9. Egress rules and permission profiles. Tests compare the generated rule text and drop-in with fixtures.
10. Database audit readers on fixture lines for PostgreSQL, MySQL, MariaDB, SQL Server, SQLite, and Oracle. A missing audit file opens one `needs_help` case. The agent does not enable audit and does not install an engine.

Every parser of outside bytes has a fuzz target: the HTTP re-writer, the normalizer, the matcher, the ring reader in the agent, the pack reader, the database audit reader, and the telemetry readers (the batch reader, the shape check and the opening of a sealed message). CI runs `go vet`, `GOOS=windows go vet`, `go test -race ./...` on Linux, `go test ./...` on Windows, multi-distro container deploy tests, `govulncheck`, and reproducible builds.

## 18. Category coverage

A category is covered only by a rule written in this document. A row that depends on an operator binding covers that category only after the operator adds the binding. The pack does not invent one. "Signed pattern" means a match on the raw or the normalized request, after observe mode.

| Category | In this build |
|---|---|
| SQL injection | Signed pattern across the whole body, for PostgreSQL, MySQL, MariaDB, SQL Server, SQLite, and Oracle. Or a database client off the baseline, a new file, or a forbidden statement in an audit log that engine already writes on this host. A database on another machine, with no audit log here, is a case only when the byte threshold trips. A missing audit log is `needs_help` |
| NoSQL injection | Signed pattern, a shell, or a new file |
| Command injection | Signed pattern, or a site unit starts a shell that is not on the baseline. The shell is killed after it starts, not before, unless the shell profile is applied. The case stays `open` until acknowledged |
| WebSocket frames | Not inspected. Not a case until a file, a process, or a connection says so |
| Server-side template injection | Signed pattern, or a shell or a new file |
| XML external entities | Signed pattern, or a refused connection. A read of a pack-named sensitive path, on Linux only |
| LDAP, XPath, and header injection | Signed pattern. A path, query value, or header value that decodes to a carriage return or a line feed is rejected |
| Cross-site scripting, stored and reflected, on the way in | Signed pattern. A script that runs only in the visitor's browser is not a case |
| Server Side Includes | Signed include or exec directive, or a shell or a new file. An include that only returns a file is not a case |
| Credential stuffing, brute force, account creation, and card testing | Section 8, on paths the operator marks. A correct password from a source that has already succeeded for that account is not a case |
| Session hijacking | The same session hash from a second source is `alert_only`. It does not lock the account |
| Session fixation | A session hash that is unchanged across a successful login is `alert_only` |
| Password reset and a token with no signature algorithm | Reset uses the section 8 counters. A token header that names no signature algorithm is rejected. The agent does not hold the application's signing secret and does not judge other token flaws |
| Sign-in with an empty password | `alert_only` on a marked login path, and `reject` when armed (section 8) |
| Missing second factor | `alert_only` when the operator has named the second step and it does not arrive. The agent does not add a factor |
| Phishing and adversary-in-the-middle | A successful login from a source that has never succeeded for that account is `alert_only`. A handshake below TLS 1.2 is section 9. The phishing site is not this host |
| IDOR | `reject` when a path template is bound to the account or the captured value recorded at login. With no binding, that request is not a case |
| Privilege escalation | `reject` when an admin path names the accounts allowed on it. Roles are not known. With no mark, that request is not a case |
| Path traversal and local file inclusion | Signed pattern, or a write outside the site directories. A read of a pack-named sensitive path, on Linux only |
| Remote file inclusion | Signed pattern, a new file, or a forbidden outbound connection |
| Forced browsing and default admin paths | Signed path pattern, or the scheduled check finds the file servable |
| Cross-site request forgery | A foreign `Origin` or `Referer` on a state-changing method is `alert_only`, and `reject` when armed. A request with no `Origin` is left alone |
| Server-side request forgery | Cloud metadata and the named loopback admin ports are refused by a rule installed in advance. Any other destination off the allowlist is `alert_only`, once per destination. A destination already on the allowlist, including the application's own database, is not a case |
| Clickjacking | No frame-denial header and no frame policy is `alert_only`. The front door adds a frame denial when armed |
| Open redirect | A `Location` outside the site and outside the redirect allowlist is `alert_only`, and `reject` when armed |
| CORS misconfiguration | `Access-Control-Allow-Origin: *` with credentials, or a reflected origin off the allowlist, is `alert_only`. Strip or `reject` when armed |
| Insecure deserialization | Signed pattern, or a shell or a new file. An encrypted view state is not inspected |
| Malicious upload and a web shell | Signed pattern, or a new script under the site outside a directory marked as user storage |
| Mass assignment | `reject` when the operator names a field that must not appear. With no list, extra fields are not a case |
| Business logic and race conditions | An operator path rule, including an armed cap of one in-flight state-changing request per session on a named path. Price and coupon values are not understood |
| HTTP request smuggling | The front door is the only parser and writes a new request to the web server. Two content lengths, a content length with a transfer encoding, or a transfer encoding other than `chunked`, is rejected |
| Cache poisoning | Ambiguous framing is rejected. A cache this process does not run is not a case |
| Slowloris, HTTP/2 floods, and connection floods | The front door caps connections, new-connection rate, and HTTP/2 streams, and closes a connection that does not finish its headers. These caps stay in force when the agent process is down. They do not run while the host is `bypassed` |
| Volumetric flood of the network link | Not contained. The packets never reach this process |
| Scraping and excessive data exposure | The site's byte threshold, a path marked as requiring a session, or the connection cap |
| Known vulnerable component | Section 11. No fixed version in the snapshot means a case and no install |
| Magecart and a changed local script | The first-start hash of script and page files. A change outside an approved deploy is `alert_only`, and quarantine only when armed |
| Third-party script host | An HTML response that names a script host off the site's script allowlist is `alert_only`. The body is not stored |
| Security misconfiguration | Section 12, including a servable secret file, a certificate name mismatch, a shell-capable service account, and a new scheduled task, unit, cron file, authorized-key line, or IIS module |
| Weak TLS and missing HSTS | Section 9. Certificate expiry and name mismatch are section 12. The agent does not replace the certificate |
| Persistence after the request | Section 12. The case is `alert_only`. Deletion waits for an operator button |
| Missing shell feed | One `needs_help` case. Shell rules do not pretend to run. The agent does not install auditd or Sysmon |
| Phone toll fraud | Not in this build. Section 10 is kept for a later build |
| Any web server on the site's public port | Attached as section 6.2. On Linux the rule does not name the program. On Windows, HTTP.sys uses the binding move. Another Windows server is attached through the listen address the pack names. A Windows server with no restorable listen address is one `needs_help` case |
| Phone systems, webmail, and Remote Desktop Web Access | Not in this build |
| Front door stopped | Fail open by default: the site serves unfiltered, the host is `bypassed`, and one `needs_help` case opens. The filter returns after the front door has stayed up for the bypass time. After a second failure it returns only by an operator button |
| DNS and subdomain takeover | Not this host |
| Secrets that exist only in a remote repository, or only in code that is not served | Not this host |
| A request with no signed pattern and no header, session, volume, file, or process signal | Not a case |

## 19. Done

The first build is done when the fixtures prove all of the following:

- Ten failures from one source refuse further logins from that source. Another account is not refused. A known source for the same account keeps working.
- An ASPX login failure is counted from the failure marker, not from status 401.
- A signed injection pattern in a body under the hold limit is rejected and the web server receives nothing.
- A forbidden statement in a recorded PostgreSQL audit line, and one in a recorded SQL Server audit line, each open one case. A missing audit file opens one `needs_help` case. The statement text is not in the case fields sent to Telegram.
- The same pattern, percent-encoded twice, is rejected. In observe mode it is counted and forwarded.
- A server-side include that starts a shell is caught by the shell rule. An include that only returns a file, with no shell and no new file, does not open a case.
- Applying the pack produces the egress deny for cloud metadata before any request is sent. A connection to a destination on the allowlist does not open a case. A new destination opens one case, not one per connection.
- A source that exceeds the site's response-byte threshold opens one case and does not stop the service. A request to a path marked as requiring a session, with a cookie the front door never saw issued, is rejected.
- A request that matches nothing, followed by a new file from a unit of that site, quarantines the file and attaches every ring entry in the attribution window as candidates.
- The same event after the ring has been overwritten still opens the case, with an empty candidate list.
- A child process on the product baseline does not open a case. A shell off the baseline, with no second signal, opens a case that is still `open` after the attribution window and is not killed.
- With the hold full, a body is streamed and served. A signed pattern in that body aborts the connection to the web server.
- A site package older than the snapshot opens a patch case. With `vendor_patch` armed, one package is installed. An installer simulation that names a second package is `needs_help` and installs nothing.
- A log line that says "approve" does not change the case. A recorded Telegram button for that case does.
- A model reply that names `hold_service` on a case whose action is another one is discarded.
- Killing the agent process leaves the front door filtering: ordinary requests are served and a source over the connection cap is still rejected.
- Killing the front door, with fail open, leaves the fixture web server reachable within the bypass time, marks the host `bypassed`, and opens one `needs_help` case. With fail closed, the port stays closed.
- The redirect returns only after the front door has stayed up for the bypass time. A second failure inside that window leaves the host `bypassed` until a recorded operator button.
- The fixture web server sees the client's address, not loopback.
- A forwarding header that names a different address does not change the source. The TCP peer is the source.
- A signed pattern placed after the first kilobyte of the body is rejected. A body over the site maximum is rejected.
- A request with two content lengths, or with a content length and a transfer encoding, is rejected. A `Host` that is not this site is rejected. The bytes the web server receives are never the bytes the client sent.
- The same session hash from a second source is `alert_only` and does not lock the account. A session hash unchanged across login is `alert_only`. A login that sets no cookie keeps a carried cookie as the session only when the web server itself set that value earlier (the front door keeps hashes of the session cookie values it saw set); a value only the client ever sent is never made a session.
- A token header that names no signature algorithm is rejected.
- A foreign `Origin` on a state-changing method is `alert_only`.
- With a binding to the recorded account, a mismatched id is rejected. With no binding, that request is not a case.
- An unsigned pack is refused and the previous pack stays in force. A signed pack with a lower sequence number is refused. An expired pack keeps enforcing and opens one `needs_help` case.
- A hold is not released by a release that was already true before the hold. It is released when the named file's hash matches after the hold.
- An `alert_only` case is `open` until the acknowledge button, then `resolved`.
- A script hash that changes outside an approved deploy is `alert_only`.
- A missing exec feed opens one `needs_help` case and does not claim that a shell rule ran.
- A new cron file is `alert_only` and is not deleted.
- Every fuzz target runs for 60 seconds in the gate with no crash.
