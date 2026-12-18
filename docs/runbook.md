# Incident runbook

What to do when the agent, the fleet watcher or Telegram shows a case or a
condition that needs the operator.

## Case states that need an operator

### `open`

An alert was raised and nothing changed on the host. Every `alert_only` case
and every case whose stronger action is not armed lands here.

1. Read the case notice in Telegram. It names the rule, the source, the site
   and the evidence (the request line or the exec-feed entry).
2. Decide: false positive, expected activity, or hostile.
3. Tap **Acknowledge** in Telegram. The case moves to `resolved`.

If the same rule fires often for expected traffic, add the source to the
pack's `trusted_hops` or the unit to `baseline:<unit>` and sign a new pack.
For a page that runs one fixed command in its normal work, name the shape
of that command line in `shells:<unit>`, for example
`cmd.exe /c ping -n 1 {value}`: that line is then no case, and every other
command line of the same program still is.

### `contained`

An action succeeded and is in force. A timed action (a `block_ip` with its
TTL) expires by itself; a permanent one stays until the operator acts.

1. Read the notice: it names the action, the target and the undo command.
2. When the incident is over, tap **Acknowledge**. The case moves to
   `resolved` and the action's effect stays (blocked addresses, quarantined
   files). To reverse it, run the undo command the notice printed.

### `held`

The agent stopped a web unit (`hold_service`). The site is offline until the
operator releases it.

1. Read the notice: it names the unit, the trigger (an off-baseline shell, a
   new script) and what the unit ran.
2. Investigate the host. Remove any unauthorized file, patch the entry point,
   or accept the new baseline.
3. Tap **Release** in Telegram. The agent starts the unit and the case moves
   to `resolved`.

If Telegram is unreachable, release from the host:

    # Linux
    systemctl start <unit>

    # Windows (IIS application pool)
    Start-WebAppPool <pool>

    # Windows (service)
    sc.exe start <service>

The agent notices the unit is running and resolves the case on its next pass.

### `needs_help`

The agent cannot proceed without the operator. Sub-cases:

| Notice says | Do |
|---|---|
| **feed missing** (exec feed, database audit log) | Install auditd or enable the database audit log. Re-run install-agent.sh (Linux) or install-agent.ps1 (Windows). The agent picks up the feed on its next pass. |
| **command failed** (a containment action returned an error) | Read the error in the notice. Fix the cause (permissions, missing tool, full disk) and tap **Acknowledge**. The agent retries the action on the next signal. |
| **signing key waiting** | A pack arrived signed by a key the agent does not know. Accept the key: copy the new public key to `/var/lib/wea-agent/signing.pub` (or the Windows equivalent) and re-run `agent addpack`. |
| **case limit reached** | The book has 8192 hit cases. Acknowledge resolved cases to make room, or raise the limit in a new pack. |
| **state file unreadable** | A state file (`cases.json`, `host.json`, `outbox.json`) was corrupt. The agent moved it aside and started fresh. Check `.aside` files in `/var/lib/wea-agent` for what was lost. |
| **attachment drift** | The front door's attachment (the nftables rule or the IIS binding) changed. Re-run the front-door installer or fix what changed it. |
| **integrity drift** | The agent's own files differ from their integrity record. If you changed them, run `agent integrity -accept`. If not, investigate. |
| **new persistence** (a service, timer, cron entry, authorized key, scheduled task or IIS module appeared) | If you added it, run `agent baseline -dir DIR -config FILE -accept`: the host's persistence items as they are now become the baseline, the case ends on the next scheduled pass, and a later item is found again. If not, investigate and remove it. |
| **pack signatures** | The host's `pack_signatures` asks for more operator signatures than there are accepted keys. Accept another key, or lower the setting; the pack in force keeps enforcing. |
| **block_ip not run** | The pack arms `block_ip` for a rule whose signals come from the front door, which the trust table does not let trigger a firewall block. Arm `reject` or `reject_auth` for that rule instead. |

### `patching`

A fixed package version is known and the install or restart is waiting for
the operator.

1. Read the notice: it names the package, the installed version and the fixed
   version.
2. Decide whether to patch now. The agent simulates the install first
   (`apt-get install --simulate` or `dnf install --assumeno`).
3. Tap **Apply** in Telegram to install, or **Acknowledge** to dismiss.

#### Security updates (`version.security-updates`)

On Linux one `patching` case names the security updates the host's package
manager lists as pending (SPEC.md section 11.2). Its detail lists the
packages and, when any, the CVE ids that are known to be exploited.

1. Read the detail. "The exploited check did not run" means the notifier
   could not read the vendor's advisories or the CISA catalogue; nothing was
   treated as exploited. The notifier's log names the source.
2. When every site is in `auto-sites`, or the pack sets `security-updates`
   to 2 and the set holds an exploited CVE, the install starts by itself.
   Otherwise tap **Approve install**. The agent installs exactly the listed
   packages at the listed versions, restarts the services that run old code,
   and asks the sites' health probes.
3. A `needs_help` case of the same rule says what went wrong:
   - *the simulation would remove a package, install one that is not
     installed, or change a package outside the listed set*: nothing was
     installed. Run `apt-get -s upgrade` (or `dnf upgrade --security
     --assumeno`) on the host, resolve what it shows, and tap **Approve
     install** again. On a dnf host a set the repository has moved past is
     listed again by the agent first; the case then shows the new set.
   - *a health probe failed*: the previous versions were installed again (or
     could not be; the reason says which). The set is not installed again
     without a tap. Find out why the site did not answer before you approve
     it again.
   "Of a kind of attack refused on this host: CVE ids" in the detail means
   the front door refuses requests of the kind those vulnerabilities belong
   to (see the next section). They count as exploited like an entry of the
   CISA catalogue.
4. "N more need a new package" in the detail: these updates need a package
   from outside the security archive, and the agent does not install them.
   Install them by hand (`apt-get dist-upgrade`). A new kernel package from
   the security archive is installed with the set.
5. When the detail says the host needs a restart: tap **Restart host** to
   restart at once, or restart the host yourself at a time you choose. With
   `reboot-preapproved` = 1 the host restarts by itself, at once
   for a set with an exploited CVE and otherwise inside
   `reboot-window-start-hour` / `reboot-window-hours` (host local time). The
   chat is told before the host goes down. Set it in the pack, on the host
   (`agent settings -dir DIR reboot-preapproved 1`), or with the button
   **Restart by itself from now on** on the case (SPEC.md section 11.5). After the boot the agent checks
   that no restart is needed any more, asks the health probes and resolves
   the case; when the host still asks for a restart or a probe fails, a
   `needs_help` case says so.
6. To turn the scan off for a host, set `security-updates` to 0 in the pack.

#### Known vulnerabilities of an attack (`version.attacked-cve`)

One `needs_help` case per site and kind of attack (SPEC.md section 11.3):
the front door refused at least 3 requests of that kind in 24 hours, and a
product on the host has known vulnerabilities of that kind at its installed
version. The detail names the product, its version and the CVE ids.

1. The requests were refused; nothing on the host was changed by this case.
2. "A pending security update fixes them": install the pending set (the
   `version.security-updates` case). With `security-updates` = 2 in the pack
   it installs by itself. The case ends when the update is installed.
3. "They are named by the version alone" (Windows): the installed version is
   in a range the NVD lists as vulnerable. Update the product.
4. The case also ends when no request of that kind was refused for 24 hours.
   **Acknowledge** ends it at once.
5. No case does not mean no vulnerability: only products of the fixed table
   are asked about, and on Debian, Ubuntu and the RHEL family only ids a
   pending update fixes are named. The notifier's log says when the
   vulnerability database could not be read.
6. To turn the question off, set the threshold `cve-lookup` to 0 in the
   pack. The notifier then makes no call to the NVD.
On Windows the same case names the security updates Windows Update offers
and has not installed (SPEC.md section 11.4), by their KB articles. The
buttons, the thresholds and the restart rules are the same. What differs:

- The updates come from the update source the host is configured for,
  Microsoft Update or your own update server. The agent downloads nothing
  and does not change that setting. Drivers, feature upgrades, previews and
  optional updates are never in the set; install those the usual way.
- "The exploited check did not run for N of them": the notifier found the
  KB article of those updates in none of the last 12 monthly documents of
  the Microsoft Security Response Center, or could not read them. Its log
  names the month.
- *the install failed, or a listed version is not installed after it*:
  Windows Update refused or failed the install, or no longer offers one of
  the updates at the revision the case named. The next scan lists what is
  pending now. The Windows Update log of the host
  (`Get-WindowsUpdateLog`) says why an install failed.
- *a health probe failed*: the agent asked Windows Update to uninstall
  exactly the updates it had installed. The reason says what Windows
  recorded: all uninstalled, some of them, or none ("the updates stay
  installed"). Windows cannot uninstall every update. Where an update
  stays, decide whether to remove it by hand (Settings, Windows Update,
  Update history, Uninstall updates) or to fix the site.
- The restart is `shutdown.exe /r` with a delay of 30 seconds; a signed-in
  administrator sees its notice. A host that already asks for a restart,
  whoever installed the update, gets the same case and the same button.

## Operational scenarios


### Bypassed site (`bypassed_until_operator`)

The front door supervisor detected the front door down and bypassed the site:
traffic goes directly to the web server. The site is unprotected.

1. Check the front door's journal:

       journalctl -u wea-frontdoor@PORT -n 50

   On Windows, check the event log for the `wea-frontdoor-PORT` service.

2. Common causes: the front door crashed (a pack it cannot load, an
   out-of-memory kill), the pack file is missing, or the binary was replaced
   with a broken build.
3. Fix the cause and restart:

       systemctl restart wea-frontdoor@PORT.service

   The supervisor notices the front door is up, waits the bypass time, and
   moves traffic back. No manual un-bypass is needed.

### Refused pack

`agent addpack` prints why the pack was refused:

| Reason | Fix |
|---|---|
| **signature verification failed** | The pack was not signed by the key in `signing.pub`. Re-sign with the correct key. |
| **sequence number** | The pack's sequence is not higher than the one in force. Increment it in `packsign`. |
| **the front door cannot load it** | An entry in the pack names something this build does not know. Upgrade the front door first, or remove the entry. |
| **expired** | The pack's expiry has passed. Sign a new one. |

The pack in force stays; nothing on the host changes.

### Rules update (`rules.update`)

An `alert_only` case of this rule says one of two things.

1. **An update took force.** The case names its number, its date, and the patterns the host's pack did not carry. Nothing is asked of you. A pattern the update brought acts at once; if one refuses something the site needs, except it on that path or set it to `alert_only` in the next pack, by its id, as for any pattern.
2. **An update was refused.** The file did not verify with the host's `rules.pub`, was older than the one in force, or holds something this build's front door cannot load. The rules in force stay in force. Check the installed version (`agent -version`) against the latest release, and `agent rules -dir DIR` for the update in force.

`agent settings -dir DIR rule-updates 0` turns the daily question off on this host. A host with no network path for the notifier takes a file by hand: `agent rules -dir DIR core.rules`.

### Automated rules update (`rules.update`)

A host that has `rules-auto.pub` also takes the automated update: patterns added between two releases, signed with the automation key (SPEC section 11.6). Their ids start with `auto.`. Its cases have the same rule and say one of these things.

1. **An automated update took force.** The case names its number, its date, how many patterns it holds, how many are new and how many were taken away. Nothing is asked of you. A new pattern does not refuse yet: it starts in observe in each front door and moves to refuse by itself, after a day at the earliest, once every source it matched was refused by a pack rule too. A pattern that matched nothing moves after 7 days. Once it refuses, it refuses wherever it matches, as a pattern of your pack does: also on a sign-in path and in a cookie or a field that is never read for a shape. Only what it does is the same everywhere; its matches are counted, for its state and for telemetry, only where it is known that something that is read holds them (below, "Shapes of requests that passed"), so a pattern that matched only in such places moves as one that matched nothing. While it refuses nothing its matches are counted in the front door's probation record only: they are not in the hit queue, the event log or the daily report. With `telemetry` at 1 or 2 the day's count of each pattern is also kept as a `hits` record, which `agent misses` prints, and at 2 it is sent with the day's shapes ("Shapes of requests that passed" below).
2. **An automated update was refused.** The file did not verify with `rules-auto.pub`, or it did more than the automation key may: named an id that does not start with `auto.`, carried a pattern that looks for fewer than 8 bytes, added more than 50 patterns for each day of the calendar (UTC) since the update in force, by its dates or by this host's clock (none on the same date), carried more than 4000, had a sequence lower than one this host already took from that key or more than 1000 above it (a first one: above 1 000 000), or held anything but patterns. Nothing changed on the host. One such case is worth a look at the project's notices; you do not need to act on the host.
3. **Patterns are held.** One case for the update, however many patterns: it names the first 5 and says how many more there are. The case says why. A held pattern matched requests from 3 different sources that no other rule refused; or 3 requests from a source many visitors share (a source that is no trusted hop and sends a forwarding header such as `X-Forwarded-For` or `Via`, or one that sent more than 30 percent of at least 200 requests in an hour); or more than 5 percent of the requests the site served in an hour, at least 20 of them; or it matched nothing and a hold on this host covers what it looks for. It refuses nothing on this host. If those requests were ones the site needs, the pattern was wrong for this site and being held is the right outcome; a later update may take it away. A hold lasts 7 days, then the pattern is tried again from the start. For those 7 days the same content stays held however it comes back: under another id, spelled in another case, for another header name when one of the two is every header, as a part of the held bytes or with more around them. Nothing is to be done for the case.

   **Declare your proxies.** A proxy, load balancer or CDN in front of the front door belongs in the pack as a trusted hop (`docs/load-balancers.md`). The front door then sees the visitors' addresses, and every decision by source means what it says: probation here, and the rate limits. When a proxy is not declared, the front door takes it for a shared source by the forwarding headers it adds or by its share of the requests, lets none of its refusals answer for a match, and holds a pattern that 3 of its requests matched. Proxies that add no forwarding header and each send under 30 percent of the requests are sources like any other to the front door.
4. **A front door left the update out.** The front door of the named site could not load the automated update over its pack. The pack and the release-key update are in force there without it. Upgrade the host; the case names the reason.

`agent rules -dir DIR` prints both updates in force and, for the automated one, how many patterns are in observe, waiting, in refuse and held; `agent status -dir DIR` has the same numbers on one line. A waiting pattern is in observe and matched one or two sources that no other rule refused, or one or two requests from a shared source: it refuses nothing and does not move to refuse. After 7 days with no further such source it goes on as a pattern in observe does. To set one automated pattern aside on one site, set it to `alert_only` in the arming list of the next pack, by its id: the pattern then refuses nothing on that site. That is all a pack can say of an automated pattern; an exception by path names pack patterns and front-door rules only. `rule-updates 0` turns both kinds of update off: no further one is taken, and what is in force stays in force.

To keep the release-key updates and have no automated patterns, remove `rules-auto.pub` from the agent's directory and record the change (`agent integrity -dir DIR -config FILE -accept -only key:rules-auto.pub`). On its next pass the agent takes the automated update and the key from every front door and tells it to read again: the automated patterns are gone from the host, with their states. Putting the same key back brings the same update back, and nothing older than the host took from that key before. An upgrade from a release that ships the key places it again; one that ships another key replaces it, and the patterns of the key before it leave the same way; one that ships none leaves the file as it is. An install or upgrade whose signed manifest lists `rules-auto.pub` while the file is not beside the manifest stops before it changes anything: fetch the whole release. The same holds for `telemetry.pub` beside the programs.

The notifier reads the automated update from the project's own server (`https://in.waf.ad/v1/rules-auto`) and from nowhere else, with a plain `GET` that carries nothing of your host. The address is public and serves the same file to every request, so you can read the file your host takes with any browser. That every host is given the same file is the project's policy; your host cannot check it, because it sees only the file it was given. In the worst case, whoever holds the automation key and answers at that address could give your host a pattern of their choosing and, if your host sends telemetry, learn the range (`0`, `1-9`, `10-99`, `100+`) of how many requests it matched in a day, of the matches that are counted. Nobody without that key can. Such a pattern acts on your host as any automated pattern does, wherever it matches, after its time in observe; a match is counted only where it is known that something that is read holds it, never on a sign-in path and not when only a header, a cookie or a field that is never read holds it, so a range says nothing of what stood there; and no count, value or host name is sent. If that is more than you want: `agent settings -dir DIR rule-updates 0` keeps the rules of your release and pack and takes no update, removing `rules-auto.pub` (above) keeps the release-key updates only, and `telemetry` 0 or 1 sends nothing. A host that cannot reach that address takes no automated update, and its log says so once a day. The release-key update is read from `https://in.waf.ad/v1/rules` first and from the repository when that does not give it; the notifier's log says which. A notifier older than the agent does not know the automated question and gives it no answer. The agent opens no case: it asks again once a day and its log says so once a day. The release-key update arrives all the same. Upgrade the notifier to get automated updates.

### Shapes of requests that passed (`agent misses`)

Telemetry is on unless you turn it off. `telemetry` is 2 on a host where nobody set it: the host keeps the shapes of request values, paths and header values that passed after their source was refused, and of refusals it counts as likely wrong, and sends them to the project, sealed, at least once a day (in up to 12 batches on a day with much to send), with a usage record of five words once a day (operating system, product version, whether a rules update is in force, kind of web server, age range of the install). A shape is the punctuation of a value, with `W` for each word and `9` for each number, and a keyword of the languages the rules are about (`select`, `script`, `passwd`) where it stands in its place, written as that language writes it. It holds no request, no address; of a value only its punctuation and words of a fixed public list of the keywords and names the published rules look for, printed in SPEC section 6.11: a word somebody typed that is on that list stays when it stands where such a language has it, and every other word is `W`. Of a path it keeps the separators, how deep the path goes and the system directories it names from its root (`/etc/passwd`, `../../var/log`), and every other directory and file is `W`. No message says which host it came from.

The agent tells you once, in a case (`host.telemetry-on`): telemetry is on, what is sent, the day the first messages leave and how to turn it off. The 24 hours before the first send begin when the level reads 2, `telemetry.pub` is there and that case is open; the first messages leave on the first day (UTC) that begins after those 24 hours, so the first message leaves at least 24 hours and under 72 hours after the case, at a minute drawn for that day (later when the agent did not run at that minute, when the notifier is not connected, or when the project did not take the message: it is drawn or handed over again). No miss and no count of the day of the case, or of the days before it, is sent: they are kept on the host. A refusal you mark as wrong (`agent report -wrong`) is your own word to send it, and it leaves with the first messages whatever its day. The case names the agent's directory as `DIR`; `agent status` prints the same commands with the path. A host without `telemetry.pub` sends nothing: its case says so, and a second case tells you when a key arrived and the 24 hours began.

- `agent misses -dir DIR` prints what would be sent, as it would be sent.
- The same messages carry the day's record of each rule: for each published rule that matched in a day, its id, what your host did (`refuse` or `observe`), the range it was seen in that day (`1-9`, `10-99` or `100+`) and the range of its refusals counted as wrong that day: not the numbers. The rules of your own pack are one record together, named `own`; no id and no word of them is sent. A rule that matched nothing has no record.
- On a host that takes automated rules updates (`rules-auto.pub`, below "Automated rules update"), there is such a record for each automated pattern and day, also when it matched nothing (`0`): its id, a state (`observe`, `waiting`, `refuse` or `held`) and the ranges. A rule refuses wherever it matches, and an automated pattern that refuses does too; what is counted is less. A match is counted, for any rule, only when it is known that something that is read holds it: never on a sign-in path; in a header only when one value that is read holds it by itself, which a session cookie is not; and in a query or a body only when a value that is read holds it or the rule matches whatever the values that are never read hold (a field named as a secret, the content of an uploaded file): a match that runs across such a value is not counted. A body is counted once it has arrived, with its length, in chunks or over HTTP/2. Where that cannot be known nothing is counted: a body that is compressed (`Content-Encoding`) or in UTF-16 or UTF-32, a body that does not parse as its type, a body the front door passes on as it arrives, a refusal for a match in a part of a body that was still arriving, a query or a body with 1024 fields or more, and the matches of one request past the first 64. So a day's range can be lower than what the rule refused. A message holds the record of a rule once, the records of the rules take at most 6 of the day's 12 batches, and what is left waits for the next day; a record that has waited 7 days is let go, and the agent's log says how many were.
- A refusal is counted as likely wrong, with nobody marking it, when a visitor who has been signed in for at least 5 minutes and 5 requests is refused twice by one rule for the same thing on the same page, 2 seconds to 10 minutes apart, and nothing else refused that visitor or that address that day. The record is the rule (or `own`), `query` or `body`, and the shape of the refused value: `{"k":"wrong","tier":"likely",...}`. A host sends at most 3 for one rule and 20 in all in a day. One you mark yourself has `"tier":"marked"`. What the pattern does as a rule on your host is in `agent status` and `agent rules`. It holds nothing of a request.
- `agent settings -dir DIR telemetry 1` keeps the shapes on the host and in your own log, and sends nothing.
- `agent settings -dir DIR telemetry 0` stops it: nothing is recorded, the front doors drop what they held, and the sealed messages that waited are dropped.
- A pack can set the level for its hosts (`telemetry` in the site part), and a pack that pins the host settings (`host-settings` 0) decides alone: on such a host the command above changes nothing and `agent settings` says so. The case, `agent status` and the install and upgrade scripts then name the setting of the pack as the way to turn it off, not the command.

At `2`, `agent status -dir DIR` says where sending stands:

- `telemetry: 2 (...)` is the level in force, the host's setting over the pack's.
- `automation key: present`. Without `rules-auto.pub` in the agent's directory the line says `none` and that no automated rules update is taken (SPEC section 11.6); the installer and an upgrade with a manifest place it from a release that has one, and the upgrade names each key it placed or replaced.
- `telemetry key: present`. Without `telemetry.pub` in the agent's directory nothing is sent: the installer places it from a release that was verified with `--manifest` (`-Manifest`), and an upgrade with a manifest places it on a host that has none.
- `telemetry first send: on DAY (UTC) ...` is the first day that begins 24 hours after the case that told you, and the line names the first day whose records are sent. Setting the level to 0 or 1 and back to 2, or taking the key away and putting it back, starts this again, with a new case that names the new day, and drops the messages that waited, sealed or being put together. A change made with `agent settings` starts it again also when the level reads 2 again before the agent looked; a `settings.json` edited by hand does so when the agent saw the level below 2. Without a key the line says that nothing is sent.
- `telemetry off: ...` is how to turn it off on this host: the command, or the setting of the pack where the pack pins the host settings.
- `telemetry last sent: DAY` is the day of the last message the project took, `never` before the first.
- `telemetry messages waiting: N` counts the sealed messages not taken yet. A host whose notifier cannot reach `https://in.waf.ad` keeps at most 40 of them, each for at most 3 days, and seals nothing new while 40 wait; the notifier's log says `a sealed message (4 KiB) was not posted` and why. Nothing else of the product waits on it.
- `telemetry records dropped: N` appears when records were not kept or not sent because they are not ones this version makes (a front door of another version, a file that was changed). It needs no action.

A day at `2` sends at most one usage record, the batches of that day's shapes (one on most hosts, never more than 12) and, when a refusal was marked as wrong, a message with those. Each is 1, 4 or 16 KiB, sealed to a key only the project holds.

`agent misses -dir DIR` prints the records of the last 7 days, one day after another: a line with the day and the number of records, then the records as the JSON a batch would hold, so what you read is what would leave the host at `2`. A day whose misses and counts stay on the host (the day you were told on, and the days before it) has a line that says so. A record is a tier (`near` or `proven`), a rule family, a place (`query`, `body`, `path` or `header`; a body with its type, such as `form` or `json`, and a header with its kind: `cookie`, `user-agent`, `referer` or `other`), a shape and a count. It names no source, no path, no site, no field, no header and no cookie. A rule family is one of the published ones or `other`: a family of your own pack is not named. A `hits` record is the range rules were seen in that day, with the list of the rules that have that state and those ranges: `{"k":"hits","state":"refuse","seen":"10-99","wrong":"0","rules":["sqli.union-select-query"]}`. A rule is listed once: there is an entry for each published rule that matched, one named `own` for your own rules together, and one for each pattern of the automated update in force, also with `"seen":"0"`. They are written a few minutes after the day ended (UTC); the first is for the first whole day after the level left 0. `no records are kept` means none were made: a shape is kept only when a source that was just refused on a path gets a request through to the same path, or when a shell of the site is tied to a page.

What to do with a record: a `near` record says the pack let through something from a source it had just refused there. Look at the `wafad.hit` lines (or the cases) of that rule family on the day the `wafad.miss` line names: the line has the day and no time of day. A `proven` record comes with a shell or file case of the unit: handle that case first.

At `telemetry 0` the command prints `no records are kept`: the agent removes its store on the first pass that reads 0, with the front doors' own files. What stays on the host then is `telemetry.json` (it says 0), `sending.json` with two days in it (the agent's first run and the last message the project took), and the lines your own event file already holds.

### A request was refused that should not have been (`agent report`)

1. Find the case of the refusal (the Telegram message or `wafad.case` line names its number).
2. `agent report -dir DIR CASE` prints the rule, the place (`query`, `body`, `path`, `header`), the product version, the rules update in force (`u` and its number, `u0` with none; nothing of your own pack), and the shape of the refused value, then a link. A rule of your own pack is printed as `own`: its id is yours and is not put in a public issue or in a message. The shape is not the value: every word is `W` and every number `9`, but a keyword in its place, and the punctuation is kept. Read it before you send it.
3. Open the link in a browser. It is a new issue in the public repository with the form filled in; nothing is sent until you submit it. The agent itself opens no connection.
4. `agent report -dir DIR -wrong CASE` does the same and also keeps the refusal as a `wrong` record with the day's shapes, for hosts that run at `telemetry 2`. The **Refused wrongly** button on the notice of the case does the same from the chat. Such records leave in a message of their own.
5. Until a rules update answers the report, except the rule on that path or set it to `alert_only` in the next pack, by its id.

`shape: - (none was kept ...)` means the host ran at `telemetry 0` when the request was refused, the request was a sign-in, or the pattern matched across several values. The report can still be filed with the rule and the place; `-wrong` has nothing to keep and says so.

### Silent host (fleet watcher shows no heartbeat)

1. Check whether the agent is running:

       agent status -dir /var/lib/wea-agent

2. Check whether the notifier is running and connected:

       systemctl status wea-notify.service
       journalctl -u wea-notify -n 20

3. Check the notifier's environment file for `WEA_WATCH_URL` and
   `WEA_WATCH_CA`. If the enrollment token was not consumed, put it back and
   restart.
4. Check network connectivity from the host to the watcher's address.
5. On the watcher, check `wea-watch hosts` for the host's last-seen time and
   any silence rule.

### Backup and restore

Back up the agent's state before a destructive change, a host rebuild, or a
migration.

    agent backup -dir /var/lib/wea-agent -out /path/to/backup

This copies the state files the agent needs to resume into the `-out`
directory: `signing.pub`, `pack.state`, `host.pack`, `cases.json`,
`host.json`, `baseline.json`, `integrity.json` and `outbox.json` (each file
only when it exists). It does not include quarantined files or the notifier's
client certificate.

Restore on a clean install (after installing the binary and the unit files):

    agent restore -dir /var/lib/wea-agent -from /path/to/backup

Then start the services. `agent status` shows the same pack sequence, key ids
and open cases as the original host.

On Windows, `record.json` is also backed up. When `record.json` is missing at
uninstall time, the uninstaller restores bindings from the backup copy in the
agent's data directory.

### Audit feed not running

The agent opens one `needs_help` case when no audit log exists at the path in
`agent.json`.

1. Install auditd:

       # Debian / Ubuntu
       apt-get install -y auditd

       # RHEL / Alma / Rocky
       dnf install -y audit

2. Re-run `install-agent.sh` with the same arguments (stored in
   `/etc/wea-agent/install.args`). It writes the rules file and loads it.
3. Confirm the rules are loaded:

       auditctl -l | grep wea_

The agent picks up the feed on its next pass (within 10 seconds).

On Windows the feed is Sysmon. The agent installs no Sysmon; it writes the
configuration and checks that the service runs with it.

1. Write the configuration for this host's sites:

       & 'C:\Program Files\wea\agent.exe' sysmon-config -config C:\ProgramData\wea-agent\agent.json -out C:\ProgramData\wea-agent\sysmon.xml

2. Install Sysmon with it.

   Windows Server 2019 and 2022: download Sysmon from Microsoft Sysinternals,
   then

       .\Sysmon64.exe -accepteula -i C:\ProgramData\wea-agent\sysmon.xml

   Windows Server 2025 carries Sysmon as an optional feature, and the
   download does not install there. Enable the feature, load the
   configuration, and restart the host once so the event channel exists:

       Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All
       & "$env:SystemRoot\System32\sysmon.exe" -accepteula -i C:\ProgramData\wea-agent\sysmon.xml
       Restart-Computer

   If the feature is not offered, install the current Windows updates first.

3. Record the configuration the service now runs with:

       & 'C:\Program Files\wea\agent.exe' integrity -dir C:\ProgramData\wea-agent -config C:\ProgramData\wea-agent\agent.json -accept -only sysmon:config

The agent accepts the service under either name, `Sysmon64` (the download)
or `Sysmon` (the feature).
