# Changelog

## 1.0.0-beta.14 (2026-12-26)

### Added

- **One-command PCI DSS v4.0.1 onboarding (`packsign pci`, `PR #75`).**
  - Added `packsign pci` subcommand to harden an existing `site.json` or signed `host.pack` (`-in`) in place, or generate a fresh banking `site.json` (`-host`, `-site-hosts`) enforcing `tls-min: 13` (or `12`), `ring-payload: 0`, `page-hold: 0`, `host-settings: 0`, `event-log >= 1`, baseline `front-door-changes`, and `response.payment-tamper: reject` (or `alert_only` via `-observe`).
  - Exported `frontdoor.ExtractPaymentScripts` so `-scan-html` and `-scan-url` produce byte-for-byte identical `payment-script-hashes` allowlist entries (`src:<url>|integrity:<sri>`, `<url>`, inline `sha256-<base64>`) as `frontdoor` enforces at runtime.
  - Documented the `packsign pci` workflow and fixed the Chapter 07 banking reference excerpt in the Operator Manual (`site/manual/index.html`).
- **Pentest hardening: structural SQLi upgrade + 46 new rules (`PR #76`, `core.rules` seq 4 — 1,397 patterns).**
  - Extended structural `sqli.quote-operator` (`internal/frontdoor/valueshape.go`) to reject stacked queries after an unclosed single quote (`admin';SELECT 1--`) and boolean blind comparisons (`admin' AND <ident>=1--`, `admin' OR x>x--`) with zero false positives on contractions or balanced quotes.
  - Added 18 stacked/sleep SQLi patterns (`';select `, `';drop `, `';insert `, `';update `, `';delete `, `';exec `, `and sleep=`) and 28 single-hop relative traversal patterns (`../etc/`, `../proc/`, `../var/`, `../root/`, `../sys/`, `../.env`, `../.git`, `../web.config`, `..\etc\`, `..\windows\`, `..\inetpub\`, `..\.env`, `..\web.config`, `./etc/`) to `packs/rules/core.json` (1,397 patterns total), signed as `packs/rules/core.rules` sequence 4.

### Fixed

- **Decoupled `wea-watch` perimeter ban signals from Telegram notice summaries (`PR #76`).**
  - `wea-agent` now records attacker `SourceSignal`s directly on `fileHit` (`reject` / `reject_auth`, including repeat hits on already-open cases) and `blockIP` (`Severe: true` with 5 s fast-beat), shipping them on `wire.Heartbeat.Sources`.
  - `wea-notify` merges `Heartbeat.Sources` into its watcher queue (`noteWatchHeartbeat`) and strips `Heartbeat.Sources` before encoding `wire.Report`, so perimeter firewall banning works reliably even with `notice-summary-minutes: 60` enabled or Telegram disabled.
- **Website & documentation wording (`PR #73`, `PR #74`).**
  - Replaced outdated `"0 cloud"` / `"offline-only"` wording with `"0 cloud proxy"` and accurate local `ed25519` verification of signed policy packs + optional live rule updates across all 4 website locales, architecture SVG, JSON-LD, Operator Manual, and `llms*.txt`.

## 1.0.0-beta.13 (2026-12-21)

### Added

- **Multi-firewall perimeter blocking in `wea-watch` (`PR #71`).**
  - Unprivileged `wea-notify` forwards compact `(ip, rule, hits, severe)` attacker signals from active blocking/containment actions over the existing mTLS check-in channel (never `alert_only`, automatic fallback against older `wea-watch` servers); severe containment events wake an immediate out-of-band report.
  - Fleet ban engine (`internal/watch/bans.go`) with self-DoS guardrails: configurable fleet threshold (`5` in `15m`, `1` on severe containment), automatic `1h` TTL decay, firewall-sized `max_bans` cap (`1–500,000`, default `4,096`, also via `WEA_WATCH_MAX_BANS`), mandatory loopback/link-local/multicast/RFC1918 protection (`allow_private: false`), operator `allowlist` CIDRs, atomic `bans.json` persistence, and `watch bans` / `watch ban` / `watch unban` CLI commands.
  - Authenticated pull feeds (`GET /v1/feed/ips.txt`, `/v1/feed/ipv4.txt`, `/v1/feed/ipv6.txt`, `/v1/feed/bans.json` with HTTP Basic/Bearer auth, strong `ETag`/`304`, per-firewall `?limit=N`, and optional TLS 1.2+ `-feed-listen`) natively consumed with zero plugins by **FortiGate, Palo Alto (EDL), OPNsense, pfSense, MikroTik, Cisco Firepower (FTD/FMC), Sophos (SFOS), and Check Point**.
  - Pure-Go real-time push drivers (`internal/watch/firewall.go`) for **FortiGate** (`banned/add_users` & `clear_users`), **OPNsense** (`alias_util` live `pf` table), **MikroTik RouterOS v7** (`/rest/ip[v6]/firewall/address-list` + native `timeout`), and **HMAC-SHA256 signed webhooks** (`X-WAFAD-Signature-256`).
  - Optional ECS JSONL fleet audit log (`-event-log` -> `<dir>/events.jsonl` emitting `wafad.watch` and `wafad.ban`).
  - Complete per-brand integration manuals in `docs/firewalls.md` and Chapter 11 of the Operator Manual (`https://waf.ad/manual/#ch-11`).
- **20 Jinja2 SSTI bypass rules (`PR #70`, `core.rules` seq 3 — 1,351 patterns).**
  - Added 20 Jinja2 SSTI patterns (`{{ config`, `{{ lipsum`, `{{ cycler`, `{{ joiner`, `{{ namespace`, `{{request.`, `{{ request.`, `{{session|`, `{{ session|`, `|attr(` in `query` and `body`), signed as `packs/rules/core.rules` sequence 3.
- **Pro real-time rules channel (`WEA_RULES_TOKEN`) & simplified onboarding (`PR #72`).**
  - Added optional `WEA_RULES_TOKEN` in `wea-notify` to fetch real-time rules from `https://in.waf.ad/v1/pro/rules` and `/v1/pro/rules-auto` with automatic fallback to the public channel (during public beta, the default public channel already serves real-time rules with no token required).
  - Added 3-step quickstart strip below the Hero, 3-tier Editions section across all 4 website locales, and Google-Search-compliant dark + light favicons (`/favicon.ico`, `48x48`/`96x96`/`192x192` PNGs, `apple-touch-icon.png`, adaptive `favicon.svg`, `site.webmanifest`).

## 1.0.0-beta.12 (2026-12-19)

### Added

- **PCI DSS v4.0.1 & banking controls.**
  - Signed-pack `tls-min` threshold: `12` restricts TLS 1.2 to AEAD + PFS cipher suites only (disabling CBC); `13` enforces TLS 1.3 only, ensuring Go 1.26's default hybrid post-quantum key exchange (`X25519MLKEM768`) on every handshake.
  - Signed-pack `ring-payload = 0`: skips capturing request query and body bytes in the front-door shared-memory ring for cardholder data environments (alongside built-in Luhn PAN scrubbing).
  - Payment-page `<script>` and security-header tamper detection (`response.payment-tamper`, PCI DSS v4.0.1 Req 6.4.3 & 11.6.1): streams `<script>` inventory (external `src`+`integrity`, inline `sha256-<base64>`) and digests `CSP`/`HSTS`/`X-Frame-Options`/`X-Content-Type-Options` on `payment`-marked routes against the observed baseline and optional `payment-script-hashes` allowlist.
  - Signed-pack `page-hold` threshold: `0` forces immediate fail-closed full service stop on shell compromise; `1` (default) retains surgical path-hold and correlates the front-door request ring (`[at-10s, at+1s]`, skipping rejected requests and static assets) to isolate unblocked bypass paths.
  - Optional pure-Go FIPS 140-3 release builds via `WEA_FIPS=1 ./scripts/release.sh` (`GOFIPS140=v1.0.0`).
- **Overlong UTF-8 & escape normalization + 10 new rules (1,331 total; `core.rules` seq 2).**
  - Decodes illegal 2-, 3-, and 4-byte overlong UTF-8 encodings of ASCII bytes (`< 0x80`) everywhere in `rulematch/fold.go`, and unfolds printable-ASCII hex (`\xHH`) and octal (`\ooo`) escapes in query and body values.
  - Added 8 Jinja2 SSTI global rules (`cycler`, `joiner`, `lipsum`, `namespace`) and 2 `xxe.entity-decl` rules to `packs/rules/core.json`, signed as `packs/rules/core.rules` sequence 2.
- **Operator Manual & documentation.**
  - Added the 12-chapter searchable/printable Operator Manual at `site/manual/index.html` (`https://waf.ad/manual/`), reconciled `SPEC.md`, updated all 4 website locales + `og-card.png`, and added `site/llms-full.txt` and localized `FAQPage` JSON-LD.

### Fixed & Optimized

- **Eliminated `wea-agent` CPU burn and routine audit-cursor disk writes.** Replaced JSON round-trip in `Store.Current()` with direct `clonePack` (87× faster), hoisted pack reads out of `enqueue()` loops, switched `runStatus()` to in-memory `integrityState()`, and batched cursor-only `auditd`/Sysmon updates under the 30-second write cadence.
- **Cross-binary resource optimization.** Stripped (`-s -w`) static release binaries (~31% smaller), `GOMEMLIMIT` soft heap caps across `frontdoor`, `agent`, `notify`, and `watch`, Windows Job Object caps on `wea-agent` and `wea-notify`, pooled HTTP/1.1 & HTTP/2 I/O buffers, deferred `requestID()`/`NewBodyScan()`, 5 s Linux TLS cert stat cache, hash-guarded `SaveState()`, and `attach` 30 s drift check interval.

## 1.0.0-beta.11 (2026-12-18)

### Added

- **The keys of a release on an upgrade.** `wea-setup --upgrade
  --manifest` hands the verified release on to the agent's upgrade, which
  places its keys, and checks both keys against the manifest before
  anything on the host changes. The upgrade names each key it placed or
  replaced, on Linux and on Windows, and `agent status` has a line for the automation key: without
  it no automated rules update is taken.

- **A release ships its two public keys by itself.** `scripts/release.sh`
  puts `telemetry.pub` beside the programs of every target and
  `rules-auto.pub` beside `SHA256SUMS`, from `deploy/keys/`, and lists
  both in the manifest before it is signed; the archives, the `.msi` and
  the Linux packages carry them (`docs/release.md`).

- **Telemetry.** A host keeps the shape of a request value that passed
  the front door when it should have been refused, and sends it to the
  project, sealed, so that the next rules are written from what the
  current ones let through. The setting is `telemetry`, a threshold of the
  pack and a host setting: 0 records nothing and sends nothing, 1 keeps
  the shapes on the host and in the operator's own log, 2 also sends
  them. It is 2 on a host where nobody set it (SPEC sections 6.11 and
  11.5).
  - **The operator is told.** When the level first reads 2 the agent opens
    one `alert_only` case (`host.telemetry-on`): telemetry is on, what is
    sent, the day the first messages leave and how to turn it off. A host
    is told once; again only after the level went below 2 and came back,
    or when a host that had no key got one. `agent status` and the notice
    of the install and upgrade scripts, on Linux and Windows, say the
    same. `agent settings -dir DIR telemetry 0` turns it off, `1` keeps
    the shapes on the host, and `agent misses -dir DIR` prints what would
    be sent. A pack can set the level for its hosts, and on a host whose
    pack pins the host settings every notice names the setting of the
    pack, because the command changes nothing there.
  - **When a shape is recorded.** In two cases. *Near:* a source was
    refused by a pattern on a path, with the match in a place that is
    read, and within 10 minutes the same source gets a request through to
    the same path with a value whose shape is dense: a value of the query
    or of the body, or, when a word of the published lists stands in it,
    the path or the value of a header that is read. After a refusal for
    what stood in a path, the path of what that source gets through next
    is recorded wherever it goes. *Proven:* a shell or a new file of the site is tied to a page,
    and the source that sent that page a command pattern had requests
    forwarded to it in the 5 minutes before. The same shape in the same
    place is one record with a count. One source gives at most 32 new
    records a day and a host keeps 200 a day, 50 of them left to the
    proven tier and to refusals marked as wrong; the agent keeps 7 days.
  - **What is never read.** A path that takes credentials; a field whose
    name says it holds a secret, in the languages forms are written in
    (a password, a card, an account or a session by its word; a short
    name such as `pass`, `pin`, `pan` or `session` as a whole part of the
    name or beside the part that says what it is of, so `user_pass` and
    `card_pin` are not read and `passenger` and `pin_color` are; `key`
    beside a part that is not an ordinary companion of one, so `ssh_key`
    is not read and `sort_key` is; `code` beside the word that says what
    it is for), and every value under such a key of a JSON body; the
    content of an uploaded file; the value of `Set-Cookie`, `Authorization`,
    `Proxy-Authorization` and of a header named as a secret. A `Cookie`
    header is read cookie by cookie: a session cookie the pack names and
    a cookie named as a secret are never read, and of any other only the
    value is, never the name. Every pattern acts wherever it matches, one
    of an automated rules update as one of the pack: what a rule does
    never depends on where its match stands. What depends on it is the
    count: a match is counted only when it is known that what is read
    holds it, which is when one value that is read holds it by itself or
    the rule matches the place whatever the values that are never read
    hold: the place is matched with them emptied and with them filled,
    and a match that runs across one is not counted. A body is counted
    once it has arrived, with its length, in chunks or over HTTP/2.
    Nothing is counted on a path that takes credentials, in a body with a
    `Content-Encoding` or in UTF-16 or UTF-32, in a body that does not
    parse as its type or is passed on as it arrives, or in a place with
    1024 fields or more, and at most 64 matches of a request are placed.
    What an automated pattern does on the host follows every match of
    it; what a record says of it follows the counted matches only, so no
    count and no state that leaves the host follows from what a value
    that is never read holds. Of a refused
    path or header value the shape covers what the rule matched and 16
    bytes on each side. The record of a request in the ring is redacted
    by a wider reading of a name: the values it hides include those of
    every name above and of names that only hold such a word
    (`passenger`, `sort_key`).
  - **What a shape is.** The punctuation of one value, with `W` for each
    word and `9` for each number. A word is kept only as syntax: a
    reviewed keyword where its language has it (a function before a
    bracket that holds arguments and no prose, a tag after `<`, a scheme
    before `://`, a system directory in lower case from the root of a
    path that goes on and a known file under it, a command after `;` with
    its argument, the words of a query in a value written as one). A word
    of a query is never kept inside a quoted string (between `'`, `"` or
    backquotes), after `=`, or written as a name is, with a capital
    letter and small letters after it: `'Else' or 'Maria'` is
    `'W' or 'W'`, `Else is not Null` is `W W W W`, and a value that
    breaks out of a quote keeps its words (`x' or 'a'='a`). Of the
    letters of a value a shape holds only words of a fixed public list of
    the keywords and names the published rules look for, printed in SPEC section 6.11; a word somebody
    typed that is on that list stays where such a language has it. A keyword that is also an
    ordinary word, a field of a form or the name of a product has a
    narrower place: `version()` and `count(*)` are kept and `Version(2)`
    is `W(9)`; `order by 9` is kept and `order = 5` is `W = 9`; `/etc/shadow`
    is kept and `/Shadow` is `/W`. An escape
    that stands for a letter or a digit is part of its word
    (`%61%6c%69` is `%L`), and a JSON document keeps no name and one `W`
    for each string. Of a path a shape shows the separators, the depth
    and the system directories of the list. A shape is at most 256 bytes,
    and it is valid exactly when reducing it changes nothing, so a reader
    can check that it holds nothing the reducer would not have kept.
  - **One vocabulary for a version.** The keywords
    (`telemetry/shape/keywords.go`) and 20 names of functions from the
    published rule part (`telemetry/shape/words.txt`, generated, with the
    reviewed list of what it leaves out in `excluded.txt`) are the same on
    every host of a version, and SPEC section 6.11 prints them. A pattern
    of the operator's own pack adds no word. With them, 160 words of the
    published patterns in 14 lists, one for each kind of word
    (`telemetry/shape/lists/`): commands, system directories, files and
    extensions, variables of a shell, schemes, hosts, classes of
    serialized objects, operators of a document query and names of
    tools. Each is kept only in the place of its kind (a command after
    `;` or `|`, a file as a segment of a path, an operator as a key
    that starts with `$`, a tool before `/` and a version), so the
    families `cmdi`, `traversal`, `rfi`, `ssrf`, `deser`, `nosql`,
    `secretfile` and `scanner` have shapes that say what was sent, and
    the same word in a sentence or a name stays `W`.
  - **The records.** The format of a message is version 2. `miss`: tier,
    rule family, place (`query`, `body`, `path` or `header`), shape and
    count; a miss in a body says the type of the body (`form`, `json`,
    `xml`, `multipart`, `text`, `other`) and one in a header the kind of
    header (`cookie`, `user-agent`, `referer`, `other`), and the name of
    a header or of a cookie is in no message. `wrong`: a refusal that was
    wrong, with who says so (`marked` by the operator, or `likely`,
    below), the id of the pattern or `own`, the place and the shape of
    the refused value. `hits`: for each published rule that matched in a
    day, its id, what the host did (`refuse` or `observe`), the range it
    was seen in (`1-9`, `10-99`, `100+`) and the range of its refusals
    counted as wrong that day; the rules of the operator's own pack are
    one record together, named `own`; a rule that matched nothing has no
    record. The rules of one state and one pair of ranges are written
    as one record with the list of their ids in their order, a message
    holds the record of a rule once, and a reader takes that one form
    only. Every rule of a release matching in one day is 1332 records in
    3 messages of 16 KiB; the agent seals at most 6 of the 12 batches of
    a day with such records, where 1068 with ids of the longest length
    are sure to fit, and what is left waits for the next day. For each
    pattern of the automated rules update in force there is a record
    each day, also with the range `0`, and with a state. All counts are
    of counted matches. The state is the one the counted matches give
    the pattern from the day the level left 0, kept by each front door
    apart from the state the pattern has as a rule, which follows every
    match of it and is told to the operator only: for its record, a
    pattern that matched only where nothing is counted is one that
    matched nothing. A record that has waited 7 days for room in a batch
    is let go, and the agent's log says how many were. A reader
    refuses a `miss` whose shape is not dense. The
    usage record, a message of its own: operating system, product
    version, whether a rules update is in force, kind of web server and
    the age range of the install; with one version there are at most 96
    different ones. Nothing in a message comes from the operator's own
    pack: a family is one of the 16 published ones or `other`, and a
    pattern id is one the project published or `own`. No message names
    the host, the site or a visitor.
  - **Sealing and sending.** A message is padded to 1, 4 or 16 KiB and
    sealed with HPKE to `telemetry.pub`, a hybrid of ML-KEM-768 and
    X25519. The installer and the upgrade script place that key when the
    signed manifest of the release lists it, and the integrity record
    covers it; a host without it sends nothing. The agent seals and makes
    no outbound call: the notifier posts the sealed bytes to
    `https://in.waf.ad/v1/batch` with two fixed headers and nothing else.
    The 24 hours before the first send begin when the level reads 2, the
    key is there and the operator was told; the first messages leave on
    the first day (UTC) that begins after them, at least 24 hours and
    under 72 hours after they began, and no miss or count of a day that
    had begun before they did leaves the host. A level that left 2 and came back, a key that
    went and came back and a clock set back behind their start begin
    them again, with a new case and with nothing sealed or taken before
    still waiting. The three kinds
    of message (shapes and ranges, marked refusals, the usage record)
    each have a random minute of the day of their own; a kind whose
    minute passed while the agent did not run gets a new one in what is
    left of the day, and two kinds are never sealed in one pass. At most
    12 batches a day; a full batch or one with a `proven` record leaves
    after 5 to 60 minutes. A message that was not taken waits in a
    bounded spool for at most 3 days, and a record leaves once: a restart
    between taking, sealing and keeping loses none and repeats none.
  - **A refusal counted as likely wrong.** With nobody marking it, a
    front door counts a refusal as likely wrong when a session it saw a
    login issue, and has forwarded 5 requests of over 5 minutes or more,
    is refused twice by one rule for one shape in the query or the body
    of one path, 2 seconds to 10 minutes apart, and no other rule refused
    that session or its source that day; a second rule that does so later
    takes the record back. One session gives one a day, one rule 3 and a
    host 20. The record is the rule or `own`, the place and the shape; it
    leaves with the misses. SPEC section 6.11 says what it costs to make
    one on purpose, and that no record is proof by itself.
  - **A refusal that was wrong.** `agent report -dir DIR CASE` prints a
    refusal as a report (the rule, the place, the versions and the shape
    of the refused value) with a link to the issue form "A request was
    refused that should not have been", which takes the shape as plain
    text; `-wrong` keeps it with the day's records, and the notice of
    such a case offers a **Refused wrongly** button that does the same
    from the chat.
  - **At 0.** No shape is computed. The agent removes its store,
    `wrong.offered` and the front doors' `misses.json`, also when it
    starts at 0; `sending.json` keeps two days (the first run and the
    last message taken) and no case names a kept shape. A front door's
    `rules-probation.json` keeps the states of the rules and drops the
    counts of each day and the states told in `hits` records, which it
    keeps at 1 and 2 only; the agent takes them out of the record of a
    front door that does not run.
  - **On the host.** The agent tells each front door the level
    (`telemetry.json` in its state directory) and reads and writes there
    without following a link or waiting on a FIFO. Each record is also a
    `wafad.miss` line of the event file, with the day and no time of day
    (`docs/siem.md`).
  - **The shared parts.** What makes a shape, checks one, writes and
    reads a message and seals it is in public packages that import
    nothing else of the repository, so that whoever reads a message uses
    the code that wrote it: `telemetry/shape`, `telemetry/batch`,
    `telemetry/seal`. `telemetry/check` says which patterns of a rule
    part a value matches, with the front door's own matcher, the public
    package `rulematch`, which also holds the one fold of a pattern's
    bytes and the one reading of a family from an id. For a miss in a
    header `telemetry/check` answers by the kind of header a record
    carries (`MatchHeaderKind`), and `batch.HeaderKind` reads a header
    name in any case. `rulematch/autorules` holds what a maker and a
    checker of an automated rules update need, defined once for the
    agent, for `packsign` and for a program outside the repository: the
    format, the limits, the rule of an id, the checks of a pattern and
    of a step, and the sum of a pattern.
- **A redirect is read as a browser reads it.** The redirect check
  (`response.location`) now finds the host in every form a browser takes
  one from: two or more slashes or backslashes in any mix at the start
  (`//host`, `////host`, `/\host`), a scheme of the web followed by any
  number of slashes or by none (`https:host`), in any case, with a tab or
  a line break inside the value, with spaces or control bytes around it,
  with a name before an `@`, and with percent-encoded bytes in the host.
  An address whose host cannot be read is reported and, when the rule is
  armed, refused. The address of a `Refresh` header is judged as a
  `Location` is, and the host of a script (`response.script-host`) is read
  the same way. A path of the site (`/path//double`, `/a?next=//x`, `?q`)
  is a path as before.
- **Tag patterns hold for every spelling of a tag.** The patterns of the
  `xss` category, and any pattern that holds a tag, are matched on one more
  normalized copy, the markup view, read as an HTML parser reads a start
  tag: after the name a `/` is the space before an attribute, as a tab, a
  line break and a form feed are; white space around the `=` of an
  attribute is dropped; and the attribute a pattern names is found in any
  order (`<meta content=… http-equiv=…>`). An inline comment is text in
  this view. The rule part needs no pattern per spelling
  (`packs/README.md`, "How a pattern is matched").
- **A pattern holds in any case inside an inline comment.** The
  normalized copy is folded a second time with its comments kept and
  matched with the same patterns, in the head and in a body whole or in
  windows: text that the folded copy reads as the one space of a comment
  is found in any case, as is a pattern that ends where a comment opens.
  A request with no `/*` pays one search for it.
- **A pattern for a tag alone holds for the tag with attributes.** `<p>`
  and the other patterns that name a tag with no attribute are found when
  the tag carries attributes and one of them has a value
  (`<p class="note">`). A name followed by words and no `=`, as in a shift
  expression, is left alone.
- **Rule `xss.active-markup`.** Markup that runs a script or loads or posts
  elsewhere is refused in the query and in every kind of held body,
  whatever the element is called: a script element, an event handler on
  any element (`on` and letters, with a value), a `javascript:`,
  `vbscript:` or `data:text/html` URL in any attribute (also written with
  white space, control bytes or character references), and `iframe`,
  `frame`, `object`, `embed`, `applet`, `form`, `base`, `link` and `meta`
  with the attribute that makes them load or post. The formatting an
  editor posts in a body (paragraphs, emphasis, headings, lists, tables,
  links, images, code) is forwarded, as are the same elements with no such
  attribute (`List<Object>` in posted code). Refused by default; a pack
  can arm it, observe it or except it on a path.
- **A command that needs an argument is found with one.** The `cmdi`
  patterns for `type` after a separator (`| type `, `& type `) are found
  when an argument follows, in every spelling, and at the end of a value.
  Followed by the `|` that ends the command they are not: a table whose
  column is called Type (`| Type | Default |`) is forwarded.
- **Two patterns are judged by their place.** `javascript:` in the query
  is forwarded when it stands there as a word of a sentence and nowhere
  else (`I use JavaScript: it is everywhere`): after a word and a space,
  with a space or the end of the value after its colon. At the start of a
  value, after a quote, `=` or `(`, or followed by anything else, it is
  refused as before. A drive path in a held body is forwarded when it is
  the path a browser gives for a chosen file (`C:\fakepath\letter.docx`)
  or the path of a document in a person's own folders
  (`C:\Users\Mary\Documents\letter.docx`); every other drive path, one
  with `..`, a stream, a variable, a shared profile or a file that is not
  a document, and any drive path in the query or in a body that is not
  held, is refused as before.
- **Two recorded sets under the rule part.** `packs/testdata/refused.txt`
  holds 639 requests the rule part goes on refusing, each read with its
  body in windows of every size and in four other spellings;
  `packs/testdata/ordinary.txt` holds 546 values a person types or an API
  client sends, none of which is refused in the query or in a body. A
  change to a pattern is checked against both.
- **Rule `ssrf.local-host`.** A URL whose host is the machine itself or a
  link-local address is refused however the address is written: `127.1`, a
  decimal, octal or hexadecimal number, an IPv4 address carried in an IPv6
  one, `localhost.` and `name.localhost`, full-width digits, a name and a
  password before the host, any number of slashes after the scheme, and
  the same URL without its scheme. A URL of another host, a private
  network among them, is not that shape.
- **Rule `traversal.unc-local`.** A value that is a UNC path to the machine
  itself (`\\127.0.0.1\…`, `\\localhost\…`, in any spelling of the
  address), to a device (`\\?\`, `\\.\`), or to an administrative
  share of any host (a drive letter and `$`, `admin$`, `ipc$`) is refused,
  in the query and in every kind of held body. A UNC path to another host
  and an ordinary share is not that shape. Both rules are refused by
  default and can be armed, excepted on a path or observed like a pattern.
- **24 more front-door patterns** (1321 in all), in the `ssti` family: what
  a Java expression reads of the server it runs on. `System.getenv(`,
  `System.getProperty(` and `System.getProperties(`; the implicit objects
  of a JSP expression with a member (`pageContext.`, `requestScope.`,
  `sessionScope.`, `applicationScope.`) and `header['` in the query;
  `.getRealPath(`; a name put together with `'.concat('`; and
  `Character.toString(`. In the query and in the body.
- **8 more front-door patterns** (1297 in all): the names a cloud gives its
  metadata service besides the address (`://instance-data`,
  `://metadata/`), and the `jar:` and `netdoc:` schemes of a URL, in the
  query and in the body.
- **Rule `request.field-name`.** A field name of the query, of a form or of
  a multipart body that begins or ends with white space, or holds a
  control byte, is refused; a pack may arm the rule `alert_only` or except
  it on a path. Web servers do not agree on such a name, so the front door and the page
  behind it may read the request differently. A space inside a name, a
  bracket or framework name and the key of a JSON document are not that,
  and a body of another type (plain text, XML, CSV, a file) has no field
  names.
- **Sign-in checks read the password field under its name as sent.**
  `login.empty-password` and `login.no-password` no longer take a field
  for the password field when its name has white space at an end, a
  control byte, or a percent escape left after decoding: a sign-in that
  carries the password only under such a name has no password field. A
  password field sent twice under one name, once empty and once with a
  value, and a JSON password of `null`, are a sign-in with an empty
  password.

- **37 more front-door patterns** (1218 in all). Java reflection and type
  references written as a call (`forName('`, `getMethod('`, `loadClass('`,
  `.getClass()`, `getRuntime()`, `T(java.` and others) in the query and the
  body; one `..` segment between two separators in a query value; one quoted
  value compared with another, and a quote followed by a subquery; a quote
  that ends an attribute followed by a new tag. Each is written so that a
  search for the same words, a relative link and a posted stack trace do
  not match. The notes in `packs/README.md` say what each one leaves alone.

- **Rules updates.** Between two packs a host takes the project's
  current pattern list by itself. Once a day the agent asks the notifier
  for the published file, which the notifier reads from the project's own
  name (`https://in.waf.ad/v1/rules`) and, when that does not answer, from
  this repository (`packs/rules/core.rules`); the agent verifies its signature with `rules.pub`, the release key the
  installer places, and each front door verifies it again and lays its
  patterns over those of the pack. An update carries patterns only: every
  action, threshold and allowlist stays in the operator's signed pack. A
  pattern an update brings acts at once. Each update that takes force, and
  each file that is refused, is one `alert_only` case of rule
  `rules.update`. `rule-updates` 0, in the pack or as a host setting, turns
  it off; `agent rules -dir DIR [FILE]` shows the update in force or takes
  a file by hand; `packsign sign-rules` and `verify-rules` write and check
  one (SPEC section 11.6, `docs/release.md`).
- **Rules updates from a second key that start in observe.** Between two
  releases a host also takes patterns signed with a second key, the
  automation key (`rules-auto.pub`, placed by the installer from a release
  that ships one; a host without it takes none). The host gives that key
  less than the release key.
  - An automated update only adds patterns, under ids of their own (they
    start with `auto.`, which no pattern of a pack or of a release-key
    update and no rule of the front door may). A pattern looks for at
    least 8 bytes as the front door folds them, with the matcher's own
    fold. An update adds at most 50
    for each day of the calendar (UTC) since the update in force, by its
    dates and by the host's own clock, and none on the same date: a host
    that asks once a day takes each day's update at whatever hour it
    asks, and one that was away takes the days it missed. The file is 320 KiB
    at most: about 2500 patterns of an ordinary size, never more than
    4000. A file that does anything else is refused as a whole in one
    case, also when it is offered by hand.
  - What a host has that a new update no longer carries is taken away,
    named as withdrawn or not, so a host that missed an update takes the
    next one. An id with other bytes is a new pattern.
  - The sequence is counted per key, and a key is known by what it is, not
    by the bytes of its file. It moves up by 1000 at most, a first one is
    1 000 000 at most, and a host remembers what it took from its last 16
    keys: a key that comes back takes nothing older.
  - A pattern starts in observe in each front door. It moves to refuse
    after a day when every source it matched was refused by a pack rule
    within ten minutes as well, and after 7 days when it matched nothing.
    It is held when it matched 3 different sources no other rule refused;
    or 3 requests from a source many visitors share, whose refusals answer
    nothing (a source that is no trusted hop and sends a forwarding
    header, for an hour, or one with more than 30 percent of at least 200
    requests in an hour); or more than 5 percent of the requests the site
    served in an hour, at least 20 of them. With one or two such sources
    it waits in observe, and they lapse after 7 days without another. A
    proxy in front of the front door is to be named as a trusted hop, for
    probation as for rate limits; the above is what the front door does
    when one is not.
    A hold lasts 7 days and follows the content: the same bytes under
    another id, in another case, for every header or a named one, a part
    of them or more around them start held. What was noted of a pattern
    stays with its content for 7 days when it leaves and comes back. The
    held patterns of an update are told in one case, which says why they
    are held.
  - Only the matches of automated patterns go through probation: every
    other rule acts as it did. A match that refuses nothing is counted in
    the probation record and writes nothing to the hit queue, the event
    log or the reject log.
  - An automated pattern is treated as its family is (`auto.cmdi-...` is a
    command pattern) in the matcher's command line view, in notices and
    in the match to known vulnerabilities. No page is sent for a code fix
    because of an automated pattern: a change to the site's own code
    follows only a pattern of the pack or of a release. A site's pack may
    set an automated pattern to `alert_only` by its id.
  - The front doors hold the update only while the host has the key: with
    the file removed, or replaced by another key, the patterns leave on
    the agent's next pass. An install or upgrade stops, with nothing
    changed, on a release whose manifest lists the key and does not ship
    it.
  - The states survive a restart. `agent rules` and `agent status` show
    the automated update's sequence and how many patterns are in observe,
    waiting, in refuse and held; `rule-updates` 0 turns both kinds of
    update off; `packsign sign-auto-rules` and `verify-auto-rules` write
    and check one. A front door told to read again takes an automated
    file that changed, also under the same sequence. The release-key
    update is taken the same with or without the second key.
  - The automated update is read from the project's own server and from
    nowhere else (`https://in.waf.ad/v1/rules-auto`), with a plain `GET`
    that carries nothing of the host; there is no second address. The
    address is public and serves the same file to every request. A notifier of an earlier version gives the
    automated question no answer: the agent asks it again once a day,
    with one log line a day and no case.
  - A match that refuses nothing is counted, per pattern and day, where
    shapes are read, and with `telemetry` at 1 or 2 the agent keeps the
    range of each count as a `hits` record (SPEC sections 6.11 and 11.6,
    `docs/release.md`).
- **24 more front-door patterns** (1289 in all): a `..` segment with a space
  after it, and a document type whose `SYSTEM` identifier is a local
  path.
- **47 more front-door patterns.** A quote followed by a
  condition that is always true or always false (`' or true`, `" and false`);
  a template statement block (`{%`) in the query and its print statement in
  the body; a script tag written as character references (`&lt;script`,
  `&#60;script`, `&#x3c;script`); and markup in the query string: a closing
  tag and the plain formatting and layout tags. The notes in
  `packs/README.md` say what each one leaves alone.
- **Markup written back by a page.** When a request value holds an element
  with text in it and the HTML that answers holds the same element byte for
  byte, the page wrote it out without encoding it. From the query this is
  `xss.reflected-markup` and the response is not sent; from a body it is
  `xss.reflected-markup-body`, reported once for a path and refused when
  armed. A value written as character references is read both ways. A page
  that encodes what it writes is not affected. Both rules make the page a
  candidate for the `escape-output` fix.
- **`login.pattern-account`.** A sign-in on a marked login path whose
  account field holds a `*` or a parenthesis is refused: that is a search
  pattern, not a name.
- **Shell rule: host survey tools.** A web worker of a site unit that
  starts `id`, `whoami`, `uname`, `ps`, `ss`, `netstat` and the like (on
  Windows `systeminfo`, `ipconfig`, `tasklist`, `net` and others) off its
  baseline is now the shell rule, as a transfer tool is.

- **Code fix: a new kind, `guard-expression`.** A page that evaluates a
  request value as an expression or as code (an expression language, a
  script engine, the language's own `eval`, a template built from a value)
  is now a candidate when a rule of the `ssti` family matches a request for
  it. The fix adds a strict test of the value before the evaluation and
  refuses the request that does not pass, removing nothing. It can be armed
  in `codefix-templates` like the other kinds.
- **Code fix: the file behind a routed or handed-on request.** A request
  path that names no file (a route of an application) now leads to the one
  baseline file that declares that route as a quoted string. A request one
  site hands on to an application of another site of the host leads to the
  page below that site, by its `url_base`. Until now only a path that named
  a file below the site that took the request led to a candidate.

### Fixed

- **Code fix: a page is known by the name it is stored under.** On a file
  system that does not tell upper case from lower, a request that spelled a
  page's path in another case led the agent to look the page up under that
  spelling, find no baseline entry, and open a "file not approved" case for
  a page that had not changed. The page is now named the way its directory
  stores it, so the baseline, an approved deploy and a fix in force all
  know it by one name.

## 1.0.0-beta.10 (2026-12-16)

### Added

- **Host settings.** A short, closed list of thresholds about the host's own
  upkeep can now be set on the host, over the pack: `security-updates`,
  `reboot-preapproved`, `reboot-window-start-hour`, `reboot-window-hours`
  and `cve-lookup`. `agent settings -dir DIR` prints them with the value in
  force and where it comes from, `agent settings -dir DIR NAME VALUE` sets
  one, and `-unset NAME` gives it back to the pack. A change opens one
  `alert_only` case (`host.setting-changed`) that names the old and the new
  value. Everything that decides what is refused or contained stays in the
  signed pack only, and a pack with `host-settings` = 0 pins these too.
  SPEC.md section 11.5.
- **Button "Restart by itself from now on".** A case that waits for a
  restart of the host offers it next to **Restart host**. The tap sets
  `reboot-preapproved` to 1 on the host, and the restart follows the rule of
  a pre-approved one.

### Fixed

- **Exec feed: a log that has just been rotated is not taken for a second
  rotation (Linux).** The reader knows the audit log by its inode and by a
  hash of its first bytes. A pass that met the new log while it was still
  shorter than those bytes recorded the hash of what was there, and the next
  pass compared it with the hash of a longer head, saw another file, and
  read the rotated log again from the wrong place. The result was a
  `exec_feed_missing` case that said bytes of the old file were skipped.
  The hash is now compared over the bytes it was recorded with.

## 1.0.0-beta.9 (2026-12-16)

### Fixed

- **Security updates: the install runs in a unit of its own (Linux).** The
  package manager's install and rollback, for the security updates and for
  a single package of the snapshot, now run in a transient systemd unit
  instead of inside the agent's service. The limits of that service stopped
  a package whose scripts write to a protected place: a kernel package could
  not make its directory under `/lib/modules`, the install ended with an
  error, and the packages of the set were left unpacked and not configured
  until `apt-get -f install` was run on the host.

## 1.0.0-beta.8 (2026-12-15)

### Added

- **Known vulnerabilities of the attacks a host sees.** The agent counts,
  per site, the kinds of attack the front door refuses (the rule family:
  `traversal`, `sqli`, `cmdi`, `xxe`, `ssrf`, `xss`, `ssti`, `deser`, `rfi`
  and the others with a weakness class), and when a kind was refused at
  least 3 times in 24 hours it asks the notifier which known vulnerabilities
  of that kind the host's products have at their installed version (new
  wire messages `cvelookup` and `cvelooked`). The notifier reads the NIST
  NVD CVE API by product name and version and marks the ids of the CISA
  catalogue; nothing else is read, and only product names and versions
  leave the host. One `needs_help` case per site and kind names them (rule
  `version.attacked-cve`). On Debian, Ubuntu and the RHEL family an id is
  named only when the distribution's own security data says a pending update
  fixes it. Such an id now counts as exploited for the security updates,
  like an entry of the catalogue: with `security-updates` = 2 the set
  installs without a tap, and a pre-approved restart does not wait for its
  window. The security-updates case says which signal an id comes from. The
  new threshold `cve-lookup` (0 off, 1 on, default 1) turns the question
  off. SPEC.md section 11.3.
- **Three more front-door rules and 23 more patterns** (1181 in all).
  - `cmdi.address-chain`: a value that is an address, `localhost` or a host
    name and goes on with a command separator and a word, whatever the
    command is.
  - `sqli.quote-operator`: a single quote that opens no string of the
    value's own, followed by `||` or `&&`, with any white space or comments
    between.
  - `login.no-password`: a sign-in sent as a body on a marked login path
    that names an account and has no password field at all. `alert_only`
    by default like `login.empty-password`, and `reject` when armed.
  - Patterns: values that start at more root folders (`=/selinux/`,
    `=/private/etc/`, `=/volumes/`, `=/cygdrive/`, `=/snap/`, `=/nfs/`,
    `=/htdocs/`, `=/secrets/` and others), `'+sleep(`, and a value that
    ends in `'#`.
- **Security updates from Windows Update (Windows).** A Windows host now
  gets the same `patching` case as a Linux host (rule
  `version.security-updates`), from what its own Windows Update offers and
  has not installed. The agent asks the Windows Update Agent of the host,
  which searches, downloads and installs from the update source the host is
  configured for; the agent downloads nothing and changes neither the
  update policy nor the update source. The set is the updates Windows files
  as security updates or gives a rating, the monthly cumulative update
  among them; drivers, feature upgrades, previews and optional updates are
  never in it. The install is exactly the update ids of the case at their
  revisions, and counts as done only when Windows records it. The notifier
  reads which CVE ids a KB article fixes from the monthly documents of the
  Microsoft Security Response Center, follows the updates a cumulative
  update replaces as far as the host is behind, and checks the ids against
  the CISA Known Exploited Vulnerabilities catalogue. The thresholds
  (`security-updates`, `reboot-preapproved`, `reboot-window-start-hour`,
  `reboot-window-hours`), the install button and the **Restart host**
  button work as on Linux; the restart is `shutdown.exe /r`. After the
  install the sites' health probes are asked, and a failing probe
  uninstalls exactly those updates where Windows can; the case says how
  many Windows recorded as uninstalled and never more. The `winget` and
  update-package installs of the snapshot are unchanged. SPEC.md section
  11.4 has the details and says what is checked on a live host: the scan
  and the reading of its output are, the install and the uninstall are not
  yet.

- **Security updates from the package manager (Linux).** The agent now asks
  the host's own package manager which security updates are pending (`apt`
  on Debian and Ubuntu, `dnf` on AlmaLinux, Rocky Linux and RHEL), every 6
  hours, and keeps one `patching` case for the set (rule
  `version.security-updates`). The install is exactly the listed packages at
  the listed versions, after a simulation that removes nothing and changes
  nothing outside the set. A package an update brings new, as a kernel
  does, is installed when it comes from the security archive and is named
  in the set at its version; it starts by itself when
  every site is in `auto-sites`, and otherwise waits for the install button.
  The notifier reads which CVE ids the updates fix from the vendor's own
  data (the Debian DSA and DLA lists, the Ubuntu security notices API, or
  `dnf updateinfo` on the host) and which of them are in the CISA Known
  Exploited Vulnerabilities catalogue; with the threshold `security-updates`
  set to 2 a set with an exploited CVE installs without a tap. Services
  that run old code are restarted, the sites' health probes are asked, and
  a failing probe puts the previous versions back. A restart of the host
  needs permission: the new **Restart host** button, or the pack threshold
  `reboot-preapproved` with the window `reboot-window-start-hour` and
  `reboot-window-hours`. Only source package names and a release codename
  leave the host, and only to the Ubuntu service; the other sources are
  plain file downloads. SPEC.md section 11.2 has the limits: an update that
  needs a new package from outside the security archive is counted and left
  to the operator. On AlmaLinux, Rocky Linux and RHEL the set is the plan
  of `dnf upgrade --security` itself, new kernel builds and dependencies
  included, and a set the repository has moved past is listed again before
  anything is installed.
- **Code fix `guard-command`.** The page a `cmdi` rule matched is now a
  candidate for a code fix, like the page of an `sqli`, `xss`, `traversal`
  or `rfi` rule. The agent looks in the file for a process started with a
  value joined into its command line, and the fix that is recognized adds a
  strict test of that value before the process and refuses the request that
  does not pass: letters, digits, `.`, `_`, `:` and `-` only, anchored at
  both ends. It removes nothing. The same checks, rollback window and Undo
  apply as for the other kinds, and a pack may arm it as a template.
- **A shell closes the page before the unit.** With `hold_service` armed, a
  shell from a site unit now first has the front door refuse the pages of
  that unit that were sent a `cmdi` pattern in the last hour, and each of
  them is looked at for the `guard-command` fix. The unit keeps running and
  every other page is served. The pages come back when their fix is applied
  or on the operator's release.
- **Pack list `shells:<unit>`.** A unit whose pages run a fixed command in
  their normal work can name the shape of that command line, for example
  `cmd.exe /c ping -n 1 {value}`. `{value}` is one word of letters, digits,
  `.`, `_`, `:` and `-`. A start with exactly that shape is no case and no
  hold; any other command line of the same program is judged as before.
- **A hold is released by a start on the host.** When an administrator
  starts a held unit again on the host (`systemctl start`, `Start-WebAppPool`,
  `sc.exe start`), the agent sees the unit running on two looks and
  resolves the case, as the runbook describes.
- **Start-of-value patterns in every kind of body.** A value in a held
  multipart or JSON body is now also matched as `=` and the value, so the
  patterns that begin at the start of a value apply to a multipart part and
  a JSON string as they do to a form.
- **Rule `traversal.short-name`.** A Windows short file name
  (`REPORT~1.DOC`) in a path, a query or a body value is refused.
- **Rule `xxe.external-entity`.** An XML entity declared with `SYSTEM` or
  `PUBLIC` is refused whatever its identifier is: a URL, a path or a bare
  name.
- **Rule `traversal.rooted-file`.** A value that is a full path from the
  root of the file system to a log, a key, a database, a configuration
  file or source code is refused. The address of a page or a document is
  not.
- **Rule `cap.refused`.** A source with more than 100 refused requests in
  ten minutes is refused altogether for an hour. Thresholds
  `source-refused-requests`, `source-refused-seconds` and
  `source-shut-seconds`; 0 for the first turns it off.
- **Case `codefix.no-draft`.** When a page holds code a fix answers and no
  fix could be drafted for it, the operator now gets one `needs_help` case
  that names the file.
- **53 more patterns** (1158 in all): Windows folders named from the root
  of the drive without a drive letter, in both slash forms; system folders
  anywhere in a value; and key and certificate store files at the end of a
  value (`.key`, `.pem`, `.pfx`, `.p12`, `.jks`, `.kdbx`, `.ppk`).
- **A hold in steps.** With `hold_service` armed, a shell from a site unit
  is now contained first: the process is ended with everything it started,
  on Linux and on Windows, and the unit keeps serving. The unit is stopped
  when a second fact follows: a command named in `shells:<unit>` with text
  added in the value's place, a new script or a denied connection from the
  same unit near the shell, another shell after its pages were closed, or a
  process that could not be ended. A connection the egress deny refused no
  longer stops a unit by itself.
- **A newer installed kernel is a restart that is needed.** On Debian and
  Ubuntu the agent compares the kernels under `/boot` with the one that
  runs, so a host with no tool that writes `/run/reboot-required` still
  gets its restart asked for after a kernel update.
- **Behind a load balancer or a content network** (`docs/load-balancers.md`).
  - `-proxy-protocol`: the front door reads a PROXY protocol header,
    version 1 or 2, from a trusted hop and takes the client's address from
    it. For a balancer that passes TCP through.
  - A request from a trusted hop keeps the hop's `X-Forwarded-Proto` and
    `X-Forwarded-Port` where the front door sets the forwarding header, so
    a site behind a balancer that ends TLS still knows the visitor's scheme.
  - Threshold `hop-idle-seconds` (default 120): how long a connection from
    a trusted hop may stay open between requests.
  - A source refused for `block_ip` is answered 403 when it comes through
    a trusted hop.

### Changed

- Threshold `hold-second-signal` now defaults to 1. Set it to 0 in a site's
  pack to stop the unit on a shell alone, as before.

## 1.0.0-beta.7 (2026-12-15)

### Added

- **More patterns: 378 new, 1105 in all.**
  - `cmdi`: a single `&` or a `|` before commands that take an argument
    (`dir`, `type`, `where`, `curl`, `ping` and others) and before `findstr`,
    `powershell`, `netsh`, `reg query` and similar.
  - `traversal`: a parameter value that is an absolute path under a system
    directory (`=/usr/`, `=/opt/`, `=/var/backups/`, `=/dev/shm/` and
    others), on any Windows drive (`=c:\`, `=e:/`) or under a Windows
    directory variable (`=%windir%`), a run of four dots before a
    separator, and `..` segments with mixed separators.
  - `sqli`: timing calls written with a space or a comment before the
    bracket, `' and 1=`, `'||'` and a counting subquery.
  - `ssti`: arithmetic probes of any length (`{{7*`, `${7*`).
  - `secretfile`: server configuration files named in a query
    (`web.config`, `applicationhost.config`, `appsettings.json`,
    `/.htpasswd`).
  - `xss`: markup in a query that changes the page without a script
    (`<a href`, `<img `, `<style`, `<link `, `<svg`, `<input ` and others).

- **A long request limit per source.** Besides the short window that bounds
  a burst, the front door gives each source an allowance over a longer one:
  20000 requests that refill over 600 seconds by default
  (`source-long-rate-requests`, `source-long-rate-seconds`; 0 turns it off).
  A source that has used it up is answered 429 for what the refill does not
  cover, so it is held to the steady rate, about 33 requests a second, and is
  not shut out until a window ends. `cap.request-rate` reports the window.
  A site behind a proxy must name it as a trusted hop, as for the short
  window.
- **`login.empty-password`.** A sign-in on a marked login path that names an
  account and leaves the password field empty is reported, and refused when
  the pack arms `reject`.
- **Cookie values are read without the spaces around them.** `name = "value"`
  is read as the cookie parser of the application reads it, for the token
  check and for header patterns.
- **Matching ignores the Windows command-line caret.** The folded copy drops
  `^`, so a command written `who^ami` is matched by the pattern for `whoami`.
- **Command patterns are matched as a command line reads them.** `cmdi`
  patterns are matched once more with quotes and backslashes read past, in
  the query, the body and at the end of a value: `who""ami` and `w'h'oami`
  are matched by the pattern for `whoami`. Other categories are unchanged.

### Changed

- **`source.concentration` repeats.** A source that stays most of the traffic
  is reported again every hour, no longer once.
- **Shells of one unit are one case.** Off-baseline shells that nothing holds
  no longer open one case each: the open case of the unit counts them, and
  the operator is told again once per duplicate window with the count.
- **Agent upgrade: no integrity report while the agent stops.** An agent
  that is stopping no longer checks its own state, so an upgrade does not
  open a short `agent_integrity` case for the egress table.

## 1.0.0-beta.6 (2026-12-14)

### Added

- **`hold_service` can wait for a second signal.** With the pack threshold
  `hold-second-signal` set to 1, a shell from a site unit holds the unit only
  when a new file or a forbidden connection from the same unit falls inside
  the attribution window, as `kill_child` does. The shell alone opens its
  case. For sites whose pages start a shell in normal work. Off by default.

- **More command patterns.** 96 new `cmdi` patterns: a single `&` or a `|`
  before common Windows and POSIX commands (`whoami`, `ipconfig`,
  `systeminfo`, `tasklist`, `net user`, `certutil` and others), and short
  commands such as `set`, `dir` and `hostname` at the end of a value. The
  pack now holds 727 patterns.

- **A Kibana dashboard for the event files.** `docs/siem-kibana-dashboard.ndjson`
  imports a data view, ten charts and one dashboard: requests, rule hits by
  rule, source and path, and cases by state, per host.

### Changed

- **Front door upgrade: the integrity record follows the programs.** The
  upgrade scripts record the new programs as soon as they are in place, and
  the previous ones when a failed check puts them back. The agent no longer
  reports a change of its own programs while an upgrade is checked.
- **Setup wizards warn about a mapped port with no site.** `setup.sh` and
  `setup.ps1` name each mapped port that no site entry covers.

### Documentation

- The runbook describes the Sysmon feed on Windows, with the steps for
  Windows Server 2025, where Sysmon is an optional feature.

## 1.0.0-beta.5 (2026-12-13)

### Added

- **Telegram: a summary in place of single alerts.** With the pack threshold
  `notice-summary-minutes` set, a notice that needs no action is not sent on
  its own. It is counted, and one message per window gives the number of
  alerts by case state and by rule category. A case that waits for the
  operator is sent at once, as before. Off by default.

### Changed

- **Event file: the front door's lines name the host.** `host.name` is the
  host name the pack is for, in the front door's lines as in the agent's,
  so a SIEM shows both under one host.
- **Windows: Sysmon is found under either of its service names.** Windows
  Server 2025 ships Sysmon as a feature of the system, with the service
  named `Sysmon`; the download installs it as `Sysmon64`. The exec feed
  check asks for both.

## 1.0.0-beta.4 (2026-12-13)

### Added

- **Event files for a SIEM.** With the pack threshold `event-log` set, the
  front door and the agent write their events as JSON lines to files a log
  forwarder reads: `1` writes each case and each hit, `2` every request as
  well. Field names follow the Elastic Common Schema. The files are rotated
  by size (`event-log-megabytes`), hold no header or body, and the front
  door never waits for the disk to write them. Off by default.
  `docs/siem.md` has the fields and ready configuration for Filebeat,
  Splunk, Wazuh and rsyslog.

### Changed

- **Linux upgrade: the audit rules are written again.** `upgrade-agent.sh`
  runs `install-agent.sh --refresh-audit-rules` from the new release, which
  writes and loads the exec feed's rules from the arguments the install
  recorded. A rule a newer release adds is loaded by the upgrade.
- **Windows scripts: `-Map` takes a list.** `install.ps1`, `setup.ps1` and
  `uninstall.ps1` take the port map as a list of `PUBLIC:LOOPBACK` pairs,
  so two ports are written `-Map 80:8080,443:8443` with or without quotes.

## 1.0.0-beta.3 (2026-12-13)

### Fixed

- **Windows: the notifier connects to the agent again.** The notifier
  checks that the agent's pipe is served by the agent's account before it
  uses it. Its own service account may not open a LocalSystem process, so
  on an installed host that check could not be made and the notifier never
  connected: no notice was sent and no tap arrived. When the serving
  process cannot be read, the notifier now reads the pipe's owner, which
  only LocalSystem and the Administrators group can give a pipe. Linux is
  not affected. Present in 1.0.0-beta.1 and 1.0.0-beta.2.

## 1.0.0-beta.2 (2026-12-13)

### Added

- **A written policy for model-drafted code fixes.** The agent now decides
  what a fix may be before the model is asked and after it answers. A page
  is sent only for a rule whose family names a mistake a fix answers (`sqli`,
  `xss`, `traversal`, `rfi`, a debug-mode finding) and only when that weak
  code is written in the file. Third-party code, generated files and
  settings files are never changed, and neither is a line that signs a
  visitor in, checks what they may do, or does cryptography. A fix that
  leaves the weak code in the file is dropped. Only a fix of the expected
  kind applies by itself; any other waits for the operator in every mode.
- **Every fix is tested, and the case says how.** The case lists what the
  agent checked. The patched page itself is asked with the site's probes,
  before the fix and through the rollback window. A fix applies by itself
  only on a site that answered before it.
- **Reads of key files and system secrets** (`unit.secret-read`, Linux). The
  installer's audit rules now log an open of `/etc/shadow`, `/etc/gshadow`,
  `/etc/sudoers`, the private key directories, `/root/.ssh` and each site's
  TLS key file (key `wea_read`). The agent opens a case when the process
  belongs to a site unit, whether the read went through or was refused. A
  pack names what a unit reads in normal use as `reads:<unit>`, and may arm
  `hold_service`. An installed host gets the rules by running the installer
  again; until then one `needs_help` case names the missing key.
- **Request rate per source** (`cap.request-rate`). The front door counts
  each source's requests in a short window, over every connection and
  protocol, and answers 429 past the site's number: 1000 requests in 10
  seconds by default (`source-rate-requests`, `source-rate-seconds`; 0 turns
  it off). Trusted networks are not counted, and clients behind a trusted
  hop are counted one by one.
- **Repeated database statements are one case, with their source.** A
  `db_forbidden_statement` case now stands for a unit and a statement rule:
  further statements raise its count and the operator is told again once per
  duplicate-hit window. The agent names the source of the statements from
  the front door's ring when one source is the only one present in three
  passes in a row (`statement_source_passes`), and a pack may arm `block_ip`
  for `db_forbidden_statement` to drop that source for an hour.
- **Who can read the site's TLS key** (`posture.tls_key_readable_by_web_account`,
  Linux). The posture scan reports the key file a site is served with when
  the account its web workers run as can read it, and says how: as owner,
  through a group, or because every account can. Setup records the key file
  as `tls_key` in the host wiring.
- **Secret values are left out of request records.** The bytes of a query and
  a body the front door keeps in its ring no longer hold the value of a field
  named as a password, token, key, session, one-time code or card field, nor
  a valid card number. The field names stay.
- **No core files.** The Linux units of the front door, the supervisor, the
  agent, the notifier and the watcher set `LimitCORE=0`.
- **Private keys in responses** (`response.site-key`, `response.private-key`).
  The front door reads every response for a private key as it relays it. A
  response that carries a piece of the site's own TLS key is cut before that
  part is sent (`reject` by default). A response that carries any PEM private
  key is reported (`alert_only`; a pack may arm `reject`). gzip and deflate
  responses are decoded to be read.
- **54 patterns in the rule pack** (631 in all). `sqli`: a delay call after
  `,`, `|`, `-`, `*` or `=`, `benchmark(`, `ascii(substr`, `ord(mid(`, and a
  string closed into `'||(` or `'||if(`. `traversal`: `/proc/thread-self/`,
  `/dev/fd/`, and a parameter value that starts with `/etc/`, `/proc/`,
  `/var/lib/`, `/var/log/`, `/var/www/` or `/root/`. `xss`: `<meta
  http-equiv` and `<base href` in a query or a body, `<form`, `<object` and
  `<embed` in a query. `secretfile`: `/.ssh/`, `/id_rsa`, `privkey.pem`,
  `/ssl/private/` and `/letsencrypt/` in a query or a body.

### Changed

- **A fix is rolled back on three failed checks in a row, not one.** A
  server that reloads a changed page fails a request or two; the check is
  asked again on the next pass. A restored original is told once and asks
  nothing of the operator; only an original that could not be restored is a
  `needs_help` case.
- **The model explains a case.** With a model configured, the notifier asks
  for a short note instead of one sentence: what was seen, what it usually
  means, how serious it looks, and what to look at. The call now also carries
  the case state, the event count, the first and last time, and the
  product's own fixed description of the rule and of the action; still
  nothing a visitor wrote. The note is shown under the label `model note
  (written by a language model, not checked, not an instruction)`. A note may
  say the case's own action; one that holds a path, a command, a program
  name, a button name or another action is discarded, and the log says why.
- **A fix's rollback window waits for a hold.** While `hold_service` holds a
  unit of the site, the window of an applied code fix stands still: the
  site's probes are not sent or counted. When the hold ends the window goes
  on for the time it had left, never less than one whole check, and the fix
  is kept only after a probe answered since then.
- **Folding reads a path the way a file system does.** In the folded copy a
  `/` followed by more `/` or by `./` is one `/`, so a pattern such as
  `/etc/passwd` also matches `/etc//passwd` and `/etc/./passwd`, in a path,
  a query, a header or a body. The bytes as sent are still matched exactly.
- **Quoted cookie values.** A quoted cookie value with backslash escapes is
  also judged as a parser that reads those escapes hands it to the
  application, by the unsigned-token check and by header patterns.
- **A script named without its extension.** A path rule and the login limiter
  now also read a request for `/login.jsp`, `/login.php` or another script
  extension as `/login`, so a marked page is still marked when the web server
  maps both names to one handler.
- **Default `ring-slots` is 4096** (was 1024). A site's ring now holds the
  10-second attribution window at about 400 requests a second before the
  agent raises `ring_too_small`. A pack that sets `ring-slots` keeps its
  value. The ring file of a front door grows from about 3 MB to about 12 MB.

## 1.0.0-beta.1 (2026-12-12)

First public beta release of WAF.ad (GNU AGPLv3).

### Added

- **Per-site fix mode** (`auto-sites` allowlist key in the signed pack).
  Sites listed in `auto-sites` are in auto mode: code fixes, approve-tier
  posture plans, and package installs are applied without waiting for the
  operator's tap. Sites not listed remain in approve mode (today's behavior).
- **UndoInstall button**: every completed package install (auto or approved)
  now offers an Undo button that reinstalls the previous version.
- **Health probe after auto install**: the agent sends the site's health
  probe after an auto install and restart; a failing probe rolls back to
  the previous version automatically.
- Auto-applied cases carry `Auto: true` in the notice; the notifier skips
  reminders for them.
- **Any-header patterns**: a header pattern may name `*` and then matches
  the value of every request header. The rule pack uses it for Log4j
  lookups (`${jndi:` and the `${lower:`, `${upper:`, `${::-`, `${${`,
  `${env:` spellings), which previously were matched in `User-Agent` only.
- **`nosniff` front-door change**: armed in `front-door-changes`, the front
  door adds `X-Content-Type-Options: nosniff` to a response that has none.
- **`banner-prod` front-door change**: the `Server` header is cut to its
  product name (`Apache/2.4.71 (Debian)` becomes `Apache`) and
  `X-Powered-By`, `X-AspNet-Version` and `X-AspNetMvc-Version` are removed,
  like `ServerTokens Prod` (external test F-05). A `strip-header server` edge
  fix still removes the header entirely.
- **`packsnap windows`**: the snapshot of Windows hosts. It reads the
  Microsoft Security Response Center's monthly documents (`-msrc FILE`, or
  `-fetch -msrc-month 2026-Dec`) and each host's `agent inventory`, and
  writes one `msu` line for each update a host lacks: the Windows cumulative
  update and the .NET Framework one, exploited CVEs first. Updates a later
  one replaces, hotpatches and servicing stack updates get no line.
- **`agent inventory` on Windows** prints the build of Windows, its
  installation type, the .NET Framework versions and the installed updates,
  in the layout `packsnap windows` reads. It only reads the registry
  (`reg.exe query`) and `systeminfo.exe`.
- **Path-shape rules** at the front door: `request.path-dots` (a segment of
  three or more dots), `request.path-cookieless` (an ASP.NET cookieless
  token segment), `request.path-separator` (U+2028, U+2029, U+0085),
  `request.path-long` (a decoded path over the new site threshold
  `path-max-bytes`) and `request.path-quote` (a typographic quote; only
  when armed). Each is reported when seen and refused when the pack arms it
  `reject`. They are the shapes of the request CVE-2026-142748 (NemesIIS)
  is reached with, judged with no pattern for that fault.
- **`error-generic` front-door change** (external test F-09): behind the
  front door every request reaches IIS from loopback, so its detailed error
  pages (`errorMode` DetailedLocalOnly, the default) and ASP.NET's
  (`customErrors` RemoteOnly) went to every client with the internal origin,
  the physical path, the module and handler, the framework version and stack
  traces. The front door now holds an error response of up to 64 KiB
  (decompressing gzip/deflate) and reports such a page once per kind as
  `response.error-detail`; with `error-generic` armed it sends a page of its
  own with the same status instead. The site's own error pages pass
  unchanged, and a request on the host to the loopback port still gets the
  detailed page.
- **`csp` front-door change**: a response without a
  `Content-Security-Policy` gets a same-origin default policy (scripts,
  styles, fonts and connections from the site's own origin, no plugins,
  `base-uri` and `form-action` pinned to the site). Inline script and style
  remain allowed so server-rendered pages keep working; a site's own policy
  is never replaced (external test F-06).
- Rule pack (from the December 2026 external test): a quote before a SQL
  line comment (`'--`, `' --`, `')--`, `';--`) in query and body, `'/*` and
  `'#` in the query; shell separators before `echo` and `id` (`;echo `,
  `|echo `, `&echo `, `;id;`, `|id|`, `;id&`, ...) and `$(` in the query.
  46 patterns.
- **`attach rerecord-other -record FILE`** (Windows, a web server that is
  not IIS): after an operator changes the configuration file on purpose,
  the file as it is now becomes the recorded file. Only the hashes in the
  record change; nothing is edited or restarted. The agent's next check and
  the running supervisor read the new record. Before this, any such change
  stayed `attachment_drift` until the site was detached and recorded again.
- **Egress deny for Windows services**: a unit the pack calls a service
  gets an outbound block rule scoped to its service SID (`-Service`).
  A service whose SID type is `NONE` cannot match that rule and gets one
  `needs_help` case naming the `sc.exe sidtype` command; its connections
  stay open alerts.

- **`csp-style-hashes` allowlist**: with `csp-strict`, the policy drops
  `'unsafe-inline'` from `style-src` too; only the style blocks and `style`
  attributes whose hashes the signed pack lists apply (`'unsafe-hashes'`
  for the attributes). With no style hashes, inline style stays allowed, so
  packs signed before this keep their policy. A value that is not a hash
  source refuses the pack.
- **`csp-strict` front-door change** and the `csp-script-hashes` allowlist:
  the policy without `'unsafe-inline'` in `script-src`; only the site's own
  script files and the inline scripts whose SHA-256/384/512 the pack lists
  run. Inline style stays allowed (external test, CSP caveat). A value that
  is not a hash source (`'unsafe-inline'` among them) refuses the pack.
- Rule pack (from the final external test report): `TRACE` and `TRACK`
  methods (`scanner.trace-method`, `scanner.track-method`; F-08, cross-site
  tracing); `(sleep(` and `select sleep(` in query and body (F-07, a delay
  inside nested subqueries); `;id`, `; id`, `|id`, `| id` at the end of the
  query or of a form value (F-02). 577 patterns in all.
- **Pattern place `query-end`**: a pattern that matches only at the end of
  the decoded query or of one form value, for an indicator too short to
  match anywhere (`;id` is also the start of `;identity`).

### Added

- **Native packages**: `.deb` and `.rpm` (nFPM, reproducible, built on Linux
  or macOS with `go run`) and a Windows `.msi` (wixl, from the
  Authenticode-signed programs, signed itself), with the guided setup
  wizard (`wea-setup` / `setup.ps1`). Installing a package starts nothing;
  the wizard detects the web server, attaches, and starts the notifier only
  after health, baseline and integrity checks pass. Removing a package
  detaches first. Each package is named in the signed `SHA256SUMS` and
  published by `scripts/publish-windows.sh`.

### Changed

- **Release: no unsigned Windows program is published.** The CI release job
  makes a draft with the Linux archives only; `scripts/publish-windows.sh`
  adds the Authenticode-signed Windows archive and the signed manifest from
  the operator's machine after checking both, then publishes.
- **Release verification is the default**. `install.sh`,
  `install-agent.sh`, `setup.sh` and their Windows counterparts stop unless
  they are given `--manifest SHA256SUMS --release-pub release.pub`
  (`-Manifest`, `-ReleasePub`), or `--unverified` (`-Unverified`) for a
  build of your own. The release key is pinned by its SHA-256
  (`6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9`,
  `--release-pub-sha256` after a rotation). The signature is never checked
  with the bundle's own packsign: Linux uses OpenSSL 3, `--packsign FILE` or
  a packsign on `PATH` outside the bundle; Windows runs the bundle's
  `packsign.exe` only when its Authenticode signature is valid, and every
  Windows program must be Authenticode-signed (`-SignerThumbprint` pins the
  certificate).
- **`scripts/publish-windows.sh` takes `--sign RELEASE.key`**:
  it signs `SHA256SUMS.archives`, so the archives and packages are covered
  by the release signature, and it checks each draft archive file by file
  against the operator's signed build before publishing.
- **CI**: the shellcheck download is checked against its pinned SHA-256,
  PSScriptAnalyzer is installed at a pinned version, no checkout keeps the
  job token, and the weekly govulncheck runs
  without the setup-go cache. `release.sh --sign` no longer
  signs with a packsign found on `PATH`, and `package-linux.sh` refuses Go
  settings that would skip the checksum database for the pinned nFPM.
- **Host and origin entries are stored in the form they are looked up**
. The host record name and `site-hosts`, `cors-origins`,
  `redirect` and `script-hosts` entries are read the same way by the pack
  check and the front door: lower case, no trailing dot, a name in another
  script in its `xn--` form, and the port apart. A `site-hosts` entry with a
  port (`example.org:8443`), a trailing dot or a bracketed IPv6 address with
  a port now matches the requests it names instead of refusing them all,
  and a `cors-origins`, `redirect` or `script-hosts` entry may be written
  as an origin (`https://partner.example`). Ports are compared in the
  origin and redirect checks: 80 and 443 are the web's own and an entry
  without a port names them; an entry for another port names it
  (`partner.example:8443`). For the site itself, the port the request came
  to and any port listed in `site-hosts` count; another port of the site's
  name is another origin and is reported with its port. `packsign` refuses
  to sign a pack with an entry that cannot be read this way, naming the
  list and the entry; for a pack already in force the agent names it in its
  `pack.problems` case and the front door leaves the entry out.
- **A path template that matches no request is refused when a pack is
  signed**. The front door compares templates with the
  request path after decoding it, splitting it at `/` and `\`, dropping
  `;parameters` and resolving `.` and `..`, so a template segment that is
  `.` or `..`, or holds `;`, `\` or a `%XX` escape, protected nothing. The
  pack check now names the template, the segment and what to write instead,
  for `path_marks`, `bindings`, `admin:`, `forbidden-fields:` and `except:`;
  the agent names it the same way for a pack already in force.

### Fixed

- **The file checks are bounded and run off the agent's pass**: the script-hash check and the secret scan read only regular files,
  opened without following a link and without waiting, and take the size
  from the open file. A script or page file over 16 MiB, or one that cannot
  be read in two seconds, is not hashed and is reported as one
  `script_not_read` case; the secret scan reads the first 4 MiB of each
  file and logs how many it read in part. One pass of a check reads for at
  most 20 seconds and 2 GiB and the next pass reads on from the file it
  stopped at. These checks, the persistence check and the first-start
  baseline now run beside the agent's loop, which goes on reading the exec
  feed, ending timed actions and sending the heartbeat while they read. A
  check that cannot run, or does not come back, is one `needs_help` case
  (`check_not_run`) that ends when the check runs again.
- **A Windows process no longer names its own unit**: the
  unit of a Sysmon event comes from the account of the process's token (an
  application pool identity), then from the process that started it, then
  from the IIS worker list, then from the full path of a service's program.
  The `-ap` argument counts only for the IIS worker in the Windows directory
  started by the service host, and a service's bare file name only when the
  service manager started it. A unit that only a file name or a command
  line names is not acted on: what the process would have raised is one
  `needs_help` case that names no unit, and no containment runs.
- **New scripts with a space or a non-ASCII byte in the name**: the audit reader decodes the names auditd writes as hex, so the
  new-script rule sees them, and a site root with such a character keeps
  its working directory.
- **The persistence check and a user's own `authorized_keys`**: the file is opened without following a link and without waiting,
  and read only when it is a regular file, at most 1 MiB and 512 lines. A
  file that is a link, a FIFO or a device, one that is larger, and one that
  cannot be read are each one item, so they are reported once and can be
  accepted with `agent baseline -accept`; they no longer stop the pass or
  switch the check off. More than eight new lines in one file are one case.
- **Identity of an `authorized_keys` line**: a line is
  identified by the key the SSH server reads from it: the key at the start
  of the line or after its options, read with their quotes. Key-shaped text
  inside an option is not the key, and a blob of another type than the line
  names is no key.
- **32-bit connects through `socketcall`**: the audit reader
  reads them like any other connect.
- **An approved script hash approves one file**: a hash in
  `file_hashes` approves a change to the file it is published for. The same
  content written over another page is reported. The code fix reads
  `file_hashes` the same way: content is the site's own, and may be sent
  for a fix, only when its hash is published for that file.
- **A shell left to process 1**: a shell, tool or database
  client whose process and parent are both gone, started outside any login
  session under the account a site unit runs as, is one `needs_help` case
  per program and day. Nothing is held for it.
- **One audit reader**: the agent reads the Linux audit log
  through `internal/execfeed`, the reader the Windows path already used, and
  its own parser is gone. The shell rule now reads one list: the shells of
  the shell-deny profile, interpreters, transfer tools started by a web
  worker, and the database clients. A site unit that starts `python`,
  `perl`, `curl`, `wget` or `nc` in normal use needs it on
  `baseline:<unit>`. The unit of a process is the first service on its
  control-group path, so a group made below a unit cannot carry another
  unit's name, and a Windows shell under another file name is known by the
  name it was built with.
- **A Windows upgrade that stops half way**:
  `upgrade-frontdoor.ps1` and `upgrade-agent.ps1` stopped the services,
  moved the programs and started the services as separate steps, so a move
  refused by a file lock or another program, or a process that outlived its
  service, ended the script with the services stopped and possibly no
  program in place. The exchange now runs as one step that undoes itself
  (`Invoke-WeaSwap` in `wea-common.ps1`): every move is checked, a failure
  puts each file back where it was, and the services are started on every
  path out. The way back after a failed check sets the failed program aside
  instead of deleting it first. Such an upgrade exits 3 with the previous
  programs running.
- **Upgrades record only what they replaced**:
  `upgrade-agent.sh`, `upgrade-agent.ps1`, `setup.sh --upgrade`
  (`wea-setup --upgrade`) and `setup.ps1 -Upgrade` ran a full
  `integrity -accept`, which also accepted any other file that differed
  from the record. They now run `integrity -accept -only` for the programs
  the upgrade put in place (`binary:agent`; for the setup scripts each
  program, and on Linux each unit file, that is now the release's), so a
  change nobody made on purpose stays drift. With no record yet, nothing is
  accepted: the agent writes the first record on its first pass.
- **A manifest hash vouches for the file it names**: release
  verification accepted a program whose SHA-256 was on any line of
  `SHA256SUMS`. The hash must now be listed for that program
  (`windows-amd64/NAME`, `linux-ARCH/NAME`), so another file of a signed
  release does not pass under a program's name.
- **The Windows permission profile never follows a link**:
  the profile wrote its access-list entries by path name, so an entry for
  a directory that had been replaced by a junction landed on the directory
  the junction led to. Each directory is now opened as itself, refused when
  it is a junction, a symbolic link or a mount point or is reached through
  one, and its access list is read and written on that open handle only,
  for applying, confirming and taking back. Every directory is checked
  before the first list is written, so a profile with a linked path changes
  nothing and the unit stays held. A profile is also refused when one of
  its writable directories is, holds, or lies in the agent's data
  directory, its program directory or the Windows directory. A site root
  or writable directory that is itself a mount point or a link is no
  longer profiled; name the directory it leads to.
- **The owner of a file cannot undo the Windows profile**:
  the profile adds an inherited `OWNER RIGHTS` entry (read permissions
  only) on the site root and on each writable directory, so a unit that
  owns the files it creates there cannot change their access lists and
  drop the inherited deny entries. The entry is recorded, confirmed and
  taken back like the others; while a profile is applied, other accounts
  that own files below those directories change their permissions through
  the rights their own entries give them, not as owner.
- **The agent checks who serves a front door's operator pipe**: on Windows the agent now reads the account of the process behind
  the pipe before it sends a block, an unblock or an edge fix, and sends
  nothing unless it is that port's front door service account
  (`NT SERVICE\wea-frontdoor-PORT`) or LocalSystem. A pipe held by another
  process is one `needs_help` case for the site. The front door, which
  already refused to share a pipe name that exists, no longer runs on
  without its entry for good: it logs who holds the name and tries again
  every five seconds until the entry is its own (on Linux too, for a socket
  that could not be opened).
- **winget is started by its full path or not at all**: the
  agent no longer falls back to a `winget.exe` found through the search
  path. Without the App Installer package under `Program Files\WindowsApps`
  the host has one `needs_help` case and no winget command is run. Of
  several installed App Installer versions the highest is used, compared
  as a version. `sc.exe`, `reg.exe`, `wusa.exe`, `expand.exe`
  and `systeminfo.exe` of the permission profile, the service hold and the
  update install are started from `%SystemRoot%\System32` by full path.
- **Update packages must be signed by Microsoft**: an `.msu`
  in the updates directory was accepted with any signature the host
  trusts. Its signer must now lead to a Microsoft root.
- **winget dependencies on a Windows in another language**:
  the dependency list of a manifest was found by its English heading only.
  A manifest without the English headings is now read by its layout, and a
  nested list in it refuses the install like a named dependency.
- **Certificate store key handle**: the front door refuses a
  key handle Windows did not hand over instead of signing with a handle
  that is freed with the certificate context.
- **Crash output of the last run**: a Windows service read
  the whole `.crash` file to copy its last 64 KiB to the log; it now reads
  only that end. `service.Faults` names a log file that could not be opened
  under the service manager and resource caps that are not in force, for a
  program to report.
- **The integrity record after an upgrade**:
  `upgrade-frontdoor.sh` and `upgrade-frontdoor.ps1` did not record the
  programs they replaced, so the agent reported the front door and attach
  programs as drift until `integrity -accept`. They now run
  `agent integrity -accept -only binary:frontdoor,binary:attach` for the
  programs they replaced, and only those, after an upgrade or a rollback.
  `agent upgrade -manifest SHA256SUMS` records the front door and attach
  programs the signed manifest lists, besides its own, and without it names
  the drift it leaves. The running agent sees a new record on its next tick
  instead of at the next scheduled pass, so the heartbeat no longer says
  "failed" until a restart.
- **Secrets on the command line during setup**: `setup.sh`
  wrote the bot token and the Ollama key into notify.env with awk, so both
  were in the argv the execve audit rule records. notify.env is now written
  with shell builtins only, and a value with a line break is refused.
- **Package upgrade left the old programs running**:
  `wea-setup --upgrade` found the new programs already in place and stopped.
  It now passes `--restart` to `upgrade-frontdoor.sh` and `upgrade-agent.sh`,
  which restart the front doors one at a time, the supervisor, the agent
  and the notifier, and check them. The package says so after an upgrade.
- **Pre-created ProgramData directories**: `install.ps1` and
  `install-agent.ps1` refuse a data or log directory that is, or holds, a
  junction or symbolic link, and make Administrators the owner of it and of
  everything in it before replacing its access list.
- **A custom `-InstallDir` kept its parent's access**: the
  programs' directory gets the access Program Files gives (Administrators
  and SYSTEM full, users read and execute), wherever it is.
- **Unit hardening**:
  `wea-notify.service` gets a system call filter, `MemoryDenyWriteExecute`,
  `RestrictNamespaces`, `RestrictRealtime`, `ProtectKernelLogs`,
  `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible` and
  `IPAddressDeny=link-local multicast`; `wea-agent.service` gets
  `RestrictNamespaces`; `wea-attach-guard.service` gets `PrivateTmp`,
  `PrivateDevices`, a system call filter, `RestrictSUIDSGID` and
  `IPAddressDeny=any`. `systemd-analyze verify` runs on the agent's units
  where it is installed.
- **Two-operator signing did not cover the site part, and no host could
  require it**: `packsign cosign` now signs both parts, and a
  co-signature counts towards the threshold only when it covers both, so
  one operator cannot put another site part (arming, trusted networks,
  auto sites) under a rule part two signed. The agent configuration gains
  `pack_signatures` (default 1, no change); `agent run` and `agent addpack
  -config` apply it. A number above the accepted keys refuses new packs and
  opens one `needs_help` case.
- **`agent restore` could bring back a retired key and lower the sequence
  floor**: the pack state is now merged, not replaced. Every
  retirement stays, the higher sequence and the higher signature threshold
  stay, and the host's own `host.pack` stays when its pack stays in force.
- **Egress deny lapsed after a unit restart, and one stopped unit voided
  the table**: a unit with no cgroup is left out of the
  table, and the table is loaded again on the agent's next pass when a site
  unit's cgroup appears, goes or is made again.
- **An armed `block_ip` never ran and said nothing**: a
  front-door hit may not trigger it (SPEC section 5). The hit's case now
  says the source was not blocked, and one `needs_help` case per rule names
  the arming that cannot run.
- **A forbidden phrase inside a SQL string could trigger `hold_service`**
: the statement reader reads each engine's quoting, and an
  armed hold runs only for a phrase in the statement's code under every
  reading. A phrase only inside a quoted string still opens the alert and
  says so.
- **Package rollback had no simulation**: an undo or an
  automatic rollback (apt, dnf) runs the installer's simulation of the
  downgrade first and downgrades nothing when it would change another
  package. The automatic rollback takes the notifier's probe answer only
  when it holds one status for each address probed.
- **`packsnap` dropped CSAF fixes for module-stream rpms**:
  a release such as `1.module+el9.3.0+...` or `1.module_el9...` is now read
  as a build for el9.
- **`packsign` echoed the passphrase**: the echo is off while
  it is typed at a terminal. New key files use 600000 PBKDF2 rounds (files
  with 100000 still open), and a key file naming fewer than 100000 or more
  than 10000000 is refused before the passphrase is asked for.
- **A stale pack lock could admit two writers**: the lock is
  now the operating system's lock on `pack.lock` (flock, LockFileEx), let go
  when its holder ends, and never removed as stale.
- **`packsnap` printed inventory text unescaped**: control
  bytes, C1 codes, bidi controls and line separators from inventories and
  feeds are printed as escapes.
- **The persistence baseline could not be recorded again**: a service the
  operator added stayed a finding forever. `agent baseline -dir DIR -config
  FILE -accept` records the host's persistence items as they are now; the
  running agent reads it on its next scheduled pass and ends the cases of
  the items it now holds.
- **Path marks missed spellings IIS serves as the same page**:
  `/page.aspx/extra` (PATH_INFO, also `.php` and the other script
  extensions), an ASP.NET cookieless segment `(S(...))`, a trailing dot or
  encoded space, and the `::$DATA` stream reached a `requires_session` page
  with no session. The front door now reads each of those forms of the path
  too; a mark (and an operator deny) applies when any form matches, and a
  path exception only when every form matches (it applied when any did). A
  site whose visitors use cookieless sessions lists the cookieless form of an
  excepted path as a template of its own (`/{s}/api/*`).
- **One source could fill the body hold, and unheld bodies skipped the field
  checks**: the hold was taken for the whole Content-Length
  when a request began, so 64 slow connections pinned the 64 MiB hold and
  every other body was streamed past the forbidden-field, base64 and account
  checks. The hold is now taken as the bytes arrive; one source takes at
  most its share (new threshold `hold-source-bytes`, by default an eighth of
  the hold and never less than two bodies at the hold limit); a body still
  arriving after `hold-seconds` (default 30) gives its hold back and is
  streamed. A login, payment, reset, account creation or second-step path,
  or one with forbidden fields, now refuses a body it cannot hold (413 over
  the limit, 503 hold full, 408 too slow) instead of streaming it unread;
  `refuse-unheld-checked: 0` lets such bodies stream as before, and a path
  marked `upload` always streams.
- **Login and volume counters skipped responses that ended early**: a client that closed the connection as soon as it had the status of
  a failed login was never counted, so it could guess without limit; the
  same held for the per-source volume. Both counters now see every answered
  request however its relay ends, and a login response not relayed to its
  end counts as a failure. One source can no longer flush the volume table
  with requests to many paths: it keeps at most 256 entries, and an entry
  over a threshold is the last one dropped.
- **Login-abuse gaps**: only POST-like requests were counted
  and refused, so credentials sent in a GET query or an Authorization
  header were not; they are now. Any request to the second-step path ended
  the wait for the second step; now only one that went through does, and a
  wrong second-step code counts as a failed attempt.
- **Short forwarding-header strip list**: where the front door
  sets X-Forwarded-For (Windows), it now also removes the `X-Client-IP`
  family (`Client-IP`, `True-Client-IP`, `X-Cluster-Client-IP`,
  `CF-Connecting-IP`, `X-Originating-IP`, `X-Remote-Addr` and others), the
  forwarded host, scheme and prefix headers, and any of them spelled with
  `_` for `-`, which CGI-style servers read as the same header.
  `X-Original-URL` and `X-Rewrite-URL`, which make IIS or a framework serve
  another path than the one judged, are never forwarded. A method override
  header (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) is
  still forwarded, and the request is now also judged as that method. A
  header pattern also matches the header's `_` spelling.
- **Front door memory outside its budget, idle WebSocket tunnels, a POST
  sent twice**: a decompressed request body and a decoded
  base64 or UTF-16 copy were matched as whole copies made outside the hold,
  so a 4 KiB gzip body cost tens of megabytes; they are now matched window
  by window, and the copy a held body's fields are read into is taken from
  the hold (when it does not fit, the body is treated as one that could not
  be held). A WebSocket tunnel on which neither side sends anything for
  `websocket-idle-seconds` (default 600) is closed, and a side that stops
  reading is dropped. A request that is not idempotent (POST, PATCH) is no
  longer sent to the web server a second time when a kept connection closes
  without an answer; before it is sent on a kept connection, the connection
  is checked to be open, so a POST still finds a live one.
- **Body fields could be read differently from the web server**: a Content-Type with "json" anywhere in it (`...urlencoded; x=json`)
  made a form body be read as JSON, so its forbidden fields were not seen.
  The body is now split by its media type. Field names in forbidden-fields,
  base64-fields and login-account-field are matched without regard to case
  (as ASP.NET reads them) and as PHP names them (`is.admin`, `is admin` and
  `is_admin[]` are `is_admin`). `%uXXXX` escapes, which IIS and ASP.NET
  decode, are decoded in the normalized copy. A UTF-16 or UTF-32 body is held
  and read decoded; one in a character set the front door does not read
  (EBCDIC, UTF-7, an unknown name), or a UTF-16 body too large to hold, is
  refused 415 under the new rule `request.charset`.
- **Renewing the watcher certificate locked the host out**:
  the watcher issued the renewed certificate but kept the old fingerprint,
  so every later check-in was refused and the host showed as silent. The
  watcher now records the renewed certificate. The notifier also renews
  while it runs (it renewed only when it started), checks the renewed
  certificate against the pinned authority, and with a token set enrolls
  again when its certificate is refused or expired, keeping the old one if
  that fails.
- **`agent upgrade` compared version stamps as text**: it
  refused v1.0.0 over any release candidate and rc.10 over rc.9, and took
  v1.9.0 over v1.10.0. Stamps are now compared as versions, and a stamp
  that is not one is refused.
- **Posture plan could hand a setuid file to root**: a code
  file the web account owned and could write was planned "owner -> code
  owner" with its mode kept, setuid and setgid included, so an approved or
  auto-applied plan made it a root-owned setuid file. Such a file is now
  reported with no plan, and the applier refuses any plan that gives a file
  a new owner or group and keeps the matching bit.
- **Armed response rules acted only on the first response**:
  `response.disclosure`, `response.script-host` and `response.error-detail`
  armed `reject` cut the response that was reported and relayed the same
  page whole after that. They now act on every response with the
  condition; the report is still once per change. The once-set no longer
  stops reporting when it holds 4096 keys: a new key replaces an old one.
- **`error-generic` missed a detailed page in a coding the front door does
  not read**: a client that offered brotli or zstd could get
  the web server's detailed error page compressed that way, and it passed
  unread. With `error-generic` armed, the request's `Accept-Encoding` keeps
  only gzip, deflate and identity.
- **The front door's account could crash or stall the root agent**
. The agent mapped the hit queue and the ring at a size it
  read first; a file cut short under it was a fatal fault. It opened
  `pack-in-force.json` with a plain open, which a FIFO holds forever, and
  all three followed links. The agent now opens these files without
  following a link and without waiting, checks they are regular files, and
  reads the header and each slot it needs into its own memory; a short
  read is "not a queue".
- **A login could make a client-chosen cookie a session**:
  when a login response set no cookie and showed no failure marker, the
  front door recorded the first cookie the request carried as the session
  of the account typed in the request, which let a client pass
  `requires_session` and account bindings with a value it made up. A
  carried value is now kept only when the web server set it earlier; the
  front door keeps hashes of the session cookie values it sees set, in the
  state file, as hashes only.
- **A file name with a control byte silenced its own alert**:
  a path, unit, package or detail with a control byte was refused by the
  protocol and the case's notice was dropped. Such runes, and bidi marks,
  line separators and other runes that do not show as themselves, are now
  written out as escapes (`\x01`, `\u202e`) and the notice is sent; the
  protocol and the message composer refuse them unescaped.
- **The Windows notifier could be served by a pipe squatter**: it now opens the agent's pipes with an identification-level
  security quality of service, and uses a pipe only when its server runs
  as LocalSystem, the agent's account.
- **The item a button approves was not shown**: the message
  now names the signing key id, the package and the version an install
  installs, or the persistence item, above the button, as deploy/README.md
  tells the operator to compare. The escalation copy names it too.
- **Taps could be lost after a quiet week**: Telegram picks the
  next update id at random after a week with none, and the notifier took a
  lower id for a replay. Replays are now refused by the ids seen, and after
  a gap longer than Telegram keeps updates the poll starts from the
  earliest update Telegram holds.
- **An enrolled host could flood the watcher's alert chat**:
  each host has a budget of alerts (8 in a row, one more every 15 minutes);
  past it the chat is told once that the host's alerts are held and its
  latest state is told when the budget allows.
- **The agent's local socket**: each connection's peer is
  checked (root, the agent's account, or the socket's group), lines from
  the notifier are metered, and on Windows an empty `notifier_sid` no
  longer falls back to LOCAL SERVICE: the pipes are not opened and the
  error says to set it (install-agent.ps1 always writes it).
- **A notice that could not be composed blocked the queue**:
  it is now replaced by the short fixed notice and acknowledged, like one
  Telegram refused for good.
- **The model's summary was not labelled**: it is shown as
  "model summary (not checked)", apart from the fixed template's
  "summary". The screen also discards a reply that names an operator
  decision or a common package by name.
- **Spent enrollment token, secret file modes, proxy**: the
  notifier forgets the watcher enrollment token once spent and records it
  as spent, so a token left in `notify.env` is not used again; it tightens
  a state directory or client key others can read and refuses a linked
  key; it reports an env file every account can read; and it uses a proxy
  from the environment for https only.
- **Reminders went stale after an agent reset**: the notifier's
  `waiting.json` kept reminding of cases the agent's book no longer had.
  The agent now sends, with each heartbeat, the cases that are still open,
  and the notifier ends the reminders of any other.
- Built with Go 1.26.12, which fixes GO-2026-7051 and GO-2026-7052 in
  `net/http` (the notifier's and the fleet watcher's HTTP client and
  server use it).
- CI no longer stores build artifacts: each build checks its own files
  against its checksum list and passes the list on as a job output, and the
  reproducibility check and the release job compare the lists. Uploaded
  builds had filled the account's artifact storage and stopped every build.

- Windows: the front door's `pack-in-force.json` is replaced by a rename
  while the agent reads it; either side could be refused for a moment
  (sharing violation, access denied) and report the record unreadable or
  leave it stale. Both now retry for up to 200 ms.

- **Package file names and release checksums**: GitHub publishes a file
  named with `~` under `.`, so `web-edge-agent_1.0.0~rc.15-1_amd64.deb`
  appeared as `..._1.0.0.rc.15-1_...` and no longer matched the name in the
  signed `SHA256SUMS`. The `.deb`/`.rpm` files are now named with `.` (the
  version inside keeps `~`), and `SHA256SUMS.archives` covers the packages
  as well as the archives.
- **Packages and upgrade scripts (2026-12-09)**:
  - `upgrade-agent.ps1 -Sha256 HEX` (no `-Manifest`) always stopped under
    strict mode: `$want` was set only in the manifest branch.
    `setup.ps1 -Upgrade` now also hands the signed manifest to it.
  - `setup.ps1` probed the front door's public port, which refuses
    `Host: 127.0.0.1` when the pack lists site hosts, so a fresh Windows
    setup stopped before starting the notifier. The probes now go to the web
    server's loopback port, as they reach the web server on Linux.
  - `uninstall.ps1` left `frontdoor.exe.prev` and `attach.exe.prev` behind.
  - The `egress-failed` case stayed open after a later load worked (the
    wizard's agent restart had cut the first `nft` run short). It now ends
    as condition cleared.

- **The egress-service-sid case never ended**: after the operator ran
  `sc.exe sidtype <service> unrestricted`, the case stayed open, and the
  rule was counted as in force only after the next pack. The slow pass now
  asks again for each waiting service; the rule comes into force and the case
  (of this pack or an earlier one) is resolved as condition cleared. A case
  whose service the plan no longer names is resolved the same way. A SID type
  that cannot be read leaves the case open.
- **`query-end` patterns missed form bodies and values holding a `;`**: a
  POST body `h=x;id` and a query `?h=x;id&p=1` passed, because the place was
  matched only on the query and only on values split on both `&` and `;`. A
  held body is now matched the same way as the query, and each value is also
  taken split on `&` alone, as a web server that does not split on `;` sees it.
- **An edge fix loosened the pack's frame denial**: the posture scan's
  auto-applied `X-Frame-Options: SAMEORIGIN` replaced the `DENY` of the
  `frame-deny` change, so one port differed from the others. An edge fix no
  longer loosens it.
- **Windows egress plan refused as a whole**: the plan accepted only
  systemd unit names, so a Windows unit named without `.service`
  (`DefaultAppPool`, `Apache2.4`, `MSSQL$SQLEXPRESS`) made the agent log
  `egress plan not applied: ... is not a service unit name` and install no
  deny at all. Units are now checked per platform: systemd service units for
  the Linux ruleset, pool and service names for Windows Firewall.
- **The agent trusted the hit queue's write count**: a count
  moved back below the agent's position made it read the queue from the
  start and file hits it had already filed, and a count far ahead was
  logged as lost hits. The count is now checked against the slots: one
  ahead of its records is refused, and one that went back restarts the
  position only for a queue that was really laid out again.
- **TLS minimum fixed at start, and TLS 1.0 by default**: the
  public listener took its lowest TLS version from the pack it started
  with, so a reload that armed `tls.old` changed nothing. The minimum now
  follows the pack in force at each handshake, and is TLS 1.2 unless the
  pack arms `tls.old` as `alert_only`, which keeps clients that need an
  older handshake and reports each one. A site with such clients arms
  `tls.old: alert_only` in its pack.
- **Start took another pack with the recorded sequence number**: a reload refused a pack carrying the sequence number of the pack in
  force with other contents, but a restart put it in force. At start such a
  pack is now refused too, and the front door starts on its kept copy of
  the pack in force.
- **Any local account could have a Linux host bypassed**: the
  front door's health listener was a loopback port with 16 connection
  slots, so any account on the host could hold them open, the supervisor's
  probes went unanswered, and the host failed open. On Linux the listener
  is now a unix socket in the front door's runtime directory
  (`/run/wea-frontdoor/INSTANCE/health.sock`, mode 0660 in a 0750
  directory); the supervisor reaches it through the `wea-frontdoor` group,
  and the front door serves only root on it and closes any other
  connection before it takes a slot. `install.sh` writes the socket path
  for the front door and the supervisor; a host installed earlier keeps its
  loopback port until `install.sh` runs again. Windows keeps the loopback
  port.
- **The bypass limit let new sources through once its table was full**
: on Linux the per-source meter's set holds 65536 addresses,
  and a source it could not add was not limited at all; on Windows a source
  past the 65536 tracked ones was not counted, and a source going over the
  limit while 1024 were blocked was not blocked. On Linux a rule behind
  each meter now drops new connections from sources the full set cannot
  take over one shared rate (64 times one source's rate and burst); on
  Windows the sources quiet the longest are forgotten to make room, and
  the block that would end first ends to make room for the new one.
- **The supervisor found nft and ip through PATH**: it runs
  them as root. A program named without a path is now taken only from
  `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`. The front door keeps
  `CAP_NET_ADMIN`: every connection it opens to the web server is a new
  transparent socket carrying the client's address, so the capability is
  needed after the start too.
- **The supervisor did not notice a flushed redirect table**:
  a firewall reload or `nft flush ruleset` took the front door out of the
  path, and the host stayed unfiltered while the supervisor reported it
  filtering. Every five probes, while the redirect should be in (filtering,
  or a fail-closed site), the supervisor now lists the table and compares
  it with the record of `attach attach`; a table that is gone or changed is
  loaded again and reported in the journal.
- **One source could hold about 10,000 stalled HTTP/2 streams**: streams were capped per connection only (`h2-streams`, on each of
  up to `connections-per-source` connections), and each held a goroutine
  and its buffers from the moment its head arrived, so a source that sent
  heads and no bodies could take much of the front door's memory. One
  source's streams on all its connections are now capped at four times
  `h2-streams`, and all sources' streams at twice `connections-total`; a
  stream over either is refused (`REFUSED_STREAM`, reported as
  `cap.connections` with `h2-streams-per-source` or `h2-streams-total`). A
  stream whose body has not begun holds no goroutine and no buffers until
  its first DATA frame (a request with `Expect` begins at once), and a body
  must keep an average of 1 KiB a second after the grace of the header
  timeout, or it is answered 408.
- **HTTP/2 WINDOW_UPDATE frames were free and woke every stream**: a client could send them without end, and each woke every waiting
  stream of the connection. A WINDOW_UPDATE that gives credit the front door
  had not used, or names a stream that is over, now counts against the
  frame budget; credit for what was sent stays free, so downloads are
  unaffected. Each stream now has its own wake-up, and a connection update
  wakes only the writes waiting for the connection's window.
- **The `code_fixed` release could hang the agent**: it hashed
  each named file by name, so a FIFO put in a file's place held the agent's
  loop. The file is now opened through the site root without waiting, only a
  regular file is hashed, and the read stops at 64 MiB.
- **A code fix was written and rolled back by the file's whole name**: the agent read the owner, wrote, read back and restored a fixed page
  by path, as root on Linux and as SYSTEM on Windows, so a directory of the
  site swapped for a link could lead the write out of the site. Every step
  now goes through the site root: the owner is read on a descriptor, the new
  content is made and renamed inside the directory opened under the root
  (on Windows its security descriptor is copied by handle), and
  `agent writefix` takes the site root as well as the file.
- **A failed code-fix write could leave the page changed with no rollback
  record**: an in-place write that stopped part way returned an
  error and kept nothing. The rollback record is now saved before the first
  byte is written, a failed write puts the kept original back at once, and
  one that cannot be undone at once (or an agent that stopped mid-write) is
  undone by the rollback watch.
- **A quarantined file kept the site's owner, and restore could overwrite**
: the held file stayed owned by the site's account, which
  could still change it through another link or, on Windows, change its
  access list; and restore checked that the original path was free and then
  renamed over whatever was there by the time of the move. The held file is
  now the agent's (root, or SYSTEM with a SYSTEM and Administrators list)
  and gets its recorded owner (and on Windows its access list) back on
  restore. Every move of a quarantined file refuses to replace an entry
  (`renameat2` with `RENAME_NOREPLACE` on Linux, `RENAME_EXCL` on macOS,
  `MoveFileEx` without replace on Windows).
- **Syntax checkers ran as root on model-drafted content**:
  `php -l`, `python3 -m py_compile`, `node --check`, `ruby -c` and `gofmt`
  parsed the drafted file as root. On Linux and other Unix hosts the check
  now runs as the site file's owner (or `nobody` when root owns the file),
  with no supplementary groups, an empty environment but `PATH` and `HOME`,
  on a copy in a fresh temporary directory that account owns, and is killed
  with its process group after one minute. Windows still runs the check
  through the agent's runner and its time limit.
- **Auto mode could apply a fix that removed a check, unread**: the deny-list screened only the lines a diff adds. A drafted fix is
  now also screened for what it takes away: a condition or an early return,
  throw or error answer that its run of changed lines does not put back, a
  condition turned into a test of a constant, or a call, decorator or
  attribute that checks a login, session, permission, CSRF token or input,
  or escapes output, whose name the diff removes more often than it adds.
  Such a fix is never applied by itself, in auto mode or as an armed
  template; it waits for the operator's Apply tap as in approve mode, and the
  notice says why. Auto mode is otherwise unchanged.
- **Windows posture ACL plans read and wrote the access list by name**
: a junction put in the site's tree between the check and the
  write could turn the change onto another file. An ACL plan now opens its
  path like every other plan, through the site root without following a
  link, and reads, checks, writes and reads back the list on that handle
  (the write on the same file reopened with the right to change the list).
  The scan reads lists on a handle too, and by name only for a file another
  program holds open without sharing.

## First deployment (2026-12-06)

Initial deployment across five test hosts.

### Components

- **Front door**: transparent reverse proxy with signed-pattern matching,
  login-abuse counters, session rules, response checks, and double-decode /
  case-fold / whitespace-fold normalization. Linux transparent mode (the web
  server sees the real client address). Windows: takes the public port and
  sets `X-Forwarded-For`; TLS keys stay in the certificate store.
- **Host agent**: case store, pack enforcement, scheduled checks (script
  hashes, permissions, certificate expiry), database audit readers
  (PostgreSQL, MySQL, MariaDB, SQL Server, SQLite, Oracle), containment
  actions (`block_ip`, `quarantine`, `kill_child`, `hold_service`), posture
  fixes and code fixes.
- **Notifier**: Telegram long-poll with one-time button ids, Ollama
  summaries with strict reply screening.
- **Fleet watcher**: host enrollment, silence rules, certificate-based mutual
  TLS, Telegram alerts for silent and unhealthy hosts.
- **Detection pack**: 521 indicator signatures (SQL injection, path traversal,
  file inclusion, server-side includes, template injection, command injection,
  XXE, SSRF indicators, XSS, scanner user agents, secret and backup files).
- **Deployment**: systemd units with sandboxing (Linux), Windows services with
  recovery actions, atomic installers with backup and rollback, upgrade
  scripts for the front door and the agent.

### Supported platforms

- Linux: Debian 12, Ubuntu 24.04, Alma 9 (x86-64 and aarch64).
- Windows Server: 2019, 2022 (IIS, Apache).

### Upgrade notes from the first deployment

- Re-run install scripts on each host to pick up unit and configuration
  changes. The install arguments are stored in `/etc/wea-agent/install.args`
  (Linux) or the registry (Windows).
- Run `agent integrity -dir /var/lib/wea-agent -config /etc/wea-agent/agent.json -accept`
  after upgrading the binary.
- The fleet watcher's enrollment token is consumed on first use; a
  re-enrolled host needs a new token from `wea-watch token -host NAME`.
- The front door's upgrade script (`upgrade-frontdoor.sh` /
  `upgrade-frontdoor.ps1`) swaps the binary atomically and keeps the previous
  one for rollback.
