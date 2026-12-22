# Detection rule pack

`rules/core.json` is the detection content for the front door: an unsigned rule part (`pack.RulePart`) holding 1397 patterns in sixteen categories from SPEC section 18. It is content only. Nothing reaches a host until an operator signs it with `packsign` together with that host's site part.

Each pattern is a short indicator: a literal byte string that ordinary requests do not carry and hostile ones commonly do. The file holds no request that does anything on its own, and the test corpus holds inert strings only.

## How a pattern is matched

The front door looks for the bytes of `match` in one place, named by `where`:

| `where` | What is searched |
|---|---|
| `path` | The path as sent, the path percent-decoded twice, and that decoded copy folded |
| `query` | The query as sent, the query percent-decoded twice with `+` as a space, each form value, and each of those decoded copies folded |
| `header` | The value of the header named in `header`, as sent, percent-decoded twice, and that decoded copy folded. This pack names `User-Agent`, and `*`, which matches the value of every request header |
| `query-end` | The end of the decoded query and the end of each form value, as decoded and folded; a held body the same way (the whole body, each value split on `&` alone, and each field its content type gives). `;id` here matches `?cmd=x;id`, `?q=x%7Cid&p=1`, `?c=x;id&p=1` and a form body `cmd=x;id`, but not `?sort=name;identity` |
| `method` | The request method as sent, exactly: methods are case-sensitive |
| `body` | The whole body through the rolling window: as sent, percent-decoded twice with `+` as a space, with JSON string escapes removed, and each of those two decoded copies folded. Each value a held multipart or JSON body carries is matched once more as `=` and the value, so a pattern that begins with `=` finds the start of a value in every kind of body |

Folding is the last step of normalization and changes only the copy that is matched, never the request that is forwarded:

- ASCII letters go to lower case.
- A run of whitespace (space, tab, carriage return, line feed, vertical tab, form feed, and `+` where it was decoded as a space) becomes one space.
- An inline comment `/*...*/` of at most 64 bytes becomes one space, which joins the whitespace around it. A comment that starts `/*!` is kept, because MySQL runs the text inside it.
- The copy is folded a second time with its comments kept, and matched with the same folded patterns: to a program that is not a database a comment is text, and a pattern is found in it in any case (`/*..\..\WINDOWS\WIN.INI*/`), as is a pattern that ends where a comment opens or begins where one closes. Up to the first `/*` the two foldings are the same bytes, so the second is read only from there on: a request with no `/*` pays one search for it.
- A `/` followed by more `/` or by `./` becomes one `/`, as a file system reads a path: `/a//b` and `/a/./b` are `/a/b`. A `..` segment is not resolved.
- A `^` is dropped, as the Windows command line drops it outside quotes: `who^ami` is matched as `whoami`.

The patterns of category `cmdi` are matched once more on the folded copy as a command line reads it: a `"`, a `'` and a `\` are read past, so `who""ami`, `w'h'oami` and `who\ami` are matched as `whoami`. No other category is matched that way, and a `cmdi` pattern that itself holds one of those bytes matches as written only.

A `cmdi` pattern that is a separator, `type` and a space (`| type `, `&type `) is found with the argument the command needs: when any byte but `|` follows it on a folded copy, and at the end of a value in the query and in a held body, where the page may go on with one. `type` with no file name prints nothing, so `| type | default |`, a row of a table, is not found, and `example.org | type notes.txt` is, in every case and spacing. No other pattern is read that way: `| dir |` lists a folder and is found as written.

Two kinds of pattern are judged by their place after they are found, because ordinary text holds the same bytes. A script scheme pattern of the query (`javascript:`) is let go when the scheme stands in the query as a word of a sentence and nowhere else: a letter, a digit, `,` or `.` before it, one space or more between them, and a space, the end of the value or the next value after its colon (`I use JavaScript: it is everywhere`). At the start of a value, after a quote, `=`, `(` or any other byte, or with anything but a space after the colon, it is found. A drive pattern of the body (`=c:\`) is let go in a held body when every drive path in it is one of two: on drive C, `fakepath` and one file name, which is what a browser gives for a chosen file and names no directory that exists; or `users`, the profile of a person, one of `documents`, `desktop`, `downloads`, `pictures`, `music`, `videos` or `onedrive`, any folders below it, and a file with the extension of a document, a picture, sound or film (`C:\Users\Mary\Documents\letter.docx`). Names hold letters and digits of any script and the punctuation people put in names; `.` and `..`, two dots in a row, a name that begins or ends with a dot or a space, `:`, `%`, `$`, a shared profile (`Public`, `Administrator`, `Default`) and every other extension are not that path. Both are judged in every copy the matcher reads, and one place that is not the ordinary one keeps the pattern found. A drive path in the query is always found, as is one in a body that is not held, is compressed, is in a wide character set or has a base64 field.

The patterns of category `xss`, and any other pattern that holds a tag (`<` and a letter), are matched once more on the markup view: the decoded copy read as an HTML parser reads a start tag.

- Letters go to lower case and a run of whitespace is one space. An inline comment is kept: to HTML it is text.
- After `<` and a name, a `/` or a run of them is the space before an attribute, as a tab, a line break and a form feed are: `<img/src=…>`, `<img\t/\n/src=…>` and `<IMG SRC=…>` are all `<img src=…>`. A `/` after an attribute name or after a quoted value is that space too.
- White space around the `=` of an attribute is dropped: `onerror = x` is `onerror=x`.
- For a tag a pattern names together with an attribute (`<meta http-equiv`, `<base href`, `<a href`, `<img src=x`), the tag name is written again before each attribute after the first, so the attribute is found in any order: `<meta/content="…" http-equiv=refresh>` is matched as `<meta content="…" <meta http-equiv=refresh>`.
- A tag with no attribute that is closed after a space or a `/` (`<b/>`, `<b >`) is also written `<b>`. So is a tag a pattern names with no attribute, where it ends, when one of its attributes has a value: `<p class="note">` is found by the pattern `<p>`. A name followed by words and no `=` is left alone: `x<<s | y>>t`, `<I WITH GRAVE>` and `T<S extends string>` are text people write.
- The tag ends at the `>` that ends it for a parser; one inside a quoted value does not.

A pattern therefore names a tag in one spelling, with a space where an attribute follows and with at most one attribute, and holds for the others. `x<y/z`, `1 < 2 / 3` and `a/onload=1` are not tags and are not changed in a way a pattern sees.

The bytes of a pattern are folded the same way when it is compiled for the folded copy, and written for the markup view the same way. The bytes as sent are still matched exactly as signed.

Three things follow from that, and they shape the pack:

1. **Patterns are written in decoded form.** `union select` matches `union+select`, `union%20select`, and `union%2520select`. An encoded form is never a pattern.
2. **One pattern covers every spelling of case and spacing.** `union select` matches `UNION SELECT`, `UnIoN SeLeCt`, `union   select`, a tab or a line break between the words, and `union/**/select`. A pattern written with capitals (`WEB-INF/`, `Nikto`) matches any case too. The pack carries no upper-case duplicate of a pattern. Folding joins nothing: `un/**/ion` becomes `un ion`, and `;whoami` and `; whoami` stay two patterns.
3. **A pattern matches anywhere in its place.** It cannot be tied to the start of a path or a value. Place `query-end` is the one exception: its patterns match only at the end of the query, of a held body, or of a form value, for an indicator too short to match anywhere (`;id` is also the start of `;identity`).

A pattern that applies in two places is two patterns, because a pattern has one `where`. The id is `<category>.<name>-<where>`, with `-ua` for the `User-Agent` header and `-header` for `*` (any header): `sqli.union-select-query` and `sqli.union-select-body`. The tables below give the base name and the places.

`match` is base64 in the file, because that is how JSON carries bytes. To read every pattern with its bytes:

```
go test -v -run TestListing ./packs
```

To make the base64 for a new pattern: `printf '%s' 'the bytes' | base64`.

## Categories

In the tables, `␣` marks a space in a pattern that starts or ends with one, and `\u0000` is the single zero byte.

### `sqli`

| Name | Where | Bytes |
|---|---|---|
| `sqli.union-select` | query, body | `union select` |
| `sqli.union-all-select` | query, body | `union all select` |
| `sqli.tautology-quoted` | query, body | `' or '1'='1` |
| `sqli.tautology-number` | query, body | `' or 1=1` |
| `sqli.tautology-dquote` | query, body | `" or 1=1` |
| `sqli.information-schema` | query, body | `information_schema` |
| `sqli.sqlite-master` | query, body | `sqlite_master` |
| `sqli.pg-sleep` | query, body | `pg_sleep(` |
| `sqli.waitfor-delay` | query, body | `waitfor delay` |
| `sqli.and-sleep` | query, body | `and sleep(` |
| `sqli.or-sleep` | query, body | `or sleep(` |
| `sqli.paren-sleep` | query, body | `(sleep(` |
| `sqli.select-sleep` | query, body | `select sleep(` |
| `sqli.comma-sleep` | query, body | `,sleep(` |
| `sqli.pipe-sleep` | query, body | `\|sleep(` |
| `sqli.minus-sleep` | query, body | `-sleep(` |
| `sqli.star-sleep` | query, body | `*sleep(` |
| `sqli.equals-sleep` | query, body | `=sleep(` |
| `sqli.benchmark` | query, body | `benchmark(` |
| `sqli.ascii-substr` | query, body | `ascii(substr` |
| `sqli.ord-mid` | query, body | `ord(mid(` |
| `sqli.quote-concat-paren` | query, body | `'\|\|(` |
| `sqli.quote-concat-if` | query, body | `'\|\|if(` |
| `sqli.dbms-pipe` | query, body | `dbms_pipe.receive_message` |
| `sqli.utl-inaddr` | query, body | `utl_inaddr.` |
| `sqli.xp-cmdshell` | query, body | `xp_cmdshell` |
| `sqli.load-file` | query, body | `load_file(` |
| `sqli.into-outfile` | query, body | `into outfile` |
| `sqli.at-at-version` | query, body | `@@version` |
| `sqli.extractvalue` | query, body | `extractvalue(` |
| `sqli.updatexml` | query, body | `updatexml(` |
| `sqli.stacked-drop` | query, body | `; drop table` |
| `sqli.inline-comment` | query | `/**/` |
| `sqli.quote-comment` | query, body | `'--` |
| `sqli.quote-sp-comment` | query, body | `' --` |
| `sqli.paren-comment` | query, body | `')--` |
| `sqli.quote-semi-comment` | query, body | `';--` |
| `sqli.quote-open-comment` | query | `'/*` |
| `sqli.quote-hash` | query | `'#` |
| `sqli.paren-sleep-sp` | query, body | `(sleep (` |
| `sqli.select-sleep-sp` | query, body | `select sleep (` |
| `sqli.comma-sleep-sp` | query, body | `,sleep (` |
| `sqli.plus-sleep` | query, body | `'+sleep(` |
| `sqli.quote-hash` | query-end | `'#` |
| `sqli.pipe-sleep-sp` | query, body | `\|sleep (` |
| `sqli.minus-sleep-sp` | query, body | `-sleep (` |
| `sqli.star-sleep-sp` | query, body | `*sleep (` |
| `sqli.pg-sleep-sp` | query, body | `pg_sleep (` |
| `sqli.tautology-and` | query, body | `' and 1=` |
| `sqli.tautology-and-dquote` | query, body | `" and 1=` |
| `sqli.quote-concat-quote` | query, body | `'\|\|'` |
| `sqli.subselect-count` | query, body | `(select count(` |
| `sqli.quoted-equals` | query | `'='` |
| `sqli.quote-and-subselect` | query, body | `' and (select` |
| `sqli.quote-or-subselect` | query, body | `' or (select` |
| `sqli.quote-or-true` | query, body | `' or true` |
| `sqli.quote-or-false` | query, body | `' or false` |
| `sqli.quote-and-true` | query, body | `' and true` |
| `sqli.quote-and-false` | query, body | `' and false` |
| `sqli.dquote-or-true` | query, body | `" or true` |
| `sqli.dquote-or-false` | query, body | `" or false` |
| `sqli.dquote-and-true` | query, body | `" and true` |
| `sqli.dquote-and-false` | query, body | `" and false` |
| `sqli.quote-semi-select` | query, body | `';select ` |
| `sqli.quote-semi-sp-select` | query, body | `'; select ` |
| `sqli.quote-semi-drop` | query, body | `';drop ` |
| `sqli.quote-semi-sp-drop` | query, body | `'; drop ` |
| `sqli.quote-semi-insert` | query, body | `';insert ` |
| `sqli.quote-semi-update` | query, body | `';update ` |
| `sqli.quote-semi-delete` | query, body | `';delete ` |
| `sqli.quote-semi-exec` | query, body | `';exec ` |
| `sqli.and-sleep-eq` | query, body | `and sleep=` |

### `traversal`

| Name | Where | Bytes |
|---|---|---|
| `traversal.dotdot-slash` | path | `/../` |
| `traversal.dotdot-backslash` | path | `..\` |
| `traversal.dotdot-semicolon` | path | `..;/` |
| `traversal.dotdot-slash-twice` | query, body | `../../` |
| `traversal.dotdot-backslash-twice` | query, body | `..\..\` |
| `traversal.null-byte` | path, query | `\u0000` |
| `traversal.etc-passwd` | path, query, body | `/etc/passwd` |
| `traversal.etc-shadow` | path, query, body | `/etc/shadow` |
| `traversal.proc-self` | path, query, body | `/proc/self/` |
| `traversal.proc-thread-self` | path, query, body | `/proc/thread-self/` |
| `traversal.dev-fd` | query, body | `/dev/fd/` |
| `traversal.value-etc` | query, body | `=/etc/` |
| `traversal.value-proc` | query, body | `=/proc/` |
| `traversal.value-var-lib` | query, body | `=/var/lib/` |
| `traversal.value-var-log` | query, body | `=/var/log/` |
| `traversal.value-var-www` | query, body | `=/var/www/` |
| `traversal.value-root` | query, body | `=/root/` |
| `traversal.win-ini` | path, query, body | `win.ini` |
| `traversal.boot-ini` | path, query | `boot.ini` |
| `traversal.web-inf` | path, query | `WEB-INF/` |
| `traversal.lfi-php-wrapper` | query, body | `php://` |
| `traversal.lfi-expect-wrapper` | query, body | `expect://` |
| `traversal.lfi-phar-wrapper` | query, body | `phar://` |
| `traversal.lfi-zip-wrapper` | query, body | `zip://` |
| `traversal.value-usr` | query, body | `=/usr/` |
| `traversal.value-opt` | query, body | `=/opt/` |
| `traversal.value-sys` | query, body | `=/sys/` |
| `traversal.value-run` | query, body | `=/run/` |
| `traversal.value-bin` | query, body | `=/bin/` |
| `traversal.value-sbin` | query, body | `=/sbin/` |
| `traversal.value-lib` | query, body | `=/lib/` |
| `traversal.value-lib64` | query, body | `=/lib64/` |
| `traversal.value-boot` | query, body | `=/boot/` |
| `traversal.value-srv` | query, body | `=/srv/` |
| `traversal.value-tmp` | query, body | `=/tmp/` |
| `traversal.value-mnt` | query, body | `=/mnt/` |
| `traversal.value-var-run` | query, body | `=/var/run/` |
| `traversal.value-var-backups` | query, body | `=/var/backups/` |
| `traversal.value-var-cache` | query, body | `=/var/cache/` |
| `traversal.value-var-spool` | query, body | `=/var/spool/` |
| `traversal.value-var-tmp` | query, body | `=/var/tmp/` |
| `traversal.value-var-mail` | query, body | `=/var/mail/` |
| `traversal.value-var-opt` | query, body | `=/var/opt/` |
| `traversal.value-var-local` | query, body | `=/var/local/` |
| `traversal.value-drive-c-backslash` | query, body | `=c:\` |
| `traversal.value-drive-c-slash` | query, body | `=c:/` |
| `traversal.value-drive-d-backslash` | query, body | `=d:\` |
| `traversal.value-drive-d-slash` | query, body | `=d:/` |
| `traversal.dots-four-slash` | path, query, body | `..../` |
| `traversal.dots-four-backslash` | path, query, body | `....\` |
| `traversal.dotdot-slash-backslash` | query, body | `../..\` |
| `traversal.dotdot-backslash-slash` | query, body | `..\../` |
| `traversal.value-drive-a-backslash` | query, body | `=a:\` |
| `traversal.value-drive-a-slash` | query, body | `=a:/` |
| `traversal.value-drive-b-backslash` | query, body | `=b:\` |
| `traversal.value-drive-b-slash` | query, body | `=b:/` |
| `traversal.value-drive-e-backslash` | query, body | `=e:\` |
| `traversal.value-drive-e-slash` | query, body | `=e:/` |
| `traversal.value-drive-f-backslash` | query, body | `=f:\` |
| `traversal.value-drive-f-slash` | query, body | `=f:/` |
| `traversal.value-drive-g-backslash` | query, body | `=g:\` |
| `traversal.value-drive-g-slash` | query, body | `=g:/` |
| `traversal.value-drive-h-backslash` | query, body | `=h:\` |
| `traversal.value-drive-h-slash` | query, body | `=h:/` |
| `traversal.value-drive-i-backslash` | query, body | `=i:\` |
| `traversal.value-drive-i-slash` | query, body | `=i:/` |
| `traversal.value-drive-j-backslash` | query, body | `=j:\` |
| `traversal.value-drive-j-slash` | query, body | `=j:/` |
| `traversal.value-drive-k-backslash` | query, body | `=k:\` |
| `traversal.value-drive-k-slash` | query, body | `=k:/` |
| `traversal.value-drive-l-backslash` | query, body | `=l:\` |
| `traversal.value-drive-l-slash` | query, body | `=l:/` |
| `traversal.value-drive-m-backslash` | query, body | `=m:\` |
| `traversal.value-drive-m-slash` | query, body | `=m:/` |
| `traversal.value-drive-n-backslash` | query, body | `=n:\` |
| `traversal.value-drive-n-slash` | query, body | `=n:/` |
| `traversal.value-drive-o-backslash` | query, body | `=o:\` |
| `traversal.value-drive-o-slash` | query, body | `=o:/` |
| `traversal.value-drive-p-backslash` | query, body | `=p:\` |
| `traversal.value-drive-p-slash` | query, body | `=p:/` |
| `traversal.value-drive-q-backslash` | query, body | `=q:\` |
| `traversal.value-drive-q-slash` | query, body | `=q:/` |
| `traversal.value-drive-r-backslash` | query, body | `=r:\` |
| `traversal.value-drive-r-slash` | query, body | `=r:/` |
| `traversal.value-drive-s-backslash` | query, body | `=s:\` |
| `traversal.value-drive-s-slash` | query, body | `=s:/` |
| `traversal.value-drive-t-backslash` | query, body | `=t:\` |
| `traversal.value-drive-t-slash` | query, body | `=t:/` |
| `traversal.value-drive-u-backslash` | query, body | `=u:\` |
| `traversal.value-drive-u-slash` | query, body | `=u:/` |
| `traversal.value-drive-v-backslash` | query, body | `=v:\` |
| `traversal.value-drive-v-slash` | query, body | `=v:/` |
| `traversal.value-drive-w-backslash` | query, body | `=w:\` |
| `traversal.value-drive-w-slash` | query, body | `=w:/` |
| `traversal.value-drive-x-backslash` | query, body | `=x:\` |
| `traversal.value-drive-x-slash` | query, body | `=x:/` |
| `traversal.value-drive-y-backslash` | query, body | `=y:\` |
| `traversal.value-drive-y-slash` | query, body | `=y:/` |
| `traversal.value-drive-z-backslash` | query, body | `=z:\` |
| `traversal.value-drive-z-slash` | query, body | `=z:/` |
| `traversal.value-dev-shm` | query, body | `=/dev/shm/` |
| `traversal.value-dev-fd` | query, body | `=/dev/fd/` |
| `traversal.value-dev-stdin` | query, body | `=/dev/stdin` |
| `traversal.value-dev-tcp` | query, body | `=/dev/tcp/` |
| `traversal.value-env-windir` | query, body | `=%windir%` |
| `traversal.value-env-systemroot` | query, body | `=%systemroot%` |
| `traversal.value-env-systemdrive` | query, body | `=%systemdrive%` |
| `traversal.value-env-programdata` | query, body | `=%programdata%` |
| `traversal.value-env-userprofile` | query, body | `=%userprofile%` |
| `traversal.value-env-appdata` | query, body | `=%appdata%` |
| `traversal.value-windows-slash` | query, body | `=/windows/` |
| `traversal.value-windows-backslash` | query, body | `=\windows\` |
| `traversal.value-inetpub-slash` | query, body | `=/inetpub/` |
| `traversal.value-inetpub-backslash` | query, body | `=\inetpub\` |
| `traversal.value-programdata-slash` | query, body | `=/programdata/` |
| `traversal.value-programdata-backslash` | query, body | `=\programdata\` |
| `traversal.value-program-files-slash` | query, body | `=/program files` |
| `traversal.value-program-files-backslash` | query, body | `=\program files` |
| `traversal.value-windows-slash-backslash` | query, body | `=/windows\` |
| `traversal.value-windows-backslash-slash` | query, body | `=\windows/` |
| `traversal.value-inetpub-slash-backslash` | query, body | `=/inetpub\` |
| `traversal.value-inetpub-backslash-slash` | query, body | `=\inetpub/` |
| `traversal.value-users-backslash` | query, body | `=\users\` |
| `traversal.value-selinux` | query, body | `=/selinux/` |
| `traversal.value-lost-found` | query, body | `=/lost+found/` |
| `traversal.value-private-etc` | query, body | `=/private/etc/` |
| `traversal.value-private-var` | query, body | `=/private/var/` |
| `traversal.value-volumes` | query, body | `=/volumes/` |
| `traversal.value-cygdrive` | query, body | `=/cygdrive/` |
| `traversal.value-snap` | query, body | `=/snap/` |
| `traversal.value-nfs` | query, body | `=/nfs/` |
| `traversal.value-htdocs` | query, body | `=/htdocs/` |
| `traversal.value-secrets` | query, body | `=/secrets/` |
| `traversal.windows-system32-slash` | query, body | `/windows/system32/` |
| `traversal.windows-system32-backslash` | query, body | `\windows\system32\` |
| `traversal.inetpub-wwwroot-slash` | query, body | `/inetpub/wwwroot/` |
| `traversal.inetpub-wwwroot-backslash` | query, body | `\inetpub\wwwroot\` |
| `traversal.system32-drivers-slash` | query, body | `system32/drivers/` |
| `traversal.system32-drivers-backslash` | query, body | `system32\drivers\` |
| `traversal.system32-config-slash` | query, body | `system32/config/` |
| `traversal.system32-config-backslash` | query, body | `system32\config\` |
| `traversal.inetsrv-config-slash` | query, body | `inetsrv/config/` |
| `traversal.inetsrv-config-backslash` | query, body | `inetsrv\config\` |
| `traversal.dotdot-segment-slash` | query | `/../` |
| `traversal.dotdot-segment-backslash` | query | `\..\` |
| `traversal.dotdot-segment-slash-backslash` | query | `/..\` |
| `traversal.dotdot-segment-backslash-slash` | query | `\../` |
| `traversal.dotdot-space-segment-slash` | query, body | `/.. /` |
| `traversal.dotdot-space-segment-backslash` | query, body | `\.. \` |
| `traversal.dotdot-space-segment-slash-backslash` | query, body | `/.. \` |
| `traversal.dotdot-space-segment-backslash-slash` | query, body | `\.. /` |
| `traversal.dotdot-etc` | query, body | `../etc/` |
| `traversal.dotdot-proc` | query, body | `../proc/` |
| `traversal.dotdot-var` | query, body | `../var/` |
| `traversal.dotdot-root` | query, body | `../root/` |
| `traversal.dotdot-sys` | query, body | `../sys/` |
| `traversal.dotdot-dotenv` | query, body | `../.env` |
| `traversal.dotdot-dotgit` | query, body | `../.git` |
| `traversal.dotdot-webconfig` | query, body | `../web.config` |
| `traversal.dotdot-backslash-etc` | query, body | `..\etc\` |
| `traversal.dotdot-backslash-windows` | query, body | `..\windows\` |
| `traversal.dotdot-backslash-inetpub` | query, body | `..\inetpub\` |
| `traversal.dotdot-backslash-dotenv` | query, body | `..\.env` |
| `traversal.dotdot-backslash-webconfig` | query, body | `..\web.config` |
| `traversal.dotslash-etc` | query, body | `./etc/` |

### `ssi`

| Name | Where | Bytes |
|---|---|---|
| `ssi.exec` | query, body | `<!--#exec` |
| `ssi.include` | query, body | `<!--#include` |
| `ssi.echo` | query, body | `<!--#echo` |

### `ssti`

| Name | Where | Bytes |
|---|---|---|
| `ssti.probe-curly` | query, body | `{{7*7}}` |
| `ssti.probe-dollar` | query, body | `${7*7}` |
| `ssti.probe-hash` | query, body | `#{7*7}` |
| `ssti.probe-erb` | query, body | `<%= 7*7` |
| `ssti.py-class` | query, body | `__class__` |
| `ssti.py-subclasses` | query, body | `__subclasses__` |
| `ssti.py-globals` | query, body | `__globals__` |
| `ssti.py-mro` | query, body | `__mro__` |
| `ssti.py-builtins` | query, body | `__builtins__` |
| `ssti.spel-type` | query, body | `${T(` |
| `ssti.freemarker-utility` | query, body | `freemarker.template.utility` |
| `ssti.velocity-set` | query, body | `#set($` |
| `ssti.twig-self` | query, body | `{{_self` |
| `ssti.jinja-config` | query, body | `{{config` |
| `ssti.jinja-config-sp` | query, body | `{{ config` |
| `ssti.jinja-lipsum` | query, body | `{{lipsum` |
| `ssti.jinja-lipsum-sp` | query, body | `{{ lipsum` |
| `ssti.jinja-cycler` | query, body | `{{cycler` |
| `ssti.jinja-cycler-sp` | query, body | `{{ cycler` |
| `ssti.jinja-joiner` | query, body | `{{joiner` |
| `ssti.jinja-joiner-sp` | query, body | `{{ joiner` |
| `ssti.jinja-namespace` | query, body | `{{namespace` |
| `ssti.jinja-namespace-sp` | query, body | `{{ namespace` |
| `ssti.jinja-request-dot` | query, body | `{{request.` |
| `ssti.jinja-request-dot-sp` | query, body | `{{ request.` |
| `ssti.jinja-session-pipe` | query, body | `{{session\|` |
| `ssti.jinja-session-pipe-sp` | query, body | `{{ session\|` |
| `ssti.jinja-attr-filter` | query, body | `\|attr(` |
| `ssti.js-constructor` | query, body | `constructor.constructor` |
| `ssti.jndi-lookup` | query, body, ua, any header | `${jndi:` |
| `ssti.log4j-lower` | query, body, any header | `${lower:` |
| `ssti.log4j-upper` | query, body, any header | `${upper:` |
| `ssti.log4j-default` | query, body, any header | `${::-` |
| `ssti.log4j-nested` | query, any header | `${${` |
| `ssti.log4j-env` | any header | `${env:` |
| `ssti.probe-curly-open` | query, body | `{{7*` |
| `ssti.probe-dollar-open` | query, body | `${7*` |
| `ssti.probe-hash-open` | query, body | `#{7*` |
| `ssti.probe-erb-tight` | query, body | `<%=7*` |
| `ssti.java-getclass-call` | query, body | `.getClass()` |
| `ssti.java-forname-quote` | query, body | `forName('` |
| `ssti.java-forname-dquote` | query, body | `forName("` |
| `ssti.java-getmethod-quote` | query, body | `getMethod('` |
| `ssti.java-getmethod-dquote` | query, body | `getMethod("` |
| `ssti.java-getdeclaredmethod-quote` | query, body | `getDeclaredMethod('` |
| `ssti.java-getdeclaredmethod-dquote` | query, body | `getDeclaredMethod("` |
| `ssti.java-loadclass-quote` | query, body | `loadClass('` |
| `ssti.java-loadclass-dquote` | query, body | `loadClass("` |
| `ssti.java-getruntime-call` | query, body | `getRuntime()` |
| `ssti.spel-type-java` | query, body | `T(java.` |
| `ssti.java-getenv-call` | query, body | `System.getenv(` |
| `ssti.java-getproperty-call` | query, body | `System.getProperty(` |
| `ssti.java-getproperties-call` | query, body | `System.getProperties(` |
| `ssti.el-pagecontext-member` | query, body | `pageContext.` |
| `ssti.el-requestscope-member` | query, body | `requestScope.` |
| `ssti.el-sessionscope-member` | query, body | `sessionScope.` |
| `ssti.el-applicationscope-member` | query, body | `applicationScope.` |
| `ssti.java-getrealpath-call` | query, body | `.getRealPath(` |
| `ssti.java-concat-quote` | query, body | `'.concat('` |
| `ssti.java-concat-dquote` | query, body | `".concat("` |
| `ssti.java-character-tostring` | query, body | `Character.toString(` |
| `ssti.el-header-index-quote` | query | `header['` |
| `ssti.el-header-index-dquote` | query | `header["` |
| `ssti.java-new-processbuilder` | query, body | `new ProcessBuilder(` |
| `ssti.java-scriptengine` | query, body | `ScriptEngineManager(` |
| `ssti.block-open` | query | `{%` |
| `ssti.block-print` | body | `{%print` |
| `ssti.block-print-sp` | body | `{% print` |

### `cmdi`

| Name | Where | Bytes |
|---|---|---|
| `cmdi.bin-sh` | query, body | `/bin/sh` |
| `cmdi.bin-bash` | query, body | `/bin/bash` |
| `cmdi.cmd-exe` | query, body | `cmd.exe` |
| `cmdi.cmd-slash-c` | query, body | `cmd /c` |
| `cmdi.powershell` | query, body | `powershell -` |
| `cmdi.subst-id` | query, body | `$(id)` |
| `cmdi.backtick-id` | query, body | `` `id` `` |
| `cmdi.subst-whoami` | query, body | `$(whoami)` |
| `cmdi.backtick-whoami` | query, body | `` `whoami` `` |
| `cmdi.and-whoami` | query, body | `&& whoami` |
| `cmdi.subst-curl` | query, body | `$(curl␣` |
| `cmdi.subst-wget` | query, body | `$(wget␣` |
| `cmdi.ifs` | query, body | `${IFS}` |
| `cmdi.dev-tcp` | query, body | `/dev/tcp/` |
| `cmdi.nc-exec` | query, body | `nc␣-e␣` |
| `cmdi.semi-whoami` | query, body | `;whoami` |
| `cmdi.semi-sp-whoami` | query, body | `; whoami` |
| `cmdi.pipe-whoami` | query, body | `\|whoami` |
| `cmdi.pipe-sp-whoami` | query, body | `\| whoami` |
| `cmdi.semi-uname` | query, body | `;uname -a` |
| `cmdi.semi-sp-uname` | query, body | `; uname -a` |
| `cmdi.pipe-uname` | query, body | `\|uname -a` |
| `cmdi.pipe-sp-uname` | query, body | `\| uname -a` |
| `cmdi.semi-wget` | query, body | `;wget␣` |
| `cmdi.semi-sp-wget` | query, body | `;␣wget␣` |
| `cmdi.pipe-wget` | query, body | `\|wget␣` |
| `cmdi.pipe-sp-wget` | query, body | `\|␣wget␣` |
| `cmdi.semi-curl` | query, body | `;curl␣` |
| `cmdi.semi-sp-curl` | query, body | `;␣curl␣` |
| `cmdi.pipe-curl` | query, body | `\|curl␣` |
| `cmdi.pipe-sp-curl` | query, body | `\|␣curl␣` |
| `cmdi.semi-ping` | query, body | `;ping -` |
| `cmdi.semi-sp-ping` | query, body | `; ping -` |
| `cmdi.pipe-ping` | query, body | `\|ping -` |
| `cmdi.pipe-sp-ping` | query, body | `\| ping -` |
| `cmdi.subst-open` | query | `$(` |
| `cmdi.semi-echo` | query, body | `;echo␣` |
| `cmdi.semi-sp-echo` | query | `;␣echo␣` |
| `cmdi.pipe-echo` | query, body | `\|echo␣` |
| `cmdi.amp-echo` | query, body | `&echo␣` |
| `cmdi.and-echo` | query, body | `&&echo` |
| `cmdi.backtick-echo` | query, body | `` `echo␣ `` |
| `cmdi.semi-id-semi` | query, body | `;id;` |
| `cmdi.semi-id-pipe` | query, body | `;id\|` |
| `cmdi.pipe-id-semi` | query, body | `\|id;` |
| `cmdi.pipe-id-pipe` | query, body | `\|id\|` |
| `cmdi.semi-id-sp` | query | `;id␣` |
| `cmdi.pipe-id-sp` | query | `\|id␣` |
| `cmdi.semi-id-amp` | query | `;id&` |
| `cmdi.pipe-id-amp` | query | `\|id&` |
| `cmdi.semi-id` | query-end | `;id` |
| `cmdi.semi-sp-id` | query-end | `;␣id` |
| `cmdi.pipe-id` | query-end | `\|id` |
| `cmdi.pipe-sp-id` | query-end | `\|␣id` |
| `cmdi.amp-whoami` | query, body | `&whoami` |
| `cmdi.amp-sp-whoami` | query, body | `& whoami` |
| `cmdi.amp-ipconfig` | query, body | `&ipconfig` |
| `cmdi.amp-sp-ipconfig` | query, body | `& ipconfig` |
| `cmdi.amp-ifconfig` | query, body | `&ifconfig` |
| `cmdi.amp-sp-ifconfig` | query, body | `& ifconfig` |
| `cmdi.amp-systeminfo` | query, body | `&systeminfo` |
| `cmdi.amp-sp-systeminfo` | query, body | `& systeminfo` |
| `cmdi.amp-tasklist` | query, body | `&tasklist` |
| `cmdi.amp-sp-tasklist` | query, body | `& tasklist` |
| `cmdi.amp-nslookup` | query, body | `&nslookup` |
| `cmdi.amp-sp-nslookup` | query, body | `& nslookup` |
| `cmdi.amp-certutil` | query, body | `&certutil` |
| `cmdi.amp-sp-certutil` | query, body | `& certutil` |
| `cmdi.amp-netstat` | query, body | `&netstat` |
| `cmdi.amp-sp-netstat` | query, body | `& netstat` |
| `cmdi.amp-schtasks` | query, body | `&schtasks` |
| `cmdi.amp-sp-schtasks` | query, body | `& schtasks` |
| `cmdi.amp-wmic` | query, body | `&wmic` |
| `cmdi.amp-sp-wmic` | query, body | `& wmic` |
| `cmdi.amp-bitsadmin` | query, body | `&bitsadmin` |
| `cmdi.amp-sp-bitsadmin` | query, body | `& bitsadmin` |
| `cmdi.amp-mshta` | query, body | `&mshta` |
| `cmdi.amp-sp-mshta` | query, body | `& mshta` |
| `cmdi.amp-regsvr32` | query, body | `&regsvr32` |
| `cmdi.amp-sp-regsvr32` | query, body | `& regsvr32` |
| `cmdi.amp-rundll32` | query, body | `&rundll32` |
| `cmdi.amp-sp-rundll32` | query, body | `& rundll32` |
| `cmdi.amp-net-user` | query, body | `&net user` |
| `cmdi.amp-sp-net-user` | query, body | `& net user` |
| `cmdi.amp-net-localgroup` | query, body | `&net localgroup` |
| `cmdi.amp-sp-net-localgroup` | query, body | `& net localgroup` |
| `cmdi.pipe-ipconfig` | query, body | `\|ipconfig` |
| `cmdi.pipe-sp-ipconfig` | query, body | `\| ipconfig` |
| `cmdi.pipe-systeminfo` | query, body | `\|systeminfo` |
| `cmdi.pipe-sp-systeminfo` | query, body | `\| systeminfo` |
| `cmdi.pipe-tasklist` | query, body | `\|tasklist` |
| `cmdi.pipe-sp-tasklist` | query, body | `\| tasklist` |
| `cmdi.pipe-certutil` | query, body | `\|certutil` |
| `cmdi.pipe-sp-certutil` | query, body | `\| certutil` |
| `cmdi.pipe-net-user` | query, body | `\|net user` |
| `cmdi.pipe-sp-net-user` | query, body | `\| net user` |
| `cmdi.amp-set` | query-end | `&set` |
| `cmdi.amp-sp-set` | query-end | `& set` |
| `cmdi.amp-hostname` | query-end | `&hostname` |
| `cmdi.amp-sp-hostname` | query-end | `& hostname` |
| `cmdi.amp-ver` | query-end | `&ver` |
| `cmdi.amp-sp-ver` | query-end | `& ver` |
| `cmdi.amp-dir` | query-end | `&dir` |
| `cmdi.amp-sp-dir` | query-end | `& dir` |
| `cmdi.amp-env` | query-end | `&env` |
| `cmdi.amp-sp-env` | query-end | `& env` |
| `cmdi.amp-pwd` | query-end | `&pwd` |
| `cmdi.amp-sp-pwd` | query-end | `& pwd` |
| `cmdi.amp-dir-arg` | query, body | `&dir␣` |
| `cmdi.amp-sp-dir-arg` | query, body | `& dir␣` |
| `cmdi.amp-type-arg` | query, body | `&type␣` |
| `cmdi.amp-sp-type-arg` | query, body | `& type␣` |
| `cmdi.amp-where-arg` | query, body | `&where␣` |
| `cmdi.amp-sp-where-arg` | query, body | `& where␣` |
| `cmdi.amp-ping-arg` | query, body | `&ping␣` |
| `cmdi.amp-sp-ping-arg` | query, body | `& ping␣` |
| `cmdi.amp-wget-arg` | query, body | `&wget␣` |
| `cmdi.amp-sp-wget-arg` | query, body | `& wget␣` |
| `cmdi.amp-curl-arg` | query, body | `&curl␣` |
| `cmdi.amp-sp-curl-arg` | query, body | `& curl␣` |
| `cmdi.amp-python-arg` | query, body | `&python␣` |
| `cmdi.amp-sp-python-arg` | query, body | `& python␣` |
| `cmdi.amp-perl-arg` | query, body | `&perl␣` |
| `cmdi.amp-sp-perl-arg` | query, body | `& perl␣` |
| `cmdi.amp-php-arg` | query, body | `&php␣` |
| `cmdi.amp-sp-php-arg` | query, body | `& php␣` |
| `cmdi.amp-bash-arg` | query, body | `&bash␣` |
| `cmdi.amp-sp-bash-arg` | query, body | `& bash␣` |
| `cmdi.amp-nc-arg` | query, body | `&nc␣` |
| `cmdi.amp-sp-nc-arg` | query, body | `& nc␣` |
| `cmdi.amp-attrib-arg` | query, body | `&attrib␣` |
| `cmdi.amp-sp-attrib-arg` | query, body | `& attrib␣` |
| `cmdi.amp-tree-arg` | query, body | `&tree␣` |
| `cmdi.amp-sp-tree-arg` | query, body | `& tree␣` |
| `cmdi.amp-arp-arg` | query, body | `&arp␣` |
| `cmdi.amp-sp-arp-arg` | query, body | `& arp␣` |
| `cmdi.amp-route-arg` | query, body | `&route␣` |
| `cmdi.amp-sp-route-arg` | query, body | `& route␣` |
| `cmdi.amp-net-arg` | query, body | `&net␣` |
| `cmdi.amp-sp-net-arg` | query, body | `& net␣` |
| `cmdi.amp-findstr` | query, body | `&findstr` |
| `cmdi.amp-sp-findstr` | query, body | `& findstr` |
| `cmdi.amp-powershell` | query, body | `&powershell` |
| `cmdi.amp-sp-powershell` | query, body | `& powershell` |
| `cmdi.amp-netsh` | query, body | `&netsh` |
| `cmdi.amp-sp-netsh` | query, body | `& netsh` |
| `cmdi.amp-icacls` | query, body | `&icacls` |
| `cmdi.amp-sp-icacls` | query, body | `& icacls` |
| `cmdi.amp-takeown` | query, body | `&takeown` |
| `cmdi.amp-sp-takeown` | query, body | `& takeown` |
| `cmdi.amp-nltest` | query, body | `&nltest` |
| `cmdi.amp-sp-nltest` | query, body | `& nltest` |
| `cmdi.amp-quser` | query, body | `&quser` |
| `cmdi.amp-sp-quser` | query, body | `& quser` |
| `cmdi.amp-qwinsta` | query, body | `&qwinsta` |
| `cmdi.amp-sp-qwinsta` | query, body | `& qwinsta` |
| `cmdi.amp-wevtutil` | query, body | `&wevtutil` |
| `cmdi.amp-sp-wevtutil` | query, body | `& wevtutil` |
| `cmdi.amp-uname` | query, body | `&uname` |
| `cmdi.amp-sp-uname` | query, body | `& uname` |
| `cmdi.amp-curl-exe` | query, body | `&curl.exe` |
| `cmdi.amp-sp-curl-exe` | query, body | `& curl.exe` |
| `cmdi.amp-where-exe` | query, body | `&where.exe` |
| `cmdi.amp-sp-where-exe` | query, body | `& where.exe` |
| `cmdi.amp-reg-query` | query, body | `&reg query` |
| `cmdi.amp-sp-reg-query` | query, body | `& reg query` |
| `cmdi.amp-reg-add` | query, body | `&reg add` |
| `cmdi.amp-sp-reg-add` | query, body | `& reg add` |
| `cmdi.amp-reg-save` | query, body | `&reg save` |
| `cmdi.amp-sp-reg-save` | query, body | `& reg save` |
| `cmdi.amp-sc-query` | query, body | `&sc query` |
| `cmdi.amp-sp-sc-query` | query, body | `& sc query` |
| `cmdi.amp-for` | query, body | `&for /` |
| `cmdi.amp-sp-for` | query, body | `& for /` |
| `cmdi.amp-sp-echo` | query, body | `& echo␣` |
| `cmdi.pipe-dir-arg` | query, body | `\|dir␣` |
| `cmdi.pipe-sp-dir-arg` | query, body | `\| dir␣` |
| `cmdi.pipe-type-arg` | query, body | `\|type␣` |
| `cmdi.pipe-sp-type-arg` | query, body | `\| type␣` |
| `cmdi.pipe-findstr` | query, body | `\|findstr` |
| `cmdi.pipe-sp-findstr` | query, body | `\| findstr` |
| `cmdi.pipe-powershell` | query, body | `\|powershell` |
| `cmdi.pipe-sp-powershell` | query, body | `\| powershell` |
| `cmdi.pipe-netsh` | query, body | `\|netsh` |
| `cmdi.pipe-sp-netsh` | query, body | `\| netsh` |

### `xxe`

| Name | Where | Bytes |
|---|---|---|
| `xxe.system-file-dquote` | query, body | `SYSTEM "file:` |
| `xxe.system-file-squote` | query, body | `SYSTEM 'file:` |
| `xxe.system-http-dquote` | query, body | `SYSTEM "http://` |
| `xxe.system-http-squote` | query, body | `SYSTEM 'http://` |
| `xxe.system-php-dquote` | query, body | `SYSTEM "php:` |
| `xxe.parameter-entity` | query, body | `<!ENTITY␣%␣` |
| `xxe.entity-decl` | query, body | `<!ENTITY␣` |
| `xxe.xinclude` | query, body | `<xi:include` |
| `xxe.system-root-dquote` | query, body | `SYSTEM "/` |
| `xxe.system-backslash-dquote` | query, body | `SYSTEM "\` |
| `xxe.system-drive-c-dquote` | query, body | `SYSTEM "c:` |
| `xxe.system-dot-dquote` | query, body | `SYSTEM ".` |
| `xxe.system-root-squote` | query, body | `SYSTEM '/` |
| `xxe.system-backslash-squote` | query, body | `SYSTEM '\` |
| `xxe.system-drive-c-squote` | query, body | `SYSTEM 'c:` |
| `xxe.system-dot-squote` | query, body | `SYSTEM '.` |

### `ssrf`

| Name | Where | Bytes |
|---|---|---|
| `ssrf.metadata-ipv4` | query, body | `169.254.169.254` |
| `ssrf.metadata-ipv6` | query, body | `fd00:ec2::254` |
| `ssrf.metadata-google` | query, body | `metadata.google.internal` |
| `ssrf.metadata-alibaba` | query, body | `100.100.100.200` |
| `ssrf.metadata-path-aws` | query, body | `/latest/meta-data` |
| `ssrf.metadata-path-gcp` | query, body | `/computeMetadata/` |
| `ssrf.scheme-gopher` | query, body | `gopher://` |
| `ssrf.scheme-dict` | query, body | `dict://` |
| `ssrf.scheme-file` | query, body | `file://` |
| `ssrf.loopback-ipv4` | query, body | `://127.0.0.1` |
| `ssrf.loopback-name` | query, body | `://localhost` |
| `ssrf.loopback-ipv6` | query, body | `://[::1]` |
| `ssrf.zero-address` | query, body | `://0.0.0.0` |
| `ssrf.loopback-decimal` | query, body | `://2130706433` |
| `ssrf.loopback-hex` | query, body | `://0x7f` |
| `ssrf.metadata-name-aws` | query, body | `://instance-data` |
| `ssrf.metadata-name-short` | query, body | `://metadata/` |
| `ssrf.scheme-jar` | query, body | `jar:http` |
| `ssrf.scheme-netdoc` | query, body | `netdoc:/` |

### `xss`

| Name | Where | Bytes |
|---|---|---|
| `xss.script-tag` | query, body | `<script` |
| `xss.js-scheme` | query | `javascript:` |
| `xss.iframe-tag` | query | `<iframe` |
| `xss.event-onerror` | query, body | `␣onerror=` |
| `xss.event-onload` | query, body | `␣onload=` |
| `xss.event-onmouseover` | query, body | `␣onmouseover=` |
| `xss.event-onfocus` | query, body | `␣onfocus=` |
| `xss.svg-onload` | query, body | `<svg/onload` |
| `xss.img-probe` | query, body | `<img src=x` |
| `xss.document-cookie` | query, body | `document.cookie` |
| `xss.meta-refresh` | query, body | `<meta http-equiv` |
| `xss.base-tag` | query, body | `<base href` |
| `xss.form-tag` | query | `<form` |
| `xss.object-tag` | query | `<object` |
| `xss.embed-tag` | query | `<embed` |
| `xss.anchor-href` | query | `<a href` |
| `xss.img-tag` | query | `<img␣` |
| `xss.style-tag` | query | `<style` |
| `xss.link-tag` | query | `<link␣` |
| `xss.svg-tag` | query | `<svg` |
| `xss.video-tag` | query | `<video` |
| `xss.audio-tag` | query | `<audio` |
| `xss.details-tag` | query | `<details` |
| `xss.input-tag` | query | `<input␣` |
| `xss.button-tag` | query | `<button` |
| `xss.body-tag` | query | `<body␣` |
| `xss.marquee-tag` | query | `<marquee` |
| `xss.math-tag` | query | `<math` |
| `xss.textarea-tag` | query | `<textarea` |
| `xss.attr-break-dquote` | query | `"><` |
| `xss.attr-break-quote` | query | `'><` |
| `xss.entity-script` | query, body | `&lt;script` |
| `xss.entity-dec-script` | query, body | `&#60;script` |
| `xss.entity-hex-script` | query, body | `&#x3c;script` |
| `xss.close-tag` | query | `</` |
| `xss.bold-tag` | query | `<b>` |
| `xss.italic-tag` | query | `<i>` |
| `xss.underline-tag` | query | `<u>` |
| `xss.strike-tag` | query | `<s>` |
| `xss.paragraph-tag` | query | `<p>` |
| `xss.h1-tag` | query | `<h1` |
| `xss.h2-tag` | query | `<h2` |
| `xss.h3-tag` | query | `<h3` |
| `xss.div-tag` | query | `<div` |
| `xss.span-tag` | query | `<span` |
| `xss.break-tag` | query | `<br` |
| `xss.rule-tag` | query | `<hr` |
| `xss.em-tag` | query | `<em>` |
| `xss.strong-tag` | query | `<strong` |
| `xss.table-tag` | query | `<table` |
| `xss.font-tag` | query | `<font` |
| `xss.center-tag` | query | `<center` |
| `xss.pre-tag` | query | `<pre>` |
| `xss.plaintext-tag` | query | `<plaintext` |
| `xss.xmp-tag` | query | `<xmp` |
| `xss.blink-tag` | query | `<blink` |

### `scanner`

| Name | Where | Bytes |
|---|---|---|
| `scanner.sqlmap` | ua | `sqlmap` |
| `scanner.nikto` | ua | `Nikto` |
| `scanner.nmap-nse` | ua | `Nmap Scripting Engine` |
| `scanner.masscan` | ua | `masscan` |
| `scanner.zgrab` | ua | `zgrab` |
| `scanner.wpscan` | ua | `WPScan` |
| `scanner.nuclei` | ua | `Nuclei` |
| `scanner.dirbuster` | ua | `DirBuster` |
| `scanner.gobuster` | ua | `gobuster` |
| `scanner.ffuf` | ua | `Fuzz Faster U Fool` |
| `scanner.feroxbuster` | ua | `feroxbuster` |
| `scanner.wfuzz` | ua | `Wfuzz` |
| `scanner.arachni` | ua | `Arachni` |
| `scanner.whatweb` | ua | `WhatWeb` |
| `scanner.openvas` | ua | `OpenVAS` |
| `scanner.nessus` | ua | `Nessus` |
| `scanner.acunetix` | ua | `Acunetix` |
| `scanner.netsparker` | ua | `Netsparker` |
| `scanner.w3af` | ua | `w3af.org` |
| `scanner.havij` | ua | `Havij` |
| `scanner.hydra` | ua | `(Hydra)` |
| `scanner.trace` | method | `TRACE` |
| `scanner.track` | method | `TRACK` |

### `secretfile`

| Name | Where | Bytes |
|---|---|---|
| `secretfile.dotenv` | path | `/.env` |
| `secretfile.git` | path | `/.git` |
| `secretfile.svn` | path | `/.svn/` |
| `secretfile.hg` | path | `/.hg/` |
| `secretfile.ds-store` | path | `/.DS_Store` |
| `secretfile.htpasswd` | path | `/.htpasswd` |
| `secretfile.htaccess` | path | `/.htaccess` |
| `secretfile.aws-dir` | path | `/.aws/` |
| `secretfile.ssh-dir` | path, query, body | `/.ssh/` |
| `secretfile.id-rsa` | path, query, body | `/id_rsa` |
| `secretfile.bash-history` | path | `/.bash_history` |
| `secretfile.npmrc` | path | `/.npmrc` |
| `secretfile.wp-config-suffix` | path | `/wp-config.php.` |
| `secretfile.wp-config-tilde` | path | `/wp-config.php~` |
| `secretfile.wp-config-swp` | path | `/.wp-config.php.swp` |
| `secretfile.wp-config-bak` | path | `/wp-config.bak` |
| `secretfile.wp-config-old` | path | `/wp-config.old` |
| `secretfile.wp-config-txt` | path | `/wp-config.txt` |
| `secretfile.php-bak` | path | `.php.bak` |
| `secretfile.php-old` | path | `.php.old` |
| `secretfile.php-save` | path | `.php.save` |
| `secretfile.php-swp` | path | `.php.swp` |
| `secretfile.php-tilde` | path | `.php~` |
| `secretfile.web-config-bak` | path | `/web.config.bak` |
| `secretfile.web-config-old` | path | `/web.config.old` |
| `secretfile.sql-backup` | path | `/backup.sql` |
| `secretfile.sql-dump` | path | `/dump.sql` |
| `secretfile.sql-database` | path | `/database.sql` |
| `secretfile.sql-db` | path | `/db.sql` |
| `secretfile.backup-zip` | path | `/backup.zip` |
| `secretfile.backup-tar` | path | `/backup.tar.gz` |
| `secretfile.private-key-pem` | query, body | `privkey.pem` |
| `secretfile.ssl-private` | query, body | `/ssl/private/` |
| `secretfile.letsencrypt` | query, body | `/letsencrypt/` |
| `secretfile.web-config` | query | `web.config` |
| `secretfile.applicationhost-config` | query | `applicationhost.config` |
| `secretfile.machine-config` | query | `machine.config` |
| `secretfile.appsettings-json` | query | `appsettings.json` |
| `secretfile.htpasswd` | query | `/.htpasswd` |
| `secretfile.dot-key` | query-end | `.key` |
| `secretfile.dot-pem` | query-end | `.pem` |
| `secretfile.dot-pfx` | query-end | `.pfx` |
| `secretfile.dot-p12` | query-end | `.p12` |
| `secretfile.dot-jks` | query-end | `.jks` |
| `secretfile.dot-kdbx` | query-end | `.kdbx` |
| `secretfile.dot-ppk` | query-end | `.ppk` |

### `nosql`

| Name | Where | Bytes |
|---|---|---|
| `nosql.bracket-ne` | query, body | `[$ne]` |
| `nosql.bracket-gt` | query, body | `[$gt]` |
| `nosql.bracket-gte` | query, body | `[$gte]` |
| `nosql.bracket-lt` | query, body | `[$lt]` |
| `nosql.bracket-lte` | query, body | `[$lte]` |
| `nosql.bracket-nin` | query, body | `[$nin]` |
| `nosql.bracket-regex` | query, body | `[$regex]` |
| `nosql.bracket-where` | query, body | `[$where]` |
| `nosql.bracket-exists` | query, body | `[$exists]` |
| `nosql.bracket-expr` | query, body | `[$expr]` |
| `nosql.key-ne` | query, body | `"$ne"` |
| `nosql.key-gt` | query, body | `"$gt"` |
| `nosql.key-gte` | query, body | `"$gte"` |
| `nosql.key-lt` | query, body | `"$lt"` |
| `nosql.key-lte` | query, body | `"$lte"` |
| `nosql.key-nin` | query, body | `"$nin"` |
| `nosql.key-regex` | query, body | `"$regex"` |
| `nosql.key-where` | query, body | `"$where"` |
| `nosql.key-exists` | query, body | `"$exists"` |
| `nosql.key-expr` | query, body | `"$expr"` |
| `nosql.js-tautology` | query, body | `' \|\| '1'=='1` |

### `ldap`

| Name | Where | Bytes |
|---|---|---|
| `ldap.star-close-open` | query, body | `*)(` |
| `ldap.star-close-twice` | query, body | `*))` |
| `ldap.close-open-or` | query, body | `)(\|` |
| `ldap.close-open-and` | query, body | `)(&` |
| `ldap.close-uid` | query, body | `)(uid=` |
| `ldap.close-cn` | query, body | `)(cn=` |
| `ldap.close-mail` | query, body | `)(mail=` |
| `ldap.close-objectclass` | query, body | `)(objectClass=` |
| `ldap.close-samaccountname` | query, body | `)(sAMAccountName=` |
| `ldap.close-userpassword` | query, body | `)(userPassword` |

### `xpath`

| Name | Where | Bytes |
|---|---|---|
| `xpath.tautology-empty` | query, body | `' or ''='` |
| `xpath.count-root` | query, body | `count(/` |
| `xpath.string-length` | query, body | `string-length(` |
| `xpath.substring-name` | query, body | `substring(name(` |
| `xpath.name-root` | query, body | `name(/` |
| `xpath.child-node` | query, body | `child::node()` |
| `xpath.position-eq` | query, body | `position()=` |
| `xpath.ancestor-axis` | query, body | `ancestor::` |
| `xpath.following-sibling` | query, body | `following-sibling::` |
| `xpath.text-node` | query, body | `/text()` |

### `rfi`

| Name | Where | Bytes |
|---|---|---|
| `rfi.include-http` | query | `include=http://` |
| `rfi.include-https` | query | `include=https://` |
| `rfi.template-http` | query | `template=http://` |
| `rfi.template-https` | query | `template=https://` |
| `rfi.path-http` | query | `_path=http://` |
| `rfi.path-https` | query | `_path=https://` |
| `rfi.root-http` | query | `_root=http://` |
| `rfi.root-https` | query | `_root=https://` |
| `rfi.value-http-digit-0` | query | `=http://0` |
| `rfi.value-https-digit-0` | query | `=https://0` |
| `rfi.value-http-digit-1` | query | `=http://1` |
| `rfi.value-https-digit-1` | query | `=https://1` |
| `rfi.value-http-digit-2` | query | `=http://2` |
| `rfi.value-https-digit-2` | query | `=https://2` |
| `rfi.value-http-digit-3` | query | `=http://3` |
| `rfi.value-https-digit-3` | query | `=https://3` |
| `rfi.value-http-digit-4` | query | `=http://4` |
| `rfi.value-https-digit-4` | query | `=https://4` |
| `rfi.value-http-digit-5` | query | `=http://5` |
| `rfi.value-https-digit-5` | query | `=https://5` |
| `rfi.value-http-digit-6` | query | `=http://6` |
| `rfi.value-https-digit-6` | query | `=https://6` |
| `rfi.value-http-digit-7` | query | `=http://7` |
| `rfi.value-https-digit-7` | query | `=https://7` |
| `rfi.value-http-digit-8` | query | `=http://8` |
| `rfi.value-https-digit-8` | query | `=https://8` |
| `rfi.value-http-digit-9` | query | `=http://9` |
| `rfi.value-https-digit-9` | query | `=https://9` |
| `rfi.value-ftp` | query, body | `=ftp://` |
| `rfi.value-unc` | query | `=\\` |
| `rfi.scheme-data` | query, body | `data://` |
| `rfi.data-text-plain` | query | `data:text/plain` |
| `rfi.mosconfig-path` | query | `mosConfig_absolute_path=` |
| `rfi.globals-array` | query | `GLOBALS[` |
| `rfi.server-document-root` | query | `_SERVER[DOCUMENT_ROOT]` |

### `deser`

| Name | Where | Bytes |
|---|---|---|
| `deser.java-base64-object` | query, body | `rO0ABXN` |
| `deser.java-base64-class` | query, body | `rO0ABXI` |
| `deser.java-base64-array` | query, body | `rO0ABXU` |
| `deser.java-stream-magic` | body | the four bytes `AC ED 00 05` (hex) |
| `deser.java-commons-collections` | query, body | `org.apache.commons.collections` |
| `deser.java-jdbcrowset` | query, body | `com.sun.rowset.JdbcRowSetImpl` |
| `deser.java-templatesimpl` | query, body | `TemplatesImpl` |
| `deser.java-runtime` | query, body | `java.lang.Runtime` |
| `deser.java-processbuilder` | query, body | `java.lang.ProcessBuilder` |
| `deser.ysoserial` | query, body | `ysoserial` |
| `deser.dotnet-binaryformatter` | query, body | `AAEAAAD/////` |
| `deser.dotnet-objectdataprovider` | query, body | `ObjectDataProvider` |
| `deser.dotnet-process` | query, body | `System.Diagnostics.Process` |
| `deser.dotnet-typeconfuse` | query, body | `TypeConfuseDelegate` |
| `deser.dotnet-xamlreader` | query, body | `System.Windows.Markup.XamlReader` |
| `deser.php-incomplete-class` | query, body | `__PHP_Incomplete_Class` |
| `deser.yaml-python-object` | query, body | `!!python/object` |
| `deser.yaml-ruby-object` | query, body | `!ruby/object` |
| `deser.php-object-0` | query, body | `":0:{` |
| `deser.php-object-1` | query, body | `":1:{` |
| `deser.php-object-2` | query, body | `":2:{` |
| `deser.php-object-3` | query, body | `":3:{` |
| `deser.php-object-4` | query, body | `":4:{` |
| `deser.php-object-5` | query, body | `":5:{` |
| `deser.php-object-6` | query, body | `":6:{` |
| `deser.php-object-7` | query, body | `":7:{` |
| `deser.php-object-8` | query, body | `":8:{` |
| `deser.php-object-9` | query, body | `":9:{` |

### `webshell`

| Name | Where | Bytes |
|---|---|---|
| `webshell.upload-php` | body | `.php" content-type` |
| `webshell.upload-php5` | body | `.php5" content-type` |
| `webshell.upload-phtml` | body | `.phtml" content-type` |
| `webshell.upload-phar` | body | `.phar" content-type` |
| `webshell.upload-jsp` | body | `.jsp" content-type` |
| `webshell.upload-jspx` | body | `.jspx" content-type` |
| `webshell.upload-asp` | body | `.asp" content-type` |
| `webshell.upload-aspx` | body | `.aspx" content-type` |
| `webshell.upload-ashx` | body | `.ashx" content-type` |
| `webshell.upload-asmx` | body | `.asmx" content-type` |
| `webshell.upload-cgi` | body | `.cgi" content-type` |
| `webshell.upload-php-jpg` | body | `.php.jpg" content-type` |
| `webshell.upload-php-png` | body | `.php.png" content-type` |
| `webshell.upload-php-gif` | body | `.php.gif" content-type` |
| `webshell.upload-htaccess` | body | `.htaccess" content-type` |
| `webshell.upload-user-ini` | body | `.user.ini" content-type` |
| `webshell.upload-web-config` | body | `web.config" content-type` |
| `webshell.php-open-tag` | query, body | `<?php` |
| `webshell.page-directive` | body | `<%@ page` |
| `webshell.jsp-scriptlet` | body | `<jsp:scriptlet` |
| `webshell.php-eval-input` | query, body | `eval($_` |
| `webshell.php-assert-input` | query, body | `assert($_` |
| `webshell.php-system-input` | query, body | `system($_` |
| `webshell.php-passthru-input` | query, body | `passthru($_` |
| `webshell.php-shell-exec-input` | query, body | `shell_exec($_` |
| `webshell.php-eval-base64` | query, body | `eval(base64_decode(` |
| `webshell.php-eval-gzinflate` | query, body | `eval(gzinflate(` |
| `webshell.asp-eval-request` | query, body | `eval request(` |
| `webshell.java-runtime-exec` | query, body | `getRuntime().exec(` |
| `webshell.wscript-shell` | query, body | `WScript.Shell` |
| `webshell.name-c99` | path | `/c99.php` |
| `webshell.name-r57` | path | `/r57.php` |
| `webshell.name-wso` | path | `/wso.php` |
| `webshell.name-b374k` | path | `/b374k` |
| `webshell.name-shell-php` | path | `/shell.php` |
| `webshell.name-cmd-php` | path | `/cmd.php` |
| `webshell.name-cmd-jsp` | path | `/cmd.jsp` |
| `webshell.name-cmd-asp` | path | `/cmd.asp` |
| `webshell.name-webshell` | path | `/webshell` |

## Category notes and false positives

Two more files of `testdata` are read by the front door's own test (`internal/frontdoor/refused_test.go`), with the value shapes the matcher alone does not judge. `refused.txt` is the set of requests the rule part goes on refusing: the lines of `indicators.txt` and `folded.txt` and a request in the query and in a form body for each form the categories name, each read with its body in windows of every size and in four other spellings. `ordinary.txt` is what a person types and an API client sends (sentences, messages that name a command or an SQL word in passing, search phrases, names, addresses, dates, numbers, URLs, file names, JSON documents, Markdown, text in twenty languages, and rich text for a body); each line is sent as a query value, a form field, a JSON string and a body of plain text, and none is refused.

`benign.txt` in `testdata` produces zero hits. That is a floor, not a promise: it is 100 ordinary requests, 31 of them written to resemble the six newer families (JSON with `$` keys, directory search text, serialized-looking data, uploads of images and PDFs), and 6 written next to the quote-comment, separator and any-header patterns (`;id=` and `&echo=` as query names, `--` in prose, ordinary Cookie, Referer, Authorization and X-Api-Version values). The notes below are the false positives known in advance. Read them against what your site accepts.

**`sqli` — SQL injection.** Query and body. Covers the statement shapes common to all six engines in SPEC section 9 (`union select`, quoted tautologies, stacked `; drop table`), and names that belong to one engine: `information_schema` and `load_file(` (MySQL, MariaDB, PostgreSQL), `pg_sleep(` (PostgreSQL), `waitfor delay` and `xp_cmdshell` (SQL Server), `sqlite_master` (SQLite), `dbms_pipe.receive_message` and `utl_inaddr.` (Oracle).
- A site where people post SQL text (a database forum, a support desk for a database product, a query console) will hit most of this category in the body.
- A quote followed by `or true`, `or false`, `and true` or `and false` is a condition that no longer depends on the value. The quote must come first: `true or false` in prose does not hit, and neither does `'yes' or 'no'`.
- `union select` is also English: "trade union select committee", in any capitalization and across a line break. A search box on a news or politics site can hit it.
- `sqli.inline-comment` (`/**/`) is query only, because an empty comment is normal in posted CSS and JavaScript.
- A quote right before a line comment (`'--`, `')--`, `';--`) is how an injected value ends the statement. A body that quotes a command-line flag (`'--force'`) hits `sqli.quote-comment-body`. `'#` and `'/*` are query only, because `href='#'` and JavaScript comments are normal in posted markup.
- `'='` is one quoted value compared with another (`'1'='1`, `'a'='a`), in the query only. A search for quoted words (`'cat' and 'dog'`) does not hit; `' and (select` and `' or (select` are the same test written with a subquery.

**`traversal` — path traversal and local file inclusion.** Path, query and body. In the path, one `/../` is enough: a browser resolves dot segments before it sends, so a path that still has one was written by hand. In the query and body the pattern is two levels (`../../`), because one level is an ordinary relative link. Also the file names every traversal probe asks for (`/etc/passwd`, `win.ini`, `WEB-INF/`), the zero byte, and the stream wrappers used for file inclusion (`php://` and the like).
- A rich-text body with relative links two levels deep (`../../images/a.png`) hits `traversal.dotdot-slash-twice-body`.
- A body or query that discusses system files by name hits `etc-passwd` and the others.
- A `..` segment with a space after it, between two separators (`/.. /`, `\.. \`, and the two mixed forms), is the same segment to a system that drops the space at the end of a name. Query and body. An ellipsis in a sentence (`Thanks... / see you`) has no separator before it and does not hit.
- In the query one `..` segment between two separators (`/../`, `\..\`, and the two mixed forms) is a pattern too: a relative link starts with `../` and has no separator before it, so `?next=../reports/q3.html` does not hit. These four are query only, because a posted error report can carry an unresolved source path.

**`ssi` — Server Side Includes.** Query and body. The `exec`, `include` and `echo` directives. SPEC section 18 says an include that only returns a file is not a case by itself; the directive arriving *in a request* is still not something a visitor sends.
- A site whose editors write SSI pages through a web form will hit this in the body.

**`ssti` — server-side template injection.** Query and body, and the Log4j lookups (`${jndi:`, and the `${lower:`, `${upper:`, `${::-`, `${${`, `${env:` forms that spell it in pieces) in every request header, because Log4j logs whichever header the application logs. Arithmetic probes (`{{7*7}}` and its forms in other template languages), and the object-walking names used to leave a template sandbox (`__class__`, `__subclasses__`, `constructor.constructor`). Plain `{{` is not a pattern: mail-merge and front-end templates use it all day.
- A site where people post Python code will hit the `py-` patterns.
- A template editor that stores Velocity or Twig source will hit `velocity-set` or `twig-self`.

**`cmdi` — command injection.** Query and body. Shell paths (`/bin/sh`, `cmd.exe`), command substitution around a probe word (`$(id)`, `` `whoami` ``), and a probe word straight after a separator (`;whoami`, `| uname -a`, `; curl `).
- `$(` is query only: posted JavaScript uses it. `;id` and `|id` are patterns only with what follows them (`;id;`, `|id|`, `;id `, `;id&`), because a pattern cannot be tied to the end of a value and a bare `;id` would match `;identity`. A query whose last value ends in `;id` is not caught.
- A value that names a field or a command in backquotes (`` `id` ``, `` `whoami` ``) hits the substitution patterns: the same bytes run the command on a command line, and nothing around them tells the two apart. A table whose column is called Type (`| Type | Default |`) does not hit `pipe-sp-type-arg`: the command has no argument there.
- A site where people post shell scripts or command lines (documentation with a feedback form, a support desk, a paste service) will hit this category in the body. `/bin/bash` in a posted script's first line is the usual one.

**`xxe` — XML external entities.** Query and body. An entity or document type with a `SYSTEM` identifier that is a file, a stream wrapper or a URL; a parameter entity; XInclude. Plain `<!DOCTYPE` and plain `<!ENTITY` are not patterns: uploaded SVG and office files carry them.
- A `SYSTEM` identifier that is a local path is a pattern as well: one that starts with `/`, `\`, `c:` or `.`. A document type that names its DTD by a bare file name (`SYSTEM "order.dtd"`) does not hit.
- `xxe.system-http-dquote` and `-squote` hit a legitimate document that names its DTD by URL. cXML purchase orders do exactly that (`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/...">`). A site that receives cXML or a similar format must set those two patterns to `alert_only`.

**`ssrf` — server-side request forgery indicators.** Query and body. Cloud metadata addresses, names (`instance-data`, `metadata`) and paths, loopback written as a URL host in the usual spellings, and the schemes `gopher://`, `dict://`, `file://`, `jar:` before a URL and `netdoc:`. The other spellings of a local address (`127.1`, a decimal, octal or hexadecimal number, an IPv4 address carried in an IPv6 one, a name and password before the host) have no list: the front-door rule `ssrf.local-host` reads the host of a URL as the address it names (SPEC section 6.5). A URL of a private network (`http://10.0.0.5/`) is matched in the query only, by the `rfi` digit patterns: a site may be handed the address of a neighbour in a form. This is the request-side half only. The refusal that counts is the egress rule the agent installs in advance (SPEC section 9), which does not depend on a pattern.
- A development or staging site whose sign-in flow redirects to `http://localhost:3000` hits `ssrf.loopback-name-query`.
- A site that documents cloud metadata, and takes comments, hits the metadata patterns in the body.
- `{%` opens a statement block in Jinja, Twig, Liquid and Django templates. Query only: a template editor posts it in its body. The print statement (`{%print`, `{% print`) is matched in the body as well.
- The Java names are matched as a call, not as a word: `forName('`, `getMethod("`, `loadClass('`, `.getClass()`, `getRuntime()`, `new ProcessBuilder(`, `ScriptEngineManager(`, and the type reference `T(java.`. A search for `ClassLoader` or `forName`, and a posted stack trace (`Class.forName(Class.java:375)`), do not hit. A site where people post Java source will hit them in the body.

**`xss` — cross-site scripting on the way in.** Query and body. `<script`, event attributes written with the leading space they have inside a tag (`␣onerror=`), and common probe shapes. The patterns for `javascript:` and `<iframe` are query only.
- What a site that takes rich text gets by default. In the query every tag is refused: a link has no reason to carry markup. In a body the formatting an editor posts is forwarded (paragraphs, emphasis, headings, lists, tables, links, images, code), and the markup that runs or loads something is refused by the rule `xss.active-markup` (SPEC section 6.5), which is judged in the front door and not by a pattern: a script element, an event handler on any element, a `javascript:`, `vbscript:` or `data:text/html` URL in any attribute, and `iframe`, `frame`, `object`, `embed`, `applet`, `form`, `base`, `link` and `meta` with the attribute that makes them load or post (`src`, `data`, `action`, `href`, `http-equiv`). A pack can arm the rule `alert_only`, or except it on the path of a page where an editor embeds a video or builds a form; it cannot be narrowed to one element.
- `<script` is matched in any case (`<SCRIPT`, `<Script`). A content system where signed-in editors save HTML will hit `xss.script-tag-body` and the event attributes whenever a page embeds a script. This is the most likely false positive in the pack. Set the `xss.*-body` patterns to `alert_only` on such a site, or sign a rule part without them.
- `␣onload=` needs the space, so `?onload=initMap` on a script URL does not hit.
- `"><` and `'><` are a quote that ends an attribute followed by a new tag, whatever the tag is. Query only: posted markup has them between any two tags.
- Markup in the query string: a closing tag (`</`) and the plain formatting and layout tags (`<b>`, `<i>`, `<h1`, `<div`, `<span`, `<table` and the like). Query only: a form that takes formatted text posts them in its body, and a link has no reason to carry them. A comparison typed into a search box (`a < b and b > c`) does not hit.
- `&lt;script`, `&#60;script` and `&#x3c;script` are a script tag written as character references, which a parser on the server turns back into the tag. Query and body. A site where people post escaped HTML source will hit them in the body.

**`scanner` — known scanner user agents.** `User-Agent` only. The default product token of common scanning tools.
- These are trivially changed by whoever runs the tool. A hit says an unmodified tool was pointed at the site; no hit says nothing.
- Your own authorized scan hits too. Either scan from a source you accept being rejected, or set the pattern for your tool to `alert_only` for the test window with a new pack.

**`secretfile` — requests for backup and secret files.** Path only. Dot files and directories that hold secrets (`/.env`, `/.git`, `/.ssh/`), editor and backup copies of configuration (`/wp-config.php.` followed by anything, `.php.bak`, `/web.config.bak`), and the dump names probes try first (`/backup.sql`, `/dump.sql`). The scheduled check in SPEC section 12 is the other half: it finds such a file when it really is servable.
- Patterns match anywhere in the path. `/guides/database.sql-format.pdf` hits `secretfile.sql-database-path`, and a site that really publishes `/backup.zip` hits `backup-zip`.
- `/.git` also covers `/.gitignore` and `/.github/`. A site that serves those on purpose is rare; `/.well-known/` is not matched.
- Paths are matched in any case: `/.ENV` hits `secretfile.dotenv-path`, which is what IIS needs, where the file system does not tell them apart. On a site with case-sensitive paths, `/Backup.zip` hits `backup-zip` the same as `/backup.zip`.

**`nosql` — NoSQL (MongoDB-style) operator injection.** Query and body. A query operator arriving where a plain value belongs, in the two spellings a request can carry it: as a bracketed parameter name (`pin[$ne]=`, which PHP, Express and Rails turn into a nested object) and as a JSON key (`"$ne"`). The operators are the comparison and evaluation ones that change what a lookup matches: `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$nin`, `$regex`, `$where`, `$exists`, `$expr`. Also the JavaScript tautology used inside `$where`.
- Not patterns, because ordinary JSON carries them: `$in`, `$eq`, `$and`, `$or`, `$set`, and every `$` key that is not a query operator (`$schema`, `$ref`, `$id`, `$oid`, `$date`, `$type`, `$values`, OData's `$top` and `$filter`).
- An API that takes MongoDB-style filters from its own clients on purpose (Strapi `filters[price][$gt]=10`, Feathers, a `/query` endpoint that passes a filter through) hits this category on every such request. Set the operators it accepts to `alert_only` there.
- The JSON key is matched with its quotes and nothing after them, so `"$ne":` and `"$ne" :` both hit, and so does the text `"$ne"` quoted in a posted article about MongoDB.

**`ldap` — LDAP filter injection.** Query and body. A value that closes the filter it was placed in and opens another: `*)(`, `)(|`, `)(&`, `*))`, and `)(` followed by an attribute a directory lookup is usually steered to (`uid`, `cn`, `mail`, `objectClass`, `sAMAccountName`, `userPassword`). One whole filter in a value is not a pattern: `(cn=John Smith)` and `(objectClass=person)` pass.
- A directory administration page where an operator types a compound filter (`(&(objectClass=user)(cn=a*))`) hits `ldap.close-cn` or its neighbours.
- `*)(` is also a regular expression (`(a*)(b)`) and arithmetic written without spaces. A site where people post regular expressions or code hits it in the body.

**`xpath` — XPath injection.** Query and body. The empty-string tautology (`' or ''='`), and the functions and axes a blind probe uses to walk a document: `count(/`, `string-length(`, `substring(name(`, `name(/`, `child::node()`, `position()=`, `ancestor::`, `following-sibling::`, `/text()`.
- The quoted tautology `' or '1'='1` is the same bytes in SQL and XPath; it is reported under `sqli.tautology-quoted`.
- `//*` and a bare `//` are not patterns: URLs with a wildcard host (`https://*.example.org`) and code comments carry them.
- A site that stores XPath or XSLT on purpose (a scraper configuration, a document-conversion service, a forum about XML) hits this category.

**`rfi` — remote file inclusion.** Mostly query. A pattern cannot say "a parameter whose value is a URL on another site", so this category is narrower than that: a parameter value that is a URL with a numeric host (`=http://` followed by a digit, both schemes), an FTP URL or a UNC path as a value, the `data:` wrapper, a URL in a parameter whose name ends in `include`, `template`, `_path` or `_root`, and the parameter names old PHP inclusion probes set (`mosConfig_absolute_path=`, `GLOBALS[`, `_SERVER[DOCUMENT_ROOT]`). The `php://`, `phar://`, `zip://` and `expect://` wrappers are in `traversal`.
- **Not covered:** a URL with a host *name* in a parameter with an ordinary name (`?page=http://other.example/x.txt`). `page=`, `file=` and `url=` followed by a URL are everyday requests (`profile=https://...`, `redirect_to=https://...`, an analytics beacon), so they are not patterns. The control for that request is the egress rule in SPEC section 9: the site may not fetch from a host that is not on its list.
- `=http://` and a digit also hits a host name that starts with a digit (`?u=https://1drv.ms/...`, `?next=https://3d.example.org/`), and any feature that takes an address by IP (a webhook to `http://10.0.0.5/hook` given in a query). It is query only, so a JSON or form body with such a URL does not hit.
- `data://` hits in the body too. `data:text/plain` is query only; `data:image/png;base64,` is not a pattern anywhere.
- A parameter name is matched as the end of a name: `base_path=`, `doc_root=` and `noinclude=` are covered by `_path=`, `_root=` and `include=`, and only when the value starts with `http://` or `https://`.

**`deser` — insecure deserialization markers.** Query and body. The marks a serialized object carries, not anything that an object does when it is read:
- Java: the stream header in base64 followed by an object, class or array tag (`rO0ABXN`, `rO0ABXI`, `rO0ABXU`), the same header as four raw bytes in a body, and class names that have no reason to be in a request (`org.apache.commons.collections`, `com.sun.rowset.JdbcRowSetImpl`, `TemplatesImpl`, `java.lang.Runtime`, `java.lang.ProcessBuilder`).
- .NET: the `BinaryFormatter` header in base64 (`AAEAAAD/////`) and the type names `ObjectDataProvider`, `System.Diagnostics.Process`, `TypeConfuseDelegate`, `System.Windows.Markup.XamlReader`.
- PHP: the end of an object header, `":N:{` for a property count `N` of 0 to 9 (`O:7:"Fixture":0:{`), and `__PHP_Incomplete_Class`. A serialized array (`a:2:{s:4:"name";...}`) has no such bytes and passes; WordPress posts those in its own forms.
- YAML object tags for Python and Ruby, and the name of the public tool that generates test objects (`ysoserial`).

False positives:
- **A Java application that really exchanges serialized objects with its clients** hits `java-base64-*` or `java-stream-magic` on every such request: JSF with client-side state saving posts `javax.faces.ViewState=rO0AB...`, and old RMI-over-HTTP and `application/x-java-serialized-object` endpoints post the raw stream. Set those ids to `alert_only` for such a site, and treat the endpoint itself as the finding.
- ASP.NET `__VIEWSTATE` starts `/wEP` and is not a pattern. `"$type"` (Json.NET) and `"@type"` / `"@class"` (JSON-LD, Jackson) are not patterns either: ordinary APIs send them.
- A PHP object with ten or more properties is not matched by `php-object-N`; an object nested in an array is, because every object header ends the same way.
- A site where people post Java or C# source or stack traces hits the class names in the body (`java.lang.Runtime` appears in many traces).
- Python pickle has no pattern: its marks in base64 are too short to tell from any other base64.

**`webshell` — web shell upload and use.** Body, query and path. Three kinds of indicator:
- *The uploaded file name.* In a multipart body, a file name that ends in a server-side script extension, matched as the closing quote of `filename="..."` followed by the `Content-Type` line of the part (`.php" content-type`; the line break between them is folded to the space). Extensions: `.php`, `.php5`, `.phtml`, `.phar`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.ashx`, `.asmx`, `.cgi`, the double extensions `.php.jpg`, `.php.png`, `.php.gif`, and the configuration files that make an upload directory run scripts (`.htaccess`, `.user.ini`, `web.config`).
- *The uploaded content.* `<?php`, a JSP or ASP.NET page directive (`<%@ page`), `<jsp:scriptlet`, and the calls a script that runs request input is built from (`eval($_`, `system($_`, `eval(base64_decode(`, `getRuntime().exec(`, `WScript.Shell`). These are fragments; the corpus holds no working script.
- *The request for it afterwards.* Path names of widely used shells and the names probes try (`/c99.php`, `/r57.php`, `/wso.php`, `/b374k`, `/shell.php`, `/cmd.php`, `/cmd.jsp`, `/cmd.asp`, `/webshell`).

False positives:
- **A site whose editors upload code on purpose** (a WordPress plugin or theme uploaded as loose `.php` files, a deployment form, a code-hosting or paste service) hits the file-name and content patterns. A plugin uploaded as a `.zip` does not. Set the ids to `alert_only` for the upload path's site, or rely on the file-system signals in SPEC section 9, which see a new script in a web directory however it arrived.
- `<?php` and `eval($_` in a posted article, a support ticket or a code review comment hit in the body.
- The file-name patterns need the part's `Content-Type` line straight after `filename="..."`, which is what every browser and common client sends. A client that puts another parameter after `filename`, or sends no `Content-Type` for the part, is not matched; the content patterns and the file-system signals still apply. An image is recognized by nothing here: `photo.jpg` holding `<?php` hits `php-open-tag` only.
- `/cmd.asp` also covers `/cmd.aspx`, and `/webshell` covers any path that starts a segment with that word, including a product page about one.
- The shell names are trivially changed. A hit says a default name was requested; no hit says nothing.

## What this pack does not do

- **Case outside ASCII.** Folding is ASCII only. A full-width or otherwise non-ASCII letter that a database or a template engine later treats as its ASCII twin is not folded.
- **A comment longer than 64 bytes, or one that never closes.** It stays in the copy as written, so `union/*` + 80 bytes + `*/select` passes the pattern. The operating-system signals in SPEC section 9 (a shell, a new file, a forbidden statement in an audit log) do not depend on spelling and still open the case.
- **Other comment styles.** Only `/*...*/` is folded. `--` and `#` to the end of a line are not.
- **Default admin paths** (section 18) are not in this file. They need their own indicators and their own corpus lines.
- **A tag with attributes none of which has a value, for a pattern that names the tag alone.** `<b x>` is not found by `<b>`: the same shape is a comparison or a shift in code (`a<b c>d`).
- **A tag pattern with an attribute, when the tag carries other attributes first and the pattern names two.** The markup view writes the tag name before each attribute; a pattern names one.
- **Remote file inclusion by host name.** See the `rfi` note: a URL with a named host in an ordinarily named parameter is left to the egress rule.
- **Serialized data the markers do not name**: Python pickle, a PHP object with ten or more properties, a Java or .NET stream that is compressed or encrypted before it is encoded, and any gadget class not on the list.
- **An upload that is not multipart**, or whose script content is inside an archive or an image's metadata in a spelling the content patterns do not name. The file-system signals in SPEC section 9 are the control for a script that lands in a web directory.
- **Anything section 18 gives to another mechanism**: framing, sessions, bindings, volume, response checks, egress. Line breaks in a path, query or header are already rejected by the front door without a pattern.
- **Obfuscation the normalizer does not undo**: a comment inside a keyword (`un/**/ion`, which no engine in section 9 reads as `union`), string concatenation, encodings other than percent, form, JSON, and the base64 fields a site part names.

## Signing it with a site part

A pack is two signed parts: one rule part and one site part for one host. `packsign` reads both unsigned, sets the sequence number and the expiry itself, and refuses a part file that sets them. Signing is done on the operator workstation. The key never goes to a host, the center, or this repository.

1. If the host needs permission profiles or a version snapshot, copy `rules/core.json` and add `profiles` and `snapshot` to the copy. A pack has one rule part, so they travel with the patterns. Otherwise use `rules/core.json` as it is.

2. Write the site part for the host (`host`, `allowlists`, `path_marks`, `arming`, and the rest of SPEC section 5). Two of its fields decide what these patterns do:

   - `allowlists.promoted` lists rule ids that leave observe mode at once, or `"site"` for every rule that arrived with the site's first pack.
   - `arming` maps a rule id to an action. A pattern rejects by default. `"alert_only"` keeps it reporting without rejecting.

   ```json
   {
     "host": "web-01",
     "allowlists": {
       "site-hosts": ["www.example.org"],
       "promoted": ["secretfile.dotenv-path", "secretfile.git-path"]
     },
     "arming": {
       "xss.script-tag-body": "alert_only",
       "xss.event-onload-body": "alert_only"
     }
   }
   ```

3. Sign, with a sequence number higher than the pack in force on that host:

   ```
   packsign sign -key operator.key -rule packs/rules/core.json -site web-01.site.json \
       -sequence 12 -expires 2027-06-01T00:00:00Z -out web-01.pack
   packsign verify -pub operator.pub -host web-01 -pack web-01.pack
   ```

   `packsign sign` reads the result back the way the agent will before it writes the file. `verify` prints the sequence, the expiry and the counts.

4. Hand `web-01.pack` to the center. The agent fetches it, verifies it against the operator public key, and gives it to the front door.

### Observe mode comes first

Every pattern in a new pack starts in observe mode (SPEC section 6.9): for the observe period it counts and rejects nothing, and the counts arrive as one daily case. The observe period ends by itself (seven days unless the site part sets the `observe-seconds` threshold). After that, a pattern that is not armed otherwise rejects.

So the week is for reading the daily case. For each id that fired on your own traffic, decide before the period ends: fix the client, or set that id to `alert_only` in `arming` and sign a new pack. Remember that the query and body forms of one indicator have separate ids.

## Changing the pack

- Keep indicators short (the test caps a pattern at 32 bytes) and inert. Do not add a request that works on its own.
- Write the decoded form, in lower case unless the indicator has a usual spelling (`WEB-INF/`), with one space where whitespace goes. Do not add a second pattern for another case or spacing of the same bytes; the test fails on two patterns that fold to the same bytes in one place.
- A pattern that is nothing but whitespace is matched exactly only, not folded: folded it would be one space. A pattern that is a comment (`/**/`) or opens one (`'/*`) is not in the folded copy, where a comment is a space; it is matched as sent and on the copy folded with its comments kept.
- Add a row to the category table here; the test fails on a pattern with no row.
- Make a pattern narrower only as far as `testdata/refused.txt` stays refused, and add the form the new pattern is for to that file. Add the ordinary value you were worried about to `testdata/ordinary.txt`. Both are checked by `go test ./internal/frontdoor -run 'Refused|Ordinary'`.
- Add a line to `testdata/indicators.txt` for a new category, and add the ordinary request you were worried about to `testdata/benign.txt`. The corpus format is at the top of each file; a `BODYESC` field holds a body with line breaks or bytes outside text (a multipart upload, the first bytes of an image).
- A pattern may hold bytes outside ASCII (`deser.java-stream-magic` does). They are matched as they are; only ASCII letters are folded.
- A new or renamed id starts its own observe period on every host. An unchanged id does not.

```
go vet ./packs && go test -v ./packs
```

The test loads `rules/core.json` as an unsigned part, validates it as a `pack.RulePart`, builds the front door's own matcher from it, and runs both corpora through the front door's request parser and matcher. With `-v` it prints patterns, indicator lines, lines hit and hits per category, and the benign requests per kind. It contacts nothing.
