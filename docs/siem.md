# Sending events to a SIEM

WAF.ad can write its events to files on the host, one JSON object per line. A log forwarder you already run (Filebeat or Elastic Agent, the Splunk Universal Forwarder, the Wazuh agent, rsyslog) reads the files and ships them. WAF.ad itself opens no connection to the SIEM: the front door and the root agent make no outbound call, with this feature on or off.

The files are off by default. The signed pack turns them on.

## Turning it on

Two thresholds in the site part of the pack:

| Threshold | Values | Default |
| --- | --- | --- |
| `event-log` | `0` off. `1` cases and hits. `2` cases, hits and every request. | `0` |
| `event-log-megabytes` | Size at which a file is rotated, 1 to 4096. | `64` |

- `1` is the setting for production: a line for each case the agent opens or changes, and a line for each request or condition a rule matched.
- `2` adds a line for every request the front door answered, matched or not. It is a full access log: on a busy site it is large, and it records every path every visitor asked for. Use it where you want that record, for example on a honeypot.

Sign the pack with the next sequence number and give it to the agent (`wea-agent addpack`). The front door reads the new value at its reload; nothing is restarted.

## The files

| Writer | Linux | Windows |
| --- | --- | --- |
| Front door, one per public port | `/var/lib/wea-frontdoor/PORT/events.jsonl` | `%ProgramData%\wea\state\PORT\events.jsonl` |
| Agent | `/var/lib/wea-agent/events.jsonl` | `%ProgramData%\wea-agent\events.jsonl` |

A file is created at its first event. At the rotation size `events.jsonl` becomes `events.jsonl.1`, the earlier `.1` becomes `.2`, and so on; three rotated files are kept and the oldest is removed. With the default size a writer uses at most 256 MB.

The files are readable by root (Administrators and SYSTEM on Windows) and by the writer's own account. Run the forwarder as an account that can read them.

The front door never waits for the disk. An event that cannot be queued because the disk is too slow is dropped, not delayed, and the request is answered as usual.

## The lines

Field names are those of the Elastic Common Schema where it has one. Fields of the product's own start with `wafad.`. Every line has `@timestamp` (UTC, milliseconds; a `wafad.miss` line has the day only), `event.kind`, `event.dataset`, `observer.product` (`WAF.ad`) and `observer.type` (`waf`). Every line also has `host.name`: the host name the pack is for, the same in the front door's lines and the agent's.

### `wafad.hit` (front door, `event-log` 1 and 2)

A request or a condition a rule matched.

| Field | Meaning |
| --- | --- |
| `rule.id` | The rule, for example `sqli.union-select-query` or `cap.request-rate` |
| `event.action` | The action the pack arms for it: `reject`, `alert_only`, ... |
| `event.outcome` | `observed` when the rule is in observe mode and did nothing |
| `source.ip` | The client address |
| `http.request.method`, `url.path` | The request line |
| `http.response.status_code` | The status the front door answered with, when it answered |
| `user.name` | The account name, for a login rule |
| `wafad.detail` | Fixed words of the rule, when it has any |

```json
{"@timestamp":"2026-12-13T18:04:11.482Z","event.kind":"alert","event.dataset":"wafad.hit","observer.product":"WAF.ad","observer.type":"waf","event.action":"reject","rule.id":"sqli.union-select-query","source.ip":"203.0.113.9","http.request.method":"GET","url.path":"/orders.php","http.response.status_code":403,"wafad.hit":true}
```

### `wafad.request` (front door, `event-log` 2)

Every request the front door answered.

| Field | Meaning |
| --- | --- |
| `source.ip`, `http.request.method`, `url.path` | The client and the request line |
| `http.response.status_code` | The status the client was sent |
| `event.outcome` | `forwarded`, `rejected`, or `aborted` (the client went away before an answer) |
| `wafad.hit`, `wafad.rejected`, `wafad.observed` | Set when a rule matched, refused the request, or only counted it |

```json
{"@timestamp":"2026-12-13T18:04:12.007Z","event.kind":"event","event.dataset":"wafad.request","observer.product":"WAF.ad","observer.type":"waf","event.outcome":"forwarded","source.ip":"198.51.100.20","http.request.method":"GET","url.path":"/","http.response.status_code":200}
```

### `wafad.case` (agent, `event-log` 1 and 2)

A case when it opens and each time its state or its detail changes. It is written whether or not a Telegram message is sent for it.

| Field | Meaning |
| --- | --- |
| `wafad.case.id`, `wafad.case.state` | The case and its state: `open`, `contained`, `held`, `needs_help`, `resolved`, ... |
| `rule.id`, `event.action` | The rule and the action of the case |
| `service.name`, `wafad.site` | The service unit and the site |
| `source.ip`, `destination.address` | The addresses the case names |
| `file.path`, `package.name` | The file or the package the case names |
| `event.reason`, `wafad.detail` | Why the case exists, and what was done |
| `wafad.case.count` | How many events the case stands for |
| `event.start` | When the case was opened |
| `wafad.needs_operator` | `true` while the case waits for a person |

### `wafad.miss` (agent, `event-log` 1 and 2, `telemetry` 1 or 2)

The shape of a value that passed the front door after its source was refused on the same path, or that passed to a page a shell of the site was then tied to (SPEC section 6.11). A line is written when a shape is first kept and each time its count grew. Nothing is written while `telemetry` is 0. It is 2 unless somebody sets it.

| Field | Meaning |
| --- | --- |
| `wafad.miss.tier` | `near`: the source had just been refused on that path. `proven`: an operating-system event of the site was tied to the page |
| `wafad.miss.family` | The family of the rule that had refused the source: `sqli`, `xss`, `cmdi`, ... |
| `wafad.miss.where` | `query`, `body`, `path` or `header` |
| `wafad.miss.in` | For `body` the type of the body (`form`, `json`, `xml`, `multipart`, `text`, `other`); for `header` the kind of header (`cookie`, `user-agent`, `referer`, `other`). Not on a line of the query or the path |
| `wafad.miss.shape` | The shape: the punctuation of the value, every word as `W` and every number as `9`, and a keyword of the rules' languages where it stands in its place (SPEC section 6.11) |
| `wafad.miss.count` | How often the shape was seen that day |

```json
{"@timestamp":"2026-12-13","event.kind":"event","event.dataset":"wafad.miss","observer.product":"WAF.ad","observer.type":"waf","host.name":"web-01","wafad.miss.tier":"near","wafad.miss.family":"sqli","wafad.miss.where":"query","wafad.miss.shape":"W' OR TRUE OR W='W","wafad.miss.count":3}
```

The line has no source address, no path of the site, no site and no field name (of a path, a shape keeps the separators, the depth and the system directories it names from its root). The family is one of the published ones or `other`. Its `@timestamp` is the day of the record (UTC) and nothing finer: a record holds no time of day, and the line does not add one. It has `host.name` like every line of this file, which is the operator's own; the host name is in no record and in nothing that is sent. To see which requests a shape came from, look at the `wafad.hit` lines of that rule family before it.

### What a line never holds

No request header, no request or response body, no cookie, and no query string: `url.path` is the path alone. A line holds what the front door's own request record holds: the request line, the client address, the status, and the rule.

## Forwarder configuration

Each example reads every front door port and the agent, and keeps reading across a rotation.

### Filebeat

```yaml
filebeat.inputs:
  - type: filestream
    id: wafad
    paths:
      - /var/lib/wea-frontdoor/*/events.jsonl
      - /var/lib/wea-agent/events.jsonl
      # Windows:
      # - C:\ProgramData\wea\state\*\events.jsonl
      # - C:\ProgramData\wea-agent\events.jsonl
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
          expand_keys: true
          overwrite_keys: true

output.elasticsearch:
  hosts: ["https://siem.example:9200"]
  api_key: "${WAFAD_API_KEY}"
```

`overwrite_keys` makes the event's own `@timestamp` the time of the document. With Elastic Agent, add a Custom Logs (Filestream) integration with the same paths and the same `ndjson` parser.

### Kibana dashboard

[`siem-kibana-dashboard.ndjson`](siem-kibana-dashboard.ndjson) is a dashboard for the events Filebeat delivers: requests over time by outcome and by status, rule hits over time, by rule, by source address, by path and per host, and cases by state, per host and over time.

In Kibana, open Stack Management, Saved Objects, Import, and choose the file. Or with the API:

```sh
curl -u USER -X POST 'https://kibana.example:5601/api/saved_objects/_import?overwrite=true' \
  -H 'kbn-xsrf: true' -F file=@siem-kibana-dashboard.ndjson
```

The import adds a data view named "WAF.ad events" over `filebeat-*`, ten charts and the dashboard "WAF.ad overview". With another index name, change the data view after the import. Made for Kibana 9; version 8.9 and later import it too.

### Splunk Universal Forwarder

`inputs.conf`:

```ini
[monitor:///var/lib/wea-frontdoor/*/events.jsonl]
sourcetype = wafad:json
index = security

[monitor:///var/lib/wea-agent/events.jsonl]
sourcetype = wafad:json
index = security
```

`props.conf`:

```ini
[wafad:json]
INDEXED_EXTRACTIONS = json
KV_MODE = none
TIMESTAMP_FIELDS = @timestamp
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ
TZ = UTC
SHOULD_LINEMERGE = false
```

### Wazuh agent

`ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/lib/wea-frontdoor/*/events.jsonl</location>
  <label key="product">wafad</label>
</localfile>
<localfile>
  <log_format>json</log_format>
  <location>/var/lib/wea-agent/events.jsonl</location>
  <label key="product">wafad</label>
</localfile>
```

Wazuh shows an event as an alert only when a rule matches it. Add rules on the manager for the datasets you want as alerts, for example one that matches `event.dataset` `wafad.case` with `wafad.needs_operator` `true`.

### rsyslog

```
module(load="imfile")
input(type="imfile" File="/var/lib/wea-frontdoor/*/events.jsonl" Tag="wafad:" addMetadata="off")
input(type="imfile" File="/var/lib/wea-agent/events.jsonl" Tag="wafad:" addMetadata="off")
if $syslogtag == 'wafad:' then {
  action(type="omfwd" target="siem.example" port="6514" protocol="tcp"
         StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")
  stop
}
```

The message of each syslog record is the JSON line.
