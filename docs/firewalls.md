# Perimeter Firewall Integration Guide (`wea-watch`)

WAF.ad protects your web servers at Layer 7 (`wea-frontdoor`) and inside the operating system (`wea-agent`). When you enroll your web servers with **`wea-watch`**, you can automatically feed confirmed attacker IPs back to your perimeter firewalls so repeat attackers are dropped at line rate before they ever reach your web tier.

## How it works

1. **Web servers stay network-isolated at the edge:** `wea-frontdoor` and root `wea-agent` still make zero outbound connections.
2. **Unprivileged `wea-notify` forwards compact IP signals over mTLS:** Whenever `wea-agent` blocks (`reject`, `reject_auth`) or contains (`block_ip`, `quarantine`, `kill_child`, `hold_service`) an attack, `wea-notify` piggybacks only `(ip, rule, hits, severe)` onto its existing mutual-TLS check-in to `wea-watch`. Containment events (`severe: true`) wake an immediate out-of-band report; observe-only (`alert_only`) rules never trigger perimeter bans.
3. **`wea-watch` aggregates and applies strict self-DoS guardrails:**
   * **Fleet threshold:** A non-severe attacker IP is promoted only after reaching `threshold` blocked hits (default: `5`) within `window` (default: `15m`) across any combination of enrolled web servers.
   * **Immediate containment ban:** Any `severe` containment signal (`block_ip`, `quarantine`, `kill_child`, `hold_service`) promotes immediately on 1 hit.
   * **Automatic TTL expiry:** Active bans expire automatically after `ttl` (default: `1h`) and are refreshed only if the attacker keeps hitting your servers.
   * **Mandatory safety floor + operator allowlist:** Loopback (`127.0.0.0/8`, `::1`), link-local, multicast, unspecified, and private RFC1918/CGNAT/ULA ranges are refused by default (`allow_private: false`), plus any office/CDN/load-balancer CIDRs in `allowlist`.
   * **Configurable capacity cap (`max_bans`):** Defaults to `4096` to protect small routers and embedded appliances, and is configurable from `1` up to `500,000` in `firewall.json` (`max_bans`) or via `WEA_WATCH_MAX_BANS` to match your firewall's memory/TCAM size. Mixed fleets can also pass `?limit=N` on any feed URL (e.g. `/v1/feed/ipv4.txt?limit=2000`) so smaller branch routers pull only the `N` highest-priority (manual, containment, and newest) bans while headquarters firewalls pull the full table.
4. **Two delivery modes — use either or both:**
   * **Universal authenticated pull feeds (zero firewall plugins):** `GET /v1/feed/ips.txt`, `/v1/feed/ipv4.txt`, `/v1/feed/ipv6.txt`, and `/v1/feed/bans.json` with HTTP Basic Auth or `Authorization: Bearer <token>` and `ETag` / `304 Not Modified`.
   * **Real-time REST push (sub-second bans):** Built-in pure-Go push drivers for **FortiGate**, **OPNsense**, **MikroTik RouterOS v7**, and **HMAC-SHA256 signed Webhooks** (Cloudflare, AWS WAF, Palo Alto Panorama, Linux `nftables`, SOAR).
5. **SIEM visibility (`-event-log`):** `wea-watch` can write its own local ECS JSONL file (`/var/lib/wea-watch/events.jsonl`) logging host silence/recovery (`wafad.watch`) and every ban, unban, expiry, and firewall push (`wafad.ban`). Full HTTP/case SIEM logs continue flowing directly from each web server's `events.jsonl` to your SIEM forwarder (Filebeat, Splunk UF, Wazuh, rsyslog).

---

## Supported firewall matrix

| Brand / Platform | Pull Feed (`/v1/feed/*`) | Real-Time Push (`targets`) | Firewall plugins required |
| :--- | :--- | :--- | :--- |
| **FortiGate (FortiOS)** | Native **External Threat Feed** (IP Address) | Native **FortiOS REST Monitor API** (`banned/add_users`) | None |
| **Palo Alto Networks (PAN-OS)** | Native **External Dynamic List (EDL)** | Via signed `webhook` / Panorama script | None |
| **OPNsense** | Native **`URL Table (IPs)`** alias | Native **`alias_util` REST API** (live `pf` table) | None |
| **pfSense (CE & Plus)** | Native **`URL Table (IPs)`** alias or **pfBlockerNG** | Via signed `webhook` | None |
| **MikroTik (RouterOS v7)** | Scheduled **`/tool fetch`** -> `address-list` | Native **RouterOS v7 REST API** (`address-list` + `timeout`) | None |
| **Cisco Firepower (FTD / FMC)** | Native **Security Intelligence Network Feed** | Via signed `webhook` | None |
| **Sophos Firewall (SFOS)** | Native **Third-Party Threat Feed** | Via signed `webhook` | None |
| **Check Point** | Native **External IoC Feed** | Via signed `webhook` | None |
| **Cloudflare / AWS WAF / `nftables` / SOAR** | `GET /v1/feed/ips.txt` or `bans.json` | Native **HMAC-SHA256 Signed Webhook** | None |

---

## Step 1: Configure `wea-watch`

### Quickest setup (pull feed only — works with all 8 firewall brands)

No JSON file is needed if you only want the authenticated HTTPS pull feeds. Set one environment variable on `wea-watch`:

```bash
export WEA_WATCH_FEED_TOKEN="$(openssl rand -hex 24)"
export WEA_WATCH_FEED_USER="wafad"   # optional, default is "wafad"
export WEA_WATCH_MAX_BANS="10000"    # optional, default 4096 (1..500000)

wea-watch serve \
  -dir /var/lib/wea-watch \
  -listen 10.0.0.6:8444 \
  -event-log
```

### Sizing `max_bans` to your firewall

| Firewall class | Suggested `max_bans` (or `?limit=N`) | Notes |
| :--- | :--- | :--- |
| Small embedded router (e.g. MikroTik hEX / RB4011) | `1,000` – `4,096` | Protects router RAM; use `/v1/feed/ipv4.txt?limit=2000` if sharing a larger watcher. |
| Mid-range appliance / VM (FortiGate 60F–100F, OPNsense, pfSense, MikroTik CCR) | `4,096` – `50,000` | Well within `pf` table and FortiOS External Threat Feed capacities. |
| Enterprise NGFW (FortiGate 200F+, Palo Alto PA-3400+, x86 OPNsense/pfSense) | `50,000` – `150,000` | Check your model's EDL / Threat Feed ceiling; raise `GOMEMLIMIT` on `wea-watch` above `100MiB` for `>100,000` entries. |

> **TLS note for older firewalls:** The main `-listen` port enforces TLS 1.3 with optional client certificates (`VerifyClientCertIfGiven`). If an enterprise firewall appliance only supports TLS 1.2 for External Threat Feeds / EDLs, or sits on a separate management VLAN, pass `-feed-listen 10.0.0.6:8445` to expose `/v1/feed/*` on a dedicated TLS 1.2+ HTTPS listener using the watcher's server certificate.

### Full setup (`firewall.json` with allowlist + real-time push targets)

Create `/etc/wea-watch/firewall.json` (mode `0640`, readable by the `wea-watch` user). Keep all credentials in environment variables via `*_env` fields so secrets stay out of config files:

```json
{
  "threshold": 5,
  "window": "15m",
  "ttl": "1h",
  "max_bans": 4096,
  "allowlist": [
    "198.51.100.10",
    "203.0.113.0/28"
  ],
  "allow_private": false,
  "feed_user": "wafad",
  "feed_token_env": "WEA_WATCH_FEED_TOKEN",
  "targets": [
    {
      "name": "hq-fortigate",
      "kind": "fortigate",
      "url": "https://10.0.0.1",
      "vdom": "root",
      "token_env": "FORTIGATE_API_TOKEN",
      "ca_file": "/etc/wea-watch/fortigate-ca.crt"
    },
    {
      "name": "dmz-opnsense",
      "kind": "opnsense",
      "url": "https://10.0.0.2",
      "alias": "wafad_blocked",
      "api_key_env": "OPNSENSE_API_KEY",
      "api_secret_env": "OPNSENSE_API_SECRET",
      "ca_file": "/etc/wea-watch/opnsense-ca.crt"
    },
    {
      "name": "edge-mikrotik",
      "kind": "mikrotik",
      "url": "https://10.0.0.3",
      "list": "wafad_blocked",
      "username": "wafad-api",
      "password_env": "MIKROTIK_API_PASSWORD",
      "ca_file": "/etc/wea-watch/mikrotik-ca.crt"
    },
    {
      "name": "cloud-waf-hook",
      "kind": "webhook",
      "url": "https://hooks.internal.example/wafad/bans",
      "token_env": "WEBHOOK_BEARER_TOKEN",
      "hmac_secret_env": "WEBHOOK_HMAC_SECRET"
    }
  ]
}
```

Start `wea-watch` with `-firewall` and `-event-log`:

```bash
wea-watch serve \
  -dir /var/lib/wea-watch \
  -listen 10.0.0.6:8444 \
  -feed-listen 10.0.0.6:8445 \
  -firewall /etc/wea-watch/firewall.json \
  -event-log
```

### Operator CLI commands

```bash
# List active perimeter bans
wea-watch bans -dir /var/lib/wea-watch

# Manually ban an IP (and push immediately to configured targets)
wea-watch ban -dir /var/lib/wea-watch -ip 203.0.113.99 -ttl 2h -reason incident-42 \
  -firewall /etc/wea-watch/firewall.json

# Immediately unban an IP
wea-watch unban -dir /var/lib/wea-watch -ip 203.0.113.99 \
  -firewall /etc/wea-watch/firewall.json
```

### Verify the pull feed

```bash
curl --cacert /var/lib/wea-watch/ca.crt \
  -u "wafad:${WEA_WATCH_FEED_TOKEN}" \
  https://10.0.0.6:8445/v1/feed/ips.txt
```

Available feed endpoints:
* `/v1/feed/ips.txt` — plain text, IPv4 + IPv6, one IP per line
* `/v1/feed/ipv4.txt` — IPv4 addresses only
* `/v1/feed/ipv6.txt` — IPv6 addresses only
* `/v1/feed/bans.json` — structured JSON with `ip`, `rule`, `hits`, `hosts`, `expires_at`, `severe`, `manual`

---

## Brand-by-Brand Integration Manuals

### 1. FortiGate (FortiOS)

FortiGate supports **both** native pull feeds (zero API credentials on `wea-watch`) and sub-second real-time REST quarantine push.

#### Option A: FortiOS External Threat Feed (Pull — recommended baseline)

1. Import `/var/lib/wea-watch/ca.crt` into **System -> Certificates -> Remote CA Certificates** so FortiOS trusts `wea-watch` TLS.
2. Go to **Security Fabric -> External Connectors -> Create New -> Threat Feeds -> IP Address**.
3. Configure:
   * **Name:** `WAFAD_Blocked_IPs`
   * **URI of external resource:** `https://<watch-ip>:8445/v1/feed/ips.txt`
   * **HTTP basic authentication:** Enabled (`Username: wafad`, `Password: <WEA_WATCH_FEED_TOKEN>`)
   * **Refresh Rate:** `1` minute (or `5` minutes)
4. Click **OK**, then verify the connector status turns green and shows the entry count.
5. Add a top-priority **Firewall Policy** (WAN -> DMZ/Web Servers):
   * **Source:** `WAFAD_Blocked_IPs`
   * **Destination:** your web server VIPs
   * **Service:** `ALL` (or `HTTP`/`HTTPS`)
   * **Action:** `DENY`
   * **Log Violation Traffic:** Enabled

CLI equivalent on FortiOS:

```text
config system external-resource
    edit "WAFAD_Blocked_IPs"
        set type address
        set username "wafad"
        set password "<WEA_WATCH_FEED_TOKEN>"
        set resource "https://<watch-ip>:8445/v1/feed/ips.txt"
        set refresh-rate 1
    next
end
```

#### Option B: FortiOS REST API Monitor Quarantine (Sub-second Push)

1. In FortiOS, create a least-privilege **REST API Admin** (**System -> Administrators -> Create New -> REST API Admin**):
   * **Admin Profile:** custom profile with Read/Write on **User & Device / Quarantine** (or `Monitor -> Banned User`) only.
   * **Trusted Hosts:** restrict strictly to the `wea-watch` management IP (`/32`).
   * Copy the generated API bearer token into `FORTIGATE_API_TOKEN` in `wea-watch`'s environment.
2. Add the `fortigate` target in `firewall.json` (see example above).
3. `wea-watch` calls:
   * `POST /api/v2/monitor/user/banned/add_users` with `{"ip_addresses":["<ip>"],"expiry":<ttl_seconds>}` on ban.
   * `POST /api/v2/monitor/user/banned/clear_users` with `{"ip_addresses":["<ip>"]}` on unban/expiry.

---

### 2. Palo Alto Networks (PAN-OS)

PAN-OS natively consumes `/v1/feed/ips.txt` via **External Dynamic Lists (EDL)**.

1. Import `/var/lib/wea-watch/ca.crt` under **Device -> Certificate Management -> Certificates** (check **Trusted Root CA**) and attach it to a **Certificate Profile** (e.g. `WAFAD_Watch_CA`).
2. Go to **Objects -> External Dynamic Lists -> Add**:
   * **Name:** `WAFAD-Blocked-IPs`
   * **Type:** `IP List`
   * **Source:** `https://<watch-ip>:8445/v1/feed/ips.txt`
   * **Certificate Profile:** `WAFAD_Watch_CA`
   * **Client Authentication:** Basic (`Username: wafad`, `Password: <WEA_WATCH_FEED_TOKEN>`)
   * **Check for updates:** `Five Minute`
3. Create a top-priority **Security Policy** rule (**Policies -> Security -> Add**):
   * **Source Zone:** `Untrust` (WAN)
   * **Source Address:** `WAFAD-Blocked-IPs`
   * **Destination Zone:** `DMZ` / Web Servers
   * **Action:** `Drop` (or `Deny`), **Log at Session End:** Enabled
4. **Commit** the configuration.

---

### 3. OPNsense

OPNsense supports **both** native `URL Table (IPs)` pull and sub-second live `pf` table updates via its built-in REST API (`alias_util`), with zero third-party plugins.

#### Option A: OPNsense `alias_util` REST API (Sub-second Push)

1. In OPNsense, go to **Firewall -> Aliases -> Add**:
   * **Enabled:** Checked
   * **Name:** `wafad_blocked`
   * **Type:** `External (advanced)` (managed dynamically in `pf` without full ruleset reloads)
   * Click **Save** and **Apply**.
2. Create a top-priority **Firewall -> Rules -> Floating** (or **WAN**) rule:
   * **Action:** `Block`
   * **Quick:** Checked
   * **Direction:** `in`
   * **Source:** `wafad_blocked`
   * **Destination:** your web servers / WAN address
   * **Log:** Checked
3. Create a dedicated API user under **System -> Access -> Users** with privilege **`GUI: Firewall: Alias: Edit`** (or `page-firewall-alias-util`), generate an **API Key + Secret**, and store them in `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET` on `wea-watch`.
4. Add the `opnsense` target in `firewall.json`. `wea-watch` calls `POST /api/firewall/alias_util/add/wafad_blocked` on ban and `/delete/wafad_blocked` on unban/expiry.

#### Option B: OPNsense `URL Table (IPs)` Alias (Pull)

1. Import `/var/lib/wea-watch/ca.crt` under **System -> Trust -> Authorities**.
2. Create a **Firewall -> Aliases -> Add** entry:
   * **Name:** `wafad_blocked`
   * **Type:** `URL Table (IPs)`
   * **Refresh Frequency:** `0` days, `0.1` hours (6 minutes)
   * **Content:** `https://wafad:<WEA_WATCH_FEED_TOKEN>@<watch-ip>:8445/v1/feed/ips.txt`
3. Reference `wafad_blocked` in a top-priority WAN/Floating `Block` rule.

---

### 4. pfSense (CE & Plus)

pfSense natively consumes `/v1/feed/ips.txt` with **zero third-party plugins** (works identically on pfSense CE and pfSense Plus and survives every upgrade cleanly).

#### Option A: Native `URL Table (IPs)` Alias (Zero plugins)

1. Import `/var/lib/wea-watch/ca.crt` under **System -> Certificates -> Authorities -> Add** (Method: Import an existing Certificate Authority).
2. Go to **Firewall -> Aliases -> URLs -> Add**:
   * **Name:** `wafad_blocked`
   * **Type:** `URL Table (IPs)`
   * **URL Table (IPs):** `https://wafad:<WEA_WATCH_FEED_TOKEN>@<watch-ip>:8445/v1/feed/ips.txt`
   * **Update Frequency:** `1` day (or use `pfBlockerNG` below for sub-hour refreshes)
3. Add a top-priority **Firewall -> Rules -> WAN** rule:
   * **Action:** `Block`
   * **Source:** Single host or alias -> `wafad_blocked`
   * **Destination:** your web server VIPs / LAN targets

#### Option B: `pfBlockerNG` IPv4/IPv6 Feed (Frequent refresh — every 15 min / 1 hour)

1. In **Firewall -> pfBlockerNG -> IP -> IPv4 -> Add**:
   * **Name:** `WAFAD_Blocked_v4`
   * **Format:** `Auto`, **State:** `ON`
   * **Source:** `https://wafad:<WEA_WATCH_FEED_TOKEN>@<watch-ip>:8445/v1/feed/ipv4.txt`
   * **Action:** `Deny Inbound`
   * **Update Frequency:** `Every hour` (or cron `*/15`)
2. Repeat under **IP -> IPv6** with `/v1/feed/ipv6.txt` if serving IPv6.
3. Run **Update -> Force Reload -> IP**.

---

### 5. MikroTik (RouterOS v7)

MikroTik RouterOS v7 supports **sub-second REST push with native automatic TTL expiry** AND scheduled pull via `/tool fetch`.

#### Step A: Add the `raw` prerouting drop rule (drops attackers before conntrack)

```routeros
/ip firewall raw add chain=prerouting src-address-list=wafad_blocked action=drop comment="WAF.ad perimeter drop"
/ipv6 firewall raw add chain=prerouting src-address-list=wafad_blocked action=drop comment="WAF.ad perimeter drop v6"
```

#### Option A: RouterOS v7 REST API (Sub-second Push + native TTL)

1. Enable `www-ssl` on the management interface only, with a TLS certificate:
   ```routeros
   /ip service set www-ssl disabled=no address=10.0.0.6/32 certificate=router-mgmt
   ```
2. Create a dedicated least-privilege API user (`read,write,api,rest-api` — no `ftp`, `ssh`, `winbox`, `policy`, or `password` permissions):
   ```routeros
   /user group add name=wafad-fw policy=read,write,rest-api
   /user add name=wafad-api group=wafad-fw password="<STRONG_PASSWORD>" address=10.0.0.6/32
   ```
3. Add the `mikrotik` target in `firewall.json` (`list: "wafad_blocked"`, `password_env: "MIKROTIK_API_PASSWORD"`).
4. `wea-watch` calls `PUT /rest/ip/firewall/address-list` (and `/rest/ipv6/firewall/address-list` for IPv6) with `timeout` set to the exact ban TTL, so RouterOS expires dynamic entries automatically even if `wea-watch` restarts.

#### Option B: Scheduled `/tool fetch` Pull (Zero inbound API access on the router)

Import `/var/lib/wea-watch/ca.crt` into `/certificate import` and schedule a script every 2 minutes:

```routeros
/system script add name="wafad-sync" source={
  :local res [/tool fetch url="https://<watch-ip>:8445/v1/feed/ipv4.txt" \
    user="wafad" password="<WEA_WATCH_FEED_TOKEN>" check-certificate=yes \
    as-value output=user];
  :local data ($res->"data");
  :local pos 0;
  :while ($pos < [:len $data]) do={
    :local nl [:find $data "\n" $pos];
    :if ([:typeof $nl] = "nil") do={ :set nl [:len $data]; }
    :local ip [:pick $data $pos $nl];
    :set pos ($nl + 1);
    :if ([:len $ip] > 6) do={
      :do { /ip firewall address-list add list=wafad_blocked address=$ip timeout=10m comment="waf.ad" } on-error={}
    }
  }
}
/system scheduler add name="wafad-sync" interval=2m on-event="wafad-sync"
```

---

### 6. Cisco Firepower (FTD / FMC)

Cisco FMC natively consumes plain-text IP feeds via **Security Intelligence Network Feeds**.

1. Go to **Objects -> Object Management -> Security Intelligence -> Network Lists and Feeds -> Add Network Lists and Feeds**.
2. Configure:
   * **Name:** `WAFAD_Blocked_IPs`
   * **Type:** `Feed`
   * **Feed URL:** `https://wafad:<WEA_WATCH_FEED_TOKEN>@<watch-ip>:8445/v1/feed/ips.txt`
   * **Update Frequency:** `5` minutes (minimum supported by FMC)
3. Open your **Access Control Policy -> Security Intelligence** tab:
   * Add `WAFAD_Blocked_IPs` to **Networks -> Block List** (enable logging).
4. **Save** and **Deploy** to your FTD appliances.

---

### 7. Sophos Firewall (SFOS)

Sophos Firewall (SFOS v21+) supports **Third-Party Threat Feeds** natively.

1. Import `/var/lib/wea-watch/ca.crt` under **Certificates -> Certificate authorities**.
2. Go to **Active threat response -> Third-party threat feeds -> Add**:
   * **Name:** `WAFAD_Blocked_IPs`
   * **Indicator type:** `IP address`
   * **External URL:** `https://<watch-ip>:8445/v1/feed/ips.txt`
   * **Authorization:** `Basic authentication` (`Username: wafad`, `Password: <WEA_WATCH_FEED_TOKEN>`)
   * **Polling interval:** `5` minutes
   * **Action:** `Log and drop`
3. Save and click **Sync now** to confirm the feed loads.

---

### 8. Check Point (SmartConsole / Quantum)

Check Point gateways natively pull plain-text IP IoC feeds via **`ioc_feeds`**.

1. On the Security Gateway (or via SmartConsole **Threat Prevention -> Indicators -> External IoC Feeds**):
   ```bash
   ioc_feeds add \
     --feed_name WAFAD_Blocked_IPs \
     --transport https \
     --resource "https://<watch-ip>:8445/v1/feed/ips.txt" \
     --username wafad \
     --password "<WEA_WATCH_FEED_TOKEN>" \
     --format "Flat:1" \
     --feed_action Prevent
   ```
2. Verify status with `ioc_feeds show`.

---

### 9. Cloudflare, AWS WAF, Linux `nftables`, and SOAR (Signed Webhook)

For cloud WAFs, custom `nftables`/`ipset` edge routers, or SOAR playbooks, configure a `webhook` target in `firewall.json` with `hmac_secret_env`.

Every ban, unban, or expiry sends an HTTPS `POST` with:
* `Content-Type: application/json`
* `Authorization: Bearer <token>` (if `token_env` is set)
* `X-WAFAD-Signature-256: sha256=<hex-hmac-sha256-of-raw-body>` (if `hmac_secret_env` is set)

Example JSON body:

```json
{
  "event": "ban",
  "ip": "203.0.113.9",
  "rule": "ssti.jinja-lipsum-query",
  "hits": 7,
  "ttl_seconds": 3600,
  "expires_at": "2026-12-20T13:00:00Z",
  "hosts": ["web-01", "web-02"],
  "severe": false,
  "at": "2026-12-20T12:00:00Z"
}
```

Verify the HMAC signature in your receiver before acting (example in Python):

```python
import hmac, hashlib

expected = "sha256=" + hmac.new(
    WEBHOOK_HMAC_SECRET.encode(), raw_body, hashlib.sha256
).hexdigest()
assert hmac.compare_digest(expected, request.headers["X-WAFAD-Signature-256"])
```

---

## SIEM integration for `wea-watch`

When `wea-watch serve` runs with **`-event-log`**, it writes ECS-aligned JSON lines to `/var/lib/wea-watch/events.jsonl` (64 MiB rotation, 3 backups):

* **`wafad.watch`** — host `silent`, `recovered`, `integrity_failed`, `poll_conflict`, `bot_token_rejected`, `bot_chat_refused`.
* **`wafad.ban`** — `ban`, `unban`, `expire`, `firewall_ban`, `firewall_unban`, `firewall_expire` (with `source.ip`, `rule.id`, `wafad.ban.hosts`, `wafad.firewall.target`, `wafad.firewall.kind`, `event.outcome`).

Add a standard Filebeat / Splunk / Wazuh / rsyslog input on the `wea-watch` host pointing to `/var/lib/wea-watch/events.jsonl` so perimeter firewall blocks appear directly alongside your per-host `wafad.hit` and `wafad.case` dashboards.
