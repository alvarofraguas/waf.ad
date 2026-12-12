# Fixture feeds

These files have the shape of the public feeds packsnap reads, cut down to a
few entries. They are test inputs, not advisory data: do not read a fixed
version out of them. Entries numbered `CVE-2099-*` and notices numbered
`9001-*` are made up for the tests and name no real vulnerability. Nothing
here is fetched at test time.

| File | Shape of |
|---|---|
| `kev.json`, `kev-prev.json` | CISA Known Exploited Vulnerabilities catalog |
| `debian.json` | Debian Security Tracker `data/json` |
| `usn-db.json` | Ubuntu USN database (`database.json`) |
| `usn-notices.json` | Ubuntu security notices list (`notices.json`) |
| `csaf/*.json` | CSAF 2.0 erratum (Red Hat layout) |
| `web-01.dpkg`, `web-02.dpkg` | `dpkg-query -W` with source columns, Debian 12 |
| `web-03.dpkg-l` | `dpkg -l` |
| `ubuntu-01.dpkg` | `dpkg-query -W`, Ubuntu 22.04 |
| `rocky-01.rpm`, `rocky-02.rpm-qa` | `rpm -qa` with columns, and plain |
| `advisories/CVE-2099-0001.txt` | advisory text an operator saved |
| `msrc-2026-dec.json` | MSRC monthly CVRF document, JSON form, two CVEs and nine products |
| `win-2022.inv`, `win-2019-core.inv` | `agent inventory` on Windows |
