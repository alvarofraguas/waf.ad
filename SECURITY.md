# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **WAF.ad**, please
report it privately rather than opening a public issue:

- Use **GitHub Security Advisories** ("Report a vulnerability" in the Security tab
  of this repository), or
- Contact the maintainers via **[waf.ad](https://waf.ad)**.

Please include reproduction steps, affected version/commit, and impact details so
we can triage, fix, and coordinate disclosure responsibly.

## About the Product

**WAF.ad** is a defensive host security product. It blocks
hostile web requests, records cases, and applies operator-authorized containment
and reversible fixes.

- The privileged host agent makes no outbound network calls. The notifier (a
  separate, unprivileged process) talks only to Telegram and optionally to an
  Ollama endpoint or Fleet Watcher named in its environment.
- The agent holds no user credentials, no database password, and no TLS private
  key (Windows certificate-store keys are used in place via CNG and never
  exported).
- The ed25519 signing key that authorizes detection packs never leaves the
  operator workstation. The agent and front door hold only the public half.
- Packs are verified (ed25519 signature, then content validation) before any
  field is read. A pack that does not verify is refused and the active pack
  remains in force.
