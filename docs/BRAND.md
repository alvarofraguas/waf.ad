# WAF.ad Brand Guide

This guide defines the visual identity, naming conventions, and usage rules for **WAF.ad**.

---

## 1. Brand Identity

| Element | Standard |
|---|---|
| **Brand Name** | **WAF.ad** (never `Waf.ad`, `waf.AD`, or `WAF-ad` in prose; `waf.ad` lowercase is acceptable in URLs and monospace identifiers) |
| **Expansion** | **W**eb **A**pplication **F**irewall · **A**utonomous **D**efense |
| **Primary Tagline** | *Autonomous Web-Edge Defense* |
| **One-Line Pitch** | *Drop-in autonomous WAF, host containment, and self-healing defense for Linux and Windows web servers.* |
| **Short Description (≤ 130 chars)** | *WAF.ad — Autonomous WAF, host containment & self-healing defense for Linux and Windows web servers (ed25519 signed packs)* |
| **Homepage** | `https://waf.ad` |
| **License** | GNU AGPLv3 + Commercial License |

### Positioning & Scope

- **Open-source core:** Protects internet-facing web servers on Linux and Windows Server with zero web-server modules, zero Linux config edits, offline ed25519-signed packs, and deterministic reversible containment/patching.
- **Commercial offering:** A commercial licence (without AGPLv3 copyleft obligations), plus support and custom detection packs from the maintainer by arrangement. Do not promise SLAs, fleet products, or modules that do not exist yet.

### Product Name vs. Technical Identifiers

In v1.x releases, technical identifiers remain `wea-*` / `web-edge-agent` for backwards compatibility with deployed fleets:

| Surface | Use |
|---|---|
| Docs, README, website, release notes, social cards, presentations | **WAF.ad** |
| Native packages (`.deb`, `.rpm`, `.msi`), systemd units, CLI binaries | `web-edge-agent`, `wea-frontdoor`, `wea-attach`, `wea-agent`, `wea-notify`, `wea-setup`, `wea-watch` |
| Go module path | `web-edge-agent` |

---

## 2. Logo System

All official vector assets live in [`docs/assets/`](assets/):

| Asset | File | Use Case |
|---|---|---|
| **Wordmark (Light)** | [`docs/assets/waf-ad-wordmark-light.svg`](assets/waf-ad-wordmark-light.svg) | Light backgrounds (`#ffffff`, `#f5f4fb`), GitHub light mode, printed/PDF docs |
| **Wordmark (Dark)** | [`docs/assets/waf-ad-wordmark-dark.svg`](assets/waf-ad-wordmark-dark.svg) | Dark backgrounds (`#0d1117`, `#120e2e`), GitHub dark mode, dark slides |
| **App / Avatar Mark** | [`docs/assets/waf-ad-mark.svg`](assets/waf-ad-mark.svg) | Square avatars, GitHub organization icon, favicons, social badges |

### Anatomy of the Mark

The **WAF.ad** emblem is a four-facet geometric **W** ribbon:
1. **Primary W ribbon** (`#5b4bff` light / `#8f84ff` dark) — the continuous edge perimeter.
2. **Left highlight facet** (`#8f84ff` light / `#c4bdff` dark) — inbound inspection plane.
3. **Center shadow facet** (`#3d2fd6` light / `#6c5ff0` dark) — privilege separation / depth.
4. **Right coral tip** (`#ff6b5a`) — active autonomous defense spark.

### Clearspace & Minimum Sizes

- **Clearspace:** Maintain a minimum clear area around the mark/wordmark equal to **half the height of the `W` mark** on all four sides.
- **Minimum width:** `160 px` for the full wordmark; `24 px` for the standalone `W` mark (drop the tagline below `220 px` width).

### Usage Don'ts

- Do **not** change the coral accent facet (`#ff6b5a`) to another hue.
- Do **not** place the light wordmark on dark backgrounds or the dark wordmark on light backgrounds.
- Do **not** stretch, rotate, skew, outline, or add drop shadows to the SVG mark.
- Do **not** pair the mark with unapproved taglines or third-party vendor logos without separation.

---

## 3. Color Palette

### Brand Accents

| Token | Role | Hex | Usage |
|---|---|---|---|
| **Electric Indigo** | Primary Brand (Light) | `#5b4bff` | `.ad` accent, primary CTAs, links, light-mode mark base |
| **Soft Indigo** | Primary Brand (Dark) | `#8f84ff` | `.ad` accent on dark, dark-mode mark base, light-mode highlight facet |
| **Deep Violet** | Depth / Shadow | `#3d2fd6` | Light-mode center facet, badge/hover accents |
| **Mid Violet** | Dark Depth | `#6c5ff0` | Dark-mode center facet, secondary badges |
| **Pale Lavender** | Dark Highlight | `#c4bdff` | Dark-mode highlight facet |
| **Signal Coral** | Active Defense Accent | `#ff6b5a` | Mark tip facet, high-priority callouts, status emphasis |

### Neutrals (Light & Dark Surfaces)

| Surface | Light Mode | Dark Mode |
|---|---|---|
| **Primary Ink / Text** | `#17123a` | `#ecebff` |
| **Secondary / Muted Ink** | `#5e5a7a` | `#a9a3d6` |
| **Border / Divider** | `#dcd9ec` | `#2e2861` |
| **Page Background** | `#f5f4fb` / `#ffffff` | `#120e2e` / `#0d1117` |
| **Card / Panel Surface** | `#ffffff` | `#17133a` |

---

## 4. Typography

- **Display / Wordmark & Headings:** `Inter` (ExtraBold `800` for wordmark with `-0.035em` tracking; Bold `700` for headings), falling back to `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`.
- **Subtitle / Eyebrows:** `Inter` SemiBold `600`, ALL CAPS, `+0.20em` letter spacing.
- **Body Copy:** `Inter` Regular `400` / Medium `500`, `1.5` line height.
- **Code, Commands & Signatures:** `JetBrains Mono`, `SFMono-Regular`, `Menlo`, `Consolas`, `monospace`.

---

## 5. Domain & Environment Conventions

- **Root domain (`waf.ad`, `www.waf.ad`):** Reserved exclusively for the official public website, product documentation, and commercial inquiries.
- **Subdomains:** Lab, demo, staging, and test environments run on dedicated subdomains — never on the root domain — and lab IP addresses or test hostnames must never appear in public documentation or release artifacts.

---

## 6. Voice & Messaging

- **Direct and factual:** Lead with verifiable engineering facts (1158 signatures, single external dependency, ed25519 verify-before-parse, deterministic rollback). Avoid hype or vague "AI magic" claims — be explicit that optional Ollama models never choose or execute actions.
- **Security-first, availability-second:** Emphasize defense-in-depth, zero-edit deployment, fail-closed/fail-open resilience, and one-tap Undo.
- **Clear licensing distinction:** Clearly distinguish the GNU AGPLv3 open-source release from commercial licensing available at `https://waf.ad`.

---

## 7. Trademark & Open-Source Usage

While the source code is licensed under the **GNU AGPLv3** ([`LICENSE`](../LICENSE)), the **WAF.ad** name, wordmark, and faceted-W logo represent the official upstream project:

- You **may** use the name and logo to link to, describe, review, or state compatibility with upstream WAF.ad.
- If you distribute a modified fork or offer a managed/hosted service based on the codebase, please use a distinct brand name and logo so users are not confused about official upstream releases or signatures.
