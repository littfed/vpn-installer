# Design Spec: Apple Clients (iPhone / iPad / Mac) Availability in Russia & Adaptive Configuration Delivery

**Date:** 2026-12-11
**Status:** Draft for Review
**Target Repo:** `vpn-installer` (`scripts/sub-server.py`, `docs/research/`, `tests/test_subscription_endpoint.py`)

---

## 1. Problem & Goal

Users on Apple devices (**iPhone, iPad, Mac**) connecting from Russia face two compounding failures with the current subscription delivery in `scripts/sub-server.py`:

1. **App Store Censorship & Availability Confusion (2026):**
   - In late March 2026, Apple removed major proxy clients (**Happ, v2RayTun, Streisand, V2Box**) from the Russian App Store following Roskomnadzor demands (alongside earlier removals of **Hiddify, AmneziaVPN, sing-box, Stash**).
   - Direct payment via Russian cards and mobile carrier billing (ended April 2026) is blocked, restricting paid apps like **Shadowrocket** (~$2.99) for standard RU Apple IDs.
   - Our current dashboard (`build_dashboard_html`) presents **Sing-box**, **Shadowrocket**, **Happ**, and **AmneziaWG** without distinguishing RU App Store availability, TestFlight/dual-Apple-ID workflows, or macOS desktop alternatives—and still promotes **AmneziaWG** prominently despite ADR-0014 deprecating it as opt-in legacy due to server/UDP instability.

2. **Apple-Specific Configuration & Memory Bugs in `sub-server.py`:**
   - **Unmatched Apple User-Agents:** `do_GET` only checks `"sing-box"`, `"singbox"`, `"clash"`, `"mihomo"`. Native Apple clients (**`SFI/`**, **`SFM/`**, **`Karing/`**, **`Stash/`**, **`ClashMi/`**, **`V2Box/`**, **`v2RayTun/`**, **`FoXray/`**) fall through to plain `base64` URI lists instead of structured routing profiles with Split DNS and RU bypass.
   - **iOS NetworkExtension Instability in `build_singbox_json()`:** Hardcoded `"interface_name": "sing-tun"` breaks Apple `utun` allocation; missing `stack: "system"` and `mtu: 4064`; `strict_route: false`; `log.level: "info"`; and enabled `clash_api` downloading `metacubexd` consumes scarce RAM inside iOS `NEPacketTunnelProvider` (15–50 MB Jetsam crash ceiling).
   - **Missing GeoIP/GeoSite Direct URLs in `build_clash_yaml()`:** The YAML rules call `GEOSITE,ru,DIRECT` and `GEOIP,ru,DIRECT` without `geodata-mode: true`, `geox-url:`, or `rule-providers:`. iOS Clash/Mihomo clients (Karing, Stash, Clash Mi) report missing direct GeoIP database URLs or fail when `raw.githubusercontent.com` is unreachable without an active tunnel.
   - **Missing Apple System Bypass:** `captive.apple.com` and `push.apple.com` (APNs) are not explicitly bypassed, risking delayed push notifications or broken captive-portal detection on Wi-Fi.

**Goal:** Deliver rock-solid, memory-safe, backward-compatible Apple configurations and an actionable RU client matrix through `scripts/sub-server.py`, the web dashboard, and `docs/research/apple-clients-ru-and-config-guide.md`, while keeping 100% of existing non-Apple behavior and tests intact.

---

## 2. RU App Availability Matrix (iPhone / iPad / Mac)

| Tier / Scenario | Client | Platforms | Core / Format | RU Status (2026) | Role in `vpn-installer` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. No Region Change (RU App Store / TestFlight)** | **Karing** | iOS, iPadOS, macOS | `sing-box` / reads Clash YAML & sing-box JSON | **Available free in RU App Store** | **Primary recommended iOS/iPadOS client** |
| | **Clash Mi** | iOS, iPadOS, macOS | `mihomo` / Clash YAML | **Available via TestFlight** (App Store RU app) & GitHub/Homebrew on Mac | **Primary Mihomo alternative without foreign Apple ID** |
| | **AmneziaWG** | iOS, macOS | WireGuard obfs / `.conf` | Available in RU App Store | **Legacy opt-in only** (per ADR-0014; not promoted as primary) |
| **2. Foreign Apple ID (KZ / TR / US)** | **Happ** | iOS, iPadOS, macOS | Xray / Base64 + `Routing` header | Removed from RU App Store (Mar 2026); free in foreign stores | Primary simple client for users with foreign Apple ID |
| | **Shadowrocket** | iOS, iPadOS, Apple Silicon Mac | Native / `.conf` (`gemini-auto.js`) | Paid (~$2.99); requires foreign Apple ID / gift balance | Power-user & Gemini SmartDNS client |
| | **sing-box (SFI)** | iOS, iPadOS | `sing-box` / `config.json` (`profile="ios"`) | Removed from RU App Store; free in foreign stores | Native `sing-box` power client |
| | **Stash** | iOS, iPadOS, macOS | Mihomo-compatible / Clash YAML | Paid; requires foreign Apple ID | Premium Clash-ecosystem Apple client |
| | **Streisand / V2Box / v2RayTun / FoXray** | iOS, iPadOS | Xray/sing-box / Base64 URI | Removed from RU App Store (Mar 2026); free in foreign stores | Supported seamlessly via Base64 + `Profile-Title` |
| **3. macOS (No App Store Restriction)** | **Clash Verge Rev** | macOS (arm64/x64) | `mihomo` / Clash YAML | Free via GitHub `.dmg` / `brew` | **Primary recommended macOS client** |
| | **Mihomo Party** | macOS (arm64/x64) | `mihomo` / Clash YAML | Free via GitHub `.dmg` / `brew` | Recommended macOS alternative |
| | **sing-box (SFM)** | macOS (arm64/x64) | `sing-box` / `config.json` (`profile="macos"`) | Free via GitHub / `brew` / foreign App Store | Native `sing-box` Mac client |
| | **Hiddify / Happ Desktop / Clash Mi** | macOS | `sing-box` / Xray / Mihomo | Free via GitHub `.dmg` / `brew` | Cross-platform desktop alternatives |

---

## 3. Architecture & Components

### 3.1 Client Detection & Format Resolver (`resolve_client_profile`)
Extract a pure, side-effect-free function in `scripts/sub-server.py`:

```python
resolve_client_profile(user_agent, accept, query, path_flags)
# -> dict(selected_format, singbox_profile, is_happ)
```

**Precedence rules (strictly backward-compatible):**
1. Explicit query/path overrides first:
   - `tg_data`, `mobileconfig`, `tg`, `shadowrocket`, `awg`, `awg-zip`, `amnezia`, `amnezia-uri`, `html`, `base64`.
   - `?format=sfi` / `?format=singbox-ios` -> `selected_format="singbox"`, `singbox_profile="ios"`.
   - `?format=sfm` / `?format=singbox-mac` -> `selected_format="singbox"`, `singbox_profile="macos"`.
   - `?format=singbox` / `?format=json` -> `selected_format="singbox"`, `singbox_profile="default"`.
   - `?format=karing` / `?format=stash` / `?format=clash` / `?format=mihomo` -> `selected_format="clash"`.
2. Automatic `User-Agent` negotiation when no explicit format is requested:
   - `sfi/` -> `selected_format="singbox"`, `singbox_profile="ios"`
   - `sfm/` -> `selected_format="singbox"`, `singbox_profile="macos"`
   - `sing-box`, `singbox`, `sfa/`, `sft/` -> `selected_format="singbox"`, `singbox_profile="default"`
   - `karing`, `stash`, `clashmi`, `clash-verge`, `mihomo`, `flclash`, `clash` -> `selected_format="clash"`
   - `happ` -> `selected_format="base64"`, `is_happ=True`
   - `streisand`, `v2box`, `v2raytun`, `foxray`, `v2ray`, `shadowrocket`, `nekobox`, `curl`, `wget` -> `selected_format="base64"`
   - Browser (`"text/html" in accept` and not a known proxy client) -> `selected_format="html"`
   - Fallback for unknown UA -> `selected_format="base64"`

**Subscription Response Headers:**
- Keep existing `Profile-Update-Interval: 24`, `Subscription-Userinfo`, `Routing`, `Routing-Enable`.
- Add `Profile-Title: base64:<base64(f"VPN - {username}")>` so Happ, Karing, Clash Mi, and v2RayTun display a clean localized subscription name.

### 3.2 `sing-box` JSON Profiles (`build_singbox_json(..., profile="default")`)

| Setting | `profile="default"` (existing) | `profile="ios"` (`SFI/`) | `profile="macos"` (`SFM/`) |
| :--- | :--- | :--- | :--- |
| `log.level` | `"info"` | `"warn"` (reduces heap churn) | `"warn"` |
| `tun.interface_name` | `"sing-tun"` | **Omitted** (OS allocates `utun*`) | **Omitted** (OS allocates `utun*`) |
| `tun.stack` | Default | `"system"` | `"system"` |
| `tun.mtu` | Default | `4064` | `4064` |
| `tun.strict_route` | `false` | `true` | `true` |
| `tun.platform.http_proxy` | Omitted | `{"enabled": true, "server": "127.0.0.1", "server_port": 20808}` | `{"enabled": true, "server": "127.0.0.1", "server_port": 20808}` |
| `experimental.clash_api` | Enabled (`127.0.0.1:9090` + `metacubexd`) | **Disabled by default** (avoids 15–50 MB Jetsam kill); enabled only if `?lan=1` or `?api=1` | Enabled (`127.0.0.1:9090` + `metacubexd`) |
| `experimental.cache_file` | Omitted | `{"enabled": true, "store_rdrc": true}` | `{"enabled": true, "store_rdrc": true}` |
| Apple system bypass | None | `captive.apple.com`, `push.apple.com` -> `direct` + `dns-direct` | `captive.apple.com`, `push.apple.com` -> `direct` + `dns-direct` |
| `rule_set` URLs | `raw.githubusercontent.com` | Self-hosted `/sub/geo/...` when `base_url` has a public domain, else CDN fallback | Same |

### 3.3 Clash / Mihomo YAML (`build_clash_yaml(..., base_url="")`)
Preserve `proxies`, `AUTO-FASTEST` (`url-test`), `FALLBACK` (`fallback`), `PROXY` (`select`), `GEOIP,private,DIRECT,no-resolve`, and `FORCE_PROXY_DOMAIN_SUFFIXES` rules, and add:
- **Explicit Geo Databases (`geodata-mode: true` + `geox-url:`):**
  - `geoip`, `geosite`, `mmdb` pointing to `https://<host>/sub/geo/<file>` (when `base_url` is public) or `https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/<file>` / GitHub Releases fallback. This directly resolves the missing GeoIP URL error on iOS clients.
- **Lightweight Binary `.mrs` `rule-providers:`:**
  - `geosite-ru` (`type: http`, `behavior: domain`, `format: mrs`)
  - `geoip-ru` (`type: http`, `behavior: ipcidr`, `format: mrs`)
  - Replacing heavy full-DB lookups with `RULE-SET,geosite-ru,DIRECT` and `RULE-SET,geoip-ru,DIRECT` dramatically reduces iOS RAM usage while working uniformly in **Karing, Stash, Clash Mi, Clash Verge Rev, and Mihomo Party**.
- **DNS Section (`dns:`):**
  - `enable: true`, `ipv6: false`, `enhanced-mode: fake-ip` (with `fake-ip-filter` for `*.lan`, `*.local`, `captive.apple.com`, `*.push.apple.com`, `+.ru`), `default-nameserver: [77.88.8.8]`, `nameserver: [https://1.1.1.1/dns-query, https://dns.quad9.net/dns-query]`, `nameserver-policy: {"+.ru": "https://dns.yandex.ru/dns-query", "+.xn--p1ai": "https://dns.yandex.ru/dns-query"}`.
- **Apple & LTE Rules:**
  - Explicit `DOMAIN,captive.apple.com,DIRECT` and `DOMAIN-SUFFIX,push.apple.com,DIRECT` before `MATCH,PROXY`.
  - Keep both TCP (`VLESS Reality`) and UDP (`Hysteria2`, `TUIC`) nodes inside `AUTO-FASTEST` (`url-test`) and `FALLBACK` so Russian mobile carrier UDP throttling automatically fails over to VLESS Reality.

### 3.4 Self-Hosted GeoIP/GeoSite Endpoint (`/sub/geo/<filename>`)
To guarantee iPhone/iPad clients can download GeoIP/GeoSite and `.srs`/`.mrs` rule databases without an already-active VPN (when GitHub raw/releases are throttled in RF):
- Add `GET /sub/geo/<filename>` (unauthenticated public static rule cache, strictly constrained by an explicit whitelist `GEO_ASSET_SOURCES` mapping allowed filenames to upstream URLs — zero path traversal).
- Whitelisted assets:
  - `geosite-category-ru.srs`, `geoip-ru.srs` (sing-box)
  - `geosite-ru.mrs`, `geoip-ru.mrs` (Mihomo/Karing/Stash/Clash Mi)
  - `geoip-lite.dat`, `geosite.dat`, `country-lite.mmdb` (`geox-url` fallback)
- Behavior:
  1. If `<vpn_dir>/geo-cache/<filename>` exists and is fresher than 24h (or exists while offline), serve directly with `200 OK` and `Cache-Control: public, max-age=3600`.
  2. Otherwise, attempt a short (5s) fetch from upstream into `<vpn_dir>/geo-cache/<filename>` via atomic temp-file rename; on failure, return `302 Found` redirecting to the upstream CDN URL (`cdn.jsdelivr.net` / `github.com`) so the server never crashes or blocks.

### 3.5 Shadowrocket & Happ Adjustments
- `build_shadowrocket_conf()`: add `push.apple.com`, `*.push.apple.com` to `skip-proxy` / `DIRECT` and keep `GEOIP,RU,DIRECT` directly after `RULE-SET,...,RUSSIA.list,DIRECT` so RU banking apps remain direct even if GitHub is temporarily unreachable.
- `build_happ_routing_json()`: add `domain:captive.apple.com` and `domain:push.apple.com` (and `suffix:push.apple.com`) to `DirectSites`.

### 3.6 Dashboard UX (`build_dashboard_html`) & Documentation
- Reorganize the 1-click import section into clear, RF-oriented Apple/Desktop blocks (using clean tabs or grouped cards):
  1. **iPhone / iPad — Без смены Apple ID (RU App Store / TestFlight):**
     - **Karing** (`karing://install-config?url={clash_sub_url}`) + RU App Store note.
     - **Clash Mi** (`clash://install-config?url={clash_sub_url}&name=VPN`) + TestFlight note.
  2. **iPhone / iPad — Зарубежный Apple ID:**
     - **Happ** (copy link + `happ://routing/onadd/...` + `happ://add/{base_url}`), **Shadowrocket** (`shadowrocket://config/add/...`), **sing-box (SFI)** (`sing-box://import-remote-profile?url={sfi_sub_url}#VPN`), **Stash / Streisand / V2Box / v2RayTun**.
     - Short 3-step callout explaining how to use a secondary foreign Apple ID **only in App Store** without signing out of iCloud.
  3. **macOS / Windows / Linux:**
     - **Clash Verge Rev / Mihomo Party / Clash Mi** (`clash://install-config?url=...`), **sing-box (SFM)** (`sing-box://import-remote-profile?url={sfm_sub_url}#VPN`), **Hiddify / Happ Desktop**.
  4. **AmneziaWG section:** Retain existing endpoints and tabs when AWG keys/configs exist, but clearly label it as legacy/opt-in (per ADR-0014) instead of recommending it as primary for Apple.
- Create **`docs/research/apple-clients-ru-and-config-guide.md`** documenting the complete 2026 RU App Store matrix, dual Apple ID setup, iOS NetworkExtension memory/TUN constraints, GeoIP/GeoSite `.mrs`/`.srs` delivery, and verification steps for iPhone/iPad/Mac, and link it from `docs/research/client-vs-server-configuration-guide.md`.

---

## 4. Data Flow & Error Handling

1. **Subscription Request (`GET /sub/<token>`):**
   - Invalid/inactive token -> `404 Not Found`.
   - `resolve_client_profile()` maps UA / `?format=` to format (`singbox`, `clash`, `shadowrocket`, `base64`, `html`, etc.) and `singbox_profile` (`default`, `ios`, `macos`).
   - Empty-node fail-safe (ADR-0015): if `nodes.json` exists (>100 bytes) and generated payload has 0 proxies -> `503 Service Unavailable` with `Retry-After: 5`.
   - Unknown User-Agent safely falls back to `base64` (or `html` when `Accept: text/html`).
2. **Geo Asset Request (`GET /sub/geo/<filename>`):**
   - Unknown `<filename>` not in `GEO_ASSET_SOURCES` -> `404 Not Found`.
   - Cache hit -> `200 OK` binary stream.
   - Cache miss + upstream fetch error -> `302 Found` to upstream CDN URL (never returns malformed partial files thanks to atomic `.tmp` write).

---

## 5. Verification & Testing Plan

1. **Zero Regressions:** Run `pytest tests/test_subscription_endpoint.py` (and related portal/SmartDNS tests) before and after changes; all existing assertions (including `build_singbox_json(manifest, user)` `profile="default"` returning `clash_api` on `127.0.0.1:9090` with `metacubexd`) must pass unmodified.
2. **New Automated Tests in `tests/test_subscription_endpoint.py`:**
   - Unit tests for `resolve_client_profile()` covering `SFI/1.11`, `SFM/1.11`, `Karing/1.0`, `Stash/2.6`, `ClashMi/1.0`, `Happ/2.0`, `Streisand/1.0`, `V2Box/2.0`, `v2RayTun/3.0`, `Shadowrocket/2100`, plus `?format=sfi`, `?format=sfm`, `?format=karing`.
   - Schema tests for `build_singbox_json(..., profile="ios")`: verifies no `interface_name`, `stack == "system"`, `mtu == 4064`, `strict_route is True`, `log.level == "warn"`, `platform.http_proxy.enabled is True`, `experimental.cache_file.enabled is True`, `clash_api` omitted by default (and present when `lan_access=True`), and Apple bypass rules (`captive.apple.com`, `push.apple.com`).
   - Schema tests for `build_singbox_json(..., profile="macos")`: verifies no `interface_name`, `stack == "system"`, `mtu == 4064`, `platform.http_proxy.enabled is True`, and `clash_api` enabled on `127.0.0.1:9090`.
   - Schema tests for `build_clash_yaml(..., base_url="https://sub.example.com/sub/tok")`: verifies valid YAML structure containing `geodata-mode: true`, `geox-url:` with direct URLs, `rule-providers:` with `format: mrs`, `RULE-SET,geosite-ru,DIRECT`, `RULE-SET,geoip-ru,DIRECT`, `dns:` with `nameserver-policy`, Apple bypass rules, and existing `AUTO-FASTEST` / `FALLBACK` / `PROXY` groups.
   - HTTP integration tests for `/sub/geo/<filename>` (cache hit, path-traversal / unknown filename rejection `404`, offline fallback `302`), `Profile-Title` header presence, and updated dashboard HTML sections/deep links (`karing://`, `clash://`, `sing-box://`, `happ://`, `shadowrocket://`).
