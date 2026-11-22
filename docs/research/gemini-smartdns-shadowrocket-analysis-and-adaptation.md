# Research: Gemini Smart DNS Architecture in Shadowrocket & Adaptation to VPN-Installer

## Executive Summary
This research analyzes the architecture implemented by [zeklop/shadowrocket-configs](https://github.com/zeklop/shadowrocket-configs) in `docs/gemini.md`, `gemini.conf`, and `scripts/gemini-auto.js`, investigates why a simple static SmartDNS configuration is insufficient for stable Google Gemini operation, and details how this approach can be adapted to the `vpn-installer` infrastructure (Sing-box, exit nodes, subscription server, and multi-client ecosystem).

---

## 1. Primary Source Analysis: zeklop/shadowrocket-configs

### 1.1 Components & Workflow
The repository provides a client-side split-routing and dynamic DNS failover solution for iOS/macOS Shadowrocket:
- [`gemini.conf`](https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/gemini.conf): Shadowrocket configuration file defining rule sets, DNS servers (`quic://dns11.quad9.net`, `tls://common.dot.dns.yandex.net`), and a comprehensive `[Host]` interception map.
- [`scripts/gemini-auto.js`](https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/scripts/gemini-auto.js): Dual-purpose JavaScript executing both as a DNS resolver (`type=dns`) and as a background recurring health monitor (`type=cron`, every 60s).
- [`docs/gemini.md`](https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/docs/gemini.md): Architecture documentation, diagnostic logs, and known limitations (including the Antigravity API regional restriction).

### 1.2 The Core Problem Solved by gemini-auto.js
Google enforces Gemini geo-restrictions by inspecting the egress IP address of the client:
1. **Frontend Landing & Session:** Checks IP during HTTP GET to `https://gemini.google.com/app`. If Russia or an excluded region, it returns HTTP 200 with text `"Gemini isn't currently supported in your country"`.
2. **API & Model Execution:** Sends background gRPC/JSON calls to Google APIs (`alkalimining-pa.googleapis.com`, `generativelanguage.googleapis.com`, `daily-cloudcode-pa.googleapis.com`).
3. **Flapping & Stale Proxies:** Public SmartDNS / SNI-proxies (Xbox, GeoHide, Bezmezhau, Comss) frequently degrade, change IPs, get rate-limited by Google, or get blocked by Russian TSPU/DPI.

A static DoH configuration inevitably breaks because when that single proxy IP is flagged or throttled, Gemini either stalls or drops into regional refusal.

### 1.3 How gemini-auto.js Solves This Dynamically
1. **Multi-Provider Pool:**
   - **Xbox DNS:** `https://xbox-dns.ru/dns-query` (probe: `ai.google.dev`)
   - **GeoHide:** `https://geohide.ru/dns-query` (probe: `makersuite.google.com`)
   - **Bezmezhau:** `https://dns.bezmezhau.com/dns-query` (probe: `bard.google.com`)
   - **Comss:** `https://dns.comss.one/dns-query` (probe: `gemini.google`)
2. **Active Deep Health-Checking:**
   Every minute, cron iterates through providers in priority order. For each candidate:
   - Resolves `gemini.google.com` over binary DoH.
   - Sends an HTTPS request (`GET` every 10 min, `HEAD` between intervals) with header `Host: gemini.google.com` to `https://<probe-domain>/app?health=<timestamp>`.
   - Validates response:
     - HTTP Status: `200 OK`
     - HTML Body: Contains `<title>...Gemini</title>`
     - Absence of Error: Does **NOT** contain `"Gemini isn't currently supported in your country"`.
   - Caches the validated working IP in persistent storage (`$persistentStore`).
3. **The `[Host]` Interception Table:**
   Shadowrocket intercepts ALL Google domains via `script:GEMINI-AUTO-DNS`:
   - `gemini.google.com`, `google.com`, `*.google.com`, `gstatic.com`, `*.gstatic.com`, `googleapis.com`, `*.googleapis.com`, `googleusercontent.com`, `*.googleusercontent.com`, `deepmind.com`, `ai.studio`.
   When the browser requests any of these, the DNS script returns the currently validated European SNI-proxy IP.
4. **Direct Client Egress:**
   In `[Rule]`, `RULE-SET,GOOGLE.list,DIRECT` instructs Shadowrocket to send the TCP/TLS connection directly to the SNI proxy IP without passing through any intermediate VPN node.

---

## 2. Why Our Static SmartDNS Test on Node-4 Felt Insufficient

When we enabled `sync.bezmezhau.com` statically on Node-4:
1. **Partial Domain Coverage:**
   We only directed `gemini.google.com` and `aistudio.google.com` to SmartDNS.
   However, Gemini's web application loads authentication state from `accounts.google.com`, static scripts from `gstatic.com`, avatars/files from `googleusercontent.com`, and inferences from `*.googleapis.com`.
   Because these secondary domains were either resolving to real Google IPs (or WARP) while the main page went to Romania, Google detected session IP inconsistency, causing sluggishness or degraded behavior.
2. **Public SNI-Proxy Overhead:**
   Public SNI proxies (like Bezmezhau `194.110.174.251`) are shared community servers with moderate latency (~300ms from RU) and occasional rate-limiting. Compared to Cloudflare WARP's 10Gbps Anycast network with direct peering to Google, a single static public SNI proxy does not feel faster.
3. **The API Limitation (Documented in gemini.md):**
   As explicitly noted in `docs/gemini.md` under Section *"Antigravity"*:
   > *"02.10.2026 в 23:01 локальный Antigravity получил `FAILED_PRECONDITION (400): User location is not supported for the API use.`; Shadowrocket отправлял `daily-cloudcode-pa.googleapis.com` DIRECT через ответ Xbox DNS... Smart DNS не обеспечивает обход для API приложений."*
   SmartDNS servers generally only whitelist and proxy browser-facing HTTP origins. Internal API endpoints (`googleapis.com`) often fall through or fail.

---

## 3. How We Can Adapt This to Our Infrastructure

Instead of requiring every user on iPhone, Android, or PC to manually install JavaScript files and Shadowrocket scripts, we can adapt this architecture into a **clean, transparent server-side implementation** on our nodes:

### Approach A: Server-Side SmartDNS Watchdog & Failover (Recommended)
On our exit nodes (Node-1..4), we already run Sing-box with `warp-failover`. We can deploy a lightweight Python watchdog (`scripts/smartdns-watchdog.py`) that mirrors `gemini-auto.js`:

```
┌────────────────────────────────────────────────────────┐
│ Client (HAPP / Sing-box / Amnezia / Shadowrocket)     │
└──────────────────────────┬─────────────────────────────┘
                           │ VLESS / Hy2 / TUIC
                           ▼
┌────────────────────────────────────────────────────────┐
│ Exit Node (Node-4 / Sing-box 1.14)                     │
│                                                        │
│  [SmartDNS Watchdog Service (Cron / Daemon)]           │
│  - Probes Xbox, GeoHide, Bezmezhau, Comss              │
│  - Validates Gemini HTTP 200 & Title                   │
│  - Selects fastest healthy SmartDNS upstream           │
│                                                        │
│  [Sing-box Split-DNS & Router]                         │
│  - Google Web / Gemini  ──► Healthy SmartDNS ──► Direct│
│  - Google APIs / Gemini ──► warp-failover    ──► WARP  │
│  - If SmartDNS fails    ──► warp-failover    ──► WARP  │
└────────────────────────────────────────────────────────┘
```

#### Advantages:
1. **Universal:** Works for ANY client (HAPP on Android, Sing-box on iOS/Windows, V2rayNG) with zero client-side scripts.
2. **Immune to TSPU:** Because the exit node is outside Russia, it can probe all DoH providers and SNI proxies with zero DPI blocking and low European latency.
3. **Fixes the API Problem:** Web frontend requests can use the verified SmartDNS while API calls (`*.googleapis.com`) route through `warp-failover`, completely bypassing the `FAILED_PRECONDITION (400)` error.
4. **Auto-Healing:** If Bezmezhau slows down, the watchdog switches to GeoHide or Xbox DNS; if all 4 are down, it falls back to Cloudflare WARP.

### Approach B: 1-Click Shadowrocket Profile via Sub-Server
For users who prefer using Shadowrocket natively on iOS/macOS:
1. In `scripts/sub-server.py`, add a dedicated endpoint `/sub/shadowrocket/<token>` that serves a pre-rendered `gemini.conf` incorporating:
   - The user's active node credentials (VLESS/Reality, Hysteria2).
   - The `[Host]`, `[Script]`, and `[Rule]` definitions from `zeklop/shadowrocket-configs`.
2. Host the verified `gemini-auto.js` directly on our subscription server (`ru_master`) so users can download it with 1 click without third-party GitHub dependencies.

---

## 4. Actionable Next Steps
1. **Add Complete Domain Coverage to Node-4:**
   Include the full Google auth and web assets suite (`accounts.google.com`, `*.gstatic.com`, `*.googleusercontent.com`, `deepmind.com`) in the rule set so Google session consistency is maintained.
2. **Implement Server-Side Healthcheck:**
   Package the probe logic from `gemini-auto.js` into our Python tooling so our nodes automatically pick the fastest working SmartDNS or fall back to WARP.
3. **Expose Shadowrocket Profile in Web Dashboard:**
   Provide a button in the web portal for iOS Shadowrocket users to import the complete Gemini-optimized profile.
