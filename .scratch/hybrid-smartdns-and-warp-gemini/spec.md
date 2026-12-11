# Feature Specification: Hybrid SmartDNS + Cloudflare WARP for Gemini & Google AI

## 1. Overview & Problem Statement
Google Gemini operates across two distinct domain tiers:
1. **Web Frontend & Asset Infrastructure:** `gemini.google.com`, `aistudio.google.com`, `notebooklm.google.com`, `deepmind.com`, `*.gstatic.com`, `*.googleusercontent.com`.
2. **Backend AI Inference & Developer APIs:** `generativelanguage.googleapis.com`, `alkalimining-pa.googleapis.com`, `proactivebackend-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`.

### Why Individual Solutions Fail:
- **Static SmartDNS Alone:** Public SNI proxies (Xbox DNS, GeoHide, Bezmezhau, Comss) frequently degrade, change IPs, or become rate-limited by Google. Furthermore, as documented in `zeklop/shadowrocket-configs/docs/gemini.md`, SmartDNS SNI-proxies only forward web origins; developer APIs routed through them fail with:
  `FAILED_PRECONDITION (400): User location is not supported for the API use.`
  Additionally, routing only `gemini.google.com` while leaving `gstatic.com` and `accounts.google.com` on direct/different IPs causes cross-domain session mismatch.
- **Cloudflare WARP Alone:** Completely resolves the API location restriction, but may experience higher latency or Cloudflare CAPTCHAs during peak times.

### The Hybrid Solution:
Deploy a server-side **Auto-Healing SmartDNS + Cloudflare WARP Hybrid Router** on exit nodes:
1. **Dynamic SmartDNS Health Monitor:** Periodically probes a pool of 4 verified SmartDNS upstreams (Xbox, GeoHide, Bezmezhau, Comss) with full HTTPS deep-validation (verifying HTTP 200, `<title>Gemini</title>`, and the absence of `"Gemini isn't currently supported in your country"`).
2. **Sing-box Split-Routing:**
   - Web frontend and asset domains route through the **currently active healthy SmartDNS** $\to$ `direct` (connected to the verified European SNI proxy).
   - Core Google APIs route through **`warp-failover`**, completely avoiding the 400 location error.
   - If all SmartDNS providers are down or degraded, Sing-box automatically falls back to **`warp-failover`** for web frontend traffic as well.
3. **Universal Client Support:** Entirely server-side; functions transparently for HAPP (Android), Sing-box (iOS/Windows), Amnezia, and V2rayNG without requiring client JavaScript or manual config editing.
4. **Shadowrocket Subscription Extension:** For iOS Shadowrocket users, optionally deliver an optimized `gemini.conf` directly via `sub-server.py`.

---

## 2. Architecture & Components

```
┌────────────────────────────────────────────────────────┐
│ Client (HAPP / Sing-box / Amnezia / Shadowrocket)     │
└──────────────────────────┬─────────────────────────────┘
                           │ VLESS-Reality / Hysteria2 / TUIC
                           ▼
┌────────────────────────────────────────────────────────┐
│ Exit Node (Sing-box 1.14 + AdGuard Home)               │
│                                                        │
│  [vpn-smartdns-monitor.service (Timer / Daemon)]       │
│  - Probes: Xbox, GeoHide, Bezmezhau, Comss             │
│  - Deep validation: HTTP 200 + Title + No Block String │
│  - Updates /opt/vpn-installer/state/smartdns.json      │
│  - Signals Sing-box when primary upstream changes      │
│                                                        │
│  [Sing-box Split-DNS & Routing Engine]                 │
│  - Web Frontend (*.gemini, *.gstatic, *.google)        │
│      ├──► Healthy SmartDNS Proxy ──► [direct]          │
│      └──► (Fallback)             ──► [warp-failover]   │
│  - Google AI APIs (*.googleapis.com)                   │
│      └──► [warp-failover]        ──► [Cloudflare WARP] │
│  - General Internet / Russian sites                    │
│      └──► [dns-adguard]          ──► [direct]          │
└────────────────────────────────────────────────────────┘
```

---

## 3. Implementation Plan
- **Issue 01:** SmartDNS Provider Pool & Deep Healthcheck Monitor (`scripts/gemini-smartdns-monitor.py`).
- **Issue 02:** Sing-box Split-Routing & WARP API Template Integration (`templates/config.json.template`).
- **Issue 03:** Systemd Service & Automated Installer Wiring (`vpn-smartdns-monitor.service`).
- **Issue 04:** Shadowrocket Profile Delivery in Subscription Server (`scripts/sub-server.py`).
- **Issue 05:** Automated Pytest Test Suite & Node-4 Canary Verification (`tests/test_gemini_smartdns_hybrid.py`).
