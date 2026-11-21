# Specification: Smart WARP Egress, Failover and Split-DNS Architecture

## Overview
When deploying VPN/proxy exit nodes in public clouds and budget hosting providers, egress IP addresses are frequently categorized as datacenter/hosting proxies. This causes:
1. Disruptive Cloudflare CAPTCHAs and Turnstile verification loops.
2. Google search "Unusual traffic from your computer network" reCAPTCHA prompts.
3. Access denials from strict AI and LLM APIs (OpenAI ChatGPT, Anthropic Claude, Cursor AI, Google Gemini).
4. False "No Internet" indicators on mobile operating systems (Android/iOS) when system connectivity checks (`generate_204`) get routed into degraded or rate-limited tunnels.

This specification details a robust, self-healing egress architecture built on **Sing-box 1.12+**, Cloudflare WARP Anycast WireGuard egress, intelligent fallback balancing (`urltest`), split-DNS resolution with AdGuard Home, and BitTorrent safety controls.

---

## Architectural Principles

```mermaid
flowchart TD
    subgraph Inbound ["Inbound Traffic (Port 443 / 8443 / 2083)"]
        ClientReq["Client Traffic: VLESS Reality / Hysteria 2 / TUIC / ShadowTLS"]
    end

    subgraph SingBox ["Sing-box Core Routing Engine"]
        RouteRules{"Route Rules"}
        UrlTest["warp-failover (urltest: api.openai.com)"]
    end

    subgraph Egress ["Egress Outbounds"]
        Direct["direct (Native Server IP)"]
        WarpOut["warp-out (Cloudflare WireGuard)"]
        Block["block (SMTP, Torrents if enabled, Private IP)"]
    end

    Inbound --> SingBox
    SingBox --> RouteRules

    RouteRules -->|"1. Connectivity Checks (generate_204)"| Direct
    RouteRules -->|"2. AI Domains (OpenAI, Claude, Cursor, Gemini)"| UrlTest
    RouteRules -->|"3. Search, YouTube, Cloudflare, General Web"| Direct
    RouteRules -->|"4. Abuse / Spam (SMTP 25/465/587, Local IPs)"| Block

    UrlTest -->|"Primary (if active)"| WarpOut
    UrlTest -->|"Fallback (if WARP down/filtered)"| Direct
```

### 1. Smart Egress Profiling (`WARP_PROFILE`)
Supported modes via `.env`:
* **`WARP_PROFILE=ai` (Default):**
  * Routes *only* AI/LLM domains requiring clean residential-like IP reputation through Cloudflare WARP.
  * Routes general internet, YouTube, Google Search, and Cloudflare CDN directly via the server's native IPv4/IPv6, preserving 1-10 Gbps native link performance and preventing search engine CAPTCHAs.
  * System connectivity checks (`connectivitycheck.gstatic.com`, `cp.cloudflare.com/generate_204`, `captive.apple.com`, `msftconnecttest.com`) bypass WARP strictly and route to `direct`.
* **`WARP_PROFILE=full`:**
  * Routes all general egress through `warp-failover`, masking the entire server IP.
  * Connectivity checks remain on `direct` to guarantee reliable network state signaling to mobile devices.
* **`WARP_PROFILE=disabled`:**
  * Disables the WARP WireGuard endpoint and `warp-failover` outbound completely, routing all traffic through `direct`.

### 2. Zero-Downtime Failover (`urltest`)
Sing-box natively manages an outbound selector:
```json
{
  "type": "urltest",
  "tag": "warp-failover",
  "outbounds": [
    "warp-out",
    "direct"
  ],
  "url": "https://api.openai.com",
  "interval": "3m",
  "tolerance": 50
}
```
If a cloud provider drops Cloudflare WireGuard UDP packets, sing-box automatically diverts requests to `direct` without connection drops or application errors.

### 3. Automated Watchdog & Endpoint Probing (`warp-watchdog`)
* **Probing at Installation:** `scripts/generate-warp-keys.py` and `scripts/install.sh` actively probe Cloudflare Anycast IPs (`162.159.192.1`, `162.159.193.1`, `188.114.96.1`, `188.114.97.1`) and ports (`2408`, `500`, `4500`, `1701`) to pick a confirmed reachable endpoint from minute one.
* **Continuous Monitoring:** A systemd service `warp-watchdog.service` triggered by `warp-watchdog.timer` every 20 minutes checks endpoint health. If dropped, it discovers a responsive alternate Anycast endpoint, validates the updated configuration using `sing-box check`, and reloads the container.

### 4. Client Split-DNS & Redundancy
* **In Client Subscriptions (`scripts/sub-server.py`):**
  * Russian zone (`geosite-ru`) resolves via local direct DNS (`77.88.8.8`) for correct domestic CDN routing and unblocked banking.
  * International domains resolve via encrypted DoH inside the proxy tunnel (`https://<host>/dns-query` or `https://1.1.1.1/dns-query`).
  * A secondary fallback DoH (`https://dns9.quad9.net/dns-query`) is provided in `dns.servers` to guarantee continuous name resolution if the server's AdGuard container is restarting.
* **IPv6 Strategy:** `prefer_ipv4` is enforced in Sing-box resolution to prevent connection hangs caused by incomplete IPv6 mobile routing in Russia.

### 5. BitTorrent Safety & Abuse Prevention
* Outbound SMTP (ports 25, 465, 587, 2525) and private IP subnets (`ip_is_private: true`) remain blocked in all profiles.
* BitTorrent traffic is blocked by default (`BLOCK_TORRENTS=true`).
* BitTorrent can be enabled via `BLOCK_TORRENTS=false` or CLI commands (`bin/vpn torrent allow` / `bin/vpn torrent block`).
* **Strict Safety Constraint:** When BitTorrent is allowed, it is routed **strictly to `direct`** and never into `warp-out` or `warp-failover`, protecting the Cloudflare WARP account from immediate suspension.

### 6. Diagnostics & Verification
* `bin/vpn doctor` and `bin/vpn status` report the live state:
  * `WARP: Active (Cloudflare Anycast IP:Port)`
  * `WARP: Fallback (Egressing via Direct Native IP)`
  * `WARP: Disabled`
* Test suite in `tests/test_smart_warp_and_failover.py` verifies configuration compilation, watchdog rotation, CLI commands, and Sing-box 1.12+ syntax conformance.
