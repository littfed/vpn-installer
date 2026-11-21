# 0012: Smart WARP Egress, Self-Healing Failover, and Redundant Split-DNS

## Context
Egress IP addresses on public cloud VPS nodes frequently incur severe reputation penalties ("gray/dirty IP" status in threat intelligence and anti-bot databases). This leads to disruptive Cloudflare CAPTCHAs, persistent Google Search reCAPTCHAs, and outright access denial from modern LLM APIs (OpenAI, Anthropic Claude, Cursor AI, Google Gemini).

Earlier attempts to route all traffic or wide domain wildcards (`geosite-google`, `cloudflare.com`) into Cloudflare WARP created catastrophic secondary failures:
1. When a hosting provider or upstream network filters Cloudflare WireGuard Anycast UDP traffic (as observed on Node-4 in AS41745), routing device connectivity checks (`generate_204`) into WARP causes client devices (Android/iOS) to flag the connection as having "No Internet" and stop routing traffic.
2. Routing general Google and Cloudflare traffic into congested WARP ranges triggers search rate-limiting, CAPTCHA friction, and reduced throughput compared to native server bandwidth.
3. If an AdGuard Home container restarts on the server, client devices lacking a fallback DNS resolver experience complete name resolution timeouts.

## Decision
1. **Smart Egress Profiles (`WARP_PROFILE=ai|full|disabled`)**:
   - `ai` (Default): Routes strictly AI/LLM rule-sets (`geosite-openai`, `geosite-anthropic`, `geosite-cursor`, Google Gemini / AI Studio) through Cloudflare WARP. Connectivity checks (`connectivitycheck.gstatic.com`, `cp.cloudflare.com/generate_204`, etc.), Google Search, Cloudflare CDN, YouTube, and general traffic remain on native `direct` egress.
   - `full`: Routes all general traffic into WARP while keeping connectivity checks on `direct`.
   - `disabled`: Removes WARP endpoints and routes all traffic to `direct`.

2. **Zero-Downtime Failover via Sing-box `urltest`**:
   - Outbound `warp-failover` configures `outbounds: ["warp-out", "direct"]` probing `https://api.openai.com` (interval: 3m, tolerance: 50). If Cloudflare WireGuard traffic is dropped, sing-box immediately and seamlessly falls back to `direct`.

3. **Autonomous Watchdog & Pre-flight Probing (`warp-watchdog`)**:
   - Pre-flight probing at install time in `generate-warp-keys.py` and `install.sh` selects a responsive Anycast IP (`162.159.192.1`, `162.159.193.1`, `188.114.96.1`, `188.114.97.1`) and port (`2408`, `500`, `4500`, `1701`).
   - A systemd timer (`warp-watchdog.timer`) runs every 20 minutes to detect degradation and rotate endpoints with zero config corruption.

4. **Redundant Split-DNS & Carrier Stability**:
   - Client subscriptions (`scripts/sub-server.py`) supply a secondary fallback DoH (`https://dns9.quad9.net/dns-query`) alongside the primary server DoH (`/dns-query`).
   - Domestic domains (`geosite-ru`) resolve strictly via local `77.88.8.8` to preserve domestic services.
   - Enforce `strategy: "prefer_ipv4"` across client and server resolvers to prevent mobile network hangs on unroutable IPv6 paths.

5. **BitTorrent Safety Invariant**:
   - SMTP (ports 25, 465, 587, 2525) and private subnets remain unconditionally blocked.
   - BitTorrent is blocked by default (`BLOCK_TORRENTS=true`), switchable via `bin/vpn torrent [allow|block]`.
   - When allowed, BitTorrent is routed strictly to `direct` and never into WARP, preventing Cloudflare account bans.

## Consequences
- Clean resolution for AI tools and zero CAPTCHAs on standard Google and Cloudflare web surfing.
- Zero downtime when cloud hosting providers filter Cloudflare WireGuard ports.
- Total protection against DNS outages during container lifecycle operations.
