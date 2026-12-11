# 0014: Deprecate AmneziaWG by Default (Strictly Opt-in Protocol)

## Context
Originally, `vpn-installer` deployed AmneziaWG (AWG 2.0 / 3.1) as part of the default monolithic stack. However, operational experience and fleet monitoring showed:
1. WireGuard/AWG requires dedicated kernel headers or userland containers (`amneziawg-go`), complicating maintenance, firewall rules (UDP port forwarding, iptables NAT/MASQUERADE), and upgrades across heterogeneous Linux kernels.
2. In practice, modern proxy transports (VLESS Reality, Hysteria 2 with Salamander obfs, TUIC v5, and ShadowTLS v3) provide superior resistance to DPI/TSPU blocks with zero kernel dependencies, lower CPU overhead, and native integration into all cross-platform client ecosystems (sing-box, Clash Meta / Mihomo, Happ, Shadowrocket, Karing).
3. Operators requested that AmneziaWG never be installed by default on new fleet nodes.

## Decision
1. **AmneziaWG Disabled by Default**:
   - `ENABLE_AMNEZIA` in `scripts/install.sh` defaults strictly to `0` across all default installation flows and profiles (`full`, `singbox-adguard`, etc.).
   - AmneziaWG is now strictly **opt-in**: it will only be deployed if the operator explicitly passes `--with-amnezia` or sets `ENABLE_AMNEZIA=1`.
2. **Current Core Stack ("В паке остается")**:
   - **VLESS Reality** (443/TCP) — Modern SNI camouflage with zero TLS fingerprinting vulnerabilities.
   - **Hysteria 2** (443/UDP) — High-throughput QUIC/BBR transport with Salamander obfuscation for lossy mobile networks.
   - **TUIC v5** (8443/UDP) — Direct HTTP/3 QUIC transport with BBR congestion control.
   - **ShadowTLS v3 + Shadowsocks-2022** (2083/TCP) — TLS mimicry to real SNI with AEAD authentication for aggressive DPI bypass.
   - **Telemt (Fake-TLS v3 MTProto)** (8443/TCP) — Rust-based direct Telegram proxy with 1-click connect (`/sub/<token>/tg` and `/4graf`).
   - **AdGuard Home + Split DoH** (53/TCP+UDP, web 3000) — Local privacy DNS caching, anti-malware, ad blocking, and upstream DoH failover.
   - **Cloudflare WARP Egress & Watchdog** (WireGuard tunnel `warp-out` in Sing-box) — Anycast egress for unblocking AI and geo-restricted platforms (Google Gemini, OpenAI, Claude, Cursor, AI Studio).
   - **Sub-server & Portal** (`ru_master`) — Dynamic subscription generation (Sing-box, Clash Meta, Shadowrocket, V2Ray/Happ) and Clash API Canary latency probe.

## Consequences
- New nodes deploy with cleaner architecture: zero kernel headers required, faster install time, lower memory footprint, and no AWG UDP firewall overhead.
- Existing nodes with AmneziaWG already installed continue operating unaffected.
- Operators who still explicitly require AWG can invoke `install.sh --with-amnezia`.
