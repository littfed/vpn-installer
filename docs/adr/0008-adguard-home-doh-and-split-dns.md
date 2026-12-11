# 0008: Self-Hosted AdGuard Home, DoH Egress, and Multi-Segment Split-DNS

## Context
Under aggressive censorship by TSPU / RKN, plain UDP port 53 DNS is subject to active DNS poisoning and transparent hijacking. Furthermore, public DoH/DoT endpoints (e.g. Cloudflare `1.1.1.1`, Google `8.8.8.8`) are throttled or intermittently blocked by IP and SNI. Simultaneously, passing real client IP subnets via EDNS0 Client Subnet (ECS) triggers geoblocking on foreign AI services (OpenAI, Claude, Spotify). Finally, routing Russian domestic domains (`.ru`, `.рф`, banks, Gosuslugi) through foreign exit nodes introduces severe latency and breaks access to services requiring Russian National CA certificates.

## Decision
1. **Containerized AdGuard Home Service**:
   Deploy an official `adguard/adguardhome:latest` container in `docker-compose.yml` operating as an isolated, high-performance caching DNS engine with ad/malware blocking capabilities under GPLv3.
   
2. **Network Topology & Port Safety**:
   - Plain UDP/TCP port 53 is bound strictly to internal loopback (`127.0.0.1:53`) and WireGuard/AmneziaWG gateway interfaces (`10.16.0.1:53` / `10.8.0.1:53`). Plain port 53 is **never exposed** to the public WAN, preventing DNS amplification attacks and unauthorized scanning.
   - The Web Management UI listens on `127.0.0.1:3000`, accessible to operators either via the VPN tunnel (`http://10.16.0.1:3000`) or via Caddy reverse proxy on `/adguard/*`. Admin credentials (`admin` / generated secure password) are recorded in `manifest.json`.

3. **Multi-Segment Split-Upstream Resolution**:
   - Russian domestic zones (`[/ru/]`, `[/su/]`, `[/xn--p1ai/]`, Gosuslugi, Sberbank, etc.) are forwarded directly to Yandex DNS (`77.88.8.8`) for lowest RTT and domestic CA compatibility.
   - All other external and blocked domains are routed via encrypted DoT/DoH (`tls://dns9.quad9.net`, `https://1.1.1.1/dns-query`).
   - ECS (`edns_client_subnet`) is explicitly disabled to prevent upstream geoblocking of AI services.
   - Optimistic caching and DNSSEC are enabled for fast sub-millisecond responses.

4. **DoH Endpoint via Caddy & Reality Fallback**:
   Caddy acts as the TLS termination reverse proxy for DoH (`/dns-query` -> AdGuard Home internal DoH/HTTP port `3053` or `127.0.0.1:3000/dns-query`), multiplexed over port 443 via VLESS Reality fallback.

5. **Fleet & Client Integration**:
   - The node's `sing-box` instance routes external DNS requests to `127.0.0.1:53` (AdGuard Home).
   - AmneziaWG and WireGuard client profiles are provisioned with `DNS = 10.16.0.1`.
   - Sing-box subscription configurations in `scripts/sub-server.py` route encrypted client DNS queries to the node's DoH endpoint.

6. **Dual DNS Engine & CLI Management**:
   - The stack supports two coexisting operation modes:
     - **Mode 1 (AdGuard Home)**: activated via `--enable-adguard`, provisions AdGuard Home with Web UI and DoH. Includes full runtime ad-filtering control: `--no-filter` flag and CLI toggle `vpn adguard filtering on|off`.
     - **Mode 2 (Sing-Box Native Smart DNS)**: default zero-overhead mode without additional containers, using Sing-Box inbound `type: "dns"` on port 53 with built-in Split-DNS rules (`geosite-ru` -> Yandex DNS, foreign/AI -> encrypted DoT/DoH).
   - CLI commands `vpn adguard [show|filtering <on|off>|status|restart]` provide status and credentials inspection.
   - Diagnostics in `vpn doctor` (`scripts/doctor.py`) verify the active DNS engine health (`AdGuard Home Service` or `Sing-Box DNS Engine`), port 53 responsiveness, and upstream resolution.

## Consequences
- Complete immunity against local UDP 53 DNS poisoning and spoofing.
- Network-wide advertisement, tracker, and malware blocking available on demand with instant one-command toggle (`vpn adguard filtering on|off`).
- Zero-overhead alternative available out of the box for lightweight nodes requiring pure DoH / Split-DNS without extra memory consumption.
- Seamless coexistence of low-latency Russian domestic services and unrestricted foreign AI services without DNS leaks or IP geoblocks.
- Zero risk of WAN DNS amplification abuse.
