# 16. Censorship-Resistant Private Management Plane

Date: 2026-11-23

## Status

Accepted

## Context

Managing a fleet of distributed exit nodes from a Russian master coordinator (`ru_master`) or administrative workstations requires persistent, secure channels for:
- Remote command execution (SSH, Ansible, deployment scripts)
- Telemetry ingestion (Prometheus / VictoriaMetrics `node-exporter` on port 9100, `sing-box` Clash API on port 9090)
- Fleet registry synchronization (`nodes.json`, `manifest.json`, `users.json`)

Historically, standard WireGuard overlays (or mesh solutions like standard Tailscale) serve as the industry default for establishing an encrypted private network plane.

However, in the Russian Federation, standard WireGuard is systematically blocked by TSPU (ТСПУ) deep packet inspection across all major telecoms:
1. **Signature Detection**: Handshake Initiation packets (fixed 148 bytes, header byte `0x01`) and Handshake Response packets (fixed 92 bytes, header byte `0x02`) are dropped silently on boundary gateways regardless of destination port.
2. **Stateful Blackholing**: Once an uncamouflaged WireGuard handshake is observed, subsequent UDP flows between the IP pair are dropped or heavily throttled.
3. Exposing administrative ports (SSH 22, Node Exporter 9100) directly to the public internet creates severe vulnerabilities to port scans, brute-force attacks, and targeted provider blacklisting.

## Decision

1. **Deprecate Unobfuscated WireGuard for Host Management**:
   Standard WireGuard is officially forbidden as the transport for administrative or monitoring traffic between Russian management hosts and exit nodes.

2. **Primary Management Transport: Sing-box VLESS Reality Tunneling**:
   - Re-use the existing, highly hardened Sing-box VLESS Reality instance running on port 443 of each exit node.
   - For SSH and automation, management hosts route traffic through a local Sing-box client SOCKS5/HTTP inbound via OpenSSH `ProxyCommand` (`nc -X 5 -x 127.0.0.1:10808 %h %p`) or Layer 3 TUN device.
   - **Zero additional ports** and **zero additional daemon memory overhead** on exit nodes.
   - Traffic is cryptographically indistinguishable from legitimate TLS 1.3 browser sessions to approved SNI targets (`dl.google.com`, `apple.com`).

3. **Secondary L3 Mesh Transport: AmneziaWG 3.1 with Custom Headers**:
   - Where full Layer 3 IP routing (ICMP ping, multi-node mesh, direct IP routing) is mandatory, AmneziaWG (AWG 3.1) is used with randomized junk packets (`Jc`, `Jmin`, `Jmax`), padding (`S1`, `S2`), and unique 32-bit message type magic numbers (`H1`–`H4`).
   - Standard WireGuard handshake signatures are completely eliminated.

4. **Zero Public Management Ingress Policy**:
   - On all exit nodes, administrative ports (SSH 22, Node Exporter 9100) must strictly bind to loopback (`127.0.0.1`) or the overlay interface (`awg0` / `tun-mgmt`), with public ingress dropped by firewall rules (UFW / nftables).
   - Only port 443 (VLESS Reality / Decoy Site) and optionally the obfuscated AWG UDP port remain open to the public internet.

## Consequences

- Immune to TSPU WireGuard packet inspection and stateful UDP blackholing.
- Public scanners (Shodan, Censys) see only an authentic TLS 1.3 web server on port 443; SSH and metrics endpoints remain invisible.
- Memory budget on resource-constrained exit nodes (512MB–1GB RAM) is preserved by eliminating heavy management agents.
- Comprehensive implementation details, configuration recipes, and firewall templates are documented in [docs/research/censorship-resistant-private-management-plane.md](file:///C:/mimocode/vpn-installer/docs/research/censorship-resistant-private-management-plane.md).
