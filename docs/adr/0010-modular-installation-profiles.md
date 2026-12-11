# 0010: Modular Installation Profiles (Sing-box, AdGuard DNS/DoH, and Minimal Deployments)

## Context
Nodes provisioned by `vpn-installer` originally defaulted to a monolithic stack comprising Sing-box (VLESS Reality, Hysteria 2, TUIC v5, ShadowTLS v3), Caddy Decoy, Sub-server, AmneziaWG (kernel `awg0` / userspace `amneziawg-go`), and Telegram MTProto Proxy (`mtg:2`).

Operators requested the ability to deploy modular, lightweight nodes tailored for specific proxy workloads—most notably running **only Sing-box + DNS / DoH / DoT (AdGuard Home) + Decoy/Sub-server**, completely omitting AmneziaWG and MTProto Proxy to minimize attack surface, reduce memory usage, and simplify maintenance.

## Decision
1. **Installation Profiles**:
   - `full` (Default): Sing-box, Caddy, Sub-server, AmneziaWG, MTProto Proxy, optional AdGuard Home.
   - `singbox-adguard`: Sing-box (VLESS Reality, Hysteria 2, TUIC v5, ShadowTLS v3), Caddy Decoy, Sub-server, and AdGuard Home (53/TCP+UDP, 853/TCP DoT, DoH via Caddy `/dns-query`), with AmneziaWG and MTProto completely disabled.
   - `singbox-only`: Sing-box, Caddy Decoy, Sub-server, and native Sing-box Smart Split-DNS.

2. **CLI Flags & Environment Overrides**:
   - `install.sh --profile <full|singbox-adguard|singbox-only>` (or `INSTALL_PROFILE=<name>`).
   - Fine-grained flags: `--without-amnezia`, `--with-amnezia`, `--without-mtproto`, `--with-mtproto`, `--with-adguard` / `--enable-adguard`, `--without-adguard`.

3. **Docker Compose Profiles Integration**:
   - Declared declarative profiles in `templates/docker-compose.yml`:
     - `amneziawg`: `profiles: [full, amnezia]`
     - `mtg`: `profiles: [full, mtproto]`
     - `adguardhome`: `profiles: [adguard, singbox-adguard]`
     - `sing-box`, `caddy`, `sub-server`: no profile restrictor (active across all profiles).
   - `install.sh` manages `.env` with exact active `COMPOSE_PROFILES` and launches containers using matching `--profile` arguments.

4. **Adaptive Firewall, Health Diagnostics & CLI UX**:
   - `scripts/firewall-setup.sh` inspects `manifest.json` and skips opening port 48291/UDP or applying `10.8.0.0/16` MASQUERADE/FORWARD rules when AmneziaWG is disabled, and skips 8443/TCP when MTProto is disabled.
   - `scripts/doctor.py` dynamically resolves expected containers, listening ports, and tunnel checks from `manifest.json`, eliminating false-positive failures.
   - `bin/vpn status` and `bin/vpn user show` reflect active profiles without rendering orphaned credentials or broken links.

## Consequences
- Single-command automated deployment for Sing-box + AdGuard Home nodes (`install.sh --profile singbox-adguard`).
- 100% backwards compatibility preserved: invocations without flags continue to deploy the full stack.
- Zero kernel module dependencies (`amneziawg`) or extra listening ports when excluded.
