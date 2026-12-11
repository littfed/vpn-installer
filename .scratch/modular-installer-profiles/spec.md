# Specification: Modular Installation Profiles (Sing-box + DNS/DoH/DoT Stack)

## Overview
Currently, `vpn-installer` provisions a full censorship-circumvention stack including:
1. Sing-box (VLESS Reality, Hysteria 2, TUIC v5, ShadowTLS v3 / Shadowsocks-2022)
2. Caddy Decoy & Sub-server
3. MTProto Proxy (`mtg:2`)
4. AmneziaWG (`amneziawg-go`, `awg0` tun interface)
5. AdGuard Home (optional via `--enable-adguard` / DNS engine)

The user requested the capability to deploy a new node with **only Sing-box + DNS / DoH / DoT (AdGuard Home) + Caddy Decoy/Sub-server**, completely omitting **AmneziaWG** and **MTProto proxy**.

This specification defines a clean, modular installation profile mechanism for `scripts/install.sh`, `templates/docker-compose.yml`, `scripts/doctor.py`, and firewall orchestration.

## Profile Definitions

### 1. `full` (Default)
- **Included**: Sing-box, Caddy Decoy, Sub-server, AmneziaWG, MTProto Proxy, AdGuard Home (optional).
- **Default for backwards compatibility**: Running `install.sh` without `--profile` maintains 100% existing behavior.

### 2. `singbox-adguard` (Target Request)
- **Included**:
  - Sing-box (VLESS Reality 443/TCP, Hysteria 2 443/UDP, TUIC v5 8443/UDP, ShadowTLS v3 2083/TCP).
  - Caddy Decoy (80/TCP, 8444/TCP loopback, reverse proxy for DoH `/dns-query` and Sub-server).
  - Sub-server (8088/TCP via Caddy).
  - AdGuard Home (53/TCP+UDP plain DNS, 853/TCP DoT, DoH via Caddy/TLS certs, ad/tracker filtering enabled by default).
- **Excluded**:
  - AmneziaWG (container `amnezia-awg2`, kernel `awg0`, port 48291/UDP, WireGuard iptables NAT/forwarding).
  - MTProto Proxy (container `mtproto-proxy`, port 8443/TCP).

### 3. `singbox-only`
- **Included**: Sing-box, Caddy Decoy, Sub-server, built-in Sing-box DNS resolver.
- **Excluded**: AmneziaWG, MTProto Proxy, AdGuard Home.

## CLI & Environment Variables
`scripts/install.sh` supports:
- `--profile <full|singbox-adguard|singbox-only>` (or `INSTALL_PROFILE=<name>`)
- Fine-grained overrides:
  - `--without-amnezia` (or `WITHOUT_AMNEZIA=1`)
  - `--without-mtproto` (or `WITHOUT_MTPROTO=1`)
  - `--with-adguard` / `--enable-adguard` (or `ENABLE_ADGUARD=1`)
  - `--without-adguard` (or `ENABLE_ADGUARD=0`)

When `--profile singbox-adguard` is selected:
- `ENABLE_AMNEZIA=0`
- `ENABLE_MTPROTO=0`
- `ENABLE_ADGUARD=1`

## Manifest Representation (`manifest.json`)
```json
{
  "protocols": {
    "vless_reality": { "enabled": true, ... },
    "hysteria2": { "enabled": true, ... },
    "tuic": { "enabled": true, ... },
    "shadowtls": { "enabled": true, ... },
    "warp": { "enabled": true, ... },
    "mtproto": { "enabled": false, "port": 8443, ... },
    "amneziawg": { "enabled": false, "port": 48291, ... }
  },
  "dns": {
    "engine": "adguard",
    "filtering": true
  },
  "adguard": {
    "enabled": true,
    "filtering": true,
    ...
  }
}
```

## Docker Compose Profiles & Service Lifecycle
`templates/docker-compose.yml`:
- Core services (no profile / always on): `sing-box`, `caddy`, `sub-server`.
- `mtg`: `profiles: [full, mtproto]`
- `amneziawg`: `profiles: [full, amnezia]`
- `adguardhome`: `profiles: [adguard, full-adguard, singbox-adguard]`

In `install.sh`:
- Docker compose environment `COMPOSE_PROFILES` is computed dynamically based on enabled services:
  - e.g. for `singbox-adguard`: `COMPOSE_PROFILES=adguard` (or passed via `docker compose --profile adguard up -d`).
  - for `full`: `COMPOSE_PROFILES=full,amnezia,mtproto` (plus `adguard` if enabled).

## Post-Flight Assertions & Diagnostics (`install.sh` and `doctor.py`)
- Post-flight checks in `install.sh` do not fail on missing `awg0.conf`, container `amneziawg`, or port 48291/8443-tcp when disabled.
- Post-flight checks assert container `adguardhome` and port 53/853 when AdGuard is enabled.
- `scripts/doctor.py` dynamically inspects `manifest.json` and adjusts expected containers, network listening sockets, and firewall rules accordingly.
