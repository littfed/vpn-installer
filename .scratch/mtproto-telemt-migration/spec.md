# Specification: MTProto Proxy Migration (mtg -> telemt)

## Overview
Following user verification that `telemt` on `Node-1` (`103.54.16.241`) works stably on both Android and iPhone, this feature migrates the VPN installer codebase and fleet nodes from `nineseconds/mtg:2` to `ghcr.io/telemt/telemt:latest`.

## Architecture & Configuration
1. **Docker Compose Service (`templates/docker-compose.yml`)**:
   - Service name: `mtproto`
   - Image: `ghcr.io/telemt/telemt:latest`
   - Container name: `mtproto-proxy` (retains compatibility with `doctor.py`, `vpn status`, and post-flight checks)
   - Network mode: `host`
   - Volume: `/opt/vpn-installer/telemt/config.toml:/app/config.toml:ro`
   - Profiles: `[full, mtproto]`

2. **Template & Secret Derivation**:
   - Template: `templates/telemt.toml.template`
   - Default domain: `wb.ru`
   - Full Secret: `ee<raw_hex_32><domain_hex>`
   - `[access.users]` in `config.toml` takes raw 32-char hex secret (`raw_secret = secret[2:34]`)
   - Client links remain: `tg://proxy?server=<host>&port=8443&secret=<full_secret>`

3. **Install Script (`scripts/install.sh`)**:
   - Update `MTPROTO_DOMAIN` default to `wb.ru`.
   - Update `setup_mtproto()` to generate `/opt/vpn-installer/telemt/config.toml` from template or python inline renderer with proper permissions (chmod 644 for nonroot user).
   - Dynamic profile handling (`ENABLE_MTPROTO=0`) skips `telemt` configuration cleanly.

4. **Diagnostics & CLI (`bin/vpn`, `scripts/image-check.py`)**:
   - Update version parser in `scripts/image-check.py` to inspect `telemt`.
   - Update `bin/vpn` status label: `(Fake-TLS Telemt v3)`.

5. **Fleet Rollout**:
   - Standardize `Node-1` configuration and ensure permanent compose integration.
   - Deploy `telemt` on `Node-2` (`45.81.243.59`).
   - Deploy `telemt` on `Node-3` (`93.177.116.42`).
   - Update `nodes.json` on `ru_master` (`82.146.63.67`).
   - Leave `Node-4` (`88.218.93.209`) with its independent Amnezia telemt container intact.
