# 05: CLI Commands (`vpn adguard`) & Doctor Diagnostics

**What to build:** Implement `vpn adguard` CLI subcommands in `bin/vpn` and deep health verification checks for AdGuard Home and DoH in `scripts/doctor.py`.

**Blocked by:** 04-singbox-and-amnezia-dns-integration

**Status:** resolved

- [x] In `bin/vpn`:
  - `vpn adguard`: display AdGuard Home status, Web UI URLs (local & tunnel), and admin credentials.
  - `vpn adguard status`: check container status and query stats.
  - `vpn adguard restart`: restart the `adguardhome` container.
- [x] In `scripts/doctor.py`:
  - Check if AdGuard Home is enabled in `manifest.json`.
  - When enabled:
    - Verify `adguardhome` Docker container is running.
    - Test DNS resolution on `127.0.0.1:53` (UDP) using Python socket/DNS query.
    - Test DoH endpoint `/dns-query` on Caddy.
    - Report status in both console output and `--json` format.
