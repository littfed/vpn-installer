# 04: Sing-box & AmneziaWG DNS Integration & Subscription Delivery

**What to build:** Integrate AdGuard Home DNS into server Sing-box resolution, AmneziaWG/WireGuard interface gateway assignment, and client subscription delivery in `scripts/sub-server.py`.

**Blocked by:** 03-installer-enable-adguard-flag-and-manifest

**Status:** resolved

- [x] In `templates/config.json.template`:
  - When AdGuard Home is enabled, configure `dns.servers` to include local resolver `127.0.0.1` (`port: 53`, `type: udp`).
- [x] In `scripts/install.sh`, `scripts/user-sync.sh`, and `scripts/sub-server.py`:
  - Update generated WireGuard/AmneziaWG configs (`awg0.conf`) to supply `DNS = 10.8.0.1, 77.88.8.8` when AdGuard Home is enabled.
- [x] In `scripts/sub-server.py`:
  - Provide DoH URL (`https://<host>/dns-query`) in Sing-box client JSON configs and Web subscription dashboard when AdGuard is enabled.
