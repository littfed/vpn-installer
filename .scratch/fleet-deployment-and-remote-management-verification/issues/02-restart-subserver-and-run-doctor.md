# 02: Restart Subscription Service and Run Diagnostics

**What to build/do:** Restart the subscription delivery service on `ru_master` (`82.146.63.67`) and run `vpn doctor` to confirm host and container health.

**Blocked by:** 01

**Status:** resolved

- [x] Restart `vpn-sub-server.service` (or `docker compose restart sub-server`).
- [x] Verify service is running and listening on port 8088 / reverse-proxied by Caddy.
- [x] Run `/opt/vpn-installer/bin/vpn doctor` and inspect output for any warnings or errors.
- [x] Check logs if any issues arise.
