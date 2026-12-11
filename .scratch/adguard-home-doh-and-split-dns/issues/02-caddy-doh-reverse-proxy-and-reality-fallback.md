# 02: Caddy DoH Reverse Proxy & Reality Fallback Routing

**What to build:** Configure Caddy reverse proxy rules in `templates/Caddyfile` for `/dns-query` (RFC 8484 DoH) and `/adguard/*` (Web UI) pointing to AdGuard Home at `127.0.0.1:3000`.

**Blocked by:** 01-adguard-home-docker-service-and-template

**Status:** resolved

- [x] Update `templates/Caddyfile`:
  - Add `reverse_proxy /dns-query* 127.0.0.1:3000` to both port 8443 (Reality fallback) and port 80 blocks.
  - Add `reverse_proxy /adguard/* 127.0.0.1:3000` to allow secure web admin access.
  - Ensure security headers and ACME challenge handling remain intact.
- [x] Verify Reality handshake fallback behavior passes DoH requests cleanly to Caddy.
