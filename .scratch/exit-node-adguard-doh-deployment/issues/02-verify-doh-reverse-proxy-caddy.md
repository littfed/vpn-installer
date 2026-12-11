# 02: Verify DoH Reverse Proxy and DNS Resolution

**What to build/do:** Test DNS resolution on `exit_node` (`103.54.16.241`) over port 53 and via Caddy DoH endpoint (`/dns-query`).

**Blocked by:** 01

**Status:** resolved

- [x] Query local port 53 with `dig @127.0.0.1 yandex.ru` (domestic upstream).
- [x] Query local port 53 with `dig @127.0.0.1 google.com` (encrypted foreign upstream).
- [x] Test DoH endpoint via Caddy reverse proxy on `/dns-query` (HTTP/2 or HTTP/1.1 RFC 8484 payload).
- [x] Verify `manifest.json` contains valid `adguard` metadata and `web_url` / `doh_url`.
