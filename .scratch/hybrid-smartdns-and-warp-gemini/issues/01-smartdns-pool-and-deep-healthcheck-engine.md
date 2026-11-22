# Issue 01: SmartDNS Pool & Deep Healthcheck Monitor

Status: ready-for-agent
Type: task

## Summary
Implement a Python health-checking script/daemon (`scripts/gemini-smartdns-monitor.py`) that monitors a pool of 4 SmartDNS providers (Xbox, GeoHide, Bezmezhau, Comss), validates HTTPS responses against Google Gemini, and maintains the active healthy upstream state.

## Requirements
1. **Provider Pool Definition:**
   - `xbox`: `https://xbox-dns.ru/dns-query` (probe: `ai.google.dev`)
   - `geohide`: `https://geohide.ru/dns-query` (probe: `makersuite.google.com`)
   - `bezmezhau`: `https://dns.bezmezhau.com/dns-query` (probe: `bard.google.com`)
   - `comss`: `https://dns.comss.one/dns-query` (probe: `gemini.google`)
2. **Health Validation Logic:**
   - Resolve `gemini.google.com` over DoH (RFC 8484 wireformat).
   - Issue an HTTPS GET request to `https://<probe-domain>/app?health=<timestamp>` with header `Host: gemini.google.com`.
   - Verify:
     - HTTP response status is `200`.
     - Body contains `<title>...Gemini</title>`.
     - Body does **NOT** contain `"Gemini isn't currently supported in your country"`.
3. **State Management & Dynamic Update:**
   - Write state to `/opt/vpn-installer/state/smartdns_state.json` (active provider, healthy IP, latency, last check timestamp).
   - If active provider changes, update `/opt/vpn-installer/config.json` with the new active SmartDNS server and reload Sing-box cleanly via `docker kill -s HUP sing-box-vpn`.
4. **Resilience:**
   - Stick to the current provider as long as it remains healthy (avoiding rapid flapping).
   - If all 4 SmartDNS providers fail, cleanly fallback to Cloudflare WARP failover.
