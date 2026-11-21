# Issue 05: Client Subscription DNS Redundancy & IPv4 Preference

Status: resolved
Type: task

## Summary
Enhance client sing-box subscription generation in `scripts/sub-server.py` to add secondary fallback DoH resolution and enforce `prefer_ipv4` strategy, ensuring uninterrupted DNS resolution even during server-side container maintenance.

## Requirements
1. **Fallback DoH in Generated Subscriptions:**
   - In `scripts/sub-server.py` (`generate_singbox_client_config`):
     - When AdGuard Home is enabled (`adguard.enabled: true`):
       - Primary DoH: `https://<server_domain>/dns-query` (via proxy detour).
       - Secondary Fallback DoH: `https://dns9.quad9.net/dns-query` (or `https://1.1.1.1/dns-query`, via proxy detour).
     - When AdGuard Home is disabled:
       - Primary DoH: `https://1.1.1.1/dns-query`.
       - Secondary Fallback DoH: `https://dns9.quad9.net/dns-query`.
2. **Domestic Split DNS Preservation:**
   - Ensure domestic Russian domains (`geosite-ru`) continue to route to local direct UDP resolver `77.88.8.8` without proxy detour.
   - Ads continue to be rejected client-side via `geosite-category-ads-all`.
3. **IPv4 Strategy Enactment:**
   - Ensure `strategy: "prefer_ipv4"` is cleanly configured in the client configuration's `dns` block, avoiding stalls from incomplete carrier IPv6 routing.

## Answer
Implemented:
- Added `dns-fallback` DoH server (`https://dns9.quad9.net/dns-query` with proxy detour) into `scripts/sub-server.py`.
- Preserved domestic Russian split resolution via `77.88.8.8` without detour.
- Set `strategy: "prefer_ipv4"` on client configurations.
- Tested and verified in `tests/test_smart_warp_and_failover.py::TestSmartWarpAndFailover::test_sub_server_fallback_doh`.

## Comments
- Implements agreed Q3, Q7, Q10 from architecture interview.
