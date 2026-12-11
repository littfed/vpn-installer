# Issue 07: Automated Tests & Fleet Validation

Status: resolved
Type: task
Blocked by: 01-singbox-template-and-warp-profiles, 02-warp-key-generation-license-and-endpoint-probing, 03-automated-warp-watchdog-and-systemd-service, 04-bittorrent-optional-management-and-cli, 05-client-subscription-dns-failover-and-ipv4-preference, 06-doctor-and-status-warp-diagnostics

## Summary
Add a comprehensive test suite in `tests/test_smart_warp_and_failover.py` to validate configuration templates across all profiles, verify watchdog rotation logic, test BitTorrent toggles, and validate `prefer_ipv4` adherence without regressions.

## Requirements
1. **Template Rendering Tests:**
   - Test rendering of `config.json` for `WARP_PROFILE=ai`:
     - Verify `warp-failover` outbound exists.
     - Verify connectivity check domains map to `direct`.
     - Verify AI domains and rule-sets map to `warp-failover`.
     - Verify general Google and Cloudflare domains map to `direct`.
   - Test rendering of `config.json` for `WARP_PROFILE=full`:
     - Verify default final rule routes to `warp-failover`.
   - Test rendering of `config.json` for `WARP_PROFILE=disabled`:
     - Verify `warp-out` and `warp-failover` are completely absent.
2. **BitTorrent Configuration Tests:**
   - Verify `BLOCK_TORRENTS=true` generates `{"protocol": "bittorrent", "outbound": "block"}`.
   - Verify `BLOCK_TORRENTS=false` generates `{"protocol": "bittorrent", "outbound": "direct"}`.
   - Assert BitTorrent is never bound to `warp-failover` or `warp-out`.
3. **Sub-Server DNS Tests:**
   - Verify generated client config includes secondary fallback DoH resolver.
   - Verify `geosite-ru` routes to `77.88.8.8` directly.
4. **Watchdog Logic Tests:**
   - Unit test endpoint rotation in `warp-watchdog.py` with mock unreachable UDP endpoints.
5. **Sing-box Syntax Conformance:**
   - Assert no deprecated `strategy` at `dns` root level or `domain_strategy` in outbounds.

## Answer
Implemented:
- Added comprehensive automated test suite `tests/test_smart_warp_and_failover.py` covering:
  1. Template rendering across `WARP_PROFILE=ai`, `full`, and `disabled`.
  2. BitTorrent security routing rules (`block` vs `direct` isolation).
  3. Client subscription split-DNS configuration (`prefer_ipv4`, secondary fallback DoH resolver `dns9.quad9.net`, RU bypass `77.88.8.8`).
  4. Anycast endpoint probing and rotation logic in `warp-watchdog.py`.
  5. Sing-box 1.12+ syntax conformance (absence of deprecated root `strategy` and outbound `domain_strategy`).
  6. Diagnostics in `doctor.py` and `bin/vpn status`.
- Verified all 7 tests in `tests/test_smart_warp_and_failover.py` pass cleanly.

## Comments
- Implements agreed Q12 from architecture interview.
