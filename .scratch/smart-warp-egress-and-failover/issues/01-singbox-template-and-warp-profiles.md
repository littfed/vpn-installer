# Issue 01: Sing-box Template & Profile Support (WARP_PROFILE=ai|full|disabled)

Status: resolved
Type: task

## Summary
Update `templates/config.json.template` and configuration rendering logic to support the three agreed WARP egress profiles: `ai` (default), `full`, and `disabled`. Ensure modern Sing-box 1.12+ syntax conformance (removal of deprecated options like `strategy` under root `dns` and `domain_strategy` under `outbounds`).

## Requirements
1. **WARP WireGuard Endpoint & Failover Outbound:**
   - Define `endpoints` with `warp-out` WireGuard configuration when WARP is enabled.
   - Define `outbounds` with `warp-failover` of type `urltest` testing `https://api.openai.com` (interval: 3m, tolerance: 50) balancing `["warp-out", "direct"]`.
2. **Profile Rules:**
   - **`WARP_PROFILE=ai` (Default):**
     - Connectivity checks (`connectivitycheck.gstatic.com`, `cp.cloudflare.com/generate_204`, `captive.apple.com`, `msftconnecttest.com`) route to `direct`.
     - Google AI domains (`gemini.google.com`, `aistudio.google.com`, `notebooklm.google.com`, `generativelanguage.googleapis.com`, `makersuite.google.com`, `deepmind.google`, `deepmind.com`) route to `warp-failover`.
     - AI rule-sets (`geosite-openai`, `geosite-anthropic`, `geosite-cursor`) route to `warp-failover`.
     - General `geosite-google` and `cloudflare.com` route to `direct`.
     - Final route defaults to `direct`.
   - **`WARP_PROFILE=full`:**
     - Connectivity checks route to `direct`.
     - Final route defaults to `warp-failover`.
   - **`WARP_PROFILE=disabled`:**
     - Omit `warp-out` endpoint and `warp-failover` outbound.
     - All routes direct traffic to `direct`.
3. **Deprecation Fixes:**
   - Remove root `dns.strategy` (use `default_domain_resolver: "dns-direct"` and ensure `strategy: "prefer_ipv4"` is set where supported without breaking 1.12+).
   - Verify syntax passes `sing-box check`.

## Answer
Implemented:
- Updated `templates/config.json.template` with native `warp-failover` outbound (`urltest`) and profile-based rule sets.
- Added `--warp-profile [ai|full|disabled]` and `--without-warp` support to `scripts/install.sh`.
- Handled profile customisation in `render_singbox_config()` in `scripts/install.sh` and `scripts/user-sync.sh`.
- Removed deprecated `strategy` and `domain_strategy` directives to ensure full sing-box 1.12+ compliance.
- Tested and verified in `tests/test_smart_warp_and_failover.py`.

## Comments
- Implements agreed Q1, Q2, Q5, Q7 from architecture interview.
