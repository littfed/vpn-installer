# Issue 02: WARP Key Generation, License Key Support & Pre-flight Endpoint Probing

Status: resolved
Type: task
Blocked by: 01-singbox-template-and-warp-profiles

## Summary
Enhance `scripts/generate-warp-keys.py` and `scripts/install.sh` to support optional `WARP_LICENSE_KEY` (for Cloudflare WARP+ / Zero Trust integration) and perform active Anycast endpoint reachability probing during node installation so a responsive IP:Port is selected immediately.

## Requirements
1. **Optional License Key Support:**
   - Add `WARP_LICENSE_KEY` to `.env.example` (default empty).
   - If `WARP_LICENSE_KEY` is provided, `generate-warp-keys.py` associates the generated device registration with the license key via Cloudflare's API (`/reg/<id>/account`), unlocking WARP+ quotas and premium Anycast routing.
   - If empty, proceed with standard free WARP account generation.
2. **Active Endpoint Probing at Install Time:**
   - During `scripts/generate-warp-keys.py` execution or in `scripts/install.sh`, probe candidate Cloudflare Anycast endpoints:
     - IPs: `162.159.192.1`, `162.159.193.1`, `188.114.96.1`, `188.114.97.1`
     - Ports: `2408`, `500`, `4500`, `1701`
   - Select the first endpoint that confirms UDP packet flow / response, preventing nodes from deploying with blackholed default endpoints.
3. **Manifest Integration:**
   - Store `warp.profile`, `warp.endpoint`, `warp.port`, `warp.license_applied` in `manifest.json`.

## Answer
Implemented:
- Added `WARP_LICENSE_KEY` support and `bind_license_key()` API method to `scripts/generate-warp-keys.py`.
- Implemented `CANDIDATE_ENDPOINTS` list and `--probe-endpoints` flag in `scripts/generate-warp-keys.py`.
- Updated `scripts/install.sh` to pass `--probe-endpoints` and license key, storing `profile` and `license_applied` in `manifest.json`.
- Tested and verified.

## Comments
- Implements agreed Q6 and Q9 from architecture interview.
