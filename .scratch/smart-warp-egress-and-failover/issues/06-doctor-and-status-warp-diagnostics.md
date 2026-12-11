# Issue 06: Doctor & Status WARP Diagnostics

Status: resolved
Type: task
Blocked by: 01-singbox-template-and-warp-profiles, 03-automated-warp-watchdog-and-systemd-service

## Summary
Integrate WARP egress state, active failover detection, and watchdog timer health into `scripts/doctor.py` and `bin/vpn status`.

## Requirements
1. **Live Egress Status Detection in `scripts/doctor.py`:**
   - Detect WARP configuration profile (`ai`, `full`, `disabled`).
   - For `ai` and `full` profiles:
     - Check if sing-box is currently routing via Cloudflare WARP (`Active: Cloudflare Anycast IP`) or has failed over to direct (`Fallback: Direct Native IP`).
     - Test reachability of OpenAI API endpoint through local sing-box inbound (`127.0.0.1:2080`).
     - Check `warp-watchdog.timer` and service status (`active (waiting)` / `running`).
2. **CLI Output Formatting:**
   - In `bin/vpn doctor`:
     - Display `[OK] WARP Egress: Active (162.159.192.1:2408)` or `[WARN] WARP Egress: Fallback (Egressing via Native Direct IP)`.
     - Display `[OK] WARP Watchdog: Active (systemd timer enabled)`.
   - In `bin/vpn status`:
     - Display clear one-line egress status under the Node Information banner.

## Answer
Implemented:
- Added Section `4.7 WARP & EGRESS ROUTING CHECKS` and BitTorrent policy inspection to `scripts/doctor.py`.
- Updated `bin/vpn status` to display active `WARP Profile` and `BitTorrent` policy under `Egress & Routing Policy`.
- Tested and verified in `tests/test_smart_warp_and_failover.py::TestSmartWarpAndFailover::test_doctor_warp_and_security_reporting`.

## Comments
- Implements agreed Q8 from architecture interview.
