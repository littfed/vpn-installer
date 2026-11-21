# Issue 03: Automated WARP Watchdog & Systemd Service

Status: resolved
Type: task
Blocked by: 01-singbox-template-and-warp-profiles, 02-warp-key-generation-license-and-endpoint-probing

## Summary
Complete the standalone `scripts/warp-watchdog.py` monitor and package it as a systemd service (`templates/warp-watchdog.service` and `templates/warp-watchdog.timer`). Install and enable the timer during node deployment to run periodic health checks and automatic endpoint rotation.

## Requirements
1. **Watchdog Script (`scripts/warp-watchdog.py`):**
   - Read current WARP configuration and manifest from `/opt/vpn-installer/`.
   - Perform connectivity test through sing-box WARP outbound.
   - If unresponsive, iterate through candidate Anycast endpoints (`162.159.192.1`, `162.159.193.1`, `188.114.96.1`, `188.114.97.1`) on ports (`2408`, `500`, `4500`, `1701`).
   - Validate updated `config.json` via `sing-box check` before applying.
   - Reload sing-box container or service smoothly without interrupting existing client TCP connections.
   - Log rotation events with timestamps to `/var/log/warp-watchdog.log` (or systemd journal).
2. **Systemd Templates:**
   - Create `templates/warp-watchdog.service`.
   - Create `templates/warp-watchdog.timer` configured for `OnCalendar=*:0/20` (every 20 minutes) with randomized delay of 1 minute.
3. **Installer Integration:**
   - In `scripts/install.sh`, install service and timer files to `/etc/systemd/system/` and run `systemctl enable --now warp-watchdog.timer` when `WARP_PROFILE != disabled`.
   - Skip watchdog setup if `WARP_PROFILE=disabled`.

## Answer
Implemented:
- Created production `scripts/warp-watchdog.py` with local inbound trace checking (`socks5h://127.0.0.1:2080`), socket probing, configuration updating, and Docker container restarting.
- Created `templates/warp-watchdog.service` and `templates/warp-watchdog.timer` (20 minute interval with jitter).
- Integrated installation and enabling into `scripts/install.sh`.
- Tested in `tests/test_smart_warp_and_failover.py::TestSmartWarpAndFailover::test_warp_watchdog_rotation`.

## Comments
- Implements agreed Q4 from architecture interview.
