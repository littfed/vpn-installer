# Issue 03: Systemd Service & Automated Installer Wiring

Status: ready-for-agent
Type: task

## Summary
Add systemd service and timer units (`vpn-smartdns-monitor.service` and `vpn-smartdns-monitor.timer`) to automate the healthcheck monitor on exit nodes, and wire installation into `scripts/install.sh`.

## Requirements
1. **Systemd Unit Files:**
   - `templates/vpn-smartdns-monitor.service`:
     Executes `/usr/bin/python3 /opt/vpn-installer/scripts/gemini-smartdns-monitor.py --once`.
     Restart policy: on-failure.
   - `templates/vpn-smartdns-monitor.timer`:
     Runs every 2 minutes with `OnBootSec=1min` and `OnUnitActiveSec=2min`.
2. **Installer Integration:**
   - In `scripts/install.sh`, install and enable `vpn-smartdns-monitor.timer` during node provisioning when WARP/smart routing is active.
   - Ensure state directory `/opt/vpn-installer/state` is created with appropriate permissions.
