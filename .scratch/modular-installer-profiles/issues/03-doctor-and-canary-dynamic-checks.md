# Issue 03: Doctor and Canary Dynamic Checks

Status: resolved
Type: task

## Summary
Update `scripts/doctor.py` to make health verification dynamically adapt to the enabled protocols in `manifest.json`, rather than unconditionally expecting AmneziaWG and MTProto to be running.

## Requirements
1. `scripts/doctor.py`:
   - Inspect `manifest.json`:
     - If `protocols.amneziawg.enabled` is `false`:
       - Do not include `amneziawg` in `core_containers`.
       - Do not check for port 48291/UDP.
       - Skip checking `awg0` interface and `awg0.conf`.
       - Skip checking `10.8.0.0/16` FORWARD and MASQUERADE rules.
     - If `protocols.mtproto.enabled` is `false`:
       - Do not include `mtproto-proxy` in `core_containers`.
       - Do not check for port 8443/TCP (MTProto). (Keep 8443/UDP for TUIC if enabled).
     - If `adguard.enabled` is `true`:
       - Check `adguardhome` container and port 53 / 853.
2. Verify `scripts/canary-probe.py`:
   - Ensure canary probe cleanly skips MTProto and AmneziaWG when marked `"enabled": false` in `nodes.json` / `manifest.json`.

## Answer
Implemented:
- In `scripts/doctor.py`:
  - `core_containers` dynamically assembled from `manifest.json` (`sing-box-vpn` and `caddy-decoy` always; `amneziawg`, `mtproto-proxy`, `adguardhome` based on active flags).
  - `expected_ports` dynamically includes 8443/TCP only when MTProto is enabled, 48291/UDP only when AmneziaWG is enabled, and 53/UDP+TCP and 853/TCP when AdGuard is enabled.
  - AmneziaWG interface and firewall FORWARD/MASQUERADE checks report `OK` with "(AmneziaWG disabled)" instead of failing.
- In `bin/vpn status` and `user show`:
  - Omitted or marked `[Disabled by profile]` when protocols are excluded.
- Verified in `tests/test_installer_profiles.py::test_doctor_dynamic_checks_for_singbox_adguard`.

## Comments
- Implemented and verified via automated test suite.
