# Issue 02: Docker Compose Profiles and Firewall Service Isolation

Status: resolved
Type: task

## Summary
Update `templates/docker-compose.yml` and `scripts/install.sh` / `scripts/firewall-setup.sh` so that containers and firewall rules reflect only the active profile's services.

## Requirements
1. `templates/docker-compose.yml`:
   - Assign `profiles: [full, amnezia]` to service `amneziawg`.
   - Assign `profiles: [full, mtproto]` to service `mtg`.
   - Ensure `adguardhome` has profiles `[adguard, full-adguard, singbox-adguard]`.
   - Keep `sing-box`, `caddy`, and `sub-server` running under all profiles (no profile restrictor).
2. Service Startup (`scripts/install.sh`):
   - Compute `COMPOSE_PROFILES` dynamically based on enabled services.
   - For `full`: `COMPOSE_PROFILES=full,amnezia,mtproto` (plus `adguard` if AdGuard enabled).
   - For `singbox-adguard`: `COMPOSE_PROFILES=singbox-adguard,adguard`.
   - Write `COMPOSE_PROFILES=...` to `.env`.
   - Run `docker compose --profile ... up -d --remove-orphans`.
3. Firewall & Post-Flight Assertions:
   - In `scripts/install.sh`:
     - Only assert `awg0.conf` exists if AmneziaWG is enabled.
     - Only assert `amneziawg` container running if AmneziaWG is enabled.
     - Assert `adguardhome` container running if AdGuard is enabled.
     - Adjust expected listening ports check: 443, 2083 always; 8443 (TUIC UDP / MTProto TCP); 48291 UDP only if AmneziaWG enabled; 53/853 only if AdGuard enabled.
   - In `scripts/firewall-setup.sh`:
     - If `manifest.json` exists and `protocols.amneziawg.enabled == false`, do not open 48291/UDP and skip `awg0` interface routing / MASQUERADE rules.
     - If `manifest.json` exists and `protocols.mtproto.enabled == false`, do not open 8443/TCP (while preserving 8443/UDP for TUIC).
     - If `manifest.json` exists and `adguard.enabled == true`, ensure ports 53/TCP+UDP and 853/TCP (DoT) are allowed in UFW.

## Answer
Implemented:
- In `templates/docker-compose.yml`:
  - `amneziawg` assigned `profiles: [full, amnezia]`.
  - `mtg` assigned `profiles: [full, mtproto]`.
  - `adguardhome` assigned `profiles: [adguard, singbox-adguard]`.
  - `sing-box`, `caddy`, and `sub-server` remain active across all profiles.
- In `scripts/install.sh`:
  - `setup_compose_env` dynamically generates `.env` with exact active `COMPOSE_PROFILES`.
  - `start_services()` runs `docker compose` with explicit `--profile` flags matching active services.
  - Post-flight assertions for `awg0.conf`, container health, listening sockets, and firewall rules conditionally adapt to active services.
- In `scripts/firewall-setup.sh`:
  - UFW and iptables forwarding/MASQUERADE dynamically inspect `manifest.json` and isolate rules per enabled protocol.

## Comments
- Implemented and verified via automated test suite.
