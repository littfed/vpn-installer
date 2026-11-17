# 01: Sync Updated Codebase to ru_master

**What to build/do:** Connect via SSH/SFTP to `ru_master` (`82.146.63.67`) and upload updated CLI, scripts, and templates without disrupting active VPN user registry and configuration data.

**Blocked by:** none

**Status:** resolved

- [x] Connect over SSH to `82.146.63.67` using credentials from `test-servers.local.json`.
- [x] Transfer files via SFTP to `/opt/vpn-installer/`:
  - `bin/vpn` -> `/opt/vpn-installer/bin/vpn` (chmod 0755)
  - `scripts/sub-server.py` -> `/opt/vpn-installer/scripts/sub-server.py` (chmod 0755)
  - `scripts/doctor.py` -> `/opt/vpn-installer/scripts/doctor.py` (chmod 0755)
  - `scripts/fleet-manager.py` -> `/opt/vpn-installer/scripts/fleet-manager.py` (chmod 0755)
  - `templates/AdGuardHome.yaml.template` -> `/opt/vpn-installer/templates/AdGuardHome.yaml.template` (chmod 0644)
  - `templates/docker-compose.yml` -> `/opt/vpn-installer/templates/docker-compose.yml` (chmod 0644)
  - `templates/config.json.template` -> `/opt/vpn-installer/templates/config.json.template` (chmod 0644)
  - `templates/Caddyfile` -> `/opt/vpn-installer/templates/Caddyfile` (chmod 0644)
- [x] Verify file checksums / existence on remote target.
