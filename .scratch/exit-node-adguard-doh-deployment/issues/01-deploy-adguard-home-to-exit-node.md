# 01: Deploy AdGuard Home to Exit Node

**What to build/do:** Connect via SSH/SFTP to `exit_node` (`103.54.16.241`), upload updated scripts, templates, and CLI, and execute `install.sh --enable-adguard` to start the AdGuard Home container and configure `manifest.json`.

**Blocked by:** none

**Status:** resolved

- [x] Connect over SSH to `103.54.16.241` using credentials from `test-servers.local.json`.
- [x] Transfer files via SFTP to `/opt/vpn-installer/`:
  - `bin/vpn` -> `/opt/vpn-installer/bin/vpn` (chmod 0755)
  - `scripts/install.sh` -> `/opt/vpn-installer/scripts/install.sh` (chmod 0755)
  - `scripts/doctor.py` -> `/opt/vpn-installer/scripts/doctor.py` (chmod 0755)
  - `scripts/firewall-setup.sh` -> `/opt/vpn-installer/scripts/firewall-setup.sh` (chmod 0755)
  - `templates/AdGuardHome.yaml.template` -> `/opt/vpn-installer/templates/AdGuardHome.yaml.template` (chmod 0644)
  - `templates/docker-compose.yml` -> `/opt/vpn-installer/docker-compose.yml` (chmod 0644)
  - `templates/docker-compose.yml` -> `/opt/vpn-installer/templates/docker-compose.yml` (chmod 0644)
  - `templates/Caddyfile` -> `/opt/vpn-installer/templates/Caddyfile` (chmod 0644)
- [x] Execute `bash /opt/vpn-installer/scripts/install.sh --enable-adguard`.
- [x] Verify `docker ps` contains `adguardhome` container running.
