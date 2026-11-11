# 03: Installer --enable-adguard Flag & Manifest Integration

**What to build:** Implement `--enable-adguard` argument handling in `scripts/install.sh`, generating secure admin credentials, rendering `AdGuardHome.yaml`, creating required directories, and recording credentials in `manifest.json`.

**Blocked by:** 02-caddy-doh-reverse-proxy-and-reality-fallback

**Status:** resolved

- [x] Support `--enable-adguard` flag in `scripts/install.sh`.
- [x] Generate a cryptographically secure random password for user `admin` and its bcrypt hash (using python3 or openssl/htpasswd).
- [x] Render `templates/AdGuardHome.yaml.template` into `/opt/vpn-installer/adguard/conf/AdGuardHome.yaml`.
- [x] Create `/opt/vpn-installer/adguard/work` directory with appropriate permissions.
- [x] Write `adguard` metadata into `manifest.json`:
  ```json
  "adguard": {
    "enabled": true,
    "web_url": "http://127.0.0.1:3000",
    "tunnel_url": "http://10.8.0.1:3000",
    "doh_url": "https://<domain>/dns-query",
    "username": "admin",
    "password": "<generated_password>"
  }
  ```
- [x] Ensure non-adguard installs (`--enable-adguard` omitted) continue to function identically with AdGuard container disabled or omitted from compose.
