# Issue 02: Install Script and Secret Generation for Telemt

Status: resolved

## Description
Update `scripts/install.sh` to render `telemt` configuration in `setup_mtproto()`, use `wb.ru` as default MTProto domain, and extract raw secret for `[access.users]`.

## Tasks
- [x] Set `MTPROTO_DOMAIN="${MTPROTO_DOMAIN:-wb.ru}"`.
- [x] In `setup_mtproto()`, render `/opt/vpn-installer/telemt/config.toml` from template / python renderer.
- [x] Ensure directory `/opt/vpn-installer/telemt` and file permissions (0644).
- [x] Copy template to target installation directory when `REPO_ROOT != VPN_DIR`.
