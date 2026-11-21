# Issue 01: Docker Compose Service and Config Template for Telemt

Status: resolved

## Description
Replace `mtg` service in `templates/docker-compose.yml` with `mtproto` running `ghcr.io/telemt/telemt:latest`.
Create `templates/telemt.toml.template` for rendering telemt configuration.

## Tasks
- [x] Add `templates/telemt.toml.template` with middle proxy, `wb.ru`, and `tguser` secret.
- [x] Update `templates/docker-compose.yml` to define service `mtproto` (container `mtproto-proxy`, volume mount `./telemt/config.toml:/app/config.toml:ro`).
