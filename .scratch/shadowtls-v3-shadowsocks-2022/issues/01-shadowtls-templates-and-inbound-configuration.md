# 01: ShadowTLS v3 and Shadowsocks-2022 Inbound Configuration

**What to build:** Add `shadowtls` v3 and `shadowsocks` (2022-blake3-aes-128-gcm) inbounds to `templates/config.json.template` with loopback detour routing and SNI handshake to `gateway.icloud.com`.

**Blocked by:** none

**Status:** ready-for-agent

- [ ] Add `shadowtls-in` inbound on TCP port 2083 with `version: 3`, `strict_mode: true`, and handshake decoy to `gateway.icloud.com:443`.
- [ ] Add internal `ss-in` inbound on `127.0.0.1` with method `2022-blake3-aes-128-gcm` and multiplex enabled.
- [ ] Connect `shadowtls-in` detour to `ss-in`.
