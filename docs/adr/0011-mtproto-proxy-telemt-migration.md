# 0011. Migration of MTProto Proxy Engine from mtg to telemt

Date: 2026-11-21

## Status
Accepted

## Context
The VPN stack previously bundled `nineseconds/mtg:2` (written in Go) for zero-install Telegram access over port `8443/TCP`.
While `mtg:2` functioned for simple desktop clients, real-world deployment across iOS (iPhone) and Android clients revealed critical issues:
1. **iOS TLS Handshake Sensitivity**: Official Telegram on iOS enforces strict TLS record sizing, ALPN negotiation, and anti-replay window validations. Synthetic TLS handshakes in `mtg` resulted in dropped connections or endless "Connecting..." loops on iPhone devices.
2. **DPI Filtering in Russia**: Handshakes using mismatched IP/SNI or throttled domains (`www.cloudflare.com`) are proactively intercepted by TSPU DPI filters.
3. **Rust `telemt` Proven Stability**: Testing `telemt` v3.5.17 (`ghcr.io/telemt/telemt:latest`) with `wb.ru` Fake-TLS and `use_middle_proxy = true` demonstrated 100% stable connectivity across both Android and iOS devices, with low latency and native Middle Proxy pool connection to Telegram DCs.

## Decision
1. **Replace `mtg` with `telemt`**:
   - Container name remains `mtproto-proxy` for backwards compatibility.
   - Image: `ghcr.io/telemt/telemt:latest`.
   - Configuration mounted from `/opt/vpn-installer/telemt/config.toml` (volume `/app/config.toml:ro`).
2. **Configuration Architecture**:
   - Modes: `classic = false`, `secure = false`, `tls = true`.
   - Middle Proxy: `use_middle_proxy = true`.
   - Default Fake-TLS SNI: `wb.ru`.
   - User credentials: 16-byte raw hex secret (`tguser = "<32_hex_chars>"`).
   - Client connection secret: `ee` + `raw_secret` + `hex(wb.ru)`.
3. **Compatibility**:
   - Preserves `manifest.json` schema (`protocols.mtproto.secret`, `domain`, `port`).
   - Preserves `users.json` and `nodes.json` link generation (`tg://proxy?...`).
   - Dynamic profile control (`--without-mtproto`, `--profile singbox-adguard`, etc.) remains identical.

## Consequences
- **Positive**:
  - Full compatibility with official Telegram clients on iOS and Android.
  - Active Middle-Proxy pooling directly with Telegram data centers.
  - Stronger DPI obfuscation against Russian censorship.
- **Negative / Neutral**:
  - Requires mounting `/opt/vpn-installer/telemt/config.toml` instead of environment-variable-only arguments.
