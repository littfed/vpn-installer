# Issue 04: BitTorrent Optional Management & CLI Control

Status: resolved
Type: task
Blocked by: 01-singbox-template-and-warp-profiles

## Summary
Implement configurable BitTorrent traffic filtering (`BLOCK_TORRENTS=true|false` in `.env`), route allowed torrents strictly through native direct egress (`direct`), and expose CLI management commands `bin/vpn torrent [allow|block|status]`.

## Requirements
1. **Default Safety Configuration:**
   - Add `BLOCK_TORRENTS=true` to `.env.example` and default manifest settings.
   - Outbound SMTP ports (25, 465, 587, 2525) and private IPs (`ip_is_private: true`) remain unconditionally blocked regardless of BitTorrent settings.
2. **Conditional Route Generation in `templates/config.json.template`:**
   - When `BLOCK_TORRENTS=true`: include rule `{"protocol": "bittorrent", "outbound": "block"}`.
   - When `BLOCK_TORRENTS=false`: include rule `{"protocol": "bittorrent", "outbound": "direct"}`.
   - **Critical Safety Invariant:** BitTorrent packets must NEVER be routed to `warp-out` or `warp-failover` under any circumstance, protecting Cloudflare accounts from immediate termination.
3. **CLI Command Integration:**
   - In `bin/vpn`:
     - `bin/vpn torrent allow` / `bin/vpn torrent on`: updates configuration to route BitTorrent to `direct`, validates config, reloads sing-box, updates `manifest.json`.
     - `bin/vpn torrent block` / `bin/vpn torrent off`: updates configuration to block BitTorrent, reloads sing-box, updates `manifest.json`.
     - `bin/vpn torrent status`: displays current BitTorrent policy (`Blocked` or `Allowed (Direct)`).

## Answer
Implemented:
- Added `BLOCK_TORRENTS=1` support and `--allow-torrents` / `--block-torrents` flags to `scripts/install.sh`.
- Saved `"security": {"block_torrents": bool}` in `manifest.json`.
- Implemented `cmd_torrent` in `bin/vpn` (`vpn torrent allow`, `vpn torrent block`, `vpn torrent status`).
- Enforced invariant in routing: when allowed, BitTorrent routes strictly to `direct` and never into WARP.
- Verified in `tests/test_smart_warp_and_failover.py::TestSmartWarpAndFailover::test_bittorrent_cli_toggle`.

## Comments
- Implements agreed Q11 and Q13 from architecture interview.
