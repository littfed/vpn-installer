# Issue 01: MTProto Real Fix and WebProxy Removal

Status: ready-for-human

## Tasks
- [x] Remove fake `Telegram WebProxy` (`tg://webproxy`) from `bin/vpn` and `scripts/sub-server.py`.
- [x] Generate new Fake-TLS secrets for `gateway.icloud.com` for Node-1, Node-2, Node-3.
- [x] Update `nodes.json` on `ru_master` with `gateway.icloud.com` and individual secrets.
- [x] Update `docker-compose.yml` and restart `mtproto-proxy` on Node-1, Node-2, Node-3.
- [x] Update `bin/vpn` so `vpn user show` outputs multi-node MTProto links if `nodes.json` exists.
- [x] Update tests in `tests/`.
- [x] Deploy to all servers and verify live connectivity.
