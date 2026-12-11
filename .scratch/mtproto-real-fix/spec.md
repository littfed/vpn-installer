# Spec: MTProto Fake-TLS Fix and WebProxy Cleanup

## Context
1. Telegram WebProxy (`tg://webproxy`) was mistakenly introduced without `tproxy-server` infrastructure. It must be completely removed.
2. MTProto Proxy on all exit nodes was configured with `www.cloudflare.com` as Fake-TLS SNI, which is actively blocked by TSPU (DPI) in Russia due to IP-SNI mismatch filtering.
3. On `ru_master`, `vpn user show` generated `127.0.0.1` or the Russian server domain for MTProto instead of foreign exit node IPs.

## Requirements
1. Remove all references to `tg://webproxy` from `bin/vpn`, `scripts/sub-server.py`, and tests.
2. Replace Fake-TLS SNI domain across all nodes from `www.cloudflare.com` to `gateway.icloud.com`.
3. Generate distinct cryptographically secure Fake-TLS secrets for each node.
4. Update `nodes.json` and container configs on `Node-1`, `Node-2`, `Node-3`, restarting only `mtproto-proxy`.
5. Support multi-node MTProto listing in `vpn user show` when `nodes.json` is present.
6. Verify live MTProto connectivity and run test suite.
