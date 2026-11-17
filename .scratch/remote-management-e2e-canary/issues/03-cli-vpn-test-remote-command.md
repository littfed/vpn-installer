# 03: CLI Command `vpn test remote` Integration

**What to build:** Add CLI option `--remote` to `scripts/canary-probe.py` and implement `vpn test remote` (or `vpn node test --remote`) in `bin/vpn`.

**Blocked by:** 01, 02

**Status:** resolved

- [x] Add `--remote` flag to `scripts/canary-probe.py` argument parser.
- [x] Implement `vpn test remote` subcommand in `bin/vpn`.
- [x] Format beautiful table output showing protocols, Google RTT, Telegram RTT, Average RTT, and Status.
