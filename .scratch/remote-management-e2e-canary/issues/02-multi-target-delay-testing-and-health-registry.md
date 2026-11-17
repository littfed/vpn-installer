# 02: Multi-Target Delay Testing and Health Registry Integration

**What to build:** Implement multi-target delay testing against `https://www.google.com/generate_204` and `https://api.telegram.org` using `/proxies/{tag}/delay` and update `node-health.json`.

**Blocked by:** 01

**Status:** resolved

- [x] Query `/proxies/<tag>/delay?url=https://www.google.com/generate_204&timeout=5000` via urllib.
- [x] Query `/proxies/<tag>/delay?url=https://api.telegram.org&timeout=5000` via urllib.
- [x] Compute average delay: `(delay_google + delay_tg) / 2.0`.
- [x] Integrate with Circuit Breaker (healthy / degraded / down) and persist to `node-health.json`.
- [x] Add config setting `CANARY_CIRCUIT_BREAKER_FILTER` (default 0 / disabled) and fail-open safeguard (never leave client subscriptions empty).
