# 03: Live Smoke-Test Sing-box Profile & Web Dashboard

**What to build/do:** Execute live HTTP smoke-tests against the active subscription endpoint on `ru_master` to verify Sing-box JSON with Clash API and the Web Dashboard HTML card.

**Blocked by:** 02

**Status:** resolved

- [x] Query `/opt/vpn-installer/users.json` on `ru_master` to find an active user token.
- [x] Test `GET https://<server-domain-or-ip>/sub/<token>?format=singbox`:
  - Verify JSON structure and presence of `experimental.clash_api`.
  - Verify `external_controller` is `"127.0.0.1:9090"`.
  - Verify `secret` matches 16-character SHA-256 hash of user UUID.
- [x] Test `GET https://<server-domain-or-ip>/sub/<token>?format=singbox&lan=1`:
  - Verify `external_controller` is `"0.0.0.0:9090"`.
- [x] Test `GET https://<server-domain-or-ip>/sub/<token>?format=html`:
  - Verify page contains link to `http://127.0.0.1:9090/ui`.
  - Verify page displays the secret token with copy button.
