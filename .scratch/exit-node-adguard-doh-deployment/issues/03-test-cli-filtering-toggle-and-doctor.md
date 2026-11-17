# 03: Test CLI Filtering Toggle and Doctor Diagnostics

**What to build/do:** Test runtime ad-filtering toggle via `vpn adguard filtering off|on`, inspect credentials via `vpn adguard show`, and run `vpn doctor` to confirm zero DNS regressions.

**Blocked by:** 02

**Status:** resolved

- [x] Run `vpn adguard show` on `103.54.16.241` to inspect credentials and URLs.
- [x] Run `vpn adguard filtering off` and verify `AdGuardHome.yaml` / container config disables filtering.
- [x] Run `vpn adguard filtering on` and verify filtering is restored.
- [x] Run `vpn doctor` and confirm AdGuard Home container and DNS resolution pass checks.
