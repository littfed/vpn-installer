# 06: Automated Test Suite & Integration Verification

**What to build:** Comprehensive automated pytest test suite (`tests/test_adguard_home_doh.py`) verifying AdGuard Home templates, Caddyfile DoH rules, installer `--enable-adguard` execution, CLI dispatch, and `vpn doctor` diagnostics.

**Blocked by:** 05-cli-commands-and-doctor-diagnostic

**Status:** resolved

- [x] Create `tests/test_adguard_home_doh.py`:
  - `test_adguard_home_template_structure`: verify `AdGuardHome.yaml.template` has split upstreams, `edns_client_subnet: false`, `cache_optimistic: true`, and correct bind addresses.
  - `test_docker_compose_and_caddy_doh`: verify Caddyfile contains `/dns-query*` and `/adguard/*` reverse proxy rules, and compose template defines `adguardhome`.
  - `test_install_script_with_enable_adguard`: verify password generation, manifest update, and config rendering.
  - `test_vpn_adguard_cli_dispatch`: verify `vpn adguard` prints URL and credentials from manifest.
  - `test_doctor_adguard_checks`: verify `vpn doctor` reports healthy status when AdGuard is running, and degraded when unreachable.
- [x] Ensure all 90 tests pass cleanly in pytest.
