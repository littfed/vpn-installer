# Issue 04: Automated Unit and Integration Tests for Profiles

Status: resolved
Type: task

## Summary
Implement a test suite in `tests/test_installer_profiles.py` that thoroughly validates the new modular installer profiles, flags, manifest output, docker-compose profiles, and doctor diagnostics.

## Requirements
1. Test profile flag parsing (`--profile singbox-adguard`, `--profile full`, `--without-amnezia`, etc.).
2. Test manifest generation:
   - `singbox-adguard` profile sets `amneziawg.enabled: false`, `mtproto.enabled: false`, `adguard.enabled: true`, `dns.engine: "adguard"`.
   - `sing-box` `config.json` points upstream to AdGuard (127.0.0.1:53) and omits AWG DNS routes.
   - `awg0.conf` is not rendered or required.
   - `templates/docker-compose.yml` includes appropriate profiles.
3. Test `scripts/doctor.py`:
   - Validates that a node with `singbox-adguard` passes `doctor.py` without warnings or failures regarding missing `awg0`, `amneziawg` container, or `mtproto-proxy` container.
4. Verify all existing 116 tests continue to pass.

## Answer
Implemented:
- Created `tests/test_installer_profiles.py` with 5 targeted unit and integration tests:
  1. `test_docker_compose_profiles_structure`: verifies Docker Compose service profiles.
  2. `test_profile_singbox_adguard_installation`: verifies full `singbox-adguard` installation flow, manifest, sing-box DNS configuration, AdGuard Home template rendering, skipping AWG config, and `.env` COMPOSE_PROFILES.
  3. `test_profile_singbox_only_installation`: verifies lightweight `singbox-only` installation.
  4. `test_fine_grained_without_flags`: verifies `--without-amnezia`, `--without-mtproto`, `--enable-adguard`.
  5. `test_doctor_dynamic_checks_for_singbox_adguard`: verifies `doctor.py` accurately evaluates healthy nodes under `singbox-adguard` profile without false-positive failures.
- Executed `pytest` across all test suites, confirming 100% pass rate.

## Comments
- Implemented and verified via automated test suite.
