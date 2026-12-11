# 04: Automated Tests for Remote Management Canary

**What to build:** Create automated unit and integration tests in `tests/test_canary_probe.py` covering the Clash API probe config builder, REST delay caller, multi-target averaging, and registry persistence.

**Blocked by:** 01, 02, 03

**Status:** resolved

- [x] Test `build_clash_api_probe_config`: verify `experimental.clash_api`, outbounds mapping, and controller address.
- [x] Test multi-target averaging logic with mocked Clash API delay responses.
- [x] Test error handling and fallback when a target times out.
- [x] Verify `node-health.json` updates and circuit breaker state.
- [x] Run full test suite with `pytest tests/`.
