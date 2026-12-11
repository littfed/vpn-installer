# 04: Automated Tests for Sing-box Remote Management & Clash API

**What to build:** Create comprehensive pytest suite in `tests/test_subscription_endpoint.py` covering Sing-box `experimental.clash_api` generation, deterministic secret calculation, query param overrides, and HTML dashboard integration.

**Blocked by:** 01, 02, 03

**Status:** resolved

- [x] Test deterministic secret generation (stability across invocations with same user UUID).
- [x] Test `build_singbox_json` structure:
  - Check `experimental.clash_api.external_controller` == `"127.0.0.1:9090"`.
  - Check `external_ui` == `"metacubexd"`.
  - Check `external_ui_download_url` and `external_ui_download_detour`.
- [x] Test query parameter overrides:
  - `?lan=1` sets controller to `0.0.0.0:9090`.
  - `?remote=true` sets controller to `0.0.0.0:9090`.
  - `?api_port=9095` sets controller port to 9095.
  - Invalid port falls back to 9090.
- [x] Test HTML subscription response contains dashboard URL and secret token.
- [x] Verify 100% test pass with `pytest tests/`.
