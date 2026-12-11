# 01: Clash API Sing-box Config Generation & Deterministic Secret

**What to build:** Add the `experimental.clash_api` block generation to `build_singbox_json` in `scripts/sub-server.py` with deterministic secret generation based on the user's UUID and automatic Metacubexd download configuration.

**Blocked by:** none

**Status:** resolved

- [x] Implement deterministic secret generator:
  - Generate 16-character hex token from `sha256(f"singbox-api:{uuid}")`.
- [x] Add `experimental` block to `build_singbox_json`:
  - `clash_api.external_controller`: default `"127.0.0.1:9090"`.
  - `clash_api.external_ui`: `"metacubexd"`.
  - `clash_api.external_ui_download_url`: `"https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip"`.
  - `clash_api.external_ui_download_detour`: set to `dns_detour` (or `final_proxy`).
  - `clash_api.secret`: set to generated deterministic secret.
  - `clash_api.default_mode`: `"rule"`.
- [x] Ensure generated JSON passes Sing-box syntax requirements and existing test assertions.
