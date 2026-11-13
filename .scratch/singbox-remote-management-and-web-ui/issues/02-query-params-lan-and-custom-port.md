# 02: Support LAN Listen and Custom Port via Query Parameters

**What to build:** Support query parameters `?remote=1` / `?lan=1` and `?api_port=XXXX` in `scripts/sub-server.py` when serving Sing-box configuration profiles.

**Blocked by:** 01

**Status:** resolved

- [x] Inspect query params in request handler:
  - Parse `lan` / `remote` (values: `"1"`, `"true"`, `"yes"`).
  - Parse `api_port` (validate integer range 1024-65535; fallback to 9090 on invalid/missing).
- [x] Pass `lan_access` and `api_port` options into `build_singbox_json`:
  - If `lan_access` is True: set `external_controller` to `f"0.0.0.0:{api_port}"`.
  - Otherwise: set `external_controller` to `f"127.0.0.1:{api_port}"`.
- [x] Preserve backwards compatibility with existing format overrides and headers.
