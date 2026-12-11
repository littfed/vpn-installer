# Issue 01: Install Script Profile Flags and Manifest Generation

Status: resolved
Type: task

## Summary
Add `--profile [full|singbox-adguard|singbox-only]`, `--without-amnezia`, and `--without-mtproto` flags to `scripts/install.sh`. Ensure `manifest.json` generation and updates honor profile selections, setting `protocols.amneziawg.enabled: false` and `protocols.mtproto.enabled: false` when disabled, and ensuring AdGuard Home is enabled with DNS engine set to `adguard` for `singbox-adguard`.

## Requirements
1. In CLI argument parsing:
   - Support `--profile <profile>` (`full`, `singbox-adguard`, `singbox-only`).
   - Support `--without-amnezia` / `--without-mtproto` / `--with-adguard` / `--without-adguard`.
   - Support env vars `INSTALL_PROFILE`, `WITHOUT_AMNEZIA`, `WITHOUT_MTPROTO`, `ENABLE_ADGUARD`.
   - Default profile remains `full` with AmneziaWG and MTProto enabled.
2. In `generate_manifest()` and manifest updates:
   - When AmneziaWG is disabled: `"amneziawg": { "enabled": false, ... }`. Skip generating unnecessary AWG configs or rendering `awg0.conf`.
   - When MTProto is disabled: `"mtproto": { "enabled": false, ... }`. Skip MTProto setup.
   - For `singbox-adguard`: `adguard.enabled: true`, `dns.engine: "adguard"`, `amneziawg.enabled: false`, `mtproto.enabled: false`.
3. Ensure sing-box config generation:
   - Excludes any AWG DNS tags or routing if AWG is not enabled.
   - Sets DNS upstream to local AdGuard (`dns-adguard` 127.0.0.1:53) when AdGuard is enabled.

## Answer
Implemented in `scripts/install.sh`:
- Added `--profile [full|singbox-adguard|singbox-only]`, `--without-amnezia`, `--with-amnezia`, `--without-mtproto`, `--with-mtproto`, `--with-adguard`, `--without-adguard`.
- Supported environment variables `INSTALL_PROFILE`, `WITHOUT_AMNEZIA`, `WITHOUT_MTPROTO`, `ENABLE_ADGUARD`.
- Profile resolution cleanly derives protocol flags with `full` maintaining 100% backwards compatibility as the default.
- `manifest.json` reflects `"enabled": false` for AmneziaWG and MTProto under `singbox-adguard`, and configures `"engine": "adguard"` under `dns`.
- `render_singbox_config()` routes DNS to AdGuard Home at 127.0.0.1:53 without AWG inbounds.
- Tested and verified in `tests/test_installer_profiles.py`.

## Comments
- Implemented and verified via automated test suite.

