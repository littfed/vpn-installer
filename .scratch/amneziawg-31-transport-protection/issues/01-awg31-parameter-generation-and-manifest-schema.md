# 01: AmneziaWG 3.1 Parameter Generation and Manifest Schema

**What to build:** Update `scripts/install.sh` to generate the complete AmneziaWG 3.1 parameter matrix (`HeaderProtectionKey`, `PresharedKey`, `S1`–`S4`, `H1`–`H4`, `Jc`, `Jmin`, `Jmax`, timing jitter, `RandomTrailers`, `DisableCookies`, `I1`), save into `manifest.json`, and render `awg0.conf` on the host. Provide seamless migration for nodes with older AWG 1.0 manifests.

**Blocked by:** none

**Status:** ready-for-agent

- [ ] Implement `HeaderProtectionKey` (32-byte base64) and `PresharedKey` generation in `scripts/install.sh`.
- [ ] Implement `S1`, `S2`, `S3`, `S4` generation (values between 12 and 64 bytes).
- [ ] Set `H1=1, H2=2, H3=3, H4=4` for AWG 3.1 Header Protection compatibility.
- [ ] Add session timing jitter (`RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`).
- [ ] Add `RandomTrailers = on`, `DisableCookies = on`, and `I1` mimicry signature.
- [ ] Implement upgrade logic in `scripts/install.sh`: detect missing `header_protection_key` in `manifest.json` and upgrade to 3.1 parameters without breaking server private key.
- [ ] Render updated `awg0.conf` for the server interface and active peers.
