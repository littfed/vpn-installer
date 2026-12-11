# 03: Subscription Server Export for AmneziaWG 3.1 Profiles

**What to build:** Update `scripts/sub-server.py` to export the Amnezia profile with `"container": "amnezia-awg2"` and `"defaultContainer": "amnezia-awg2"` in `vpn://` and `.vpn` formats, embedding the complete AWG 3.1 parameter dictionary. Generate native `.conf` files including `HeaderProtectionKey`, `S1`–`S4`, `PresharedKey`, and timing ranges for the AmneziaWG Windows client.

**Blocked by:** 01, 02

**Status:** resolved

- [x] Update `build_amnezia_vpn_payload` in `scripts/sub-server.py` to use `"container": "amnezia-awg2"` and `"defaultContainer": "amnezia-awg2"`.
- [x] Inject `HeaderProtectionKey`, `S1`, `S2`, `S3`, `S4`, `H1=1, H2=2, H3=3, H4=4`, `PresharedKey`, and `I1` into the container config dictionary.
- [x] Update `render_awg_conf` (in `build_awg_conf`) to output `HeaderProtectionKey`, `S1`–`S4`, `H1`–`H4`, `RekeyAfterTime`, `RandomTrailers = on`, `DisableCookies = on`, and `PresharedKey`.
- [x] Ensure user peer key generation (`bin/vpn` and `scripts/sub-server.py`) generates a dedicated `PresharedKey` per device.
- [x] Verify web dashboard buttons download valid AWG 3.1 `.vpn` profiles and `.conf` configs.
