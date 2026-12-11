# Issue 07: Fix Amnezia ErrorCode: 1000 on VPN Connection / Import

Status: ready-for-human

## Description
After resolving ErrorCode: 900 by implementing Qt `qCompress` encoding, users encountered `ErrorCode: 1000` (or `VPN connection error` / `VPN config format error`) when connecting or importing profiles in the official Amnezia VPN client app (Android / iOS / Desktop).

## Root Cause Analysis
Official Amnezia VPN client (`amnezia-vpn/amnezia-client`) throws `ErrorCode: 1000` upon connection/import due to three distinct issues in the generated profile structure:

1. **Non-Standard AWG 3.1 Kernel Directives in `last_config["config"]`:**
   In `build_awg_conf()`, the client config included:
   - `RekeyAfterTime = 100-120`
   - `RekeyTimeout = 3-7`
   - `RejectAfterTime = 150-180`
   - `KeepaliveTimeout = 5-15`
   - `MaxHandshakeAttempts = 15-20`
   - `RandomTrailers = on`
   - `DisableCookies = on`
   - `I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>`
   The official Amnezia VPN client's WireGuard INI parser (`wireGuardProtocolConfig.cpp` / `awgProtocolConfig.cpp` and `awg-go` on Android) strictly rejects unrecognized keys in `[Interface]` and non-numeric value ranges (`100-120`), and fails on `<r 2>` tags, resulting in a parser abort: `VPN config format error` -> `ErrorCode: 1000`.

2. **Multiple Duplicate `"container": "amnezia-awg"` Entries Under One Server:**
   In `build_amnezia_config()`, when `target_node` was not specified, the function looped over all exit nodes (`Node-1`, `Node-2`, `Node-3`) and added 3 separate container objects with identical `"container": "amnezia-awg"`, each with different endpoints and public keys. In the Amnezia client, `containers` is a `QMap<DockerContainer, ContainerConfig>` representing protocol containers on *that single server* (`hostName`). Duplicate `"amnezia-awg"` containers overwrote each other, causing a mismatch where the top-level server `hostName` (Node-1) did not match the container endpoint/keys (Node-3), causing `ErrorCode: 1000`.

3. **Missing `"isThirdPartyConfig": true` Flag:**
   The official Amnezia client requires `wireguardConfig[configKey::isThirdPartyConfig] = true` on imported client profiles. Without it, Amnezia treats the profile as a self-hosted admin server and attempts to query SSH/Docker management credentials, failing with `ErrorCode: 1000`.

## Implementation Details
1. **Added `clean_for_amnezia=False` parameter to `build_awg_conf()`:**
   When `clean_for_amnezia=True` is passed (used by `build_amnezia_config()` for `last_config["config"]`), non-standard/unrecognized kernel directives (`RekeyAfterTime`, `RandomTrailers`, `DisableCookies`, `I1`) are omitted, producing clean standard AmneziaWG INI directives:
   `PrivateKey`, `Address`, `DNS`, `HeaderProtectionKey`, `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4` in `[Interface]`, and `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` in `[Peer]`.
2. **Refactored `build_amnezia_config()`:**
   - Single Node Selection: When `target_node` is not specified, selects the primary healthy node (via `load_node_health()`), ensuring `containers` contains exactly 1 `"container": "amnezia-awg"` matching `hostName` and `Endpoint`.
   - Per-node links: The web portal provides dedicated links for each node (`?format=amnezia&node=<Node>&device=<Device>`).
   - Third-Party Marker: Added `"isThirdPartyConfig": True` and `"transport_proto": "udp"` to `awg`, `awg2`, and `last_config_payload`.
3. **Updated Tests:**
   - `tests/test_telegram_webproxy_and_amnezia.py`: Added assertions verifying `isThirdPartyConfig: True` and absence of `RekeyAfterTime`, `RandomTrailers`, `DisableCookies`, `I1` in `last_config`.
   - `tests/test_multi_node_amnezia_and_portal.py`: Added assertions verifying single container per profile, `isThirdPartyConfig: True`, and clean `last_config`.
4. **Fleet Rollout & Verification:**
   - Deployed updated `scripts/sub-server.py` to `ru_master`, `exit_node`, `exit_node_2`, and `exit_node_3`.
   - Restarted `vpn-sub-server.service` on `ru_master`.
   - Verified live profile decoding over SSH: exactly 1 container, `isThirdPartyConfig: True`, clean standard INI config.

## Verification
- Automated test suites passing:
  - `tests/test_telegram_webproxy_and_amnezia.py`
  - `tests/test_amneziawg_v31.py`
  - `tests/test_multi_node_amnezia_and_portal.py`
  - `tests/test_caddy_decoy.py`
- Node Doctor: 22/22 checks HEALTHY across all 3 exit nodes.
- Canary Probe: 18/18 targets HEALTHY across all 3 exit nodes from `ru_master`.
- Live test on `ru_master`: `vpn://` link decodes to valid single-container payload with `isThirdPartyConfig: True` and clean standard AWG INI.
