# Feature Spec: AmneziaWG 3.1 & 2.0 Transport Protection Upgrade

## Executive Summary
Upgrade the AmneziaWG implementation across the `vpn-installer` project from the legacy 1.0/1.5 protocol (which is flagged as "AmneziaWG Legacy" by modern Amnezia clients and vulnerable to DPI/TSPU fingerprinting) to the cutting-edge **AmneziaWG 3.1 / 2.0** protocol.

AmneziaWG 3.1 introduces ChaCha20-based **Transport Protection** (`HeaderProtectionKey`), randomized prefix lengths (`S1`–`S4`), standard compatible magic headers (`H1`–`H4` = 1..4), random trailer padding (`RandomTrailers = on`), anti-cookie probe suppression (`DisableCookies = on`), randomized session timing ranges, preshared keys (`PresharedKey`), and DNS query mimicry signatures (`I1`).

## Architecture & Protocol Changes
1. **Cryptographic & Obfuscation Parameters**:
   - `HeaderProtectionKey`: 32-byte base64 ChaCha20 key used to encrypt transport packet headers using the first 12 bytes of `S1`–`S4` as nonce.
   - `PresharedKey`: 32-byte base64 key generated per peer connection.
   - `S1`, `S2`, `S3`, `S4`: 4 distinct prefix sizes (each >= 12 bytes, recommended 12..64 bytes).
   - `H1`, `H2`, `H3`, `H4`: Fixed to `1, 2, 3, 4` to allow `HeaderProtectionKey` to cleanly manage message type encryption without conflicting magic header offsets.
   - `Jc`: 5 junk packets, `Jmin`: 10 bytes, `Jmax`: 50 bytes.
   - Session Jitter: `RekeyAfterTime = 100-120`, `RekeyTimeout = 3-7`, `RejectAfterTime = 150-180`, `KeepaliveTimeout = 5-15`, `MaxHandshakeAttempts = 15-20`.
   - Mimicry Signature: `I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>` (iCloud DNS query format).
2. **Container & Deployment**:
   - Standardize on `amnezia-awg2` container name running `amneziawg-tools v3.1+`.
   - Update `docker-compose.yml` and `scripts/install.sh` server configuration template.
3. **Subscription & Client Profiles**:
   - Export Amnezia profile as `"container": "amnezia-awg2"` and `"defaultContainer": "amnezia-awg2"` so the official Amnezia app recognizes it natively as modern **AmneziaWG** (eliminating the "Legacy" badge).
   - Provide complete `.conf` download for native AmneziaWG Windows / Linux / macOS clients.
4. **Verification & Diagnostics**:
   - Update `scripts/doctor.py` and `scripts/canary-probe.py` to assert AWG 3.1 compliance.
   - Replicate across all 3 exit nodes (`103.54.16.241`, `45.81.243.59`, `93.177.116.42`).
