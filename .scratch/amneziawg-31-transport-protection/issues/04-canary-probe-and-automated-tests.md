# 04: Canary Probe and Automated Unit Tests for AWG 3.1

**What to build:** Update `scripts/canary-probe.py` to support AWG 3.1 handshake probing with HeaderProtectionKey and create unit tests in `tests/test_amneziawg_v31.py` covering parameter generation, manifest migration, `.vpn` payload serialization, and `.conf` rendering.

**Blocked by:** 03

**Status:** ready-for-agent

- [ ] Update `probe_amneziawg` in `scripts/canary-probe.py` to construct AWG 3.1 initiation packets with header protection and PSK.
- [ ] Add unit test for AWG 3.1 parameter generation in `tests/test_amneziawg_v31.py` (verifying 32-byte keys, S1..S4 >= 12, H1..H4 = 1..4).
- [ ] Add unit test for `amnezia-awg2` JSON schema validation in `vpn://` and `.vpn` exports.
- [ ] Add unit test for `.conf` syntax validation against AmneziaWG 3.1 specifications.
- [ ] Run full test suite with `pytest` to confirm 0 regressions across existing protocols.
