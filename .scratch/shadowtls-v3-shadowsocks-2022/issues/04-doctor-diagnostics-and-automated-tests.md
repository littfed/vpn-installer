# 04: Doctor Diagnostics and Automated Tests for ShadowTLS

**What to build:** Add health checks for ShadowTLS port 2083 and decoy handshake in `scripts/doctor.py` and unit tests in `tests/test_shadowtls.py`.

**Blocked by:** 03

**Status:** ready-for-agent

- [ ] Add TCP port 2083 listening check in `scripts/doctor.py`.
- [ ] Add TLS 1.3 handshake verification against port 2083 in `scripts/doctor.py`.
- [ ] Add unit tests in `tests/test_shadowtls.py` for template rendering and subscription generation.
- [ ] Verify test suite passes with pytest.
