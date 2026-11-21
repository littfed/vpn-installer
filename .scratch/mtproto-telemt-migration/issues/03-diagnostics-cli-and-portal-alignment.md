# Issue 03: Diagnostics, CLI and Portal Alignment

Status: resolved

## Description
Update `bin/vpn` and `scripts/image-check.py` to identify and report `telemt` rather than `mtg`.

## Tasks
- [x] Update `bin/vpn` status label from `(Fake-TLS mtg v2)` to `(Fake-TLS Telemt v3)`.
- [x] Update `scripts/image-check.py` service definition for `mtproto` (`ghcr.io/telemt/telemt:latest`, version parser for `telemt`).
