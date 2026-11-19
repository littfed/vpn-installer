# Issue 01: Read-Only Image Version and Update Check

Status: ready-for-human

## Description
Implement a read-only Docker image version and freshness audit tool for the local node and fleet nodes.

## Tasks
- [x] Create `scripts/image-check.py` with binary version extraction, RepoDigests inspection, and registry buildx metadata querying.
- [x] Support `--json` and `--fleet` flags for multi-node reporting.
- [x] Integrate commands into `bin/vpn`: `vpn system check-updates`, `vpn image check`, `vpn node check-images`.
- [x] Update `bin/vpn` help and documentation.
- [x] Write unit and integration tests in `tests/test_image_check.py`.
- [x] Deploy and verify on test servers (`ru_master` and exit nodes).
