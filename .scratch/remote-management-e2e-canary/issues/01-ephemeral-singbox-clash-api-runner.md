# 01: Ephemeral Sing-box Clash API Runner

**What to build:** Implement `run_remote_api_probe` in `scripts/canary-probe.py` that spins up an ephemeral Sing-box process configured with `experimental.clash_api` on a dynamic port and mounts all outbounds from fleet nodes.

**Blocked by:** none

**Status:** resolved

- [x] Add config builder `build_clash_api_probe_config(nodes, user, controller_port, secret)` in `scripts/canary-probe.py`.
- [x] Add lifecycle management:
  - Allocate free port.
  - Spawn Sing-box with temporary config.
  - Wait for controller port to be ready.
  - Ensure process termination and cleanup in `finally:` block.
