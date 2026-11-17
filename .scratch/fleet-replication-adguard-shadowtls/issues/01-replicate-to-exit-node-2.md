# 01: Replicate AdGuard Home and ShadowTLS v3 to Exit Node 2

**What to build:** Synchronize repository codebase to `exit_node_2` (`45.81.243.59`), run installer upgrade with `--enable-adguard`, configure ShadowTLS v3 on TCP 2083, verify AdGuard Home container and Caddy DoH endpoint, and run `vpn doctor`.

**Blocked by:** none

**Status:** resolved

- [x] Sync `scripts/`, `templates/`, `bin/` to `/opt/vpn-installer/` on `exit_node_2`.
- [x] Run `bash /opt/vpn-installer/scripts/install.sh --enable-adguard`.
- [x] Ensure `ss-in` is loopback-only single user and restart `sing-box-vpn`.
- [x] Verify `vpn doctor` reports HEALTHY on `exit_node_2`.
