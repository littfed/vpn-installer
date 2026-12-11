# 03: Update Nodes Registry on RU Master

**What to build:** Ingest ShadowTLS v3 credentials from `manifest.json` on `exit_node_2` and `exit_node_3` into `/opt/vpn-installer/nodes.json` on `ru_master` (`82.146.63.67`).

**Blocked by:** 02

**Status:** resolved

- [x] Fetch `manifest.json` from `exit_node_2` and update `Node-2` protocols in `nodes.json`.
- [x] Fetch `manifest.json` from `exit_node_3` and update `Node-3` protocols in `nodes.json`.
- [x] Restart `vpn-sub-server` container on `ru_master`.
