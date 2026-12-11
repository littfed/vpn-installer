# 04: Fleet-Wide Canary and Doctor Verification

**What to build:** Run `vpn doctor` across all nodes (`exit_node`, `exit_node_2`, `exit_node_3`, `ru_master`) and run `vpn test remote` on `ru_master` to verify all 18 protocol paths (3 nodes x 6 protocols) are 100% HEALTHY.

**Blocked by:** 03

**Status:** resolved

- [x] Execute `vpn doctor` on `exit_node_2` and confirm 0 failures.
- [x] Execute `vpn doctor` on `exit_node_3` and confirm 0 failures.
- [x] Execute `vpn test remote` from `ru_master` and confirm all 3 nodes report HEALTHY for `shadowtls` and all other protocols.
