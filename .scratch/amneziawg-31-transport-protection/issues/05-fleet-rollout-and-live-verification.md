# 05: Fleet Rollout and Live Verification of AmneziaWG 3.1

**What to build:** Deploy the upgraded AmneziaWG 3.1 implementation to all 3 exit nodes (`exit_node`, `exit_node_2`, `exit_node_3`), update the nodes registry on `ru_master`, run `vpn doctor` across all servers, execute `vpn test remote` from `ru_master`, and perform live import test in the Amnezia client.

**Blocked by:** 04

**Status:** ready-for-agent

- [ ] Deploy and upgrade `exit_node` (`103.54.16.241`) to AWG 3.1.
- [ ] Deploy and upgrade `exit_node_2` (`45.81.243.59`) to AWG 3.1.
- [ ] Deploy and upgrade `exit_node_3` (`93.177.116.42`) to AWG 3.1.
- [ ] Ingest AWG 3.1 credentials into `nodes.json` on `ru_master` (`82.146.63.67`) and restart `vpn-sub-server`.
- [ ] Verify `vpn doctor` reports HEALTHY across all nodes.
- [ ] Execute `vpn test remote` on `ru_master` and confirm all 3 nodes report `amneziawg: OK / HEALTHY`.
- [ ] Verify Amnezia app imports the profile natively as **AmneziaWG** without the "Legacy" badge.
