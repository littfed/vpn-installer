# Fleet Replication: AdGuard Home & ShadowTLS v3 Rollout

## Summary
Replicate the verified Step 1 (AdGuard Home v0.107.80 + Caddy DoH reverse proxy) and Step 3 (ShadowTLS v3 over Shadowsocks-2022 on port TCP 2083) configurations from reference node `exit_node` (`103.54.16.241`) to the remaining fleet nodes `exit_node_2` (`45.81.243.59`) and `exit_node_3` (`93.177.116.42`). Update the central `nodes.json` registry on `ru_master` (`82.146.63.67`) and verify all nodes report 100% HEALTHY across all protocols in `vpn test remote` and `vpn doctor`.

## Milestones
1. **Node 2 Deployment**: Synchronize repo, upgrade installer with `--enable-adguard`, generate ShadowTLS keys, verify doctor.
2. **Node 3 Deployment**: Synchronize repo, upgrade installer with `--enable-adguard`, generate ShadowTLS keys, verify doctor.
3. **Nodes Registry Update**: Ingest Node-2 and Node-3 ShadowTLS configs into `nodes.json` on `ru_master`.
4. **Fleet Verification**: Execute `vpn test remote` from `ru_master` to verify 18 proxy tests (3 nodes x 6 protocols) pass and report HEALTHY.
