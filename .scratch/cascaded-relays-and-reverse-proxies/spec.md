# Feature Spec: Cascaded Relays, Reverse Proxies, and Canary Probe Isolation

## Overview

When Russian DPI gateways (TSPU / ТСПУ) block an exit node's public IP address at Layer 3/4 (as observed with Node-5, `80.74.24.199`), client applications in Russia experience total connection timeouts. However, the exit node itself remains healthy, with unblocked outbound internet egress and valid European geo-location.

This specification tracks the exploration, prototyping, and verification of relay and reverse proxy mechanisms to restore client traffic to blocked nodes, as well as fixing canary test isolation to prevent false-positive health reports.

## Related Documents

- Architectural Decision Record: [docs/adr/0017-reverse-relays-and-cascaded-detours-for-censored-nodes.md](file:///C:/mimocode/vpn-installer/docs/adr/0017-reverse-relays-and-cascaded-detours-for-censored-nodes.md)
- Domain Glossary: [GLOSSARY.md](file:///C:/mimocode/vpn-installer/GLOSSARY.md)
- Private Management Plane: [docs/adr/0016-censorship-resistant-private-management-plane.md](file:///C:/mimocode/vpn-installer/docs/adr/0016-censorship-resistant-private-management-plane.md)

## Goals

1. **Restore Client Access to Blocked Nodes**: Provide an automated or configurable relay/detour path so clients can select and utilize blocked exit nodes without direct public connectivity.
2. **Evaluate Reverse Proxy vs Cascaded Detour**: Compare client-side Sing-box detour chaining (Client -> Node-4 -> Node-5) against reverse proxy tunnels terminating in Russia (Node-5 -> RU Relay -> Client).
3. **Fix Canary Health Probe Isolation**: Ensure synthetic testing on `ru_master` directly probes public IP routes rather than using the private `wg-fleet` overlay, guaranteeing that canary tests match real client experience.

## Non-Goals

- Hosting open, unauthenticated public relays on Russian domestic VPS providers (legal risk).
- Replacing standard direct VLESS Reality for nodes that are not currently blocked.

## Open Questions & Verification Tasks

- [ ] Measure latency and throughput overhead of Sing-box client-side `detour` (Node-4 UK to Node-5 NL).
- [ ] Test Sing-box native `reverse` inbound/outbound structure against Rathole for reverse tunneling.
- [ ] Determine if Happ and Sing-box mobile clients reliably support nested `detour` definitions in remote subscriptions.
- [ ] Update `canary-probe.py` on `ru_master` with explicit interface binding (`SO_BINDTODEVICE` or routing table bypass).
