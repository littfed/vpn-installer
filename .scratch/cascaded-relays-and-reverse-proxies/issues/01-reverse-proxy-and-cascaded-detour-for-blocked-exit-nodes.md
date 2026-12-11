# Issue 01: Reverse Proxy and Cascaded Detour for Blocked Exit Nodes

Status: ready-for-agent
Date: 2026-11-23
Feature: cascaded-relays-and-reverse-proxies

## Background

On 2026-11-23, user reported that Node-5 (`80.74.24.199`, Clodo Cloud Amsterdam) was unreachable from clients (Sing-box and Happ) inside Russia:
- Client logs showed `dial tcp 80.74.24.199:443: i/o timeout`.
- Testing from local Russian ISP (Rostelecom) confirmed 100% packet drop on ports 443, 8443, and 2083 to Node-5.
- Nodes 1, 2, and 4 responded within 77–108 ms.
- Canary probe on `ru_master` falsely reported `HEALTHY` due to `AllowedIPs = 80.74.24.199/32` on `wg-fleet`, which detoured probe traffic via Node-4 in the UK.

## Research Questions

1. **Can Node-5 establish a reverse proxy to Russia?**
   - Outbound connections from Node-5 to RU IPs are not blocked by TSPU.
   - A reverse tunnel (Sing-box `reverse`, Rathole, or FRP) could expose Node-5's inbound on a domestic RU relay.
   - Need to evaluate: is terminating proxy traffic inside RU safe from ISP/RKN scrutiny, or is it better to use a cascaded detour via an unblocked EU node (Node-4)?

2. **How does Sing-box Detour perform in client subscriptions?**
   - Sing-box supports chaining outbounds via the `detour` property:
     `Client -> [VLESS Reality Node-4] -> [VLESS Reality Node-5] -> Internet`.
   - Does Happ client for iOS/Android support nested detours generated in the dynamic subscription?

3. **How to fix `canary-probe.py` false positives?**
   - The probe on `ru_master` must use a socket bound to the default external gateway or interface (`eth0`) or query via `ip rule` / `SO_BINDTODEVICE` to prevent WireGuard overlay routes from masking TSPU blocks.

## Verification Steps to Execute Later

1. **Verify Outbound Egress from Node-5 to RU Master**:
   - Run a test listener on `ru_master` and establish an outbound TLS/TCP connection from Node-5.
2. **Prototype Sing-box Detour Config**:
   - Generate a test client profile with:
     - Outbound 1: `node4-relay` (to `88.218.93.209:443`)
     - Outbound 2: `node5-exit` (server `80.74.24.199:443`, `detour: "node4-relay"`)
   - Test in Sing-box client from Russian network to verify connection and check exit IP (should show Clodo Cloud NL `80.74.24.199`).
3. **Inspect Canary Probe Network Stack on `ru_master`**:
   - Modify `canary-probe.py` so that probes to node public IPs bypass `wg-fleet`.
   - Verify that Node-5 correctly shows `UNREACHABLE` from `ru_master` while Node-4 shows `HEALTHY`.

## Comments
- 2026-11-23: Issue created upon user request to record the reverse proxy / cascading idea for future testing.
