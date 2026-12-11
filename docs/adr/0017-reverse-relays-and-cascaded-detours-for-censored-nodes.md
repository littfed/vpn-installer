# 17. Reverse Relays, Cascaded Detours, and Ingress Fronting for Censored Nodes

Date: 2026-11-23

## Status

Proposed (Idea under evaluation)

## Context

During production diagnostics of Node-5 (`80.74.24.199`, Clodo Cloud Amsterdam), Russian telecommunication operators (TSPU / ТСПУ, Rostelecom) were observed to completely drop inbound TCP/UDP packets to this IP address across all ports (443, 8443, 2083), resulting in client-side timeouts (`dial tcp 80.74.24.199:443: i/o timeout`).

Simultaneously, `ru_master` (`82.146.63.67`) reported Node-5 as healthy because its internal WireGuard management overlay (`wg-fleet`) routed traffic through Node-4 (`88.218.93.209`, UK), masking the external public block from synthetic health checks.

While Node-5's public IP is blackholed for ingress from Russia:
1. Node-5 maintains full internet connectivity, unblocked egress, and high-quality European IP reputation (Netherlands).
2. Outbound traffic from Node-5 *to* Russian domestic servers (`ru_master` or RU VPS) functions normally without DPI drops.
3. Unblocked fleet nodes (such as Node-4 in the UK or Node-1) can communicate with Node-5 with minimal latency (~10–15 ms inter-datacenter RTT).

We need an architectural mechanism to salvage and utilize blocked exit nodes without requiring continuous IP address re-provisioning or abandonment of working compute resources.

## Proposed Architectural Patterns

### Pattern 1: Sing-box Cascaded Detour (Client-Side / Server-Side Chaining)
- **Concept**: User client connects to an unblocked node (e.g. Node-4 in UK) using standard VLESS Reality. Node-4 acts as a hop (transit relay) and detours the traffic to Node-5 (NL) for final internet egress.
- **Client Detour in Sing-box**:
  ```json
  {
    "tag": "node5-via-node4",
    "type": "vless",
    "server": "80.74.24.199",
    "server_port": 443,
    "uuid": "<UUID>",
    "flow": "xtls-rprx-vision",
    "tls": {
      "enabled": true,
      "server_name": "dl.google.com",
      "reality": {
        "enabled": true,
        "public_key": "<NODE5_PUBKEY>",
        "short_id": "<SHORT_ID>"
      }
    },
    "detour": "node4-reality"
  }
  ```
- **Pros**:
  - Zero extra infrastructure or server-side daemons needed.
  - Native Sing-box functionality supported across iOS (Sing-box, Happ), Android, Windows, and macOS.
  - Transparent end-to-end encryption: Node-4 cannot inspect user payload inside the inner VLESS Reality session to Node-5.
  - Negligible latency overhead (~12 ms inter-DC).
- **Cons**:
  - Double bandwidth usage on Node-4.

### Pattern 2: Reverse Tunnel to Domestic Russian Relay (Exit Node -> RU Relay)
- **Concept**: Node-5 initiates an outbound persistent connection to a host in Russia (e.g. `ru_master` or a designated RU ingress relay VPS) using a reverse multiplexing tunnel (Sing-box `reverse`, Rathole, or FRP over TLS/Noise).
- **Flow**:
  1. Node-5 dials `ru_master:PORT` outbound.
  2. Russian users connect to `ru_master:PORT` (domestic RU traffic, completely untouched by TSPU international gateways).
  3. `ru_master` proxies packets through the reverse tunnel into Node-5 for final egress.
- **Pros**:
  - Maximum resistance against international TSPU DPI blocks: client traffic appears as domestic Russian HTTPS/TLS traffic to a local `.ru` IP.
  - Low client latency to initial ingress point.
- **Cons**:
  - **Severe Legal/Regulatory Risk**: Terminating proxy traffic inside Russia on domestic hosting providers (FirstVDS, Selectel, TimeWeb) exposes the relay host to SORM monitoring, ISP abuse complaints, and sudden administrative shutdown.
  - Higher traffic cost on domestic RU host.

### Pattern 3: CDN Anycast Fronting (Emergency Egress)
- **Concept**: Place a Cloudflare Anycast edge in front of Node-5 using VLESS over WebSocket, gRPC, or XHTTP (SplitHTTP).
- **Flow**: Client connects to clean Cloudflare Anycast IP addresses -> Cloudflare edge decrypts TLS and proxies to Node-5 origin IP.
- **Pros**:
  - Completely hides Node-5's IP.
  - Large pool of rotating clean Anycast IPs.
- **Cons**:
  - Susceptible to Cloudflare Anycast IP range throttling in Russia during heavy censorship events.
  - TCP-only (no native UDP datagram forwarding without specialized Enterprise/WARP configurations).

### Canary Monitoring Integrity Fix
Regardless of the relay pattern chosen, the canary probe on `ru_master` must be decoupled from the private WireGuard overlay:
- Synthetic health probes must bind strictly to the public interface (`eth0`) or routing table with public default gateway (`ip rule add ... lookup public`).
- Prevents false-positive `HEALTHY` reports when a node is publicly unreachable from Russian residential ISPs.

## Consequences & Next Steps

- This proposal is documented as an architectural research item.
- Implementation and validation tickets tracked in [spec.md](file:///C:/mimocode/vpn-installer/.scratch/cascaded-relays-and-reverse-proxies/spec.md) and [01-reverse-proxy-and-cascaded-detour-for-blocked-exit-nodes.md](file:///C:/mimocode/vpn-installer/.scratch/cascaded-relays-and-reverse-proxies/issues/01-reverse-proxy-and-cascaded-detour-for-blocked-exit-nodes.md).
- Verification testing will be conducted once staging relay configs are assembled.
