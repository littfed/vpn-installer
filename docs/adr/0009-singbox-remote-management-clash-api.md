# 0009: Sing-box Remote Management, Clash API, and Autonomous Web Dashboard

## Context
When troubleshooting client routing failures, censorship bypass issues (TSPU SNI/TCP resets), or diagnosing network performance in the field, mobile and desktop users frequently experience issues that are difficult to diagnose remotely. Users often cannot tell whether traffic to a specific domain (e.g., Gosuslugi, YouTube, Telegram) was routed directly, sent through a proxy tunnel, blocked by an adlist rule, or dropped due to a handshake timeout.

Sing-box core natively incorporates an `experimental.clash_api` subsystem that exposes a lightweight REST and WebSocket controller. When enabled in the client profile, it provides real-time socket inspection, delay measurement against remote test endpoints, on-the-fly outbound node switching without restarting the VPN TUN interface, and streaming log inspection.

## Decision
1. **Automated `experimental.clash_api` Profile Generation**:
   Add native Clash API configuration blocks into Sing-box client JSON profiles produced by `scripts/sub-server.py`.
   - Controller endpoint: default `127.0.0.1:9090`.
   - Routing mode: `"rule"`.
   - External UI: `"metacubexd"`, with automatic download from GitHub gh-pages (`https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip`) routed via the tunnel (`dns_detour`), guaranteeing UI availability even when GitHub is blocked or restricted.

2. **Deterministic Token Authentication**:
   Generate the `clash_api.secret` deterministically as `hashlib.sha256(f"singbox-api:{uuid}".encode()).hexdigest()[:16]`. This prevents web dashboard session invalidation whenever the client periodically re-fetches its subscription profile.

3. **Configurable LAN Access and Custom Ports**:
   Support subscription query parameters for flexible test environments:
   - `?remote=1` or `?lan=1`: Binds the controller to `0.0.0.0:9090`, allowing testers to inspect mobile clients (iOS / Android) from a PC browser on the same Wi-Fi network.
   - `?api_port=XXXX`: Overrides port 9090 (validating port range 1024-65535) to prevent port collisions on developer workstations running local Prometheus or other Clash instances.

4. **Web Subscription Dashboard Integration**:
   Embed a dedicated collapsible "🛠️ Web Dashboard & Remote Management" section in the `/sub/<token>` HTML user portal, rendering:
   - Direct link to `http://127.0.0.1:9090/ui`.
   - Authenticated token with a one-click copy button.
   - Diagnostic guidance for live socket inspection and node latency benchmarking.

## Consequences
- Operators and users gain instant real-time visibility into client-side routing, active TCP/UDP sockets, and protocol performance without requiring developer tools, root access, or terminal debugging.
- Node latency benchmarking and protocol switching become one-click operations.
- Security is strictly preserved: loopback is the default binding; LAN exposure requires explicit subscription parameters and is protected by a deterministic SHA-256 secret.
