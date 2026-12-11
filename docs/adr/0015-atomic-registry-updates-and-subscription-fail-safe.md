# 15. Atomic Registry Updates and Subscription Fail-Safe

Date: 2026-11-22

## Status

Accepted

## Context

During node provisioning and fleet registry mutations, the subscription server (`sub-server.py`) periodically reads `/opt/vpn-installer/nodes.json` on incoming HTTP requests from client applications (sing-box, Happ, Clash Verge, v2rayNG).

Previously, two architectural vulnerabilities existed:
1. **Non-atomic remote write**: Deployment scripts wrote `nodes.json` directly using SFTP (`sftp.file(..., "w")`), which immediately truncates the remote file to 0 bytes and streams bytes in chunks over the network. During this write window, concurrent readers encountered a truncated JSON document, raising `JSONDecodeError`.
2. **Dangerous silent fallback to empty proxy list**: On `JSONDecodeError`, `get_nodes()` caught the exception and silently fell back to the local `manifest.json`. On the Russian master server (`ru_master`), `manifest.json` describes only the master domain without any exit proxy protocols (VLESS/Hy2). As a result:
   - `sub-server.py` returned an empty proxy list with `HTTP 200 OK`.
   - Client applications (sing-box, Happ) received HTTP 200, treated the response as a valid authoritative empty profile, and wiped all active proxy servers from their local storage.

## Decision

1. **In-Memory Cache Fallback**:
   `sub-server.py` maintains an in-memory cache of the last successfully parsed node registry (`_CACHED_NODES`). If reading or parsing `nodes.json` fails at request time, the server serves the last-known-good nodes from memory instead of falling back to the master manifest.

2. **Fail-Safe HTTP 503 Guard**:
   If `nodes.json` exists on disk (indicating a configured fleet) but the generated subscription payload contains 0 working proxies:
   - The server **never** returns `HTTP 200 OK`.
   - Instead, it returns `HTTP 503 Service Unavailable` with a `Retry-After: 5` header.
   - Client applications (sing-box, Happ, Clash, v2rayNG) do not overwrite their local profile on HTTP 5xx errors; they keep existing working server configurations intact.

3. **Mandatory Atomic Writes for Fleet Registry**:
   All local and remote scripts updating `nodes.json` or `users.json` must write to a temporary file (`.tmp`) first and perform an atomic POSIX rename (`mv` / `tmp.replace()`), ensuring readers never observe a truncated or half-written file.

## Consequences

- Zero downtime or empty subscription glitches during fleet expansion or node updates.
- In-flight client updates during registry writes either get cached data (200 OK) or a transient 503, preserving existing working configurations on devices.
