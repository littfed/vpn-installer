# Design Spec: Self-Hosted SmartDNS Aggregator & SNI-Pool Validator

**Date:** 2026-12-11
**Status:** Draft for Review
**Target Repo:** `vpn-installer` (`/opt/vpn-installer` on `ru_master` + exit nodes)

---

## 1. Problem & Goal

Google and major AI platforms (Gemini, Google AI Studio, Antigravity `agy` CLI, OpenAI/ChatGPT, Anthropic/Claude) geolocate our current exit VPS subnets (e.g., `AS41745`) and free Cloudflare WARP egress pools (`104.28.*`, `2a09:bac1:*`) as `"RU"` or `"IR"`, returning `FAILED_PRECONDITION (code 400): User location is not supported` or `"Gemini isn't available in your country"`.

External SmartDNS providers (such as `pereval.top`, `geohide`, `bezmezhau`) resolve this by returning clean US/EU SNI-proxy IP addresses for curated AI domain lists while leaving other traffic untouched. However:
1. Public SmartDNS endpoints and their SNI-proxy IPs periodically rotate, get firewalled, or get rate-limited/flagged (`google.com/sorry`).
2. `Node-3` (`Камелот`) and `Node-6` (`Мордор` / `agy-gateway`) currently hardcode a static SNI-proxy IP (`162.35.51.215`) in `AdGuardHome.yaml` rewrites.
3. Users without a VPN client have no unified SmartDNS endpoint tied to our subscription system (`users.json` / `zzz.littfed.ru`).

**Goal:** Build a self-hosted SmartDNS aggregator, validator, and DNS/DoH/DoT server integrated into `vpn-installer` on `ru_master` (`82.146.63.67`) that:
- Continuously tests a user-supplied pool of external SmartDNS providers for real end-to-end AI/Antigravity usability;
- Exposes a single unified DNS interface (**DoH**, **DoT**, and rate-limited **plain UDP/TCP 53**) for direct devices without VPN;
- Automatically syncs validated SNI-proxy IPs into `AdGuardHome` on exit nodes (`Node-2`..`Node-7`) for VPN users and `agy-gateway`.

---

## 2. Architecture Overview

```text
  [smartdns-providers.json] (user-maintained upstream DNS/DoH/DoT list + domain categories)
              │
              ▼
  [smartdns-validator.py]  (systemd timer every 5-10m on ru_master)
     ├─ Resolves category probe domains via each provider
     ├─ Runs live HTTPS/SNI checks (Gemini vXmutd/ARR9x, daily-cloudcode-pa, ChatGPT, Claude)
     ├─ Writes atomic [smartdns-state.json] (best IP + fallbacks per category)
     └─ On winner IP change -> pushes AdGuard rewrites to active exit nodes via ParamikoNodeTransport
              │
              ▼
  [smartdns-server.py]     (systemd vpn-smartdns.service on ru_master)
     ├─ DoH:  127.0.0.1:8053  ◄── nginx zzz.littfed.ru/dns-query/<sub_token> (443/tcp)
     ├─ DoT:  0.0.0.0:853     (TLS via Let's Encrypt cert for zzz.littfed.ru)
     ├─ DNS:  82.146.63.67:53 (UDP/TCP with RRL + optional CIDR allowlist; systemd-resolved stays on 127.0.0.53:53)
     └─ Lookup logic:
          ├─ Domain in active category & valid SNI IP -> return A (TTL 60s), empty NOERROR for AAAA
          ├─ Domestic (.ru/.su/.рф/RU banks)            -> forward to 77.88.8.8 (cached)
          └─ All other domains (incl. oauth2.googleapis.com) -> forward to 1.1.1.1 / 9.9.9.9 (cached)
```

---

## 3. Components & Responsibilities

### 3.1 Configuration & State (`scripts/vpn_core/smartdns_store.py` + JSON files)
- **`/opt/vpn-installer/smartdns-providers.json`** (editable by operator):
  - `providers`: ordered list of `{id, name, type ("udp"|"tcp"|"doh"|"dot"), endpoint, priority, enabled}`.
  - `categories`: map of category slug (`gemini`, `antigravity`, `chatgpt`, `claude`, `cursor`) to:
    - `domains`: explicit list of FQDNs (pre-seeded with the 117 `google-antigravity` + `gemini` domains and `chatgpt`/`claude`/`cursor` lists; excludes `oauth2.googleapis.com`, `www.googleapis.com`, `play.googleapis.com`, `www.google.com`, `accounts.google.com`).
    - `probe_domain`: primary domain queried from each provider (e.g. `gemini.google.com`, `daily-cloudcode-pa.googleapis.com`, `chatgpt.com`, `claude.ai`).
    - `prefer_country`: e.g. `["US", "NL", "DE", "GB"]` so US IPs (`ARR9x=True`) rank above GB/EU when healthy.
  - `security`: `{allowlist_cidrs: [], rrl_rps: 30, rrl_burst: 60, allow_unauthenticated_doh: false}`.
  - `rollout`: `{sync_nodes: ["Node-7"], auto_sync: false}` — opt-in list of fleet node names allowed to receive automated AdGuard/sing-box updates (starts with `Node-7` / `Асгард` only so other prod nodes cannot be disrupted).
- **`/opt/vpn-installer/smartdns-state.json`** (atomic write via `.tmp` + `os.replace`):
  - `updated_at`, `categories.<slug>.{active_ip, fallback_ips, provider_id, detected_country, latency_ms, status ("healthy"|"stale"|"disabled"), last_success_at}`.
  - `providers.<id>.{healthy, resolved_ips, last_error, latency_ms, last_checked}`.

### 3.2 Pool Validator (`scripts/smartdns-validator.py` + `vpn-smartdns-validator.timer`)
- **Purpose:** Periodically query every enabled SmartDNS provider from `ru_master`, verify the returned SNI-proxy IP(s) end-to-end, and select the best IP per category.
- **Validation probes (executed against the resolved IP via SNI `server_hostname` without modifying host DNS):**
  - `gemini`: TLS + HTTP GET `https://gemini.google.com/app` -> require `HTTP 200`, parse `window.WIZ_global_data`, reject if `vXmutd` contains `"RU"` or `"IR"` or redirects to `/sorry`. Rank `ARR9x == True` / `vXmutd == "US"` highest, then other allowed countries (`GB`, `DE`, `NL`, `SE`), then lowest RTT.
  - `antigravity`: TLS + HTTP GET `https://daily-cloudcode-pa.googleapis.com/` -> require valid TLS handshake and non-5xx / non-timeout response (`404` from Google API confirms SNI passthrough works).
  - `chatgpt`: TLS + HTTP GET `https://chatgpt.com/` -> require `HTTP 200`/`403` without `unsupported_country` block and valid TLS cert.
  - `claude`: TLS handshake + HTTP check `https://claude.ai/` -> require valid TLS without connection reset/timeout.
  - `cursor`: TLS handshake `https://api2.cursor.sh` / `https://cursor.com/`.
- **Fail-safe rules:**
  - Reject `0.0.0.0`, `127.0.0.0/8`, private/bogon IPs, and empty answers.
  - If all providers fail during a cycle, keep the previous `active_ip` marked `status: "stale"` if TCP `443` still accepts TLS; only fall back to `"disabled"` (direct resolution) if the stale IP itself fails TLS probe for 3 consecutive runs.

### 3.3 Unified SmartDNS Server (`scripts/smartdns-server.py` + `vpn-smartdns.service`)
- **Purpose:** Serve DNS answers over DoH, DoT, and plain UDP/TCP 53 on `ru_master` (`Python 3.10+` `asyncio`, zero Docker overhead).
- **Interfaces:**
  - **DoH (`127.0.0.1:8053`):** HTTP/1.1 behind `nginx` on `zzz.littfed.ru`.
    - Routes: `GET /dns-query/<sub_token>?dns=...` and `POST /dns-query/<sub_token>` (RFC 8484 `application/dns-message`).
    - Token validation reads `users.json` (cached in-memory with mtime reload); invalid/revoked tokens return `HTTP 403`.
  - **DoT (`0.0.0.0:853`):** TLS socket wrapping RFC 1035 2-byte length-prefixed DNS frames using `/etc/letsencrypt/live/zzz.littfed.ru/{fullchain,privkey}.pem` (reloaded on SIGHUP / cert mtime change).
  - **Plain DNS (`--dns-host`, on `ru_master` bound to `82.146.63.67:53` UDP + TCP):**
    - `systemd-resolved` binds `127.0.0.53:53`, so binding `0.0.0.0:53` would collide with `EADDRINUSE`; binding specifically to the public IP `82.146.63.67:53` leaves `systemd-resolved` untouched.
    - Enforces per-source-IP token-bucket RRL (`rrl_rps`, `rrl_burst`), refuses `QTYPE=ANY` (`RCODE=REFUSED`), rejects recursive abuse, and supports optional `allowlist_cidrs`.
- **Resolution behavior:**
  - Reads `smartdns-state.json` (mtime-reloaded).
  - Exact domain or subdomain match in an `active` (`healthy`/`stale`) category:
    - `QTYPE=A`: returns `active_ip` with `TTL=60`.
    - `QTYPE=AAAA`: returns `NOERROR` with empty answer section (`ANCOUNT=0`) to prevent IPv6 bypass.
  - Domestic zones (`.ru`, `.su`, `.xn--p1ai`, `gosuslugi.ru`, `sberbank.ru`): forwards to `77.88.8.8` with in-memory TTL cache.
  - All other domains: forwards to `1.1.1.1` / `9.9.9.9` with in-memory TTL cache.
- **Nginx & Firewall updates on `ru_master`:**
  - Add `/dns-query/` `location` block to `/etc/nginx/sites-available/zzz.littfed.ru.conf` -> `proxy_pass http://127.0.0.1:8053`.
  - Open UFW rules: `53/udp`, `53/tcp`, `853/tcp`.

### 3.4 Fleet Sync & `agy-gateway` Integration (Staged Rollout)
- **Node AdGuard & Sing-Box sync (`scripts/smartdns-validator.py --sync [--node Node-7]` / `vpn smartdns sync [--node ...]`):**
  - **Safe-by-default rollout:** Auto-sync only touches nodes explicitly listed in `rollout.sync_nodes` (initially `["Node-7"]` — `Асгард`), and `--node <name>` restricts manual sync to a single node. Existing prod nodes (`Node-2`, `Node-3`, `Node-4`, `Node-6`) remain untouched until `Node-7` is verified end-to-end.
  - When enabled for a target node and `smartdns-state.json` changes an active IP, sync atomically backs up and updates `rewrites` in `/opt/vpn-installer/adguard/conf/AdGuardHome.yaml` via `ParamikoNodeTransport` and restarts `adguardhome`.
  - Ensures the target node's `/opt/vpn-installer/config.json` uses `dns.strategy: "ipv4_only"`, `route.default_domain_resolver: "dns-adguard"`, and routes the SmartDNS category domains to `outbound: "direct"` (before `warp-out`/`warp-failover` rules) so AdGuard rewrites are honored.
  - Before writing a new IP to a node, verifies TCP `443` reachability from that node (and validates `AdGuardHome.yaml` / `sing-box check` before restarting) so a broken config or unreachable IP never takes down a node.
- **Why local `AdGuardHome` rewrites instead of pointing nodes to `ru_master`:** Avoids an extra EU/US -> RU DNS round-trip on every connection and keeps `AdGuardHome` caching local (`127.0.0.1:53`) for `sing-box` and `agy-gateway` (`http://127.0.0.1:2080`).

### 3.5 Subscription Portal (`scripts/sub-server.py`) & CLI (`bin/vpn`)
- **Subscription HTML portal (`/sub/<sub_token>`):**
  - Add a **«SmartDNS без VPN»** section showing:
    - Personal DoH URL: `https://zzz.littfed.ru/dns-query/<sub_token>`
    - Android Private DNS (DoT) hostname: `zzz.littfed.ru`
    - Plain DNS IPv4: `82.146.63.67`
    - One-click Apple `.mobileconfig` profile download endpoint: `GET /sub/<sub_token>/dns.mobileconfig` (valid `application/x-apple-aspen-config` XML configuring `DNSSettings` DoH for iOS 14+ / macOS).
  - VPN subscription payloads (`?format=singbox|clash|v2ray`) remain unchanged.
- **CLI (`bin/vpn`):**
  - `vpn smartdns status` — print provider health, selected IP per category, staleness, and `vpn-smartdns.service` status.
  - `vpn smartdns check` — run `smartdns-validator.py` immediately.
  - `vpn smartdns sync` — push current `smartdns-state.json` rewrites to fleet nodes.

---

## 4. Error Handling & Edge Cases

- **Upstream DNS timeout / poison (`0.0.0.0`, NXDOMAIN, private IP):** Validator discards invalid answers and tries the next provider by priority.
- **All providers down:** Keep `stale` IP in `smartdns-state.json` as long as TLS probe on `443` passes; otherwise transition category to `disabled` so `smartdns-server.py` passes queries to `1.1.1.1` / `9.9.9.9` instead of blackholing traffic.
- **Certificate renewal for `zzz.littfed.ru`:** `certbot` renews `/etc/letsencrypt/live/zzz.littfed.ru/*.pem`; `smartdns-server.py` checks cert file mtime (or handles `SIGHUP`) to reload SSL context for DoT without dropping UDP/TCP DNS.
- **UDP packet truncation:** If forwarded UDP response exceeds `512` bytes without EDNS0 (or `1232` with EDNS0), set `TC=1` (truncated) so clients retry over TCP `53`.

---

## 5. Testing Plan (`pytest` in `tests/`)

1. **DNS Wire & Protocol Tests (`tests/test_smartdns_server.py`):**
   - Parse & build RFC 1035 `A` queries/responses, empty `NOERROR` for `AAAA`, `REFUSED` for `ANY`.
   - DoH `GET ?dns=` (base64url) and `POST` (`application/dns-message`) handling + `sub_token` auth (`200` valid, `403` invalid/revoked).
   - DoT 2-byte length-prefixed framing over loopback TLS.
   - RRL token-bucket rate limiter throttling and CIDR allowlist enforcement.
2. **Validator & Fail-Safe Tests (`tests/test_smartdns_validator.py`):**
   - Mocked provider responses: selects `US` (`ARR9x=True`) over `GB`, rejects `"RU"`/`"IR"`/`0.0.0.0`/`/sorry`.
   - Preserves `stale` state when all providers fail, and falls back to `disabled` after 3 failed stale-IP TLS checks.
   - Deterministic atomic write of `smartdns-state.json`.
3. **Portal & Fleet Rewrite Sync Tests (`tests/test_smartdns_integration.py`):**
   - `sub-server.py` renders SmartDNS block on `/sub/<token>` and serves valid `.mobileconfig` XML on `/sub/<token>/dns.mobileconfig` (`403` on bad token).
   - `AdGuardHome.yaml` rewrite updater preserves non-SmartDNS settings and updates only target category domains atomically.
