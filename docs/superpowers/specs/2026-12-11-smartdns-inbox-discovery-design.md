# Design Spec: SmartDNS Inbox & Semi-Automated Candidate Discovery

**Date:** 2026-12-11
**Status:** Draft for Review
**Target Repo:** `vpn-installer` (`/opt/vpn-installer` on `ru_master`)
**Depends On:** [2026-12-11-self-hosted-smartdns-aggregator-design.md](2026-12-11-self-hosted-smartdns-aggregator-design.md)

---

## 1. Problem & Goal

Public SmartDNS endpoints and SNI proxies frequently rotate or get blocked. New DoH/DoT/plain-DNS candidates and aggregator websites appear regularly in community forums (such as 4PDA topic `1117490`) and Telegram chats, but `4pda.to` enforces Cloudflare anti-bot challenges (`HTTP 403`, `Cf-Mitigated: challenge`), making unattended background scraping impossible without violating anti-bot boundaries.

**Goal:** Build a **SmartDNS Inbox & Candidate Qualification Pipeline** integrated into `ru_master` (`82.146.63.67`) that lets the operator paste raw forum posts, chat snippets, or open aggregator URLs via **CLI** (`vpn smartdns import`) or a **secret-protected web page** (`https://zzz.littfed.ru/sub/smartdns-inbox/<admin_token>`), and automatically:
1. Extracts candidate DNS/DoH/DoT endpoints and open source URLs;
2. Safely crawls open links (1 level deep, SSRF-protected, strictly skipping Cloudflare/anti-bot pages);
3. Records any URLs that could not be fetched or yielded zero candidates in an **Unparsed URLs queue** so the operator can open them manually and paste their contents later;
4. Qualifies every candidate with live anti-poisoning + SNI/HTTPS probes and manages its lifecycle (`quarantine -> promoted -> disabled -> pruned`) inside `smartdns-providers.json`.

---

## 2. Architecture & Files

```text
  [Operator] ──► (1) Web Form: GET/POST /sub/smartdns-inbox/<admin_token> (sub-server.py)
             └──► (2) CLI:      vpn smartdns import [--file | --url | stdin]
                                      │
                                      ▼
                     [scripts/vpn_core/smartdns_inbox.py]
                        ├─ parse_candidates_from_text()  (doh / dot / udp / crawl_urls)
                        ├─ crawl_open_url()              (1-level, SSRF-safe, no challenge bypass)
                        │    └─ failed/challenge/empty ─► unparsed_urls[] in smartdns-candidates.json
                        └─ qualify_and_update_candidates()
                             ├─ anti-poisoning check (wildcard_hijack vs example.com)
                             ├─ live SNI probes via smartdns-validator.py (gemini / antigravity / ...)
                             ├─ healthy ─► promote to smartdns-providers.json (priority: 50, source: "inbox")
                             └─ bad/dead ─► fail_streak tracking -> disable (3x) -> prune (12x)
```

| File | Responsibility |
|---|---|
| `scripts/vpn_core/smartdns_inbox.py` | Text parser, SSRF-safe 1-level HTTP crawler, `unparsed_urls` tracking, candidate lifecycle state machine, `smartdns-inbox-auth.json` token helper |
| `scripts/smartdns-validator.py` | Add `--import` CLI flow, expose probe reuse for inbox, evaluate inbox providers & refresh due `watch_urls` inside `--check` |
| `scripts/sub-server.py` | Add `do_POST` + `GET/POST /sub/smartdns-inbox/<admin_token>` HTML dashboard, form submission, and `dismiss_url` action |
| `bin/vpn` | Add `vpn smartdns import`, `vpn smartdns inbox-url`, `vpn smartdns inbox-clear-url`, and display candidate + `unparsed_urls` summary in `vpn smartdns status` |
| Runtime: `/opt/vpn-installer/smartdns-candidates.json` (`0644`) | Candidate pool state, `watch_urls`, and `unparsed_urls` queue |
| Runtime: `/opt/vpn-installer/smartdns-inbox-auth.json` (`0600`) | Secret `admin_token` (32-byte random hex, auto-generated on first use) |

---

## 3. Component Design Details

### 3.1 Text & HTML Candidate Extraction (`parse_candidates_from_text`)
Accepts arbitrary raw forum posts, markdown, JSON lists, or HTML pages (`windows-1251` / `utf-8`):
- **DoH candidates (`type: "doh"`):** `https://...` URLs whose path contains `/dns-query` or `/resolve` (RFC 8484 endpoints), normalized cleanly without trailing punctuation.
- **DoT candidates (`type: "dot"`):** `tls://<host>[:port]` or explicit `<host>:853` endpoints.
- **Plain UDP DNS candidates (`type: "udp"`):** `udp://<ipv4>[:port]` or bare `<ipv4>` / `<ipv4>:53` tokens (validated via `is_valid_public_ipv4`).
- **Crawl queue URLs (`crawl_urls`):** Any other `http://` or `https://` URLs present in the pasted text (capped at `5` unique URLs per manual import unless overridden via CLI `--max-urls`).
- **Exclusions & Deduplication:**
  - Reject loopback, private, CGNAT, multicast, reserved IPs (`is_valid_public_ipv4`).
  - Ignore standard non-SmartDNS public resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`, `77.88.8.8`, `77.88.8.1`, `94.140.14.14`, `94.140.15.15`).
  - Ignore self-hosted endpoints (`zzz.littfed.ru`, `82.146.63.67`, and registered fleet node IPs from `nodes.json` / `manifest.json`) to prevent resolver loops.
  - Deduplicate candidates by `(type, normalized_endpoint)`.

### 3.2 SSRF-Safe Crawler & `unparsed_urls` Tracking
When `crawl_open_url(url)` processes links in `crawl_urls` (depth strictly `1`; extracted links inside crawled pages are NOT crawled further):
1. **SSRF Validation:** Resolve hostname before connecting and on every HTTP redirect (`301`/`302`/`307`/`308`, max `3` redirects). Require every resolved IP to be global and non-loopback/non-private/non-link-local; reject non-`http`/`https` schemes (`file://`, `ftp://`, etc.). Connect using validated public target checks cleanly.
2. **Limits:** `timeout = 8.0s`, max response read `512 KB` (`524288` bytes).
3. **Anti-Bot Compliance (No Bypass):** If response returns `403`, `429`, `503`, `Cf-Mitigated: challenge`, or HTML challenge markers (`cf-browser-verification`, `turnstile`, `g-recaptcha`), abort immediately without retries/workarounds and record the URL in `unparsed_urls` with reason `challenge_skipped` (or `http_<status>`).
4. **Zero-Yield Pages:** If a page fetches `200 OK` cleanly yet `parse_candidates_from_text()` finds `0` DNS/DoH/DoT candidates (e.g., JS-rendered SPA, image/screenshot, login wall, collapsed spoiler), record the URL in `unparsed_urls` with reason `no_candidates_found` so the operator knows to inspect it manually.
5. **Other Failures:** Timeouts, TLS verification errors, non-text binaries, or oversized/SSRF-blocked URLs are likewise recorded in `unparsed_urls` with an explicit short reason (`timeout`, `tls_error`, `ssrf_blocked`, `non_text_content`, `too_large`).

**`unparsed_urls` schema in `smartdns-candidates.json`:**
```json
{
  "url": "https://4pda.to/forum/index.php?showtopic=1117490&st=2600",
  "reason": "challenge_skipped",
  "detail": "HTTP 403 (Cf-Mitigated: challenge)",
  "http_status": 403,
  "first_seen_at": "2026-12-11T14:15:00+00:00",
  "last_seen_at": "2026-12-11T14:15:00+00:00",
  "attempts": 1
}
```
If a previously unparsed URL succeeds later (or the operator clicks **«Готово / Скрыть»** in the web UI or runs `vpn smartdns inbox-clear-url <url>`), it is removed from `unparsed_urls`.

### 3.3 Anti-Poisoning Qualification & Candidate Lifecycle
Untrusted forum/web DNS servers can be poisoned, dead, or hijacking all traffic. Each new candidate (and periodic check of `inbox` providers) goes through:
1. **Resolve AI probe domain (`gemini.google.com` & `daily-cloudcode-pa.googleapis.com`):** Must return at least one valid public IPv4.
2. **Wildcard Hijack Detection (`example.com` control check):** Query `example.com` against the same candidate provider. If the candidate fails to resolve `example.com` or returns the **identical** IP address it returned for `gemini.google.com` (indicating blanket wildcard DNS hijacking), reject immediately with `stage = "rejected"`, `last_error = "wildcard_hijack"`.
3. **Live SNI + TLS Probe:** Verify at least one core AI category (`gemini` or `antigravity`) passes the full strict validator check (`probe_gemini` requiring `HTTP 200`, valid cert, no `/sorry`, `vXmutd` not `"RU"`/`"IR"`; OR `probe_antigravity` `HTTP < 500` with valid TLS cert).
4. **State Transitions (`smartdns-candidates.json`):**
   - **Pass:** `stage = "promoted"`, `fail_streak = 0`, `success_count += 1`. Sync into `smartdns-providers.json` with `priority = 50`, `source = "inbox"`, `enabled = True`.
   - **Failed Initial Qualification (timeout / TLS error / no working AI category):** enters `stage = "quarantine"` (`fail_streak = 1`) and is NOT added to `smartdns-providers.json`.
   - **Post-Promotion Failures (during periodic `--check`):**
     - `fail_streak < 3`: stays `enabled = True` in `smartdns-providers.json`.
     - `fail_streak >= 3`: set `enabled = False` in `smartdns-providers.json` and `stage = "quarantine"` in `smartdns-candidates.json` (allowing recovery on later check or re-import).
     - `fail_streak >= 12`: transition to `stage = "pruned"` and remove from `smartdns-providers.json` (retains record in `smartdns-candidates.json` so re-importing the same dead IP from an old post skips noisy re-promotion unless retried or expired after 7 days).
   - **Security / Policy Rejections (`wildcard_hijack`, `blocked_country:RU/IR`):** immediately `stage = "rejected"` (never added to `smartdns-providers.json`).

### 3.4 Watch URLs & Periodic `--check` Integration
- If `--watch` / «Добавить URL в watch_urls» is checked during import for an open URL that yielded `>= 1` candidate, store it in `smartdns-candidates.json["watch_urls"]` (capped at `20` URLs).
- During `smartdns-validator.py --check` (every 10 minutes via `vpn-smartdns-validator.timer`), due `watch_urls` where `now - last_crawled_at >= 3600s` (at most 1 HTTP fetch/hour per URL) are re-crawled safely, and any new discovered candidates enter qualification. If a watched URL repeatedly fails (`challenge_skipped` / `timeout`), it stops auto-crawling after 3 consecutive failures and moves to `unparsed_urls` so it is handed back to the user without noisy retries.

### 3.5 Admin Web Page (`sub-server.py`) & CLI (`bin/vpn`)
- **Admin Auth (`smartdns-inbox-auth.json`, mode `0600`):** Stores `{"admin_token": "<64-hex>"}`. Auto-generated via `secrets.token_hex(32)` by `ensure_inbox_auth_token(vpn_dir)` when `vpn smartdns inbox-url` runs or on first web server startup if missing.
- **Web Routes in `scripts/sub-server.py`:**
  - Placed BEFORE `/sub/<user_token>` routing so `/sub/smartdns-inbox/<token>` never collides with subscription tokens:
    - `GET /sub/smartdns-inbox/<token>`: verifies token via `hmac.compare_digest` (returns `404` on mismatch). Renders dark-themed admin UI matching the portal style:
      - Textarea for raw 4PDA/Telegram posts (`raw_text`), optional `source_url` input, checkbox `watch_url`.
      - Last import result summary banner (discovered, promoted, quarantined, rejected, failed/unparsed URLs).
      - **«Ссылки для ручной проверки»** card listing `unparsed_urls` with clickable `<a target="_blank" rel="noopener noreferrer">`, reason badge, and a **«Скрыть / Готово»** POST button (`action=dismiss_url`).
      - Candidate pool table (`stage`, `type`, `endpoint`, `country`, `categories_ok`, `fail_streak`, `last_error`).
    - `POST /sub/smartdns-inbox/<token>`: enforces `Content-Length <= 262144` (returns `413` if exceeded), parses `application/x-www-form-urlencoded` body:
      - `action=dismiss_url`: removes `url` from `unparsed_urls`, redirects `303 See Other` back to `/sub/smartdns-inbox/<token>` (or renders updated page).
      - Default (`action=import`): runs `import_inbox_text(...)`, persists updated `smartdns-candidates.json` & `smartdns-providers.json`, and re-renders with detailed result summary (or `303`/inline summary).
- **CLI Additions (`bin/vpn` & `smartdns-validator.py`):**
  - `vpn smartdns import [--file <path> | --url <url> | <text>] [--watch] [--no-crawl] [--json]`: imports from arg/file/URL/stdin, runs qualification, prints promoted / rejected / **Unparsed URLs** list.
  - `vpn smartdns inbox-url`: prints `https://<domain>/sub/smartdns-inbox/<admin_token>`.
  - `vpn smartdns inbox-clear-url <url>`: marks an unparsed URL resolved/removed.
  - `vpn smartdns status`: appends candidate summary counts (`promoted`, `quarantine`, `rejected`, `pruned`) and active `unparsed_urls` (if non-empty).

---

## 4. Testing Plan (`pytest` in `tests/test_smartdns_inbox.py`)

1. **Parser tests:** Extract DoH (`/dns-query`, `/resolve`), DoT (`tls://...`), bare IPv4s, and generic HTTP/HTTPS URLs from noisy Russian/HTML 4PDA text; strip self-IPs/domains and public DNS (`1.1.1.1`, `8.8.8.8`, private CIDRs); deduplicate.
2. **SSRF & Anti-Bot tests:** Reject `127.0.0.1`, `169.254.169.254`, `10.0.0.1`, non-HTTP schemes, and redirects targeting private IPs; record Cloudflare `403` (`Cf-Mitigated: challenge`), `timeout`, and `200 OK` zero-candidate pages into `unparsed_urls` with accurate reasons; confirm dismissal removes URL from `unparsed_urls`.
3. **Anti-Poisoning & Lifecycle tests:** Reject `wildcard_hijack` when candidate returns same IP for `example.com` as `gemini.google.com`; promote valid candidate to `smartdns-providers.json` at `priority=50`; disable at 3 consecutive check failures (`enabled=False`) and prune at 12 failures.
4. **Web Admin & CLI tests:** Loopback `SubscriptionHandler` `GET`/`POST /sub/smartdns-inbox/<admin_token>` (`200` valid, `404` invalid, `413` oversized POST, import + `dismiss_url`), plus `bash bin/vpn smartdns inbox-url`, `import`, `inbox-clear-url`, and `status`.
