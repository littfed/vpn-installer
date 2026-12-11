# SmartDNS Inbox & Semi-Automated Candidate Discovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and deploy a semi-automated SmartDNS Inbox & Candidate Qualification Pipeline on `ru_master` (`82.146.63.67`) supporting raw text/URL submission via both `vpn smartdns import` CLI and a secret-protected web UI (`/sub/smartdns-inbox/<admin_token>`), SSRF-safe 1-level open crawling, an `unparsed_urls` manual review queue (for Cloudflare/challenge/empty pages), anti-poisoning (`wildcard_hijack`) checks, and automatic `quarantine -> promoted (priority 50) -> disabled -> pruned` lifecycle management.

**Architecture:** `scripts/vpn_core/smartdns_inbox.py` owns text parsing (`doh`/`dot`/`udp` + `crawl_urls`), SSRF-validated 1-level HTTP fetching (explicitly skipping anti-bot challenges without bypassing), `unparsed_urls` queue state in `smartdns-candidates.json`, `smartdns-inbox-auth.json` secret token verification, and candidate lifecycle promotion/eviction synced into `smartdns-providers.json`. `scripts/smartdns-validator.py` wires qualification + hourly `watch_urls` refresh into `run_check` and adds `--import` / `--clear-unparsed`. `scripts/sub-server.py` adds `do_POST` + `GET`/`POST /sub/smartdns-inbox/<admin_token>`, and `bin/vpn` exposes `import`, `inbox-url`, `inbox-clear-url`, and enriched `status`.

**Tech Stack:** Python 3.10+ stdlib (`re`, `ipaddress`, `hmac`, `secrets`, `urllib`, `html`, `http.server`), existing `vpn_core.smartdns_store` + `vpn_core.dns_wire` + `smartdns-validator.py`, `bash` CLI (`bin/vpn`), `pytest`.

---

## File Map

| File | Responsibility |
|---|---|
| `scripts/vpn_core/smartdns_inbox.py` | Text/HTML candidate extraction, self/public IP filtering, SSRF-safe 1-level crawler, `unparsed_urls` queue, `smartdns-inbox-auth.json` auth, `wildcard_hijack` check, candidate lifecycle state machine, and `smartdns-providers.json` sync |
| `scripts/smartdns-validator.py` | `--import` CLI mode, `--clear-unparsed`, expose `query_provider` / `probe_*` cleanly to inbox pipeline, run inbox lifecycle + due `watch_urls` refresh during `run_check` |
| `scripts/sub-server.py` | Add `do_POST`, `build_smartdns_inbox_html`, and `GET`/`POST /sub/smartdns-inbox/<admin_token>` before `/sub/<token>` routing |
| `bin/vpn` | Add `vpn smartdns import`, `vpn smartdns inbox-url`, `vpn smartdns inbox-clear-url`, and display candidate + `unparsed_urls` counts in `vpn smartdns status` |
| `tests/test_smartdns_inbox.py` | Unit and integration tests covering parser, SSRF guard, Cloudflare `unparsed_urls`, `wildcard_hijack`, lifecycle transitions, `sub-server.py` admin `GET`/`POST` + auth/size checks, and `bin/vpn` CLI commands |

---

### Task 1: Candidate Parser, Self/Public Exclusions & Auth Store

**Files:**
- Create: `scripts/vpn_core/smartdns_inbox.py` (core store, auth token helpers, and `parse_candidates_from_text`)
- Create: `tests/test_smartdns_inbox.py`

- [ ] **Step 1: Write failing parser & auth unit tests in `tests/test_smartdns_inbox.py`**
  - Verify `parse_candidates_from_text`:
    - Extracts `https://dns.malw.link/dns-query`, `https://free.pereval.top/dns-query?foo=1`, `https://alt.example.net/resolve` as `type="doh"`.
    - Extracts `tls://dot.example.org` and `dot.example.net:853` as `type="dot"`.
    - Extracts `153.80.200.170`, `143.20.64.55:53`, `udp://31.58.216.201:53` as `type="udp"`.
    - Extracts `https://4pda.to/forum/index.php?showtopic=1117490&st=2600` and `https://raw.githubusercontent.com/org/repo/main/dns.txt` into `crawl_urls`.
    - Ignores private/bogon IPs (`127.0.0.1`, `192.168.1.1`, `10.0.0.5`), standard non-SmartDNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `77.88.8.8`), and self-hosted hostnames/IPs (`zzz.littfed.ru`, `82.146.63.67`, plus fleet IPs passed in `excluded_ips`).
    - Deduplicates by `(type, endpoint)` while preserving order.
  - Verify `ensure_inbox_auth_token(tmp_path)` creates `smartdns-inbox-auth.json` with mode `0o600` and 64-char hex token, returns the exact same token on subsequent calls, and `verify_inbox_token(tmp_path, tok)` validates with constant-time comparison.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: FAIL (`ModuleNotFoundError: No module named 'vpn_core.smartdns_inbox'`).

- [ ] **Step 3: Implement parser, exclusions, state load/save, and auth helpers in `scripts/vpn_core/smartdns_inbox.py`**
  - Constants:
    - `IGNORED_PUBLIC_DNS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "77.88.8.8", "77.88.8.1", "94.140.14.14", "94.140.15.15"}`
    - `DEFAULT_CANDIDATES_STATE = {"updated_at": None, "candidates": {}, "unparsed_urls": [], "watch_urls": []}`
  - Functions:
    - `candidate_key(ptype: str, endpoint: str) -> str`
    - `collect_excluded_hosts(vpn_dir: Union[str, Path]) -> Tuple[Set[str], Set[str]]` (reads `manifest.json` `server.domain`/`server.ipv4`, `nodes.json` `server` IPs, plus `zzz.littfed.ru`, `82.146.63.67`)
    - `parse_candidates_from_text(text: str, excluded_ips: Optional[Set[str]] = None, excluded_hosts: Optional[Set[str]] = None) -> Dict[str, Any]` returning `{"candidates": [{"type", "endpoint"}], "crawl_urls": [...]}`
    - `ensure_inbox_auth_token(vpn_dir: Union[str, Path]) -> str` (`save_json_atomic(..., mode=0o600)`)
    - `verify_inbox_token(vpn_dir: Union[str, Path], token: str) -> bool` (`hmac.compare_digest`)

- [ ] **Step 4: Run tests and commit**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: PASS
  - Commit: `git add scripts/vpn_core/smartdns_inbox.py tests/test_smartdns_inbox.py && git commit -m "feat(smartdns-inbox): add candidate parser, exclusions, and admin auth store"`

---

### Task 2: SSRF-Safe Crawler, `unparsed_urls` Queue, Anti-Poisoning & Lifecycle

**Files:**
- Modify: `scripts/vpn_core/smartdns_inbox.py`
- Modify: `tests/test_smartdns_inbox.py`

- [ ] **Step 1: Add failing tests for SSRF, `unparsed_urls`, `wildcard_hijack`, and lifecycle transitions**
  - SSRF protection:
    - `http://127.0.0.1:8080/list`, `http://169.254.169.254/latest`, `ftp://example.com/a` -> blocked (`reason="ssrf_blocked"`), recorded in `unparsed_urls` without making socket connections.
    - Redirect from public mock URL to `http://10.0.0.1/secret` -> blocked (`reason="ssrf_blocked"`).
  - Anti-bot & empty-page `unparsed_urls`:
    - Mock HTTP `403` with `Cf-Mitigated: challenge` -> recorded in `unparsed_urls` (`reason="challenge_skipped"`, `http_status=403`), zero retry/bypass attempts.
    - Mock HTTP `200` returning `"<html><body>Enable JavaScript</body></html>"` (0 candidates) -> recorded in `unparsed_urls` (`reason="no_candidates_found"`, `http_status=200`).
    - Dismissing or re-parsing a resolved URL removes it from `unparsed_urls`.
  - Anti-poisoning (`wildcard_hijack`):
    - Mock DNS provider returning `143.20.64.55` for `gemini.google.com` AND `143.20.64.55` for `example.com` -> rejected immediately (`stage="rejected"`, `last_error="wildcard_hijack"`), NOT added to `smartdns-providers.json`.
  - Qualification & lifecycle:
    - Healthy candidate (different `example.com` IP, `gemini` or `antigravity` probe `ok=True`, country not `"RU"`/`"IR"`) -> `stage="promoted"`, written to `smartdns-providers.json` with `priority=50`, `source="inbox"`, `enabled=True`.
    - Failed initial qualification (TLS fail/timeout) -> `stage="quarantine"`, `fail_streak=1`, NOT added to `smartdns-providers.json`.
    - Promoted inbox provider failing `3` cycles -> `enabled=False` in `smartdns-providers.json`, `stage="quarantine"`; failing `12` cycles -> `stage="pruned"`, removed from `smartdns-providers.json`.
    - Due `watch_urls` refresh skips URLs crawled `< 3600s` ago and demotes URLs failing 3 consecutive crawls to `unparsed_urls`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: FAIL (`AttributeError` for crawler/lifecycle functions).

- [ ] **Step 3: Implement SSRF crawler, `unparsed_urls` helpers, anti-poisoning qualification, and lifecycle sync**
  - Add to `scripts/vpn_core/smartdns_inbox.py`:
    - `is_public_crawl_host(hostname: str, resolver=socket.getaddrinfo) -> bool`: validates IP literals or resolved `getaddrinfo` results so every resolved address is `is_global and not is_multicast and not is_loopback and not is_private and not is_link_local`.
    - `crawl_open_url(url: str, timeout: float = 8.0, max_bytes: int = 524288, excluded_ips=None, excluded_hosts=None, host_validator=None, opener=None) -> Dict[str, Any]`:
      - Custom `urllib.request.HTTPRedirectHandler` checking scheme + `host_validator` on every redirect (`max_redirects=3`).
      - Detects `403`/`429`/`503`, `Cf-Mitigated: challenge`, `cf-browser-verification` / `turnstile` / `g-recaptcha` -> immediately stops (`status="unparsed"`, `reason="challenge_skipped"`).
      - Reads max `max_bytes + 1` bytes; rejects binary/non-text or oversized (`too_large`, `non_text_content`).
      - Decodes via `charset` (`windows-1251` / `utf-8`), strips HTML tags cleanly before parsing (re-running `parse_candidates_from_text` on extracted text + raw HTML hrefs, keeping `candidates` only — depth 1, ignoring nested `crawl_urls`).
      - If 0 candidates found -> `status="unparsed"`, `reason="no_candidates_found"`.
    - `record_unparsed_url(candidates_state, url, reason, detail="", http_status=None)` and `dismiss_unparsed_url(candidates_state, url) -> bool`.
    - `qualify_candidate(candidate, query_fn, probe_fn) -> Dict[str, Any]`:
      - Resolves `gemini.google.com`, `daily-cloudcode-pa.googleapis.com`, and control `example.com`.
      - Checks `wildcard_hijack` (`example_ips` shares IP with `gemini_ips` or `example.com` fails completely when AI returned IPs).
      - Runs `probe_fn("gemini", ip)` / `probe_fn("antigravity", ip)`; marks `rejected` vs `quarantine` vs `promoted`.
    - `sync_promoted_to_providers(providers_cfg, candidates_state) -> Dict[str, Any]`: updates `providers` list in `providers_cfg`, keeping non-inbox operator entries untouched, syncing `promoted` (`priority=50, enabled=True, source="inbox"`), disabling `quarantine` inbox entries (`enabled=False`), and removing `pruned`/`rejected` inbox entries.
    - `import_inbox_text(vpn_dir, raw_text="", urls=None, watch=False, crawl=True, max_urls=5, query_fn=..., probe_fn=..., crawler_fn=...) -> Dict[str, Any]`.
    - `refresh_watch_urls(vpn_dir, candidates_state, query_fn=..., probe_fn=..., crawler_fn=..., min_interval_sec=3600) -> Dict[str, Any]` and `update_inbox_lifecycle_from_health(vpn_dir, provider_health)`.

- [ ] **Step 4: Run tests and commit**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: ALL PASS
  - Commit: `git add scripts/vpn_core/smartdns_inbox.py tests/test_smartdns_inbox.py && git commit -m "feat(smartdns-inbox): add SSRF-safe crawler, unparsed queue, and candidate lifecycle"`

---

### Task 3: Integrate Inbox Discovery & Lifecycle into `smartdns-validator.py`

**Files:**
- Modify: `scripts/smartdns-validator.py`
- Modify: `tests/test_smartdns_inbox.py`

- [ ] **Step 1: Write failing tests for validator `--import`, `--clear-unparsed`, and `--check` watch/lifecycle integration**
  - Test `val.main(["--vpn-dir", str(tmp_path), "--import", "--json"], ...)` with mocked probes and file/CLI text input updates `smartdns-candidates.json` & `smartdns-providers.json` and outputs promoted + `unparsed_urls`.
  - Test `val.run_check(tmp_path)` updates `fail_streak` on inbox providers (disabling after 3 failures) and calls due `watch_urls` refresh safely without breaking existing category checks.
  - Test `--clear-unparsed <url>` removes a URL cleanly from `smartdns-candidates.json`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: FAIL (`SystemExit(2)` / unrecognized arguments `--import`).

- [ ] **Step 3: Wire `smartdns_inbox` into `scripts/smartdns-validator.py`**
  - In `run_check(vpn_dir, providers_cfg=None)`:
    - After probing providers, call `update_inbox_lifecycle_from_health(vpn_dir, provider_health, cfg)` so inbox providers accumulate `fail_streak` or recover (`fail_streak = 0`) and sync disabled/pruned changes cleanly into `smartdns-providers.json`.
    - Refresh due `watch_urls` (if any exist in `smartdns-candidates.json`, honoring 3600s cooldown).
  - Add CLI flags to `main(argv=None)`:
    - `--import` (import text/URLs from positional/text, `--file`, `--url`, or `sys.stdin`)
    - `--file` (path to text/HTML file to import)
    - `--url` (repeatable URL to import/crawl)
    - `--watch` (add imported open URLs yielding candidates to `watch_urls`)
    - `--no-crawl` (only extract inline DNS/DoH/DoT, skip crawling URLs)
    - `--max-urls` (default `5`)
    - `--clear-unparsed` (dismiss a URL from `unparsed_urls`)
    - Keep `--check` and `--sync` working identically when `--import` is not set.

- [ ] **Step 4: Run tests and commit**
  - Run: `pytest tests/test_smartdns_validator.py tests/test_smartdns_inbox.py -v`
  - Expected: ALL PASS
  - Commit: `git add scripts/smartdns-validator.py tests/test_smartdns_inbox.py && git commit -m "feat(smartdns-inbox): integrate --import and lifecycle tracking into validator"`

---

### Task 4: Protected Admin Web UI (`sub-server.py`) & `bin/vpn` CLI Commands

**Files:**
- Modify: `scripts/sub-server.py`
- Modify: `bin/vpn`
- Modify: `tests/test_smartdns_inbox.py`

- [ ] **Step 1: Write failing tests for admin web UI and `bin/vpn` inbox commands**
  - Loopback `ThreadingHTTPServer` (`sub.SubscriptionHandler`, `server.vpn_dir = str(tmp_path)`):
    - `GET /sub/smartdns-inbox/<admin_token>` -> `200`, contains form `<form method="POST"`, candidate table, and any existing `unparsed_urls`.
    - `GET /sub/smartdns-inbox/wrong_token` -> `404`.
    - `POST /sub/smartdns-inbox/<admin_token>` with form body `raw_text=...` + `https://4pda.to/forum/index.php?showtopic=1117490` (using monkeypatched/mocked crawler/probes in `smartdns_inbox`) -> imports valid candidates, shows `4pda.to` link inside **«Ссылки для ручной проверки»** with «Скрыть / Готово» button.
    - `POST /sub/smartdns-inbox/<admin_token>` with `action=dismiss_url&url=...` -> `303` redirect and removes URL from `unparsed_urls`.
    - `POST /sub/smartdns-inbox/<admin_token>` with `Content-Length > 262144` -> `413 Payload Too Large`.
  - CLI (`bash bin/vpn`):
    - `vpn smartdns inbox-url` -> generates `smartdns-inbox-auth.json` (`0600`) and prints `https://zzz.littfed.ru/sub/smartdns-inbox/<token>`.
    - `vpn smartdns import --no-crawl` with piped stdin -> succeeds and writes `smartdns-candidates.json`.
    - `vpn smartdns inbox-clear-url <url>` -> clears URL from `unparsed_urls`.
    - `vpn smartdns status` -> prints candidate stage counts and unparsed URLs list.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `pytest tests/test_smartdns_inbox.py -v`
  - Expected: FAIL (`404` on `/sub/smartdns-inbox/<token>`, non-zero exit / missing `inbox-url`).

- [ ] **Step 3: Implement `sub-server.py` admin route/`do_POST` and `bin/vpn` commands**
  - In `scripts/sub-server.py`:
    - Add `build_smartdns_inbox_html(vpn_dir, admin_token, import_report=None, base_path=...)` using dark-theme portal CSS and `html.escape()` on all user/URL/error strings.
    - Check `re.match(r"^/sub/smartdns-inbox/([a-zA-Z0-9_-]+)$", path)` at top of `do_GET` (BEFORE `/sub/<token>` route) and verify token via `verify_inbox_token(self.server.vpn_dir, token)`.
    - Implement `do_POST(self)` matching `^/sub/smartdns-inbox/([a-zA-Z0-9_-]+)$`, checking `verify_inbox_token` (`404` if invalid), enforcing `Content-Length <= 262144` (`413` if oversized, `400` if negative/invalid), parsing `urllib.parse.parse_qs`, handling `action=dismiss_url` (`303 See Other` to `/sub/smartdns-inbox/<token>`) and `action=import` (calls `import_inbox_text` with live validator `query_provider` & `probe_category` hooks, renders updated HTML with report banner).
  - In `bin/vpn`:
    - Update `show_help()` and `cmd_smartdns()` to add `import`, `inbox-url`, `inbox-clear-url`, and extend `status` to read `smartdns-candidates.json` (showing promoted/quarantine/rejected/pruned counts and active `unparsed_urls`).

- [ ] **Step 4: Run full SmartDNS + subscription test suite and commit**
  - Run: `pytest tests/test_smartdns_store.py tests/test_smartdns_wire_and_server.py tests/test_smartdns_validator.py tests/test_smartdns_portal_and_sync.py tests/test_smartdns_inbox.py -v`
  - Run: `pytest tests/test_subscription_endpoint.py -k "not install_script and not enable_sub_command" -v`
  - Commit: `git add scripts/sub-server.py bin/vpn tests/test_smartdns_inbox.py && git commit -m "feat(smartdns-inbox): add protected web inbox UI and vpn CLI commands"`

---

### Task 5: Deploy Updates to `ru_master` (`82.146.63.67`) & End-to-End Verification

**Files:** (Deployment & live verification on `ru_master`)

- [ ] **Step 1: Deploy updated scripts (`smartdns_inbox.py`, `smartdns-validator.py`, `sub-server.py`, `bin/vpn`) to `ru_master` and restart `vpn-sub-server.service`**
  - Verify `vpn smartdns inbox-url` on `ru_master` generates `/opt/vpn-installer/smartdns-inbox-auth.json` (`0600`) and prints `https://zzz.littfed.ru/sub/smartdns-inbox/<admin_token>`.

- [ ] **Step 2: End-to-End Verification on `ru_master`**
  - Verify `GET https://zzz.littfed.ru/sub/smartdns-inbox/wrong_token` returns `HTTP 404`.
  - Verify `GET https://zzz.littfed.ru/sub/smartdns-inbox/<admin_token>` returns `HTTP 200` containing the SmartDNS Inbox form.
  - Submit a test `vpn smartdns import --url https://4pda.to/forum/index.php?showtopic=1117490&st=2600` (and clean test import text) via CLI/POST and verify:
    - `4pda.to` is skipped cleanly without challenge bypass (`challenge_skipped`) and appears in `unparsed_urls` both in `vpn smartdns status` and on the web page's manual review list;
    - Valid candidate / dismiss flow clears `unparsed_urls` via `dismiss_url` / `inbox-clear-url` leaving `ru_master` cleanly configured;
    - `canary-probe.py --node Node-7` and `vpn-smartdns.service` remain healthy.
