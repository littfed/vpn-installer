# Feature Specification: DoH Inspector and Security/Filter Audit Tool

## 1. Overview & Objectives
An automated, zero-dependency diagnostic and audit tool (`scripts/doh-inspector.py`) to study, inspect, and compare DNS-over-HTTPS (DoH) endpoints. The tool empowers administrators and developers to:
1. Probe arbitrary or preset DoH servers for protocol compliance (HTTP/1.1, HTTP/2, HTTP/3, RFC 8484 wireformat GET/POST, and JSON API).
2. Measure network latency (RTT) and detect blocking/filtering (AdBlock, Meta, RKN, adult/malware).
3. Detect **SmartDNS / SNI-Proxy / AntiZapret** behavior: compare returned IPs with canonical reference resolvers (Cloudflare `1.1.1.1` and Google `8.8.8.8`) and automatically determine the ASN, organization, and country of the redirected IP (e.g., detecting when a Romanian or Cypriot proxy IP is returned for AI services like Gemini or blocked sites like RuTracker).
4. Probe for **EDNS Client Subnet (ECS)** leaks to verify privacy guarantees.
5. Provide multi-perspective **Vantage Point** execution: run locally from the user's network or remotely through any fleet node (e.g., `--remote exit_node_4` or `ru_master`) via SSH to identify ISP/TSPU RST/timeout blocks.
6. Generate beautiful colored terminal tables alongside auto-saved Markdown and standalone HTML reports in `reports/doh/`.

## 2. Requirements & Agreed Decisions (Grill-Me Alignment)
- **Zero External Dependencies:** Built with pure Python 3 standard library (`urllib`, `ssl`, `struct`, `socket`, `subprocess`, `json`, `argparse`), falling back to system `curl` / `curl.exe` for HTTP/2 and HTTP/3 handshakes. Runs immediately on Windows, macOS, and Linux without needing `pip install`.
- **Default Targets:**
  - `https://sync.bezmezhau.com/dns-query` (Oleksandr Radchenko / Romania SmartDNS)
  - `https://dns.dns-ai.ru/dns-query` (Russia / HTTP/2-only / Ad-blocking)
  - `https://doh.dagami.ru/dns-query` (Cyprus / SmartDNS + censorship)
- **Domain Categories:**
  - `AI`: `gemini.google.com`, `chatgpt.com`, `claude.ai`
  - `Blocked/Censored`: `rutracker.org`, `instagram.com`, `ntc.party`
  - `Ads & Trackers`: `doubleclick.net`, `mc.yandex.ru`, `google-analytics.com`
  - `Canonical Reference`: `google.com`, `cloudflare.com`
- **Output:**
  - Rich ANSI color-coded table in console with explicit verdicts:
    `[MATCH]`, `[SMART-DNS: PROXY]`, `[AD-BLOCKED]`, `[CENSORED]`, `[TIMEOUT/TSPU]`.
  - Auto-generated Markdown report: `reports/doh/report_YYYYMMDD_HHMMSS.md`
  - Auto-generated standalone HTML report: `reports/doh/report_YYYYMMDD_HHMMSS.html`
- **CLI Options:**
  - `--url <doh_url>`: Test single or custom endpoint.
  - `--file <file>`: Load endpoints from text file.
  - `--domains <file>`: Load custom test domains.
  - `--remote <node>`: Execute inspection from remote node via SSH (using `test-servers.local.json`).
  - `--no-html` / `--no-md`: Skip report generation.

## 3. Implementation Plan
- **Issue 01:** Core DoH Wireformat Engine & Protocol Probing (`scripts/doh-inspector.py`).
- **Issue 02:** SmartDNS/SNI-Proxy & Filter Detection Engine (Canonical DNS diff, ASN/GeoIP enrichment).
- **Issue 03:** ECS Privacy Leak Detection & Remote Vantage Point Runner (SSH bridge to test nodes).
- **Issue 04:** CLI Formatting, ANSI Visuals & HTML/Markdown Report Generators.
- **Issue 05:** Automated Pytest Test Suite (`tests/test_doh_inspector.py`) and verification.
