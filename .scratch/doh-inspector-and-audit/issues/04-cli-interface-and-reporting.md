# Issue 04: CLI Interface, Terminal Formatting & HTML/Markdown Reports

Status: resolved
Type: task

## Summary
Provide a polished CLI tool (`scripts/doh-inspector.py`) with colored ANSI terminal output, interactive progress reporting, and automatic generation of comprehensive Markdown and standalone HTML reports in `reports/doh/`.

## Answer
Implemented in `scripts/doh-inspector.py`:
- Full argparse CLI with `--url`, `--file`, `--domains`, `--category`, `--timeout`, `--remote`, `--output-dir`, `--no-html`, `--no-md`.
- `generate_markdown_report()`: Generates detailed Markdown tables with verdicts, host IPs, and protocols.
- `generate_html_report()`: Generates responsive standalone HTML report with dark mode CSS, status badges, protocol tags, and audit cards.

## Requirements
1. **CLI Commands & Flags:**
   - Default run: checks default 3 DoH endpoints with standard domain suite.
   - `--url <doh_url>`: custom DoH target.
   - `--file <path>`: list of targets from file.
   - `--domains <path>`: custom domain list.
   - `--category <ai|blocked|ads|all>`: filter tested domains.
   - `--remote <node>`: remote SSH execution.
   - `--output-dir <path>`: output report directory (defaults to `reports/doh/`).
   - `--no-html` / `--no-md`: disable report formats.
2. **Terminal Formatting:**
   - Clean UTF-8/ANSI box-drawing tables or aligned columns with colored tags (Green `[MATCH]`, Yellow `[SMART-DNS: PROXY]`, Red `[CENSORED]`, Blue `[AD-BLOCKED]`, Magenta `[TIMEOUT]`).
   - Progress indicators while testing endpoints and domains.
3. **Report Generation:**
   - Markdown: table of endpoints, server info, HTTP protocol matrix, domain resolution verdicts with ASN details.
   - HTML: Self-contained, responsive dark/light mode CSS, cards per DoH server, badges for verdicts, details collapsible for raw DNS packets and latency stats.
