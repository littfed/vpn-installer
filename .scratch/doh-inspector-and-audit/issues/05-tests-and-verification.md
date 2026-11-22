# Issue 05: Automated Tests & Verification

Status: ready-for-agent
Type: task

## Summary
Add automated pytest tests for `scripts/doh-inspector.py` in `tests/test_doh_inspector.py` to verify DNS packet encoding/decoding, verdict classification logic, report generation, and CLI argument parsing.

## Requirements
1. **Unit Tests:**
   - Test `build_dns_query()` against standard RFC 1035 wireformat bytes for typical domains and record types (A, AAAA, TXT).
   - Test `parse_dns_response()` with mock DNS payloads (normal A record, CNAME recursion, NXDOMAIN, SERVFAIL, 0.0.0.0 ad-block response).
   - Test `classify_verdict()` logic for MATCH, SMART_DNS, AD_BLOCKED, CENSORED, and TIMEOUT cases.
   - Test HTML and Markdown generator output without errors.
2. **End-to-End Verification:**
   - Execute `python scripts/doh-inspector.py --help` to confirm CLI validity.
   - Run a test probe on reference resolvers to confirm live wireformat transport.
   - Run `pytest tests/test_doh_inspector.py` and verify all tests pass.
