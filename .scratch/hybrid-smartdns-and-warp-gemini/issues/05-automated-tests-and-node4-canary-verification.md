# Issue 05: Automated Tests & Node-4 Canary Verification

Status: ready-for-agent
Type: task

## Summary
Add automated pytest test suite in `tests/test_gemini_smartdns_hybrid.py` covering health validation logic, HTML title and block string detection, state saving, template rendering, and live canary verification on Node-4.

## Requirements
1. **Unit Tests:**
   - Test `validate_gemini_response()` against mock HTML bodies (healthy Gemini page vs `"Gemini isn't currently supported in your country"` vs non-200 HTTP codes).
   - Test provider selection and rotation logic (stickiness when healthy, sequential failover on failure).
   - Test Sing-box config generation with hybrid SmartDNS + WARP rules.
2. **End-to-End Verification on Node-4:**
   - Deploy `gemini-smartdns-monitor.py` to Node-4.
   - Run monitor run and verify valid selection.
   - Test client connection through `127.0.0.1:2080` for both web (`gemini.google.com`) and API (`generativelanguage.googleapis.com`).
   - Confirm active inbounds remain unaffected.
