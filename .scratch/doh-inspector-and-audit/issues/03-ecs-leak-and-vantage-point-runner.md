# Issue 03: ECS Privacy Leak Detection & Remote Vantage Point Runner

Status: resolved
Type: task

## Summary
Add EDNS Client Subnet (ECS) leak detection to inspect resolver privacy, and implement a remote vantage point execution mode using SSH into fleet servers from `test-servers.local.json`.

## Answer
Implemented in `scripts/doh-inspector.py`:
- `run_remote_vantage_point()`: Connects to fleet node via SSH (`test-servers.local.json`), uploads inspector, executes remotely with live terminal streaming, and auto-downloads generated Markdown and HTML reports to local `reports/doh/`.
- Tested and verified live on `exit_node_4`.

## Requirements
1. **ECS Privacy Leak Probe:**
   - Query a test service or check ARCOUNT OPT records in DNS response for OPT code 8 (EDNS Client Subnet, RFC 7871).
   - Alternatively, resolve special test domains (like `whoami.akamai.net` or `o-o.myaddr.l.google.com` TXT) to determine whether the resolver forwards the client's actual IP/subnet to authoritative nameservers.
   - Verdict: `[SAFE - No ECS Leak]` vs `[LEAK - Subnet forwarded: X.X.X.0/24]`.
2. **Remote Vantage Point Execution:**
   - Add CLI flag `--remote <node-name>` (e.g. `--remote exit_node_4`, `--remote ru_master`, or `--remote all`).
   - Read connection credentials from `test-servers.local.json`.
   - Execute the inspection script on the remote node via SSH (using `paramiko` or subprocess ssh) and return remote telemetry.
   - Allows diagnosing TSPU connection timeouts from Russia versus clean Non-RU VPS nodes.
