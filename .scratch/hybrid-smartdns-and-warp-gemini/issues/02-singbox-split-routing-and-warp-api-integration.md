# Issue 02: Sing-box Split-Routing & WARP API Template Integration

Status: ready-for-agent
Type: task

## Summary
Update `templates/config.json.template` and configuration rendering logic to support hybrid SmartDNS for web origins and Cloudflare WARP for Google AI APIs.

## Requirements
1. **DNS Block Configuration (Sing-box 1.14+ Syntax):**
   - Define `dns-smart-ai` of type `https` with `server`, `server_port: 443`, `path: "/dns-query"`, and `domain_resolver: "dns-direct"`.
   - In `dns.rules`, direct:
     - `gemini.google.com`, `aistudio.google.com`, `notebooklm.google.com`, `deepmind.google`, `deepmind.com`, `makersuite.google.com`, `*.gstatic.com`, `*.googleusercontent.com` $\to$ `dns-smart-ai`.
   - General DNS resolves via `dns-adguard` (127.0.0.1:53).
2. **Routing Rules:**
   - Web frontend and asset domains route via `direct` (connecting directly to the European SNI proxy).
   - Core AI API domains:
     `generativelanguage.googleapis.com`, `alkalimining-pa.googleapis.com`, `proactivebackend-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, and general `*.googleapis.com` $\to$ `warp-failover`.
   - General `geosite-google` continues routing to `direct`.
3. **Template Parameterization:**
   - Support variable `__SMARTDNS_SERVER__` and `__SMARTDNS_PATH__` with default `sync.bezmezhau.com` and `/dns-query`.
