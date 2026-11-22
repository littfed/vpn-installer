# Issue 04: Shadowrocket Subscription Profile Support

Status: ready-for-agent
Type: task

## Summary
Add an optional Shadowrocket profile endpoint in `scripts/sub-server.py` and a 1-click import button on the user dashboard, delivering a native `gemini.conf` with embedded `[Script]` / `[Host]` / `[Rule]` mappings for iOS Shadowrocket users.

## Requirements
1. **Endpoint in Sub-Server:**
   - Handle `/sub/shadowrocket/<token>` in `SubscriptionHandler`.
   - Render a complete Shadowrocket configuration incorporating:
     - User proxy node outbounds (VLESS Reality, Hysteria2, TUIC).
     - Global DNS (`quic://dns11.quad9.net, tls://common.dot.dns.yandex.net`).
     - `[Host]` interception map for Google and Gemini domains.
     - `[Rule]` list with `RULE-SET,GOOGLE.list,DIRECT` and `FINAL,PROXY`.
2. **Dashboard Deeplink:**
   - In user HTML dashboard (`scripts/sub-server.py`), add a 1-click button:
     `shadowrocket://config/add/https://<domain>/sub/shadowrocket/<token>`
   - Document setup in client quickstart guide.
