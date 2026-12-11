# Spec: Dedicated Telegram Proxy Portal & Clean tg:// URI

## Problem Statement
1. The user requested a dedicated page for Telegram proxies (`format=tg` / `/sub/<token>/tg` / `/tg/<token>`) displaying all active fleet proxies with instant "Подключить" buttons, one-click copy, and directly visible QR codes for easy sharing and mobile scanning.
2. The user noted that adding fragments like `#user-Node-2` or `#user` to `tg://proxy` URIs breaks status/ping checks in the official Telegram client (iOS/Android/Desktop).

## Scope
1. **Remove `#fragment` from all MTProto URIs:**
   - `bin/vpn`: `tg://proxy?server={host}&port={port}&secret={secret}` (without `#...`)
   - `scripts/sub-server.py`: `tg://proxy?server={host}&port={port}&secret={secret}` (without `#...`)
2. **Dedicated Telegram Proxy Portal in `scripts/sub-server.py`:**
   - Endpoint: `/sub/<token>?format=tg` (aliases: `format=telegram`, `format=mtproto`), plus route `/sub/<token>/tg` and `/tg/<token>`.
   - Renders a clean, mobile-first HTML page dedicated exclusively to Telegram MTProto proxies:
     - Header with title, badge with node count, and "📋 Скопировать все" button.
     - Per-node cards containing:
       - Node name and host
       - Ping/latency status
       - Large "✈️ Подключить в Telegram" button (`https://t.me/proxy?...` and `tg://proxy?...`)
       - "📋 Скопировать ссылку" button
       - Inline QR code for instant phone camera scanning
     - Link to full VPN dashboard.
3. **Dashboard & CLI Integration:**
   - Add a banner/button in the main dashboard: `✈️ Страница Telegram-прокси`.
   - In `bin/vpn user show <username>`: print `Telegram Portal: https://<host>/sub/<token>?format=tg`.
   - Add shortcut `vpn user tg <username>` in `bin/vpn`.
4. **Verification:**
   - Automated tests in `tests/test_telegram_portal.py` and updating existing tests.
   - Deploy to all servers (`ru_master` and exit nodes).
   - Live test from browser and curl.
