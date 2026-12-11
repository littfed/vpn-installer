# Issue 01: Dedicated Telegram Proxy Portal & Clean URIs

Status: ready-for-human

## Tasks
- [x] Remove `#...` anchors from `tg://proxy` URIs in `bin/vpn` and `scripts/sub-server.py`.
- [x] Implement `build_telegram_portal_html()` in `scripts/sub-server.py` with inline QR codes, connect buttons, and copy actions.
- [x] Support `/sub/<token>?format=tg`, `/sub/<token>/tg`, and `/tg/<token>` routes in `sub-server.py`.
- [x] Add Telegram portal button in main dashboard and link in `bin/vpn user show`.
- [x] Add `vpn user tg <name>` and `vpn tg <name>` commands in `bin/vpn`.
- [x] Update and add tests in `tests/test_telegram_portal.py` and `tests/test_mtproto.py`.
- [x] Deploy to `ru_master` and fleet nodes, verify live.

## Evidence of Verification
1. Clean MTProto URIs without fragments (`#`):
   - All generated URIs follow strictly `tg://proxy?server=<host>&port=<port>&secret=<secret>` and `https://t.me/proxy?server=<host>&port=<port>&secret=<secret>`.
   - Verified that `#username` and `#username-Node-X` fragments are completely removed from `bin/vpn` and `scripts/sub-server.py`.
2. Dedicated Mobile-First Telegram Portal:
   - Live endpoints working on `ru_master` via Nginx + Python sub-server:
     - `https://zzz.littfed.ru/sub/<token>?format=tg`
     - `https://zzz.littfed.ru/sub/<token>/tg`
     - `https://zzz.littfed.ru/tg/<token>`
   - Each card contains inline SVG QR code (`qr-preview-box`), direct "✈️ Подключить в Telegram" button, "🌐 Ссылка t.me", "📋 Скопировать", and top "📋 Скопировать все прокси" button.
3. Automated Tests:
   - `pytest tests/test_telegram_portal.py tests/test_telegram_webproxy_and_amnezia.py` -> 6 passed.
   - `pytest tests/test_mtproto.py -k test_vpn_user_show_outputs_telegram_link_and_qr` -> PASSED.
4. Fleet Deployment:
   - Deployed updated `sub-server.py` and `bin/vpn` to `ru_master` (82.146.63.67).
   - Installed `python3-qrcode` and `qrencode` on `ru_master`.
   - Deployed updated `bin/vpn` to all exit nodes (`Node-1`, `Node-2`, `Node-3`).
