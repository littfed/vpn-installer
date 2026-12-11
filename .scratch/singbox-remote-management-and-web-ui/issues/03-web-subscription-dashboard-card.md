# 03: Web Subscription Dashboard Card and Token Copy

**What to build:** Add a dedicated "🛠️ Web Dashboard & Remote Management" collapsible section into the HTML landing page of `scripts/sub-server.py` (`/sub/<token>`).

**Blocked by:** 01, 02

**Status:** resolved

- [x] In `render_html_dashboard` in `scripts/sub-server.py`:
  - Calculate the deterministic secret token for the user.
  - Render an interactive card with:
    - Direct link to `http://127.0.0.1:9090/ui` (and LAN link helper if on mobile/LAN).
    - Secret token display with a one-click "Copy Token" button.
    - Quick testing tips: latency benchmark (URL Delay test), routing table inspection, active connection kill.
- [x] Ensure modern responsive styling consistent with existing UI cards.
