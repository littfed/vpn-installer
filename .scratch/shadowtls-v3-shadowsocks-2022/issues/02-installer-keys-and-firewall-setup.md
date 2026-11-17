# 02: Installer Keys Generation and Firewall Setup

**What to build:** Integrate ShadowTLS password and Shadowsocks-2022 base64 key generation in `scripts/install.sh`, persist to `manifest.json`, and open TCP 2083 in `scripts/firewall-setup.sh`.

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] Add password and 16-byte base64 SS key generation in `scripts/install.sh`.
- [ ] Save ShadowTLS metadata in `manifest.json` under `"shadowtls"`.
- [ ] Add TCP port 2083 to UFW and iptables rules in `scripts/firewall-setup.sh`.
- [ ] Render configuration template with ShadowTLS credentials.
