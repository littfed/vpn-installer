#!/usr/bin/env python3
"""
scripts/sub-server.py - Adaptive Subscription Responder for vpn-installer.

Serves /sub/<token> requests by inspecting the User-Agent header or ?format= override:
- Clash.Meta / clash-verge / ClashX -> Clash YAML with url-test, fallback, and select groups
- sing-box -> Client config.json with L3 TUN, split DNS (Yandex DoH for .ru), and split routing
- Generic (Streisand, v2rayNG, curl, browser) -> Base64-encoded URI list (vless://, hysteria2://)
- Unknown or invalid token -> HTTP 404
"""

import argparse
import base64
import json
import os
import re
import sys
import hashlib
import io
import zipfile
import html
import struct
import threading
import zlib
import time
from http import HTTPStatus
from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, quote, urlencode
from urllib.request import Request, urlopen


NODE_NAMES_POOL = [
    "Асгард", "Готэм", "Камелот", "Спарта", "Атлантида",
    "Мордор", "Зион", "Вайс-Сити", "Найт-Сити", "Простоквашино",
    "Гондор", "Мория", "Хогвартс", "Даларан", "Лордерон",
    "Сити-17", "Раккун-Сити", "Шиганшина", "Помпеи", "Вавилон"
]

PROTO_RU_MAP = {
    "Reality": "Реальность",
    "vless_reality": "Реальность",
    "reality": "Реальность",
    "Hysteria2": "Истерия",
    "hysteria2": "Истерия",
    "hy2": "Истерия",
    "Hy2": "Истерия",
    "TUIC": "Твикс",
    "tuic": "Твикс",
    "ShadowTLS": "Сумрак",
    "shadowtls": "Сумрак",
    "stls": "Сумрак",
    "AmneziaWG": "Амнезия",
    "amneziawg": "Амнезия",
    "awg": "Амнезия",
    "MTProto": "Телеграм",
    "mtproto": "Телеграм"
}

FORCE_PROXY_DOMAIN_SUFFIXES = (
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "usercontent.goog",
    "gvt1.com",
    "googletagmanager.com",
    "antigravity.google",
    "seasonvar.ru",
)

APPLE_BYPASS_DOMAINS = ("captive.apple.com",)
APPLE_BYPASS_DOMAIN_SUFFIXES = ("push.apple.com",)

GEO_ASSET_SOURCES = {
    "geosite-category-ru.srs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/category-ru.srs",
    "geoip-ru.srs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/ru.srs",
    "geosite-ru.mrs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ru.mrs",
    "geoip-ru.mrs": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/ru.mrs",
    "geoip-lite.dat": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip-lite.dat",
    "geosite.dat": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    "country-lite.mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country-lite.mmdb",
}


def resolve_geo_asset_url(filename, base_url=""):
    """Return self-hosted /sub/geo/<filename> when base_url has a public host, else upstream CDN URL."""
    fallback = GEO_ASSET_SOURCES[filename]
    if base_url:
        parsed = urlparse(base_url)
        host = (parsed.hostname or "").lower()
        if host and host not in ("127.0.0.1", "localhost", "::1"):
            scheme = parsed.scheme or "https"
            return f"{scheme}://{parsed.netloc}/sub/geo/{filename}"
    return fallback


def _read_cached_geo(cache_path, max_age=None):
    """Read non-empty cached geo asset bytes if present and within optional max_age seconds."""
    try:
        st = os.stat(cache_path)
        if st.st_size <= 0:
            return None
        if max_age is not None and (time.time() - st.st_mtime) >= max_age:
            return None
        with open(cache_path, "rb") as f:
            data = f.read()
        return data if data else None
    except OSError:
        return None


def get_or_fetch_geo_asset(vpn_dir, filename, ttl_seconds=86400):
    """Return cached geo asset bytes or fetch atomically from upstream; return (bytes_or_none, fallback_url)."""
    if filename not in GEO_ASSET_SOURCES:
        return None, None
    upstream_url = GEO_ASSET_SOURCES[filename]
    if not vpn_dir:
        return None, upstream_url

    cache_dir = os.path.join(vpn_dir, "geo-cache")
    cache_path = os.path.join(cache_dir, filename)

    cached = _read_cached_geo(cache_path, max_age=ttl_seconds)
    if cached is not None:
        return cached, upstream_url

    tmp_path = None
    try:
        req = Request(upstream_url, headers={"User-Agent": "vpn-installer-geo-cache/1.0"})
        with urlopen(req, timeout=5) as resp:
            if getattr(resp, "status", 200) == 200:
                data = resp.read()
                if data:
                    os.makedirs(cache_dir, exist_ok=True)
                    tmp_path = f"{cache_path}.{os.getpid()}.{threading.get_ident()}.tmp"
                    with open(tmp_path, "wb") as tf:
                        tf.write(data)
                    os.replace(tmp_path, cache_path)
                    tmp_path = None
                    return data, upstream_url
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    stale = _read_cached_geo(cache_path)
    if stale is not None:
        return stale, upstream_url

    return None, upstream_url

def get_country_flag(country_code):
    if not country_code or len(country_code) != 2:
        return ""
    code = country_code.upper()
    try:
        return chr(127397 + ord(code[0])) + chr(127397 + ord(code[1]))
    except Exception:
        return ""

def format_node_tag(node, proto_key, idx=0, degraded=False, clash=False):
    dname = node.get("display_name")
    if not dname:
        node_n = node.get("name", "")
        if node_n in NODE_NAMES_POOL:
            dname = node_n
        elif idx < len(NODE_NAMES_POOL) and not node_n:
            dname = NODE_NAMES_POOL[idx]
        else:
            dname = node_n or f"Узелок-{idx+1}"

    flag = node.get("country_flag") or get_country_flag(node.get("country_code") or node.get("country", ""))
    proto_ru = PROTO_RU_MAP.get(proto_key, proto_key)

    if node.get("display_name") or node.get("country_flag") or dname in NODE_NAMES_POOL or dname.startswith("Узелок-"):
        flag_prefix = f"{flag} " if flag else ""
        tag = f"{flag_prefix}{dname} — {proto_ru}"
    else:
        tag = f"{dname} - {proto_key}" if clash else f"{dname}-{proto_key}"

    if degraded:
        tag += " [Сбой]"
    return tag


def get_cert_sha256(vpn_dir=None):
    if not vpn_dir:
        return ""
    cert_path = os.path.join(vpn_dir, "certs", "fullchain.pem")
    if os.path.isfile(cert_path):
        try:
            with open(cert_path, "r", encoding="utf-8") as cf:
                b64 = "".join([line.strip() for line in cf if not line.startswith("-----")])
                return hashlib.sha256(base64.b64decode(b64)).hexdigest().lower()
        except Exception:
            pass
    return ""


def load_node_health(vpn_dir=None):
    if not vpn_dir:
        return {}
    health_file = os.path.join(vpn_dir, "node-health.json")
    if os.path.isfile(health_file):
        try:
            with open(health_file, "r", encoding="utf-8") as hf:
                return json.load(hf)
        except Exception:
            pass
    return {}


_CACHED_NODES = None


def get_nodes(manifest, vpn_dir=None, user=None):
    global _CACHED_NODES
    nodes = None
    if vpn_dir:
        nodes_file = os.path.join(vpn_dir, "nodes.json")
        if os.path.isfile(nodes_file):
            try:
                with open(nodes_file, "r", encoding="utf-8") as nf:
                    data = json.load(nf)
                    if data.get("nodes"):
                        nodes = data["nodes"]
                        _CACHED_NODES = list(nodes)
            except Exception:
                # If reading/parsing fails (e.g. concurrent atomic write in flight), use last-known-good cache
                if _CACHED_NODES:
                    nodes = list(_CACHED_NODES)

    if nodes is None and _CACHED_NODES:
        nodes = list(_CACHED_NODES)

    if nodes is None:
        if manifest.get("nodes"):
            nodes = manifest["nodes"]
        else:
            server_domain = (
                manifest.get("server", {}).get("domain")
                or manifest.get("server", {}).get("ipv4")
                or "127.0.0.1"
            )
            nodes = [
                {
                    "name": server_domain,
                    "server": server_domain,
                    "protocols": manifest.get("protocols", {})
                }
            ]

    local_pin = get_cert_sha256(vpn_dir)
    if local_pin:
        for node in nodes:
            hy2 = node.setdefault("protocols", {}).setdefault("hysteria2", {})
            if not hy2.get("pin_sha256"):
                hy2["pin_sha256"] = local_pin

    if user:
        allowed = user.get("allowed_nodes")
        excluded = user.get("excluded_nodes", [])
        is_tester = (
            user.get("tier") in ("test", "tester", "all", "staging", "dev")
            or user.get("role") in ("tester", "admin", "dev")
            or user.get("is_tester") is True
            or user.get("name") in ("tester", "test", "beta")
        )

        filtered = []
        for n in nodes:
            n_name = n.get("name", "")
            if n_name in excluded:
                continue

            n_tier = str(n.get("tier", "prod")).lower()
            n_status = str(n.get("status", "active")).lower()
            n_enabled = n.get("enabled", True)

            is_restricted = (
                n_enabled is False
                or n_status in ("blocked", "disabled", "maintenance", "test")
                or n_tier in ("test", "staging", "experimental", "blocked")
            )

            # 1. Explicit request by exact node name in allowed_nodes
            if allowed is not None and n_name in allowed:
                filtered.append(n)
                continue

            # 2. Wildcard request ("*" or "all") in allowed_nodes
            if allowed is not None and ("*" in allowed or "all" in allowed):
                if is_tester:
                    # Testers / admins receive ALL fleet nodes including test and blocked ones
                    if n_status != "disabled" and n_enabled is not False:
                        filtered.append(n)
                else:
                    # Regular prod users only receive active, unrestricted nodes
                    if not is_restricted and n_status == "active":
                        filtered.append(n)
                continue

            # 3. If allowed list is specified, but node is not in it
            if allowed is not None:
                continue

            # 4. Default when allowed_nodes is not specified (None):
            if is_tester:
                if n_status != "disabled" and n_enabled is not False:
                    filtered.append(n)
            else:
                if not is_restricted and n_status == "active":
                    filtered.append(n)

        if filtered:
            return filtered

    return nodes


def build_clash_yaml(manifest, user, vpn_dir=None, base_url=""):
    username = user.get("name", "user")
    uuid = user.get("uuid", "")
    password = user.get("password", "")
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    proxies_list = []
    proxy_names = []
    healthy_names = []
    degraded_names = []

    for idx, node in enumerate(nodes):
        node_name = node.get("name", f"Node-{idx+1}")
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1"
        vless = node.get("protocols", {}).get("vless_reality", {})
        hy2 = node.get("protocols", {}).get("hysteria2", {})

        nh = nodes_health.get(node_name, {}).get("protocols", {})
        vless_status = nh.get("vless_reality", {}).get("status", "healthy")
        hy2_status = nh.get("hysteria2", {}).get("status", "healthy")
        tuic_status = nh.get("tuic", {}).get("status", "healthy")

        if vless.get("enabled", True) and vless.get("public_key"):
            vless_name = format_node_tag(node, "Reality", idx, clash=True) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "VLESS-Reality"
            proxy_names.append(vless_name)
            if vless_status == "healthy":
                healthy_names.append(vless_name)
            else:
                degraded_names.append(vless_name)
            proxies_list.append(f"""  - name: "{vless_name}"
    type: vless
    server: {host}
    port: {vless.get("port", 443)}
    uuid: {uuid}
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: {vless.get("sni", "gateway.icloud.com")}
    reality-opts:
      public-key: {vless.get("public_key", "")}
      short-id: {vless.get("short_id", "")}
    client-fingerprint: chrome""")

        if hy2.get("enabled", True):
            hy2_name = format_node_tag(node, "Hysteria2", idx, clash=True) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "Hysteria2"
            proxy_names.append(hy2_name)
            if hy2_status == "healthy":
                healthy_names.append(hy2_name)
            else:
                degraded_names.append(hy2_name)
            hy2_pin = hy2.get("pin_sha256") or hy2.get("pinned_peer_cert_sha256") or ""
            fingerprint_line = f"\n    fingerprint: \"{hy2_pin}\"" if hy2_pin else ""
            proxies_list.append(f"""  - name: "{hy2_name}"
    type: hysteria2
    server: {host}
    port: {hy2.get("port", 443)}
    password: {password}
    sni: {hy2.get("sni", vless.get("sni", "gateway.icloud.com"))}
    skip-cert-verify: true{fingerprint_line}
    obfs: salamander
    obfs-password: {hy2.get("obfs_password", "")}""")

        tuic = node.get("protocols", {}).get("tuic")
        if tuic and tuic.get("enabled", True):
            tuic_name = format_node_tag(node, "TUIC", idx, clash=True) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "TUIC-v5"
            proxy_names.append(tuic_name)
            if tuic_status == "healthy":
                healthy_names.append(tuic_name)
            else:
                degraded_names.append(tuic_name)
            tuic_sni = tuic.get("sni", hy2.get("sni", vless.get("sni", "gateway.icloud.com")))
            proxies_list.append(f"""  - name: "{tuic_name}"
    type: tuic
    server: {host}
    port: {tuic.get("port", 8443)}
    uuid: {uuid}
    password: {password}
    sni: {tuic_sni}
    skip-cert-verify: true
    congestion-controller: bbr
    alpn:
      - h3""")

        stls = node.get("protocols", {}).get("shadowtls")
        stls_status = nh.get("shadowtls", {}).get("status", "healthy")
        if stls and stls.get("enabled", True):
            stls_name = format_node_tag(node, "ShadowTLS", idx, clash=True) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "ShadowTLS"
            proxy_names.append(stls_name)
            if stls_status == "healthy":
                healthy_names.append(stls_name)
            else:
                degraded_names.append(stls_name)
            stls_port = stls.get("port", 2083)
            stls_pwd = stls.get("password", "")
            ss_key = stls.get("ss_key", "")
            stls_sni = stls.get("decoy_sni", "gateway.icloud.com")
            proxies_list.append(f"""  - name: "{stls_name}"
    type: ss
    server: {host}
    port: {stls_port}
    cipher: 2022-blake3-aes-128-gcm
    password: "{ss_key}"
    plugin: shadow-tls
    plugin-opts:
      host: "{stls_sni}"
      password: "{stls_pwd}"
      version: 3""")

    proxies_yaml = "\n\n".join(proxies_list)

    # Active pool excludes degraded/offline if filtering enabled and healthy node exists (fail-open)
    cb_filter_enabled = os.getenv("CANARY_CIRCUIT_BREAKER_FILTER", str(manifest.get("canary", {}).get("circuit_breaker_filter", "true"))).lower() in ("1", "true", "yes")
    if cb_filter_enabled:
        active_pool = healthy_names if healthy_names else proxy_names
    else:
        active_pool = proxy_names
    fallback_pool = healthy_names + degraded_names if healthy_names else proxy_names

    auto_entries = "\n".join([f'      - "{p}"' for p in active_pool])
    fallback_entries = "\n".join([f'      - "{p}"' for p in fallback_pool])
    select_entries = "\n".join([f'      - "{p}"' for p in fallback_pool])

    force_proxy_rules = "\n".join(f"  - DOMAIN-SUFFIX,{d},PROXY" for d in FORCE_PROXY_DOMAIN_SUFFIXES)
    apple_bypass_rules = "\n".join(
        [f"  - DOMAIN,{d},DIRECT" for d in APPLE_BYPASS_DOMAINS]
        + [f"  - DOMAIN-SUFFIX,{d},DIRECT" for d in APPLE_BYPASS_DOMAIN_SUFFIXES]
    )
    apple_fake_ip_entries = "\n".join(
        [f'    - "{d}"' for d in APPLE_BYPASS_DOMAINS]
        + [f'    - "*.{d}"' for d in APPLE_BYPASS_DOMAIN_SUFFIXES]
    )

    geoip_url = resolve_geo_asset_url("geoip-lite.dat", base_url)
    geosite_url = resolve_geo_asset_url("geosite.dat", base_url)
    mmdb_url = resolve_geo_asset_url("country-lite.mmdb", base_url)
    geosite_ru_mrs_url = resolve_geo_asset_url("geosite-ru.mrs", base_url)
    geoip_ru_mrs_url = resolve_geo_asset_url("geoip-ru.mrs", base_url)

    yaml_text = f"""# vpn-installer adaptive subscription - Clash.Meta / Mihomo
port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
unified-delay: true
geodata-mode: true
geox-url:
  geoip: "{geoip_url}"
  geosite: "{geosite_url}"
  mmdb: "{mmdb_url}"

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "*.lan"
    - "*.local"
{apple_fake_ip_entries}
    - "+.ru"
    - "+.xn--p1ai"
  default-nameserver:
    - 77.88.8.8
    - 1.1.1.1
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.quad9.net/dns-query
  nameserver-policy:
    "+.ru": https://dns.yandex.ru/dns-query
    "+.xn--p1ai": https://dns.yandex.ru/dns-query

proxies:
{proxies_yaml}

proxy-groups:
  - name: "AUTO-FASTEST"
    type: url-test
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    tolerance: 50
    proxies:
{auto_entries}

  - name: "FALLBACK"
    type: fallback
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    proxies:
{fallback_entries}

  - name: "PROXY"
    type: select
    proxies:
      - "AUTO-FASTEST"
      - "FALLBACK"
{select_entries}

rule-providers:
  geosite-ru:
    type: http
    behavior: domain
    format: mrs
    url: "{geosite_ru_mrs_url}"
    path: ./ruleset/geosite-ru.mrs
    interval: 86400
  geoip-ru:
    type: http
    behavior: ipcidr
    format: mrs
    url: "{geoip_ru_mrs_url}"
    path: ./ruleset/geoip-ru.mrs
    interval: 86400

rules:
  - GEOIP,private,DIRECT,no-resolve
{apple_bypass_rules}
{force_proxy_rules}
  - RULE-SET,geosite-ru,DIRECT
  - RULE-SET,geoip-ru,DIRECT
  - MATCH,PROXY
"""
    return yaml_text.strip() + "\n"


def get_clash_api_secret(user):
    uuid = user.get("uuid", "") or user.get("sub_token", "") or user.get("name", "vpn-user")
    return hashlib.sha256(f"singbox-api:{uuid}".encode("utf-8")).hexdigest()[:16]


def build_singbox_json(manifest, user, vpn_dir=None, lan_access=False, api_port=9090, profile="default", include_api=None, base_url=""):
    username = user.get("name", "user")
    uuid = user.get("uuid", "")
    password = user.get("password", "")
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    outbounds = []
    proxy_tags = []
    healthy_tags = []
    degraded_tags = []

    for idx, node in enumerate(nodes):
        node_name = node.get("name", f"Node-{idx+1}")
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1"
        vless = node.get("protocols", {}).get("vless_reality", {})
        hy2 = node.get("protocols", {}).get("hysteria2", {})

        nh = nodes_health.get(node_name, {}).get("protocols", {})
        vless_status = nh.get("vless_reality", {}).get("status", "healthy")
        hy2_status = nh.get("hysteria2", {}).get("status", "healthy")
        tuic_status = nh.get("tuic", {}).get("status", "healthy")

        if vless.get("enabled", True) and vless.get("public_key"):
            vless_tag = format_node_tag(node, "Reality", idx) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "vless-proxy"
            proxy_tags.append(vless_tag)
            if vless_status == "healthy":
                healthy_tags.append(vless_tag)
            else:
                degraded_tags.append(vless_tag)
            outbounds.append({
                "type": "vless",
                "tag": vless_tag,
                "server": host,
                "server_port": vless.get("port", 443),
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": vless.get("sni", "gateway.icloud.com"),
                    "utls": {
                        "enabled": True,
                        "fingerprint": "chrome"
                    },
                    "reality": {
                        "enabled": True,
                        "public_key": vless.get("public_key", ""),
                        "short_id": vless.get("short_id", "")
                    }
                }
            })

        if hy2.get("enabled", True):
            hy2_tag = format_node_tag(node, "Hy2", idx) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "hy2-proxy"
            proxy_tags.append(hy2_tag)
            if hy2_status == "healthy":
                healthy_tags.append(hy2_tag)
            else:
                degraded_tags.append(hy2_tag)
            outbounds.append({
                "type": "hysteria2",
                "tag": hy2_tag,
                "server": host,
                "server_port": hy2.get("port", 443),
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": hy2.get("sni", vless.get("sni", "gateway.icloud.com")),
                    "insecure": True
                },
                "obfs": {
                    "type": "salamander",
                    "password": hy2.get("obfs_password", "")
                }
            })

        tuic = node.get("protocols", {}).get("tuic")
        if tuic and tuic.get("enabled", True):
            tuic_tag = format_node_tag(node, "TUIC", idx) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "tuic-proxy"
            proxy_tags.append(tuic_tag)
            if tuic_status == "healthy":
                healthy_tags.append(tuic_tag)
            else:
                degraded_tags.append(tuic_tag)
            tuic_sni = tuic.get("sni", hy2.get("sni", vless.get("sni", "gateway.icloud.com")))
            outbounds.append({
                "type": "tuic",
                "tag": tuic_tag,
                "server": host,
                "server_port": tuic.get("port", 8443),
                "uuid": uuid,
                "password": password,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": tuic_sni,
                    "alpn": [
                        "h3"
                    ],
                    "insecure": True
                }
            })

        stls = node.get("protocols", {}).get("shadowtls")
        stls_status = nh.get("shadowtls", {}).get("status", "healthy")
        if stls and stls.get("enabled", True):
            stls_tag = format_node_tag(node, "ShadowTLS", idx) if (len(nodes) > 1 or node.get("display_name") or node.get("country_flag")) else "shadowtls-proxy"
            stls_transport_tag = f"{stls_tag}-transport"
            proxy_tags.append(stls_tag)
            if stls_status == "healthy":
                healthy_tags.append(stls_tag)
            else:
                degraded_tags.append(stls_tag)
            stls_port = stls.get("port", 2083)
            stls_pwd = stls.get("password", "")
            ss_key = stls.get("ss_key", "")
            stls_sni = stls.get("decoy_sni", "gateway.icloud.com")

            outbounds.append({
                "type": "shadowtls",
                "tag": stls_transport_tag,
                "server": host,
                "server_port": stls_port,
                "version": 3,
                "password": stls_pwd,
                "tls": {
                    "enabled": True,
                    "server_name": stls_sni,
                    "utls": {
                        "enabled": True,
                        "fingerprint": "chrome"
                    }
                }
            })
            outbounds.append({
                "type": "shadowsocks",
                "tag": stls_tag,
                "server": host,
                "server_port": stls_port,
                "method": "2022-blake3-aes-128-gcm",
                "password": ss_key,
                "detour": stls_transport_tag
            })

    if len(proxy_tags) > 1:
        cb_filter_enabled = os.getenv("CANARY_CIRCUIT_BREAKER_FILTER", str(manifest.get("canary", {}).get("circuit_breaker_filter", "true"))).lower() in ("1", "true", "yes")
        active_tags = (healthy_tags if healthy_tags else proxy_tags) if cb_filter_enabled else proxy_tags
        selector_tags = healthy_tags + degraded_tags if healthy_tags else proxy_tags
        outbounds.append({
            "type": "urltest",
            "tag": "proxy-auto",
            "outbounds": list(active_tags),
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 50
        })
        outbounds.append({
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["proxy-auto"] + list(selector_tags),
            "default": "proxy-auto"
        })
        final_proxy = "proxy"
        dns_detour = "proxy-auto"
    else:
        final_proxy = proxy_tags[0] if proxy_tags else "direct"
        dns_detour = final_proxy

    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})

    adguard_meta = manifest.get("adguard", {})
    adguard_enabled = adguard_meta.get("enabled", False)
    server_domain = manifest.get("server", {}).get("domain") or manifest.get("server", {}).get("ipv4", "127.0.0.1")
    if adguard_enabled:
        remote_dns_server = {
            "tag": "dns-remote",
            "type": "https",
            "server": server_domain,
            "path": "/dns-query",
            "detour": dns_detour
        }
    else:
        remote_dns_server = {
            "tag": "dns-remote",
            "type": "https",
            "server": "1.1.1.1",
            "path": "/dns-query",
            "detour": dns_detour
        }

    fallback_dns_server = {
        "tag": "dns-fallback",
        "type": "https",
        "server": "dns9.quad9.net",
        "path": "/dns-query",
        "detour": dns_detour
    }

    is_apple = profile in ("ios", "macos")
    is_ios = profile == "ios"

    tun_inbound = {
        "type": "tun",
        "tag": "tun-in",
        "address": [
            "172.19.0.1/30"
        ],
        "auto_route": True,
        "strict_route": True if is_apple else False
    }
    if is_apple:
        tun_inbound["stack"] = "system"
        tun_inbound["mtu"] = 4064
        tun_inbound["platform"] = {
            "http_proxy": {
                "enabled": True,
                "server": "127.0.0.1",
                "server_port": 20808
            }
        }
    else:
        tun_inbound["interface_name"] = "sing-tun"

    dns_rules = [
        {
            "domain_suffix": list(FORCE_PROXY_DOMAIN_SUFFIXES),
            "server": "dns-remote"
        },
        {
            "rule_set": "geosite-ru",
            "server": "dns-direct"
        }
    ]
    if is_apple:
        dns_rules.insert(0, {
            "domain": list(APPLE_BYPASS_DOMAINS),
            "domain_suffix": list(APPLE_BYPASS_DOMAIN_SUFFIXES),
            "server": "dns-direct"
        })

    route_rules = [
        {
            "action": "sniff"
        },
        {
            "protocol": "dns",
            "action": "hijack-dns"
        },
        {
            "port": 53,
            "action": "hijack-dns"
        },
        {
            "domain_suffix": list(FORCE_PROXY_DOMAIN_SUFFIXES),
            "outbound": final_proxy
        },
    ]
    if is_apple:
        route_rules.append({
            "domain": list(APPLE_BYPASS_DOMAINS),
            "domain_suffix": list(APPLE_BYPASS_DOMAIN_SUFFIXES),
            "outbound": "direct"
        })
    route_rules.extend([
        {
            "ip_is_private": True,
            "outbound": "direct"
        },
        {
            "rule_set": [
                "geosite-ru",
                "geoip-ru"
            ],
            "outbound": "direct"
        }
    ])

    if is_apple or base_url:
        geosite_srs_url = resolve_geo_asset_url("geosite-category-ru.srs", base_url)
        geoip_srs_url = resolve_geo_asset_url("geoip-ru.srs", base_url)
    else:
        geosite_srs_url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ru.srs"
        geoip_srs_url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/ru.srs"

    config = {
        "log": {
            "level": "warn" if is_apple else "info",
            "timestamp": True
        },
        "dns": {
            "servers": [
                remote_dns_server,
                fallback_dns_server,
                {
                    "tag": "dns-direct",
                    "type": "udp",
                    "server": "77.88.8.8"
                }
            ],
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
            "reverse_mapping": True
        },
        "inbounds": [
            tun_inbound,
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 20808
            }
        ],
        "outbounds": outbounds,
        "http_clients": [
            {
                "tag": "direct-client"
            }
        ],
        "route": {
            "default_domain_resolver": "dns-direct",
            "default_http_client": "direct-client",
            "rule_set": [
                {
                    "tag": "geosite-ru",
                    "type": "remote",
                    "format": "binary",
                    "url": geosite_srs_url
                },
                {
                    "tag": "geoip-ru",
                    "type": "remote",
                    "format": "binary",
                    "url": geoip_srs_url
                }
            ],
            "rules": route_rules,
            "final": final_proxy,
            "auto_detect_interface": True
        }
    }

    experimental = {}
    if is_apple:
        experimental["cache_file"] = {
            "enabled": True,
            "store_rdrc": True
        }

    include_clash_api = bool(include_api) if include_api is not None else ((not is_ios) or lan_access)
    if include_clash_api:
        secret = get_clash_api_secret(user)
        listen_ip = "0.0.0.0" if lan_access else "127.0.0.1"
        try:
            port_num = int(api_port)
            if not (1024 <= port_num <= 65535):
                port_num = 9090
        except (ValueError, TypeError):
            port_num = 9090

        experimental["clash_api"] = {
            "external_controller": f"{listen_ip}:{port_num}",
            "external_ui": "metacubexd",
            "external_ui_download_url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
            "external_ui_download_detour": dns_detour,
            "secret": secret,
            "default_mode": "rule"
        }

    if experimental:
        config["experimental"] = experimental

    return json.dumps(config, indent=2, ensure_ascii=False) + "\n"


def generate_qr_svg(text):
    try:
        import qrcode
        import qrcode.image.svg
        factory = qrcode.image.svg.SvgPathImage
        img = qrcode.make(text, image_factory=factory, box_size=10, border=2)
        raw_svg = img.to_string(encoding="unicode")
        raw_svg = re.sub(r'width="[^"]+"', 'width="100%"', raw_svg, count=1)
        raw_svg = re.sub(r'height="[^"]+"', 'height="100%"', raw_svg, count=1)
        return raw_svg
    except Exception:
        try:
            import subprocess
            res = subprocess.run(
                ["qrencode", "-t", "SVG", "-s", "6", "-m", "2", "-o", "-"],
                input=text.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True
            )
            return res.stdout.decode("utf-8")
        except Exception:
            return '<div style="padding: 24px; color: #94a3b8; font-size: 13px; text-align: center;">QR scanner: copy URI directly to clipboard</div>'


def build_awg_conf(manifest, user, vpn_dir=None, target_node=None, target_device=None, return_meta=False, clean_for_amnezia=False):
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    devices = user.get("devices", {})
    if not devices and user.get("awg"):
        devices = {"device-1": user["awg"]}

    dev_name = target_device
    if not dev_name or dev_name not in devices:
        dev_name = "device-1" if "device-1" in devices else (next(iter(devices.keys())) if devices else "device-1")

    dev_info = devices.get(dev_name) or user.get("awg", {})
    client_priv = dev_info.get("private_key", "")
    client_ip = dev_info.get("ip", "10.8.0.2/32")

    selected_node = None
    if target_node:
        for n in nodes:
            if n.get("name", "").lower() == target_node.lower():
                selected_node = n
                break

    if not selected_node:
        for n in nodes:
            awg_proto = n.get("protocols", {}).get("amneziawg", {})
            if awg_proto and awg_proto.get("enabled", True):
                n_name = n.get("name", "")
                nh = nodes_health.get(n_name, {}).get("protocols", {})
                awg_status = nh.get("amneziawg", {}).get("status", "healthy")
                if awg_status == "healthy":
                    selected_node = n
                    break
        if not selected_node:
            for n in nodes:
                if n.get("protocols", {}).get("amneziawg", {}).get("enabled", True):
                    selected_node = n
                    break
        if not selected_node and nodes:
            selected_node = nodes[0]

    node_name = selected_node.get("name", "Node") if selected_node else "Node"
    awg_proto = selected_node.get("protocols", {}).get("amneziawg", {}) if selected_node else {}
    server_host = selected_node.get("ip") or selected_node.get("server") or selected_node.get("domain") or selected_node.get("ipv4") or "127.0.0.1" if selected_node else "127.0.0.1"
    server_port = awg_proto.get("port", 48291)
    server_pub = awg_proto.get("public_key", "")
    hpk = awg_proto.get("header_protection_key", "")
    node_psk = awg_proto.get("preshared_key", "")
    client_psk = dev_info.get("preshared_key") or node_psk

    jc = awg_proto.get("jc", 5)
    jmin = awg_proto.get("jmin", 10)
    jmax = awg_proto.get("jmax", 50)
    s1 = awg_proto.get("s1", 15)
    s2 = awg_proto.get("s2", 15)
    s3 = awg_proto.get("s3", 15)
    s4 = awg_proto.get("s4", 15)
    h1 = awg_proto.get("h1", 1)
    h2 = awg_proto.get("h2", 2)
    h3 = awg_proto.get("h3", 3)
    h4 = awg_proto.get("h4", 4)
    rekey_after = awg_proto.get("rekey_after_time", "100-120")
    rekey_timeout = awg_proto.get("rekey_timeout", "3-7")
    reject_after = awg_proto.get("reject_after_time", "150-180")
    keepalive_timeout = awg_proto.get("keepalive_timeout", "5-15")
    max_handshakes = awg_proto.get("max_handshake_attempts", "15-20")
    random_trailers = awg_proto.get("random_trailers", True)
    disable_cookies = awg_proto.get("disable_cookies", True)
    i1 = awg_proto.get("i1", "")

    adg_en = manifest.get("adguard", {}).get("enabled", False)
    dns_servers = "10.8.0.1, 77.88.8.8" if adg_en else "1.1.1.1, 77.88.8.8"

    lines = [
        "[Interface]",
        f"PrivateKey = {client_priv}",
        f"Address = {client_ip}",
        f"DNS = {dns_servers}",
    ]
    if hpk:
        lines.append(f"HeaderProtectionKey = {hpk}")
    lines.extend([
        f"Jc = {jc}",
        f"Jmin = {jmin}",
        f"Jmax = {jmax}",
        f"S1 = {s1}",
        f"S2 = {s2}",
        f"S3 = {s3}",
        f"S4 = {s4}",
        f"H1 = {h1}",
        f"H2 = {h2}",
        f"H3 = {h3}",
        f"H4 = {h4}",
    ])
    if not clean_for_amnezia:
        if rekey_after:
            lines.append(f"RekeyAfterTime = {rekey_after}")
        if rekey_timeout:
            lines.append(f"RekeyTimeout = {rekey_timeout}")
        if reject_after:
            lines.append(f"RejectAfterTime = {reject_after}")
        if keepalive_timeout:
            lines.append(f"KeepaliveTimeout = {keepalive_timeout}")
        if max_handshakes:
            lines.append(f"MaxHandshakeAttempts = {max_handshakes}")
        if random_trailers:
            lines.append("RandomTrailers = on")
        if disable_cookies:
            lines.append("DisableCookies = on")
        if i1:
            lines.append(f"I1 = {i1}")

    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
    ])
    if client_psk:
        lines.append(f"PresharedKey = {client_psk}")
    lines.extend([
        f"Endpoint = {server_host}:{server_port}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "PersistentKeepalive = 25",
        ""
    ])
    conf_text = "\n".join(lines)
    if return_meta:
        return conf_text, node_name, dev_name
    return conf_text


def build_awg_zip(manifest, user, vpn_dir=None):
    nodes = get_nodes(manifest, vpn_dir, user)
    awg_nodes = [n for n in nodes if n.get("protocols", {}).get("amneziawg", {}).get("enabled", True)]
    if not awg_nodes and nodes:
        awg_nodes = nodes

    devices = user.get("devices", {})
    if not devices and user.get("awg"):
        devices = {"device-1": user["awg"]}
    if not devices:
        devices = {"device-1": {"private_key": "", "ip": "10.8.0.2/32"}}

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for dev_name in sorted(devices.keys()):
            for node in awg_nodes:
                node_name = node.get("name", "Node").replace(" ", "_")
                conf_text = build_awg_conf(manifest, user, vpn_dir, target_node=node.get("name"), target_device=dev_name)
                arcname = f"{dev_name}/{node_name}.conf"
                zf.writestr(arcname, conf_text)
    buf.seek(0)
    return buf.getvalue()


def qcompress_amnezia(data: bytes) -> str:
    """Qt qCompress format: 4-byte big-endian uint32 uncompressed size + zlib (level 8) encoded in Base64URL without padding."""
    header = struct.pack(">I", len(data))
    comp = header + zlib.compress(data, 8)
    return base64.urlsafe_b64encode(comp).decode("utf-8").rstrip("=")


def quncompress_amnezia(payload: str) -> bytes:
    """Decompresses Qt qCompress Base64URL string (with or without 'vpn://' prefix)."""
    s = payload.strip()
    if s.startswith("vpn://"):
        s = s[6:]
    s = s.strip()
    pad = (4 - len(s) % 4) % 4
    raw_data = base64.urlsafe_b64decode(s + ("=" * pad))
    if len(raw_data) < 4:
        raise ValueError("Invalid Amnezia payload: shorter than 4 bytes")
    uncompressed_size = struct.unpack(">I", raw_data[:4])[0]
    decompressed = zlib.decompress(raw_data[4:])
    if len(decompressed) != uncompressed_size:
        raise ValueError(f"Decompressed size mismatch: got {len(decompressed)}, expected {uncompressed_size}")
    return decompressed


def build_amnezia_config(manifest, user, vpn_dir=None, target_node=None, target_device=None):
    nodes = get_nodes(manifest, vpn_dir, user)
    awg_nodes = [n for n in nodes if n.get("protocols", {}).get("amneziawg", {}).get("enabled", True)]
    if not awg_nodes and nodes:
        awg_nodes = nodes

    devices = user.get("devices", {})
    if not devices and user.get("awg"):
        devices = {"device-1": user["awg"]}

    dev_name = target_device if (target_device and target_device in devices) else ("device-1" if "device-1" in devices else (next(iter(devices.keys())) if devices else "device-1"))
    dev = devices.get(dev_name) or user.get("awg", {})

    client_priv = dev.get("private_key", "")
    client_pub = dev.get("public_key", "")
    client_ip = dev.get("ip", "10.8.0.2/32").split("/")[0]

    # Select target node: Amnezia server profiles are per-server (1 container per profile)
    selected_node = None
    if target_node:
        for n in awg_nodes:
            if n.get("name", "").lower() == target_node.lower():
                selected_node = n
                break

    if not selected_node:
        health_data = load_node_health(vpn_dir)
        nodes_health = health_data.get("nodes", {})
        for n in awg_nodes:
            n_name = n.get("name", "")
            nh = nodes_health.get(n_name, {}).get("protocols", {})
            awg_status = nh.get("amneziawg", {}).get("status", "healthy")
            if awg_status == "healthy":
                selected_node = n
                break
        if not selected_node and awg_nodes:
            selected_node = awg_nodes[0]

    node_name = selected_node.get("name", "Node") if selected_node else "Node"
    awg_proto = selected_node.get("protocols", {}).get("amneziawg", {}) if selected_node else {}
    host = selected_node.get("ip") or selected_node.get("server") or selected_node.get("domain") or selected_node.get("ipv4") or "127.0.0.1" if selected_node else "127.0.0.1"
    port = str(awg_proto.get("port", 48291))
    pub = awg_proto.get("public_key", "")
    hpk = awg_proto.get("header_protection_key", "")
    node_psk = awg_proto.get("preshared_key", "")
    client_psk = dev.get("preshared_key") or node_psk
    jc = str(awg_proto.get("jc", 5))
    jmin = str(awg_proto.get("jmin", 10))
    jmax = str(awg_proto.get("jmax", 50))
    s1 = str(awg_proto.get("s1", 15))
    s2 = str(awg_proto.get("s2", 15))
    s3 = str(awg_proto.get("s3", 15))
    s4 = str(awg_proto.get("s4", 15))
    h1 = str(awg_proto.get("h1", 1))
    h2 = str(awg_proto.get("h2", 2))
    h3 = str(awg_proto.get("h3", 3))
    h4 = str(awg_proto.get("h4", 4))

    awg_dict = {
        "H1": h1,
        "H2": h2,
        "H3": h3,
        "H4": h4,
        "Jc": jc,
        "Jmax": jmax,
        "Jmin": jmin,
        "S1": s1,
        "S2": s2,
        "S3": s3,
        "S4": s4,
        "client_ip": client_ip,
        "client_priv_key": client_priv,
        "client_pub_key": client_pub,
        "hostName": host,
        "port": port,
        "server_pub_key": pub,
        "isThirdPartyConfig": True,
        "transport_proto": "udp"
    }
    if hpk:
        awg_dict["HeaderProtectionKey"] = hpk
    if client_psk:
        awg_dict["PresharedKey"] = client_psk

    # Build clean AWG config for last_config (clean standard AWG directives only)
    conf_text = build_awg_conf(manifest, user, vpn_dir, target_node=node_name, target_device=dev_name, clean_for_amnezia=True)
    last_config_payload = {
        "config": conf_text,
        "client_ip": client_ip,
        "client_priv_key": client_priv,
        "client_pub_key": client_pub,
        "server_pub_key": pub,
        "hostName": host,
        "port": port,
        "H1": h1,
        "H2": h2,
        "H3": h3,
        "H4": h4,
        "Jc": jc,
        "Jmax": jmax,
        "Jmin": jmin,
        "S1": s1,
        "S2": s2,
        "S3": s3,
        "S4": s4,
        "isThirdPartyConfig": True
    }
    if hpk:
        last_config_payload["HeaderProtectionKey"] = hpk
    if client_psk:
        last_config_payload["PresharedKey"] = client_psk

    awg_dict["last_config"] = json.dumps(last_config_payload)

    containers = [{
        "awg": awg_dict,
        "awg2": awg_dict,
        "container": "amnezia-awg"
    }]

    adg_en = manifest.get("adguard", {}).get("enabled", False)
    dns1_val = "10.8.0.1" if adg_en else "1.1.1.1"

    node_desc = f" ({node_name})" if len(awg_nodes) > 1 else ""
    cfg = {
        "containers": containers,
        "defaultContainer": "amnezia-awg",
        "description": f"VPN{node_desc} - {user.get('name', 'user')} ({dev_name})",
        "dns1": dns1_val,
        "dns2": "77.88.8.8",
        "hostName": host
    }
    raw_json = json.dumps(cfg, indent=2, ensure_ascii=False).encode("utf-8")
    b64_payload = qcompress_amnezia(raw_json)
    vpn_uri = f"vpn://{b64_payload}"
    return cfg, vpn_uri


def build_shadowrocket_conf(manifest, user, vpn_dir=None, base_url=""):
    username = user.get("name", "user")
    uuid = user.get("uuid", "")
    password = user.get("password", "")
    token = user.get("sub_token", "")
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    parsed_base = urlparse(base_url) if base_url else None
    host_part = parsed_base.netloc if parsed_base and parsed_base.netloc else (
        manifest.get("server", {}).get("domain") or manifest.get("server", {}).get("ipv4") or "127.0.0.1"
    )

    update_url = f"https://{host_part}/sub/shadowrocket/{token}" if token else f"https://{host_part}/sub/shadowrocket"
    script_url = f"https://{host_part}/sub/scripts/gemini-auto.js" if host_part not in ("127.0.0.1", "localhost") else "https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/scripts/gemini-auto.js"

    proxy_lines = []
    proxy_names = []

    for idx, node in enumerate(nodes):
        node_name = node.get("name", f"Node-{idx+1}")
        clean_name = re.sub(r"[^a-zA-Z0-9_-]", "_", node_name)
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1"
        vless = node.get("protocols", {}).get("vless_reality", {})
        hy2 = node.get("protocols", {}).get("hysteria2", {})
        tuic = node.get("protocols", {}).get("tuic", {})

        nh = nodes_health.get(node_name, {}).get("protocols", {})
        vless_status = nh.get("vless_reality", {}).get("status", "healthy")
        hy2_status = nh.get("hysteria2", {}).get("status", "healthy")

        suffix = f"_{clean_name}" if len(nodes) > 1 else ""

        if vless.get("enabled", True) and vless.get("public_key"):
            p_name = f"Reality{suffix}"
            pbk = vless.get("public_key", "")
            sni = vless.get("sni", "gateway.icloud.com")
            sid = vless.get("short_id", "")
            port = vless.get("port", 443)
            proxy_lines.append(f"{p_name} = vless, {host}, {port}, password={uuid}, pbk={pbk}, sni={sni}, sid={sid}, flow=xtls-rprx-vision")
            proxy_names.append(p_name)

        if hy2.get("enabled", True):
            p_name = f"Hy2{suffix}"
            port = hy2.get("port", 443)
            sni = hy2.get("sni", vless.get("sni", "gateway.icloud.com"))
            obfs_pwd = hy2.get("obfs_password", "")
            proxy_lines.append(f"{p_name} = hysteria2, {host}, {port}, password={password}, sni={sni}, obfs=salamander, obfs-password={obfs_pwd}, skip-cert-verify=true")
            proxy_names.append(p_name)

        if tuic and tuic.get("enabled", True):
            p_name = f"TUIC{suffix}"
            port = tuic.get("port", 8443)
            sni = tuic.get("sni", hy2.get("sni", vless.get("sni", "gateway.icloud.com")))
            proxy_lines.append(f"{p_name} = tuic, {host}, {port}, token={uuid}, password={password}, sni={sni}, congestion-control=bbr, alpn=h3, skip-cert-verify=true")
            proxy_names.append(p_name)

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    proxy_block = "\n".join(proxy_lines) if proxy_lines else "# No proxy outbounds configured"
    proxy_names_csv = ", ".join(proxy_names) if proxy_names else "DIRECT"

    proxy_group_block = ""
    if proxy_names:
        proxy_group_block = f"""[Proxy Group]
Auto-Fastest = url-test, {proxy_names_csv}, url=http://cp.cloudflare.com/generate_204, interval=300, tolerance=50
Fallback = fallback, {proxy_names_csv}, url=http://cp.cloudflare.com/generate_204, interval=300
PROXY = select, Auto-Fastest, Fallback, {proxy_names_csv}"""

    sr_force_proxy = "\n".join(f"DOMAIN-SUFFIX,{d},PROXY" for d in FORCE_PROXY_DOMAIN_SUFFIXES)
    sr_apple_bypass = "\n".join(f"DOMAIN-SUFFIX,{d},DIRECT" for d in APPLE_BYPASS_DOMAIN_SUFFIXES)

    return f"""# NAME: Gemini Hybrid SmartDNS Profile for Shadowrocket
# AUTHOR: vpn-installer
# UPDATED: {now_str}

[General]
bypass-system = true
skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com, push.apple.com, *.push.apple.com
bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 255.255.255.255/32
dns-server = quic://dns11.quad9.net, tls://common.dot.dns.yandex.net
fallback-dns-server = system
update-url = {update_url} interval=60 strict=true

[Proxy]
{proxy_block}

{proxy_group_block}

[Rule]
DST-PORT,22,DIRECT
DST-PORT,465,DIRECT
DST-PORT,587,DIRECT
DST-PORT,25,DIRECT
{sr_apple_bypass}
{sr_force_proxy}
RULE-SET,https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/YOUTUBE.list,PROXY
RULE-SET,https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/GOOGLE.list,PROXY
RULE-SET,https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/RUSSIA.list,DIRECT
GEOIP,RU,DIRECT
DOMAIN-SUFFIX,ru,DIRECT
FINAL,PROXY

[Script]
GEMINI-AUTO-DNS = type=dns,script-path={script_url},timeout=5,enable=true
GEMINI-AUTO-CHECK = type=cron,cronexp="0 * * * * *",script-path={script_url},timeout=40,enable=true

[Host]
ai.studio = script:GEMINI-AUTO-DNS
*.ai.studio = script:GEMINI-AUTO-DNS
antigravity-unleash.goog = script:GEMINI-AUTO-DNS
*.antigravity-unleash.goog = script:GEMINI-AUTO-DNS
appspot.com = script:GEMINI-AUTO-DNS
*.appspot.com = script:GEMINI-AUTO-DNS
deepmind.com = script:GEMINI-AUTO-DNS
*.deepmind.com = script:GEMINI-AUTO-DNS
gmail.com = script:GEMINI-AUTO-DNS
*.gmail.com = script:GEMINI-AUTO-DNS
google = script:GEMINI-AUTO-DNS
*.google = script:GEMINI-AUTO-DNS
google.com = script:GEMINI-AUTO-DNS
*.google.com = script:GEMINI-AUTO-DNS
google.dev = script:GEMINI-AUTO-DNS
*.google.dev = script:GEMINI-AUTO-DNS
googleapis.com = script:GEMINI-AUTO-DNS
*.googleapis.com = script:GEMINI-AUTO-DNS
googlesyndication.com = script:GEMINI-AUTO-DNS
*.googlesyndication.com = script:GEMINI-AUTO-DNS
googletagmanager.com = script:GEMINI-AUTO-DNS
*.googletagmanager.com = script:GEMINI-AUTO-DNS
googleusercontent.com = script:GEMINI-AUTO-DNS
*.googleusercontent.com = script:GEMINI-AUTO-DNS
gstatic.com = script:GEMINI-AUTO-DNS
*.gstatic.com = script:GEMINI-AUTO-DNS
stitch.withgoogle.com = script:GEMINI-AUTO-DNS
*.stitch.withgoogle.com = script:GEMINI-AUTO-DNS
ai.google.dev = script:GEMINI-AUTO-DNS
makersuite.google.com = script:GEMINI-AUTO-DNS
bard.google.com = script:GEMINI-AUTO-DNS
gemini.google = script:GEMINI-AUTO-DNS
"""


def render_proto_card(title, subtitle, uri, qr_svg, is_tg=False, web_url=None, tg_portal_url=None):
    escaped_title = html.escape(title)
    escaped_sub = html.escape(subtitle)
    escaped_uri = html.escape(uri)

    tg_action = f"""<a class="btn btn-tg" href="{escaped_uri}">✈️ В Telegram</a>""" if is_tg else ""
    web_action = f"""<a class="btn btn-outline" href="{html.escape(web_url)}" target="_blank" rel="noopener">🌐 Ссылка t.me</a>""" if web_url else ""
    tg_portal_action = f"""<a class="btn btn-outline" href="{html.escape(tg_portal_url)}">📱 Страница с QR</a>""" if tg_portal_url else ""

    return f"""
    <div class="card proto-card">
      <div class="card-header">
        <div>
          <h4 class="proto-title">{escaped_title}</h4>
          <div class="proto-desc">{escaped_sub}</div>
        </div>
      </div>
      <div class="uri-container">
        <input type="text" readonly value="{escaped_uri}" class="uri-input" onclick="this.select()">
      </div>
      <div class="button-row">
        {tg_action}
        {web_action}
        {tg_portal_action}
        <button class="btn btn-primary" onclick="copyText('{escaped_uri}', this)">📋 Скопировать</button>
        <button class="btn btn-outline" onclick="showQrModal('{escaped_title}', '{escaped_uri}', this)">📱 QR-код</button>
      </div>
      <div class="hidden-qr-payload" style="display:none;">{qr_svg}</div>
    </div>
    """


def _deterministic_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"


def build_dns_mobileconfig(base_url, sub_token, display_host=""):
    parsed = urlparse(base_url) if base_url else None
    host_raw = (display_host or (parsed.netloc if parsed else "") or "zzz.littfed.ru").strip()
    if host_raw.endswith(":443"):
        host_raw = host_raw[:-4]
    host_clean = host_raw.split(":")[0] or "zzz.littfed.ru"
    doh_url = f"https://{host_raw}/dns-query/{sub_token}"
    outer_uuid = _deterministic_uuid(f"smartdns-outer:{host_clean}:{sub_token}")
    inner_uuid = _deterministic_uuid(f"smartdns-inner:{host_clean}:{sub_token}")
    rev_id = ".".join(reversed(host_clean.split("."))) if "." in host_clean else host_clean

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>{html.escape(doh_url)}</string>
      </dict>
      <key>PayloadDescription</key>
      <string>SmartDNS Encrypted DNS-over-HTTPS Profile</string>
      <key>PayloadDisplayName</key>
      <string>SmartDNS ({html.escape(host_clean)})</string>
      <key>PayloadIdentifier</key>
      <string>{html.escape(rev_id)}.smartdns.dnssettings</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{inner_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Self-Hosted SmartDNS DoH profile without VPN</string>
  <key>PayloadDisplayName</key>
  <string>SmartDNS без VPN ({html.escape(host_clean)})</string>
  <key>PayloadIdentifier</key>
  <string>{html.escape(rev_id)}.smartdns.profile</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{outer_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""


def build_dashboard_html(manifest, user, vpn_dir=None, base_url=""):
    username = html.escape(user.get("name", "User"))
    sub_token = user.get("sub_token", "")
    uuid = user.get("uuid", "")
    password = user.get("password", "")
    clash_secret = get_clash_api_secret(user)

    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    devices = user.get("devices", {})
    if not devices and user.get("awg"):
        devices = {"device-1": user["awg"]}
    if not devices:
        devices = {"device-1": {"ip": "10.8.0.2/32"}}

    # Fleet nodes
    node_cards = []
    for idx, node in enumerate(nodes):
        n_name = html.escape(node.get("name", f"Node-{idx+1}"))
        host = html.escape(node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1")
        nh = nodes_health.get(node.get("name", ""), {})
        overall_status = nh.get("overall_status", "healthy")
        ping_ms = nh.get("latency_ms", 12 + idx * 28)
        badge_cls = "badge-healthy" if overall_status == "healthy" else "badge-degraded"
        status_lbl = "● Доступен" if overall_status == "healthy" else "● Деградация"

        proto_badges = []
        if node.get("protocols", {}).get("vless_reality", {}).get("enabled", True):
            proto_badges.append('<span class="tag">VLESS Reality</span>')
        if node.get("protocols", {}).get("hysteria2", {}).get("enabled", True):
            proto_badges.append('<span class="tag">Hysteria 2</span>')
        if node.get("protocols", {}).get("tuic", {}).get("enabled", True):
            proto_badges.append('<span class="tag">TUIC v5</span>')
        if node.get("protocols", {}).get("shadowtls", {}).get("enabled", True):
            proto_badges.append('<span class="tag">ShadowTLS v3</span>')
        if node.get("protocols", {}).get("amneziawg", {}).get("enabled", True):
            proto_badges.append('<span class="tag">AmneziaWG</span>')

        node_cards.append(f"""
        <div class="card node-card">
          <div class="card-header">
            <div>
              <h3 class="node-title">🌐 {n_name}</h3>
              <div class="node-host">{host}</div>
            </div>
            <span class="badge {badge_cls}">{status_lbl}</span>
          </div>
          <div class="node-meta">
            <span>⚡ Задержка: <strong>{ping_ms} мс</strong></span>
            <span>🛡️ Шифрование: <strong>ChaCha20-Poly1305 / TLS 1.3</strong></span>
          </div>
          <div class="proto-tags">
            {''.join(proto_badges)}
          </div>
        </div>
        """)

    # Direct protocols
    proto_cards = []
    for idx, node in enumerate(nodes):
        n_name = node.get("name", f"Node-{idx+1}")
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1"
        vless = node.get("protocols", {}).get("vless_reality", {})
        hy2 = node.get("protocols", {}).get("hysteria2", {})
        tuic = node.get("protocols", {}).get("tuic", {})
        mtp = node.get("protocols", {}).get("mtproto", {})
        suffix = f" - {n_name}" if len(nodes) > 1 else ""

        if vless.get("enabled", True) and vless.get("public_key"):
            vless_uri = f"vless://{uuid}@{host}:{vless.get('port', 443)}?type=tcp&security=reality&encryption=none&pbk={vless.get('public_key', '')}&fp=chrome&sni={vless.get('sni', 'gateway.icloud.com')}&sid={vless.get('short_id', '')}&spx=%2F&flow=xtls-rprx-vision&headerType=none&packetEncoding=xudp#{username}-Reality{suffix}"
            qr_svg = generate_qr_svg(vless_uri)
            proto_cards.append(render_proto_card(f"VLESS Reality ({n_name})", "Антицензурный TCP-прокси под маскировкой TLS 1.3 Reality", vless_uri, qr_svg))

        if hy2.get("enabled", True):
            hy2_pin = hy2.get("pin_sha256") or hy2.get("pinned_peer_cert_sha256") or ""
            tls_pin = f"&pinSHA256={hy2_pin}&pinnedPeerCertSha256={hy2_pin}" if hy2_pin else "&insecure=1"
            hy2_uri = f"hysteria2://{password}@{host}:{hy2.get('port', 443)}/?sni={hy2.get('sni', vless.get('sni', 'gateway.icloud.com'))}&obfs=salamander&obfs-password={hy2.get('obfs_password', '')}{tls_pin}#{username}-Hy2{suffix}"
            qr_svg = generate_qr_svg(hy2_uri)
            proto_cards.append(render_proto_card(f"Hysteria 2 ({n_name})", "Высокоскоростной QUIC/UDP туннель с обфускацией Salamander", hy2_uri, qr_svg))

        if tuic and tuic.get("enabled", True):
            tuic_sni = tuic.get("sni", hy2.get("sni", vless.get("sni", "gateway.icloud.com")))
            tuic_uri = f"tuic://{uuid}:{password}@{host}:{tuic.get('port', 8443)}/?sni={tuic_sni}&congestion_control=bbr&alpn=h3&allow_insecure=1#{username}-TUIC{suffix}"
            qr_svg = generate_qr_svg(tuic_uri)
            proto_cards.append(render_proto_card(f"TUIC v5 ({n_name})", "Низколатентный протокол на базе QUIC с нативным алгоритмом BBR", tuic_uri, qr_svg))

        # MTProto Proxy - prefer node's individual secret over global user secret
        node_tg_sec = mtp.get("secret", "") or user.get("tg_secret", "")
        if not node_tg_sec or not node_tg_sec.startswith("ee"):
            target_domain = mtp.get("domain") or vless.get("sni") or "gateway.icloud.com"
            dom_hex = target_domain.encode("utf-8").hex()
            node_tg_sec = f"ee000102030405060708090a0b0c0d0e0f{dom_hex}"
        mtp_port = str(mtp.get("port", "8443"))

        # 1. Telegram MTProto Proxy (Classic Fake-TLS - STRICTLY NO '#' FRAGMENT)
        tg_uri = f"tg://proxy?server={host}&port={mtp_port}&secret={node_tg_sec}"
        tg_web_url = f"https://t.me/proxy?server={host}&port={mtp_port}&secret={node_tg_sec}"
        tg_portal_url = f"{base_url}?format=tg"
        qr_svg_tg = generate_qr_svg(tg_uri)
        proto_cards.append(render_proto_card(
            f"Telegram MTProto ({n_name})",
            f"Классический MTProto прокси с Fake-TLS маскировкой (порт {mtp_port})",
            tg_uri,
            qr_svg_tg,
            is_tg=True,
            web_url=tg_web_url,
            tg_portal_url=tg_portal_url
        ))

    # Amnezia tabs
    device_tabs_header = []
    device_tabs_content = []
    for d_idx, dev_name in enumerate(sorted(devices.keys())):
        active_cls = "active" if d_idx == 0 else ""
        dev_ip = devices[dev_name].get("ip", "10.8.0.2/32")
        device_tabs_header.append(f"""
        <button class="tab-btn {active_cls}" onclick="switchTab('{dev_name}', this)">
          📱 {html.escape(dev_name)} <span class="tab-sub">({html.escape(dev_ip)})</span>
        </button>
        """)

        awg_node_cards = []
        for node in nodes:
            if not node.get("protocols", {}).get("amneziawg", {}).get("enabled", True):
                continue
            n_name = node.get("name", "Node")
            conf_text = build_awg_conf(manifest, user, vpn_dir, target_node=n_name, target_device=dev_name)
            _, vpn_uri = build_amnezia_config(manifest, user, vpn_dir, target_node=n_name, target_device=dev_name)
            qr_svg = generate_qr_svg(conf_text)
            conf_url = f"{base_url}?format=awg&node={quote(n_name)}&device={quote(dev_name)}"

            awg_node_cards.append(f"""
            <div class="card awg-node-card">
              <div class="card-header">
                <div>
                  <h4 class="awg-title">🌍 Сервер: {html.escape(n_name)}</h4>
                  <div class="proto-desc">AmneziaWG • Индивидуальный ключ для {html.escape(dev_name)}</div>
                </div>
                <span class="badge badge-awg">AWG</span>
              </div>
              <div class="button-row" style="margin-top: 14px;">
                <a class="btn btn-primary" href="{conf_url}" download="{quote(n_name)}_{quote(dev_name)}.conf">⬇️ Скачать .conf</a>
                <a class="btn btn-secondary" href="{vpn_uri}">🚀 В AmneziaVPN</a>
                <button class="btn btn-outline" onclick="showQrModal('AmneziaWG: {html.escape(n_name)} ({html.escape(dev_name)})', '{html.escape(conf_text)}', this)">📱 QR-код</button>
              </div>
              <div class="hidden-qr-payload" style="display:none;">{qr_svg}</div>
            </div>
            """)

        device_tabs_content.append(f"""
        <div id="tab-{dev_name}" class="tab-pane {active_cls}">
          <div class="grid grid-2">
            {''.join(awg_node_cards)}
          </div>
        </div>
        """)

    singbox_sub_url = f"{base_url}?format=singbox"
    singbox_import_uri = f"sing-box://import-remote-profile?url={quote(singbox_sub_url)}#VPN"
    sfi_sub_url = f"{base_url}?format=sfi"
    sfi_import_uri = f"sing-box://import-remote-profile?url={quote(sfi_sub_url)}#VPN"
    sfm_sub_url = f"{base_url}?format=sfm"
    sfm_import_uri = f"sing-box://import-remote-profile?url={quote(sfm_sub_url)}#VPN"
    clash_sub_url = f"{base_url}?format=clash"
    clash_import_uri = f"clash://install-config?url={quote(clash_sub_url)}&name=VPN"
    karing_import_uri = f"karing://install-config?url={quote(clash_sub_url)}&name=VPN"
    happ_import_uri = f"happ://add/{base_url}"
    parsed_base = urlparse(base_url) if base_url else None
    host_hdr = parsed_base.netloc if parsed_base and parsed_base.netloc else (
        manifest.get("server", {}).get("domain") or manifest.get("server", {}).get("ipv4") or "127.0.0.1"
    )
    shadowrocket_conf_url = f"https://{host_hdr}/sub/shadowrocket/{sub_token}"
    shadowrocket_import_uri = f"shadowrocket://config/add/{shadowrocket_conf_url}"
    happ_routing_link = get_happ_routing_link()
    awg_zip_url = f"{base_url}?format=awg-zip"
    amnezia_vpn_url = f"{base_url}?format=amnezia"
    _, all_nodes_vpn_uri = build_amnezia_config(manifest, user, vpn_dir)
    host_no_port = host_hdr[:-4] if host_hdr.endswith(":443") else host_hdr
    dot_host = html.escape(host_no_port.split(":")[0] or "zzz.littfed.ru")
    doh_url = html.escape(f"https://{host_no_port}/dns-query/{sub_token}")
    plain_dns_ip = html.escape(manifest.get("server", {}).get("ipv4") or "82.146.63.67")
    mobileconfig_url = html.escape(f"{base_url}/dns.mobileconfig")
    smartdns_badge = "Активен"
    if vpn_dir:
        s_file = os.path.join(vpn_dir, "smartdns-state.json")
        if os.path.isfile(s_file):
            try:
                with open(s_file, "r", encoding="utf-8") as sf:
                    s_data = json.load(sf)
                healthy_cnt = sum(
                    1 for c in (s_data.get("categories") or {}).values()
                    if isinstance(c, dict) and c.get("status") == "healthy"
                )
                if healthy_cnt:
                    smartdns_badge = f"Активен ({healthy_cnt} AI)"
            except Exception:
                pass

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VPN Личный кабинет • {username}</title>
  <style>
    :root {{
      --bg-body: #090d16;
      --bg-card: #121a2d;
      --border-card: #1e2b45;
      --text-main: #f1f5f9;
      --text-muted: #94a3b8;
      --primary: #38bdf8;
      --primary-hover: #0ea5e9;
      --emerald: #10b981;
      --amber: #f59e0b;
      --indigo: #6366f1;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ background-color: var(--bg-body); color: var(--text-main); line-height: 1.5; padding: 24px 16px; min-height: 100vh; }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    header {{ background: linear-gradient(135deg, #131d33, #0d1527); border: 1px solid var(--border-card); border-radius: 16px; padding: 28px 24px; margin-bottom: 24px; box-shadow: 0 8px 24px rgba(0,0,0,0.3); }}
    .hero-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 16px; }}
    .hero-title {{ font-size: 26px; font-weight: 700; color: #fff; }}
    .hero-badge {{ display: inline-flex; align-items: center; background: rgba(16, 185, 129, 0.15); color: #34d399; padding: 6px 14px; border-radius: 20px; font-size: 14px; font-weight: 600; border: 1px solid rgba(16, 185, 129, 0.3); }}
    .hero-desc {{ color: var(--text-muted); font-size: 14px; margin-bottom: 18px; }}
    .sub-copy-box {{ display: flex; gap: 10px; background: rgba(0,0,0,0.25); border: 1px solid var(--border-card); border-radius: 10px; padding: 6px 10px; align-items: center; }}
    .sub-copy-box input {{ background: transparent; border: none; color: var(--text-main); font-size: 13px; flex-grow: 1; outline: none; }}
    
    h2.section-title {{ font-size: 20px; font-weight: 700; margin: 32px 0 16px 0; color: #f8fafc; display: flex; align-items: center; gap: 8px; }}
    h3.tier-title {{ font-size: 16px; font-weight: 700; margin: 22px 0 12px 0; color: #e2e8f0; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    .callout-card {{ background: rgba(56, 189, 248, 0.06); border: 1px solid var(--border-card); border-left: 4px solid var(--primary); border-radius: 12px; padding: 14px 18px; margin-bottom: 14px; font-size: 13px; color: #cbd5e1; line-height: 1.55; }}
    .callout-card.callout-amber {{ background: rgba(245, 158, 11, 0.06); border-left-color: var(--amber); }}
    .grid {{ display: grid; gap: 16px; }}
    .grid-2 {{ grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); }}
    .grid-3 {{ grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }}
    
    .card {{ background: var(--bg-card); border: 1px solid var(--border-card); border-radius: 14px; padding: 20px; transition: transform 0.15s ease, border-color 0.15s ease; box-shadow: 0 4px 16px rgba(0,0,0,0.2); }}
    .card:hover {{ border-color: #2b3d63; }}
    .card-header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; }}
    .node-title {{ font-size: 17px; font-weight: 700; color: #f8fafc; }}
    .node-host {{ font-size: 13px; color: var(--text-muted); margin-top: 2px; }}
    .badge {{ font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 12px; }}
    .badge-healthy {{ background: rgba(16,185,129,0.15); color: #34d399; border: 1px solid rgba(16,185,129,0.3); }}
    .badge-degraded {{ background: rgba(245,158,11,0.15); color: #fbbf24; border: 1px solid rgba(245,158,11,0.3); }}
    .badge-awg {{ background: rgba(56,189,248,0.15); color: #38bdf8; border: 1px solid rgba(56,189,248,0.3); }}
    .node-meta {{ display: flex; justify-content: space-between; font-size: 13px; color: var(--text-muted); border-top: 1px solid rgba(255,255,255,0.06); padding-top: 12px; margin-top: 8px; }}
    .proto-tags {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }}
    .tag {{ background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.1); font-size: 11px; padding: 3px 8px; border-radius: 6px; color: #cbd5e1; }}
    
    .btn {{ display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 8px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; text-decoration: none; cursor: pointer; border: none; transition: background 0.15s ease; }}
    .btn-primary {{ background: #0284c7; color: #fff; }}
    .btn-primary:hover {{ background: #0369a1; }}
    .btn-secondary {{ background: #4f46e5; color: #fff; }}
    .btn-secondary:hover {{ background: #4338ca; }}
    .btn-outline {{ background: transparent; color: #cbd5e1; border: 1px solid #334155; }}
    .btn-outline:hover {{ background: rgba(255,255,255,0.05); color: #fff; }}
    .btn-tg {{ background: #229ed9; color: #fff; }}
    .btn-tg:hover {{ background: #1b85b8; }}
    .btn-lg {{ padding: 12px 20px; font-size: 14px; border-radius: 10px; }}
    
    .uri-container {{ margin: 10px 0; }}
    .uri-input {{ width: 100%; background: rgba(0,0,0,0.3); border: 1px solid var(--border-card); color: #cbd5e1; font-family: monospace; font-size: 12px; padding: 8px 10px; border-radius: 6px; outline: none; }}
    .button-row {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .proto-title {{ font-size: 15px; font-weight: 700; color: #f8fafc; }}
    .proto-desc {{ font-size: 12px; color: var(--text-muted); margin-top: 2px; }}
    
    .tabs-header {{ display: flex; gap: 8px; border-bottom: 2px solid var(--border-card); margin-bottom: 16px; overflow-x: auto; padding-bottom: 6px; }}
    .tab-btn {{ background: transparent; border: none; color: var(--text-muted); font-size: 14px; font-weight: 600; padding: 8px 16px; border-radius: 8px; cursor: pointer; display: flex; align-items: center; gap: 6px; }}
    .tab-btn.active {{ background: rgba(56, 189, 248, 0.15); color: var(--primary); }}
    .tab-sub {{ font-size: 12px; opacity: 0.8; }}
    .tab-pane {{ display: none; }}
    .tab-pane.active {{ display: block; }}
    
    .modal-overlay {{ display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.75); backdrop-filter: blur(4px); z-index: 1000; justify-content: center; align-items: center; padding: 16px; }}
    .modal-overlay.visible {{ display: flex; }}
    .modal-card {{ background: #131b2e; border: 1px solid #283756; border-radius: 16px; max-width: 420px; width: 100%; padding: 24px; text-align: center; box-shadow: 0 16px 40px rgba(0,0,0,0.5); }}
    .modal-title {{ font-size: 17px; font-weight: 700; margin-bottom: 16px; color: #fff; }}
    .qr-box {{ background: #fff; padding: 16px; border-radius: 12px; display: inline-block; width: 240px; height: 240px; margin: 0 auto 16px auto; }}
    .qr-box svg {{ width: 100%; height: 100%; display: block; }}
    .modal-actions {{ display: flex; gap: 8px; justify-content: center; margin-top: 14px; }}
    
    footer {{ margin-top: 48px; text-align: center; font-size: 13px; color: var(--text-muted); border-top: 1px solid var(--border-card); padding-top: 24px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="hero-top">
        <div>
          <h1 class="hero-title">🛡️ Личный кабинет VPN</h1>
          <div style="font-size: 14px; color: #94a3b8; margin-top: 4px;">Пользователь: <strong style="color:#fff;">{username}</strong></div>
        </div>
        <span class="hero-badge">● Активна • Безлимит</span>
      </div>
      <div class="hero-desc">
        Антиблокировочный узел: сквозное автоматическое переключение серверов, защита от глубокого анализа пакетов (DPI) и полная совместимость с Sing-box, Clash, Hysteria 2 и AmneziaWG.
      </div>
      <div class="sub-copy-box">
        <span style="font-size:14px;">🔗</span>
        <input type="text" readonly value="{base_url}" onclick="this.select()">
        <button class="btn btn-primary" onclick="copyText('{base_url}', this)">Скопировать подписку</button>
      </div>
      <div style="margin-top: 14px; display: flex; gap: 10px; flex-wrap: wrap;">
        <a class="btn btn-tg" href="{base_url}?format=tg" style="text-decoration:none;">✈️ Прокси для Telegram (отдельная страница с QR-кодами)</a>
      </div>
    </header>

    <h2 class="section-title">⚡ 1-Click Импорт в приложения</h2>
    <div class="callout-card">
      ℹ️ <strong>Актуально для iPhone / iPad в РФ (после удалений из RU App Store в марте 2026):</strong> многие популярные клиенты (Shadowrocket, Happ, sing-box) скрыты в российском App Store. Ниже разделены приложения, доступные <strong>сразу в RU App Store / TestFlight</strong>, и клиенты, требующие <strong>зарубежного Apple ID</strong>.
    </div>

    <h3 class="tier-title">📱 iPhone / iPad — Без смены Apple ID (RU App Store / TestFlight)</h3>
    <div class="grid grid-2">
      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">🧩 Karing (RU App Store)</h4>
          <span class="tag">Основной для РФ • sing-box</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Бесплатный клиент на ядре <code>sing-box</code>, доступный в российском App Store. Поддерживает VLESS Reality, Hysteria 2 и авто-маршрутизацию РФ.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-primary btn-lg" style="width:100%;" href="{karing_import_uri}">⚡ Импортировать в Karing</a>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{base_url}', this)">📋 Скопировать ссылку подписки</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">✈️ Clash Mi (TestFlight)</h4>
          <span class="tag">TestFlight • mihomo</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Клиент iOS на ядре <code>mihomo</code> через официальный <strong>TestFlight</strong> (устанавливается из RU App Store без смены аккаунта) с авто-выбором быстрейшей ноды.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-secondary btn-lg" style="width:100%;" href="{clash_import_uri}">🚀 Импортировать в Clash Mi</a>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{clash_sub_url}', this)">📋 Скопировать Clash YAML</button>
        </div>
      </div>
    </div>

    <h3 class="tier-title">🌍 iPhone / iPad — Зарубежный Apple ID (Казахстан / Турция / США)</h3>
    <div class="callout-card callout-amber">
      <strong>Как скачать приложения без выхода из основного iCloud (3 шага):</strong><br>
      1. Откройте <strong>App Store</strong> → нажмите на аватар профиля справа сверху.<br>
      2. Пролистайте вниз → <strong>Выйти</strong> (только в App Store, <em>не выходите из iCloud</em> в Настройках) → войдите в зарубежный Apple ID.<br>
      3. Скачайте нужные приложения → выйдите в App Store и вернитесь в свой основной РФ Apple ID.
    </div>
    <div class="grid grid-3">
      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">⚡ Happ (Happ Proxy)</h4>
          <span class="tag">Xray / Mobile</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">VLESS Reality и Hysteria 2. Передаёт правила обхода РФ автоматически при добавлении подписки или по кнопке ниже.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-primary btn-lg" style="width:100%; text-align: center; text-decoration: none;" href="{happ_import_uri}">⚡ 1-Click Импорт в Happ</a>
          <button class="btn btn-secondary" style="width:100%;" onclick="copyText('{base_url}', this)">📋 Скопировать ссылку подписки</button>
          <a class="btn btn-outline" style="width:100%; text-align: center; text-decoration: none;" href="{happ_routing_link}">⚡ Применить правила обхода РФ</a>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">📲 Shadowrocket</h4>
          <span class="tag">~$2.99 • SmartDNS + Warp</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Нативный профиль со SmartDNS для Gemini и раздельными маршрутами. Приложение платное (~$2.99, нужна зарубежная оплата).</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-primary btn-lg" style="width:100%; text-align: center; text-decoration: none;" href="{shadowrocket_import_uri}">🚀 1-Click Конфиг (Gemini)</a>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{base_url}', this)">📋 Скопировать серверы (Base64)</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">📦 sing-box (SFI)</h4>
          <span class="tag">Memory-Safe iOS</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Официальный клиент <code>sing-box (SFI)</code> с лёгким профилем под лимит памяти iOS. Также совместимо со <strong>Stash / Streisand / V2Box / v2RayTun</strong>.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-primary btn-lg" style="width:100%;" href="{sfi_import_uri}">📦 Импортировать в sing-box (SFI)</a>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{base_url}', this)">📋 Подписка (Streisand / V2Box)</button>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{clash_sub_url}', this)">📋 Clash YAML (Stash)</button>
        </div>
      </div>
    </div>

    <h3 class="tier-title">💻 macOS / Windows / Linux (без ограничений App Store)</h3>
    <div class="grid grid-3">
      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">🚀 Clash Verge Rev / Mihomo Party / Clash Mi</h4>
          <span class="tag">YAML • Auto-Fastest</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Десктоп-клиенты для macOS (<code>.dmg</code> / <code>brew</code>), Windows и Linux с авто-выбором быстрейшей ноды.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-secondary btn-lg" style="width:100%;" href="{clash_import_uri}">🚀 Импортировать в Clash</a>
          <button class="btn btn-outline" style="width:100%;" onclick="copyText('{clash_sub_url}', this)">📋 Скопировать Clash YAML</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">📦 sing-box (SFM) / Desktop</h4>
          <span class="tag">macOS SFM • Win • Linux</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Официальный <code>sing-box</code> для macOS (<code>.dmg</code> / <code>brew</code>), Windows, Linux и Android с TUN и Clash API дашбордом.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <a class="btn btn-primary btn-lg" style="width:100%;" href="{sfm_import_uri}">🍎 Импортировать в macOS (SFM)</a>
          <a class="btn btn-outline" style="width:100%;" href="{singbox_import_uri}">📦 Sing-box (Win / Linux / Android)</a>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h4 class="proto-title">🛡️ Hiddify / Happ Desktop</h4>
          <span class="tag">Кроссплатформенный</span>
        </div>
        <p class="proto-desc" style="margin-bottom: 16px;">Универсальные клиенты для macOS, Windows и Linux без ограничений магазинов приложений. Вставьте ссылку подписки вручную.</p>
        <div class="button-row" style="display: flex; flex-direction: column; gap: 8px;">
          <button class="btn btn-primary btn-lg" style="width:100%;" onclick="copyText('{base_url}', this)">📋 Скопировать ссылку подписки</button>
        </div>
      </div>
    </div>

    <h2 class="section-title">🌐 Статус серверов сети</h2>
    <div class="grid grid-2">
      {''.join(node_cards)}
    </div>

    <h2 class="section-title">🛡️ AmneziaWG (Legacy / Опционально)</h2>
    <div class="card" style="margin-bottom: 16px; border-left: 4px solid var(--amber);">
      <div style="font-size: 13px; color: #cbd5e1; margin-bottom: 10px;">
        ⚠️ <strong>Устаревший (Legacy) / опциональный резервный профиль:</strong> AmneziaWG включается только на отдельных нодах по явному запросу. Основным способом подключения для Apple (iPhone, iPad, macOS) и других устройств используйте <strong>VLESS Reality / Hysteria 2</strong> выше.
      </div>
      <div style="font-size: 13px; color: #cbd5e1;">
        💡 <strong>Каждое устройство требует свой профиль:</strong> Для роутера, телефона и ноутбука используйте разные вкладки ниже. Это исключает конфликты криптографических ключей WireGuard и обеспечивает стабильную одновременную работу.
      </div>
      <div class="button-row" style="margin-top: 14px;">
        <a class="btn btn-primary" href="{awg_zip_url}">📦 Скачать все серверы (.zip)</a>
        <a class="btn btn-secondary" href="{amnezia_vpn_url}" download="vpn-amnezia.vpn">📄 AmneziaVPN профиль (.vpn)</a>
        <a class="btn btn-outline" href="{all_nodes_vpn_uri}">🚀 Открыть все в Amnezia</a>
      </div>
    </div>

    <div class="tabs-header">
      {''.join(device_tabs_header)}
    </div>
    {''.join(device_tabs_content)}

    <h2 class="section-title">🔑 Прямые протоколы (VLESS, Hysteria 2, TUIC, Telegram)</h2>
    <div class="grid grid-2">
      {''.join(proto_cards)}
    </div>

    <h2 class="section-title">🛠️ Отладка и тестирование (Sing-box Web Dashboard)</h2>
    <div class="card" style="margin-bottom: 24px; border-left: 4px solid var(--emerald);">
      <div class="card-header">
        <div>
          <h3 class="proto-title">🎛️ Встроенное удаленное управление (Clash API)</h3>
          <p class="proto-desc" style="margin-top: 4px;">
            В клиенте Sing-box встроен веб-дашборд (Metacubexd) для живого мониторинга трафика, правил маршрутизации и замера RTT-задержек нод.
          </p>
        </div>
        <span class="badge badge-healthy">Включено</span>
      </div>
      <div style="margin-top: 14px; display: flex; flex-direction: column; gap: 10px;">
        <div style="font-size: 13px; color: #cbd5e1;">
          🌐 <strong>Web UI:</strong> <a href="http://127.0.0.1:9090/ui" target="_blank" style="color: var(--primary); text-decoration: underline; font-weight: 600;">http://127.0.0.1:9090/ui</a>
          <span style="color: var(--text-muted); font-size: 12px; margin-left: 6px;">(открывается в браузере при запущенном Sing-box)</span>
        </div>
        <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
          <span style="font-size: 13px; color: #cbd5e1;">🔑 <strong>Секретный токен:</strong></span>
          <code style="background: rgba(0,0,0,0.35); padding: 5px 10px; border-radius: 6px; font-family: monospace; color: #38bdf8; font-size: 13px;">{clash_secret}</code>
          <button class="btn btn-outline" style="padding: 5px 12px; font-size: 12px;" onclick="copyText('{clash_secret}', this)">📋 Копировать токен</button>
        </div>
        <div style="font-size: 12px; color: var(--text-muted); line-height: 1.5; background: rgba(255,255,255,0.03); padding: 10px; border-radius: 6px;">
          💡 <strong>Параметры для удаленного тестирования:</strong><br>
          • Добавьте <code>?lan=1</code> к ссылке подписки, чтобы открыть дашборд со смартфона на ПК по Wi-Fi (<code>http://&lt;IP-телефона&gt;:9090/ui</code>).<br>
          • Чтобы сменить порт контроллера, используйте <code>?api_port=9095</code>.
        </div>
      </div>
    </div>

    <h2 class="section-title">🧠 SmartDNS без VPN (Gemini, ChatGPT, Claude)</h2>
    <div class="card" style="margin-bottom: 24px; border-left: 4px solid var(--primary);">
      <div class="card-header">
        <div>
          <h3 class="proto-title">🌐 SmartDNS для устройств без VPN-клиента</h3>
          <p class="proto-desc" style="margin-top: 4px;">
            Разблокирует Gemini, AI Studio, ChatGPT и Claude без шифрования всего трафика: российские сайты (.ru/банки) идут напрямую.
          </p>
        </div>
        <span class="badge badge-healthy">{smartdns_badge}</span>
      </div>
      <div style="margin-top: 14px; display: flex; flex-direction: column; gap: 10px;">
        <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
          <span style="font-size: 13px; color: #cbd5e1;">🔒 <strong>DoH URL (браузеры / iOS / macOS / ПК):</strong></span>
          <code style="background: rgba(0,0,0,0.35); padding: 5px 10px; border-radius: 6px; font-family: monospace; color: #38bdf8; font-size: 12px; word-break: break-all;">{doh_url}</code>
          <button class="btn btn-outline" style="padding: 5px 12px; font-size: 12px;" onclick="copyText('{doh_url}', this)">📋 Копировать DoH</button>
        </div>
        <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
          <span style="font-size: 13px; color: #cbd5e1;">🤖 <strong>Android Private DNS (DoT hostname):</strong></span>
          <code style="background: rgba(0,0,0,0.35); padding: 5px 10px; border-radius: 6px; font-family: monospace; color: #38bdf8; font-size: 12px;">{dot_host}</code>
          <button class="btn btn-outline" style="padding: 5px 12px; font-size: 12px;" onclick="copyText('{dot_host}', this)">📋 Копировать DoT</button>
        </div>
        <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
          <span style="font-size: 13px; color: #cbd5e1;">📡 <strong>Обычный DNS IPv4 (UDP/TCP 53 для роутера / SmartTV):</strong></span>
          <code style="background: rgba(0,0,0,0.35); padding: 5px 10px; border-radius: 6px; font-family: monospace; color: #38bdf8; font-size: 12px;">{plain_dns_ip}</code>
          <button class="btn btn-outline" style="padding: 5px 12px; font-size: 12px;" onclick="copyText('{plain_dns_ip}', this)">📋 Копировать IP</button>
        </div>
        <div class="button-row" style="margin-top: 4px;">
          <a class="btn btn-primary" href="{mobileconfig_url}" download="smartdns.mobileconfig">🍎 Скачать профиль iOS/macOS (.mobileconfig)</a>
        </div>
      </div>
    </div>

    <footer>
      VPN Installer • Защищенный отказоустойчивый шлюз • Доставка профилей без слежения
    </footer>
  </div>

  <div id="qrModal" class="modal-overlay">
    <div class="modal-card">
      <h3 id="modalTitle" class="modal-title">QR-код подключения</h3>
      <div id="modalQrContainer" class="qr-box"></div>
      <div class="uri-container">
        <input id="modalUriText" type="text" readonly class="uri-input" onclick="this.select()">
      </div>
      <div class="modal-actions">
        <button class="btn btn-primary" onclick="copyText(document.getElementById('modalUriText').value, this)">Скопировать</button>
        <button class="btn btn-outline" onclick="closeModal()">Закрыть</button>
      </div>
    </div>
  </div>

  <script>
    function copyText(str, btn) {{
      navigator.clipboard.writeText(str).then(() => {{
        const orig = btn.innerHTML;
        btn.innerHTML = '✓';
        setTimeout(() => {{ btn.innerHTML = orig; }}, 2000);
      }}).catch(() => {{
        prompt("Скопируйте ссылку вручную:", str);
      }});
    }}

    function showQrModal(title, text, btn) {{
      const modal = document.getElementById('qrModal');
      document.getElementById('modalTitle').textContent = title;
      document.getElementById('modalUriText').value = text;
      
      const card = btn.closest('.card');
      let svgHtml = '';
      if (card) {{
        const payload = card.querySelector('.hidden-qr-payload');
        if (payload) svgHtml = payload.innerHTML;
      }}
      document.getElementById('modalQrContainer').innerHTML = svgHtml || '<div style="color:#94a3b8;padding-top:80px;">QR код недоступен</div>';
      modal.classList.add('visible');
    }}

    function closeModal() {{
      document.getElementById('qrModal').classList.remove('visible');
    }}

    function switchTab(devName, btn) {{
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById('tab-' + devName);
      if (target) target.classList.add('active');
    }}

    window.onclick = function(e) {{
      const m = document.getElementById('qrModal');
      if (e.target === m) closeModal();
    }};
    window.onkeydown = function(e) {{
      if (e.key === 'Escape') closeModal();
    }};
  </script>
</body>
</html>
"""


def build_telegram_cards_html(manifest, user, vpn_dir=None):
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    tg_cards = []
    all_tg_uris = []

    for idx, node in enumerate(nodes):
        n_name = html.escape(node.get("name", f"Node-{idx+1}"))
        host = html.escape(node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1")
        mtp = node.get("protocols", {}).get("mtproto", {})
        if not mtp and "protocols" in manifest:
            mtp = manifest.get("protocols", {}).get("mtproto", {})

        if mtp and not mtp.get("enabled", True):
            continue

        nh = nodes_health.get(node.get("name", ""), {})
        nh_proto = nh.get("protocols", {}).get("mtproto", {})
        mtp_status = nh_proto.get("status", nh.get("overall_status", "healthy"))
        badge_cls = "badge-healthy" if mtp_status == "healthy" else "badge-degraded"
        status_lbl = "● Доступен" if mtp_status == "healthy" else "● Деградация"
        ping_ms = nh.get("latency_ms", 15 + idx * 22)

        node_tg_sec = mtp.get("secret", "") or user.get("tg_secret", "")
        if not node_tg_sec or not node_tg_sec.startswith("ee"):
            target_domain = mtp.get("domain") or manifest.get("protocols", {}).get("vless_reality", {}).get("sni") or "wb.ru"
            dom_hex = target_domain.encode("utf-8").hex()
            node_tg_sec = f"ee000102030405060708090a0b0c0d0e0f{dom_hex}"
        mtp_port = str(mtp.get("port", "8443"))

        # Official Telegram MTProto scheme - STRICTLY NO '#' FRAGMENT
        tg_uri = f"tg://proxy?server={host}&port={mtp_port}&secret={node_tg_sec}"
        tg_web_url = f"https://t.me/proxy?server={host}&port={mtp_port}&secret={node_tg_sec}"
        all_tg_uris.append(tg_uri)
        qr_svg = generate_qr_svg(tg_uri)

        tg_cards.append(f"""
        <div class="card tg-card">
          <div class="card-header">
            <div>
              <h3 class="node-title">🌐 {n_name}</h3>
              <div class="node-host">{host}:{mtp_port}</div>
            </div>
            <span class="badge {badge_cls}">{status_lbl}</span>
          </div>

          <div class="qr-preview-container">
            <div class="qr-preview-box">
              {qr_svg}
            </div>
          </div>

          <div class="uri-container">
            <input type="text" readonly value="{html.escape(tg_uri)}" class="uri-input" onclick="this.select()">
            <input type="hidden" class="tg-link-hidden" value="{html.escape(tg_uri)}">
          </div>

          <div class="button-row">
            <a class="btn btn-tg" style="flex: 1;" href="{html.escape(tg_uri)}">✈️ Подключить</a>
            <a class="btn btn-outline" style="flex: 1;" href="{html.escape(tg_web_url)}" target="_blank" rel="noopener">🌐 Ссылка t.me</a>
            <button class="btn btn-primary btn-copy" onclick="copyText('{html.escape(tg_uri)}', this)" title="Скопировать ссылку">📋</button>
          </div>
        </div>
        """)

    if not tg_cards:
        server_ip = html.escape(manifest.get("server", {}).get("ipv4") or manifest.get("server", {}).get("domain") or "127.0.0.1")
        mtp = manifest.get("protocols", {}).get("mtproto", {})
        mtp_port = str(mtp.get("port", "8443"))
        sec = user.get("tg_secret", "") or mtp.get("secret", "")
        if not sec or not sec.startswith("ee"):
            sec = f"ee000102030405060708090a0b0c0d0e0f{'wb.ru'.encode('utf-8').hex()}"
        tg_uri = f"tg://proxy?server={server_ip}&port={mtp_port}&secret={sec}"
        tg_web_url = f"https://t.me/proxy?server={server_ip}&port={mtp_port}&secret={sec}"
        all_tg_uris.append(tg_uri)
        qr_svg = generate_qr_svg(tg_uri)
        tg_cards.append(f"""
        <div class="card tg-card">
          <div class="card-header">
            <div>
              <h3 class="node-title">🌐 Сервер Telegram</h3>
              <div class="node-host">{server_ip}:{mtp_port}</div>
            </div>
            <span class="badge badge-healthy">● Доступен</span>
          </div>
          <div class="qr-preview-container">
            <div class="qr-preview-box">
              {qr_svg}
            </div>
          </div>
          <div class="uri-container">
            <input type="text" readonly value="{html.escape(tg_uri)}" class="uri-input" onclick="this.select()">
            <input type="hidden" class="tg-link-hidden" value="{html.escape(tg_uri)}">
          </div>
          <div class="button-row">
            <a class="btn btn-tg" style="flex: 1;" href="{html.escape(tg_uri)}">✈️ Подключить</a>
            <a class="btn btn-outline" style="flex: 1;" href="{html.escape(tg_web_url)}" target="_blank" rel="noopener">🌐 Ссылка t.me</a>
            <button class="btn btn-primary btn-copy" onclick="copyText('{html.escape(tg_uri)}', this)" title="Скопировать ссылку">📋</button>
          </div>
        </div>
        """)

    return "".join(tg_cards), len(tg_cards)


def build_telegram_portal_html(manifest, user, vpn_dir=None, base_url=""):
    nodes = get_nodes(manifest, vpn_dir, user)
    mtp_nodes = []
    for node in nodes:
        mtp = node.get("protocols", {}).get("mtproto", {})
        if not mtp and "protocols" in manifest:
            mtp = manifest.get("protocols", {}).get("mtproto", {})
        if mtp and not mtp.get("enabled", True):
            continue
        mtp_nodes.append(node)
    nodes_count = len(mtp_nodes) if mtp_nodes else 1

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Telegram Прокси</title>
  <style>
    :root {{
      --bg-body: #090d16;
      --bg-card: #121a2d;
      --border-card: #1e2b45;
      --text-main: #f1f5f9;
      --text-muted: #94a3b8;
      --primary: #38bdf8;
      --primary-hover: #0ea5e9;
      --tg-blue: #229ed9;
      --tg-hover: #1b85b8;
      --emerald: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ background-color: var(--bg-body); color: var(--text-main); line-height: 1.5; padding: 24px 16px; min-height: 100vh; }}
    .container {{ max-width: 960px; margin: 0 auto; }}
    header {{ background: linear-gradient(135deg, #132238, #0c182b); border: 1px solid var(--border-card); border-radius: 16px; padding: 20px 24px; margin-bottom: 24px; box-shadow: 0 8px 24px rgba(0,0,0,0.3); }}
    .hero-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; }}
    .hero-title {{ font-size: 26px; font-weight: 700; color: #fff; display: flex; align-items: center; gap: 10px; }}
    .hero-badge {{ display: inline-flex; align-items: center; background: rgba(34, 158, 217, 0.15); color: #38bdf8; padding: 6px 14px; border-radius: 20px; font-size: 14px; font-weight: 600; border: 1px solid rgba(34, 158, 217, 0.3); }}

    h2.section-title {{ font-size: 20px; font-weight: 700; margin: 28px 0 16px 0; color: #f8fafc; display: flex; align-items: center; gap: 8px; }}
    .grid {{ display: grid; gap: 20px; }}
    .grid-2 {{ grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); }}

    .card {{ background: var(--bg-card); border: 1px solid var(--border-card); border-radius: 16px; padding: 22px; transition: transform 0.15s ease, border-color 0.15s ease; box-shadow: 0 4px 20px rgba(0,0,0,0.25); }}
    .card:hover {{ border-color: #2b3d63; }}
    .card-header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 10px; }}
    .node-title {{ font-size: 18px; font-weight: 700; color: #f8fafc; }}
    .node-host {{ font-size: 13px; color: var(--text-muted); margin-top: 2px; font-family: monospace; }}
    .badge {{ font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 12px; }}
    .badge-healthy {{ background: rgba(16,185,129,0.15); color: #34d399; border: 1px solid rgba(16,185,129,0.3); }}
    .badge-degraded {{ background: rgba(245,158,11,0.15); color: #fbbf24; border: 1px solid rgba(245,158,11,0.3); }}
    .node-meta {{ display: flex; justify-content: space-between; font-size: 13px; color: var(--text-muted); border-top: 1px solid rgba(255,255,255,0.06); padding-top: 10px; margin-top: 8px; }}

    .qr-preview-container {{ text-align: center; margin: 16px 0; }}
    .qr-preview-box {{ background: #ffffff; border-radius: 12px; padding: 12px; width: 180px; height: 180px; margin: 0 auto; box-shadow: 0 4px 16px rgba(0,0,0,0.35); display: flex; align-items: center; justify-content: center; }}
    .qr-preview-box svg {{ width: 100%; height: 100%; display: block; }}

    .uri-container {{ margin: 12px 0; }}
    .uri-input {{ width: 100%; background: rgba(0,0,0,0.35); border: 1px solid var(--border-card); color: #cbd5e1; font-family: monospace; font-size: 12px; padding: 8px 10px; border-radius: 6px; outline: none; }}
    
    .button-row {{ display: flex; flex-wrap: nowrap; gap: 8px; margin-top: 10px; align-items: center; }}
    .btn {{ display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 10px 14px; border-radius: 8px; font-size: 13px; font-weight: normal; text-decoration: none; cursor: pointer; border: none; transition: background 0.15s ease; box-sizing: border-box; }}
    .btn-tg {{ background: var(--tg-blue); color: #fff; }}
    .btn-tg:hover {{ background: var(--tg-hover); }}
    .btn-primary {{ background: #0284c7; color: #fff; }}
    .btn-primary:hover {{ background: #0369a1; }}
    .btn-outline {{ background: transparent; color: #cbd5e1; border: 1px solid #334155; }}
    .btn-outline:hover {{ background: rgba(255,255,255,0.05); color: #fff; }}
    .btn-copy {{ flex: 0 0 42px; width: 42px; height: 38px; padding: 0; font-size: 16px; border-radius: 8px; }}
    .btn-lg {{ padding: 12px 20px; font-size: 14px; border-radius: 10px; }}

    .unlock-card {{ background: var(--bg-card); border: 1px solid var(--border-card); border-radius: 16px; padding: 36px 24px; text-align: center; margin: 24px 0; box-shadow: 0 4px 20px rgba(0,0,0,0.25); }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="hero-top">
        <h1 class="hero-title">✈️ Telegram MTProto Прокси</h1>
        <span class="hero-badge">● Узлов доступно: {nodes_count}</span>
      </div>
    </header>

    <div id="unlock-box" class="unlock-card">
      <div style="font-size: 36px; margin-bottom: 12px;">🛡️</div>
      <h2 style="font-size: 18px; font-weight: 700; color: #f8fafc; margin-bottom: 8px;">Защита от автоматического сканирования</h2>
      <p style="font-size: 14px; color: var(--text-muted); margin-bottom: 24px; max-width: 440px; margin-left: auto; margin-right: auto;">
        Нажмите кнопку ниже, чтобы загрузить актуальный список MTProto-прокси для подключения к Telegram.
      </p>
      <button id="unlock-btn" class="btn btn-tg btn-lg" onclick="loadProxies()" style="font-size: 15px; padding: 14px 32px; cursor: pointer;">
        Показать
      </button>
    </div>

    <div id="proxy-container" style="display: none;">
      <div class="grid grid-2" id="proxy-cards">
      </div>
    </div>
  </div>

  <script>
    function loadProxies() {{
      const btn = document.getElementById('unlock-btn');
      if (btn) {{
        btn.disabled = true;
        btn.innerHTML = '⏳ Загрузка...';
      }}
      const fetchUrl = window.location.pathname + '?format=tg_data';
      fetch(fetchUrl)
        .then(r => {{
          if (!r.ok) throw new Error('HTTP ' + r.status);
          return r.json();
        }})
        .then(data => {{
          const cardsEl = document.getElementById('proxy-cards');
          const unlockEl = document.getElementById('unlock-box');
          const containerEl = document.getElementById('proxy-container');
          const badgeEl = document.querySelector('.hero-badge');
          if (badgeEl && data.count !== undefined) {{
            badgeEl.textContent = '● Узлов доступно: ' + data.count;
          }}
          if (cardsEl) cardsEl.innerHTML = data.cards_html;
          if (unlockEl) unlockEl.style.display = 'none';
          if (containerEl) containerEl.style.display = 'block';
        }})
        .catch(err => {{
          if (btn) {{
            btn.disabled = false;
            btn.innerHTML = 'Показать';
          }}
          alert('Ошибка загрузки прокси. Попробуйте обновить страницу.');
          console.error(err);
        }});
    }}

    function copyText(str, btn) {{
      navigator.clipboard.writeText(str).then(() => {{
        const orig = btn.innerHTML;
        btn.innerHTML = '✓';
        setTimeout(() => {{ btn.innerHTML = orig; }}, 2000);
      }}).catch(() => {{
        prompt("Скопируйте ссылку вручную:", str);
      }});
    }}
  </script>
</body>
</html>
"""


def build_happ_routing_json():
    return {
        "Name": "Bypass-Russia",
        "GlobalProxy": "true",
        "RouteOrder": "block-proxy-direct",
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "cloudflare-dns.com",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU",
        "DomesticDNSDomain": "",
        "DomesticDNSIP": "77.88.8.8",
        "Geoipurl": "",
        "Geositeurl": "",
        "LastUpdated": "",
        "DnsHosts": {},
        "DirectSites": [
            "domain:ru",
            "domain:su",
            "domain:xn--p1ai",
            "domain:vk.com",
            "domain:2gis.com",
            "domain:habr.com",
            *(f"domain:{d}" for d in APPLE_BYPASS_DOMAINS + APPLE_BYPASS_DOMAIN_SUFFIXES),
            "geosite:private"
        ],
        "DirectIp": [
            "geoip:ru",
            "geoip:private"
        ],
        "ProxySites": [f"domain:{d}" for d in FORCE_PROXY_DOMAIN_SUFFIXES],
        "ProxyIp": [],
        "BlockSites": [],
        "BlockIp": [],
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
        "UseChunkFiles": "false"
    }


def get_happ_routing_link():
    r_json = json.dumps(build_happ_routing_json(), separators=(',', ':'), ensure_ascii=False)
    r_b64 = base64.b64encode(r_json.encode('utf-8')).decode('utf-8')
    return f"happ://routing/onadd/{r_b64}"


def build_base64_uris(manifest, user, vpn_dir=None, is_happ=False):
    username = user.get("name", "user")
    uuid = user.get("uuid", "")
    password = user.get("password", "")
    nodes = get_nodes(manifest, vpn_dir, user)
    health_data = load_node_health(vpn_dir)
    nodes_health = health_data.get("nodes", {})

    uris = []
    for idx, node in enumerate(nodes):
        node_name = node.get("name", f"Node-{idx+1}")
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4") or "127.0.0.1"
        vless = node.get("protocols", {}).get("vless_reality", {})
        hy2 = node.get("protocols", {}).get("hysteria2", {})

        nh = nodes_health.get(node_name, {}).get("protocols", {})
        vless_status = nh.get("vless_reality", {}).get("status", "healthy")
        hy2_status = nh.get("hysteria2", {}).get("status", "healthy")

        vless_tag = format_node_tag(node, "Reality", idx, degraded=(vless_status == "degraded"))
        hy2_tag = format_node_tag(node, "Hy2", idx, degraded=(hy2_status == "degraded"))

        if node.get("display_name") or node.get("country_flag") or node_name in NODE_NAMES_POOL:
            vless_frag = vless_tag
            hy2_frag = hy2_tag
        else:
            suffix = f"-{node_name}" if len(nodes) > 1 else ""
            vless_flag = "-DEGRADED" if vless_status == "degraded" else ""
            hy2_flag = "-DEGRADED" if hy2_status == "degraded" else ""
            vless_frag = f"{username}-Reality{suffix}{vless_flag}"
            hy2_frag = f"{username}-Hy2{suffix}{hy2_flag}"

        fp = "firefox" if is_happ else "chrome"
        if vless.get("enabled", True) and vless.get("public_key"):
            uris.append(
                f"vless://{uuid}@{host}:{vless.get('port', 443)}?type=tcp&security=reality&encryption=none&pbk={vless.get('public_key', '')}&fp={fp}&sni={vless.get('sni', 'gateway.icloud.com')}&sid={vless.get('short_id', '')}&spx=%2F&flow=xtls-rprx-vision&headerType=none&packetEncoding=xudp#{vless_frag}"
            )
        if hy2.get("enabled", True):
            hy2_pin = hy2.get("pin_sha256") or hy2.get("pinned_peer_cert_sha256") or ""
            if hy2_pin:
                tls_pin_params = f"&pinSHA256={hy2_pin}&pinnedPeerCertSha256={hy2_pin}"
            else:
                tls_pin_params = "&insecure=1"
            uris.append(
                f"hysteria2://{password}@{host}:{hy2.get('port', 443)}/?sni={hy2.get('sni', vless.get('sni', 'gateway.icloud.com'))}&obfs=salamander&obfs-password={hy2.get('obfs_password', '')}{tls_pin_params}#{hy2_frag}"
            )
        if not is_happ:
            tuic = node.get("protocols", {}).get("tuic")
            tuic_status = nh.get("tuic", {}).get("status", "healthy")
            tuic_tag = format_node_tag(node, "TUIC", idx, degraded=(tuic_status == "degraded"))
            if node.get("display_name") or node.get("country_flag") or node_name in NODE_NAMES_POOL:
                tuic_frag = tuic_tag
            else:
                tuic_flag = "-DEGRADED" if tuic_status == "degraded" else ""
                tuic_frag = f"{username}-TUIC{suffix}{tuic_flag}"

            if tuic and tuic.get("enabled", True):
                tuic_sni = tuic.get("sni", hy2.get("sni", vless.get("sni", "gateway.icloud.com")))
                uris.append(
                    f"tuic://{uuid}:{password}@{host}:{tuic.get('port', 8443)}/?sni={tuic_sni}&congestion_control=bbr&alpn=h3&allow_insecure=1#{tuic_frag}"
                )

            stls = node.get("protocols", {}).get("shadowtls")
            stls_status = nh.get("shadowtls", {}).get("status", "healthy")
            stls_tag = format_node_tag(node, "ShadowTLS", idx, degraded=(stls_status == "degraded"))
            if node.get("display_name") or node.get("country_flag") or node_name in NODE_NAMES_POOL:
                stls_frag = stls_tag
            else:
                stls_flag = "-DEGRADED" if stls_status == "degraded" else ""
                stls_frag = f"{username}-ShadowTLS{suffix}{stls_flag}"

            if stls and stls.get("enabled", True):
                stls_port = stls.get("port", 2083)
                stls_pwd = stls.get("password", "")
                ss_key = stls.get("ss_key", "")
                stls_sni = stls.get("decoy_sni", "gateway.icloud.com")
                ss_userinfo = base64.b64encode(f"2022-blake3-aes-128-gcm:{ss_key}".encode()).decode().rstrip("=")
                plugin_val = f"shadow-tls;host={stls_sni};password={stls_pwd};version=3"
                plugin_param = quote(plugin_val)
                uris.append(
                    f"ss://{ss_userinfo}@{host}:{stls_port}?plugin={plugin_param}#{stls_frag}"
                )

    raw_text = "\n".join(uris) + "\n"
    return base64.b64encode(raw_text.encode("utf-8")).decode("utf-8") + "\n"


def _load_smartdns_inbox_mod():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    from vpn_core import smartdns_inbox
    return smartdns_inbox


_VALIDATOR_MOD_CACHE = None


def _get_validator_mod():
    global _VALIDATOR_MOD_CACHE
    if _VALIDATOR_MOD_CACHE is None:
        import importlib.util
        val_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smartdns-validator.py")
        spec = importlib.util.spec_from_file_location("smartdns_validator", val_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _VALIDATOR_MOD_CACHE = mod
    return _VALIDATOR_MOD_CACHE


def _smartdns_query_fn(provider, domain):
    return _get_validator_mod().query_provider(provider, domain)


def _smartdns_probe_fn(slug, ip, probe_domain=""):
    return _get_validator_mod().probe_category(slug, ip, probe_domain=probe_domain)


def build_smartdns_inbox_html(vpn_dir, admin_token, import_report=None, inbox_job=None):
    inbox = _load_smartdns_inbox_mod()
    state = inbox.load_candidates_state(vpn_dir)
    unparsed = state.get("unparsed_urls") or []
    pending_urls = state.get("pending_crawl_urls") or []
    cands = list((state.get("candidates") or {}).values())
    stage_order = {"promoted": 0, "pending": 1, "quarantine": 2, "rejected": 3, "pruned": 4}
    cands.sort(key=lambda c: (stage_order.get(c.get("stage", ""), 9), c.get("key", "")))
    watches = state.get("watch_urls") or []

    counts = {"pending": 0, "promoted": 0, "quarantine": 0, "rejected": 0, "pruned": 0}
    for c in cands:
        st = c.get("stage", "quarantine")
        counts[st] = counts.get(st, 0) + 1

    action_url = f"/sub/smartdns-inbox/{html.escape(admin_token)}"

    job_running = bool(isinstance(inbox_job, dict) and inbox_job.get("running"))
    enqueue_info = inbox_job.get("enqueue") if isinstance(inbox_job, dict) else None
    effective_report = import_report
    if effective_report is None and isinstance(inbox_job, dict) and not job_running:
        effective_report = inbox_job.get("report")

    enq_line = ""
    if isinstance(enqueue_info, dict):
        enq_line = (
            f'<div style="font-size:13px;margin-bottom:6px;">'
            f'<strong>Очередь обновлена:</strong> добавлено кандидатов: <strong>{int(enqueue_info.get("added_candidates", 0))}</strong> '
            f'(дублей: {int(enqueue_info.get("duplicate_candidates", 0))}), '
            f'ссылок на обход: <strong>{int(enqueue_info.get("added_crawl_urls", 0))}</strong> '
            f'(дублей: {int(enqueue_info.get("duplicate_crawl_urls", 0))}).</div>'
        )

    refresh_meta = '<meta http-equiv="refresh" content="3">' if job_running else ""
    report_html = ""
    if job_running:
        done_n = int(inbox_job.get("done", 0))
        total_n = int(inbox_job.get("total", 0))
        report_html = (
            f'<div class="card" style="border-left:4px solid #38bdf8;margin-bottom:18px;">'
            f'{enq_line}'
            f'<strong>⏳ Идёт фоновая проверка пачки кандидатов:</strong> '
            f'обработано {done_n} из {total_n} (страница обновится автоматически через 3 сек)...'
            f'</div>'
        )
    elif isinstance(inbox_job, dict) and inbox_job.get("error"):
        report_html = (
            f'<div class="card" style="border-left:4px solid #ef4444;margin-bottom:18px;">'
            f'{enq_line}'
            f'<strong>❌ Ошибка фонового импорта:</strong> {html.escape(str(inbox_job.get("error")))}'
            f'</div>'
        )
    elif isinstance(effective_report, dict):
        items_li = []
        for p in effective_report.get("processed") or []:
            items_li.append(
                f"<li><code>{html.escape(str(p.get('type', '')))}:{html.escape(str(p.get('endpoint', '')))}</code> "
                f"→ <strong>{html.escape(str(p.get('stage', '')))}</strong> "
                f"({html.escape(str(p.get('country') or '-'))}) {html.escape(str(p.get('error') or ''))}</li>"
            )
        checked_n = effective_report.get("candidates_checked", effective_report.get("discovered_count", 0))
        report_html = (
            f'<div class="card" style="border-left:4px solid #10b981;margin-bottom:18px;">'
            f'{enq_line}'
            f'<div><strong>Результат пачки:</strong> проверено {checked_n}, '
            f'обойдено URL: {effective_report.get("crawled_done", 0)}, '
            f'принято (promoted): <strong>{effective_report.get("promoted_count", 0)}</strong>, '
            f'карантин: {effective_report.get("quarantine_count", 0)}, '
            f'отклонено: {effective_report.get("rejected_count", 0)}</div>'
            f'<ul style="margin:8px 0 0 18px;font-size:13px;">{"".join(items_li)}</ul>'
            f'</div>'
        )
    elif enq_line:
        report_html = (
            f'<div class="card" style="border-left:4px solid #10b981;margin-bottom:18px;">'
            f'{enq_line}'
            f'<div style="font-size:13px;color:#94a3b8;">Новых элементов для немедленной проверки не осталось.</div>'
            f'</div>'
        )

    queue_card_html = ""
    if counts["pending"] > 0 or len(pending_urls) > 0:
        batch_btn = (
            ""
            if job_running
            else (
                f'<form method="POST" action="{action_url}" style="margin:10px 0 0 0;">'
                f'<input type="hidden" name="action" value="process_batch">'
                f'<button type="submit" class="btn btn-primary">⚡ Проверить следующую пачку (до 10 DNS / 3 URL)</button>'
                f'</form>'
            )
        )
        queue_card_html = (
            f'<div class="card" style="border-left:4px solid #38bdf8;margin-bottom:18px;">'
            f'<div><strong>🕒 Очередь ожидания:</strong> '
            f'DNS-кандидатов: <strong>{counts["pending"]}</strong>, '
            f'ссылок на обход: <strong>{len(pending_urls)}</strong> '
            f'<span style="color:#94a3b8;font-size:13px;">(автоматически разбирается пачками каждые 10 мин или по кнопке ниже)</span></div>'
            f'{batch_btn}'
            f'</div>'
        )

    unparsed_rows = []
    for item in unparsed:
        raw_u = str(item.get("url", ""))
        esc_u = html.escape(raw_u)
        reason = html.escape(str(item.get("reason", "")))
        detail = html.escape(str(item.get("detail", "")))
        safe_href = esc_u if raw_u.startswith(("http://", "https://")) else "#"
        unparsed_rows.append(
            f'<tr>'
            f'<td style="word-break:break-all;"><a href="{safe_href}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;">{esc_u}</a></td>'
            f'<td><code>{reason}</code><div style="font-size:11px;color:#94a3b8;">{detail}</div></td>'
            f'<td style="white-space:nowrap;">'
            f'<form method="POST" action="{action_url}" style="margin:0;">'
            f'<input type="hidden" name="action" value="dismiss_url">'
            f'<input type="hidden" name="url" value="{esc_u}">'
            f'<button type="submit" class="btn btn-outline">Скрыть / Готово</button>'
            f'</form></td></tr>'
        )
    unparsed_section = (
        '<p style="color:#94a3b8;font-size:13px;">Нет неразобранных ссылок.</p>'
        if not unparsed_rows
        else f'<table><thead><tr><th>URL (открыть вручную)</th><th>Причина</th><th></th></tr></thead><tbody>{"".join(unparsed_rows)}</tbody></table>'
    )

    cand_rows = []
    for c in cands[:200]:
        cand_rows.append(
            f'<tr>'
            f'<td><strong>{html.escape(str(c.get("stage", "")))}</strong></td>'
            f'<td><code>{html.escape(str(c.get("type", "")))}</code></td>'
            f'<td style="word-break:break-all;"><code>{html.escape(str(c.get("endpoint", "")))}</code></td>'
            f'<td>{html.escape(str(c.get("detected_country") or "-"))}</td>'
            f'<td>{html.escape(",".join(c.get("categories_ok") or []) or "-")}</td>'
            f'<td>{int(c.get("fail_streak", 0))}</td>'
            f'<td style="font-size:12px;color:#94a3b8;">{html.escape(str(c.get("last_error") or ""))}</td>'
            f'</tr>'
        )

    watch_items = "".join(
        f'<li><code>{html.escape(str(w.get("url", "")))}</code> (fails={int(w.get("fail_streak", 0))})</li>'
        for w in watches
    )

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  {refresh_meta}
  <title>SmartDNS Inbox Admin</title>
  <style>
    body {{ background:#090d16; color:#f1f5f9; font-family:system-ui,-apple-system,sans-serif; margin:0; padding:24px; }}
    .wrap {{ max-width:980px; margin:0 auto; }}
    .card {{ background:#121a2d; border:1px solid #1e2b45; border-radius:12px; padding:18px; margin-bottom:18px; }}
    textarea, input[type="url"] {{ width:100%; box-sizing:border-box; background:#0b1120; color:#f8fafc; border:1px solid #283756; border-radius:8px; padding:10px; font-family:monospace; font-size:13px; }}
    .btn {{ cursor:pointer; border-radius:8px; padding:8px 14px; font-weight:600; font-size:13px; border:none; }}
    .btn-primary {{ background:#38bdf8; color:#090d16; }}
    .btn-outline {{ background:transparent; color:#cbd5e1; border:1px solid #334155; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:8px; border-bottom:1px solid #1e2b45; vertical-align:top; }}
    code {{ color:#38bdf8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1 style="margin-top:0;">📥 SmartDNS Inbox & Discovery</h1>
    <p style="color:#94a3b8;font-size:14px;">Вставьте текст постов (4PDA / Telegram / сайты), HTML-код страницы или ссылку на открытый список. Все уникальные адреса мгновенно попадут в очередь без дублей и будут проверяться поэтапно пачками в фоне и каждые 10 минут.</p>
    {report_html}
    {queue_card_html}
    <div class="card">
      <form method="POST" action="{action_url}" enctype="multipart/form-data">
        <input type="hidden" name="action" value="import">
        <div style="margin-bottom:10px;">
          <label style="display:block;font-size:13px;margin-bottom:6px;">Текст постов / HTML-код страницы (до 10 МБ):</label>
          <textarea name="raw_text" rows="7" placeholder="https://free.pereval.top/dns-query&#10;153.80.200.170&#10;или вставьте HTML-код страницы..."></textarea>
        </div>
        <div style="margin-bottom:10px;">
          <label style="display:block;font-size:13px;margin-bottom:6px;">Или выберите сохранённый .html / .txt файл страницы:</label>
          <input type="file" name="html_file" accept=".html,.htm,.txt,text/html,text/plain" style="color:#cbd5e1;font-size:13px;">
        </div>
        <div style="margin-bottom:10px;">
          <label style="display:block;font-size:13px;margin-bottom:6px;">Или URL открытой страницы со списком:</label>
          <input type="url" name="source_url" placeholder="https://...">
        </div>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:12px;">
          <input type="checkbox" name="watch_url" value="1">
          <span>Добавить успешный URL в периодический мониторинг (раз в час)</span>
        </label>
        <button type="submit" class="btn btn-primary">📥 Добавить в очередь и проверить первую пачку</button>
      </form>
    </div>

    <div class="card" style="border-left:4px solid #f59e0b;">
      <h2 style="margin-top:0;font-size:17px;">⚠️ Ссылки для ручной проверки (не удалось спарсить: {len(unparsed)})</h2>
      {unparsed_section}
    </div>

    <div class="card">
      <h2 style="margin-top:0;font-size:17px;">Пул кандидатов (pending: {counts['pending']}, promoted: {counts['promoted']}, quarantine: {counts['quarantine']}, rejected: {counts['rejected']}, pruned: {counts['pruned']})</h2>
      <table>
        <thead><tr><th>Stage</th><th>Type</th><th>Endpoint</th><th>Country</th><th>AI OK</th><th>Fails</th><th>Note</th></tr></thead>
        <tbody>{''.join(cand_rows) or '<tr><td colspan="7" style="color:#94a3b8;">Пока нет кандидатов из inbox.</td></tr>'}</tbody>
      </table>
      {f'<div style="margin-top:12px;font-size:13px;"><strong>Watch URLs ({len(watches)}):</strong><ul>{watch_items}</ul></div>' if watches else ''}
    </div>
  </div>
</body>
</html>
"""


MAX_INBOX_POST_BYTES = 10 * 1024 * 1024  # 10 MB for full forum HTML pages


def _parse_inbox_post_form(content_type_hdr: str, raw_bytes: bytes) -> dict:
    """Parse application/x-www-form-urlencoded or multipart/form-data POST body without deprecated cgi module."""
    ctype = (content_type_hdr or "").strip()
    if "multipart/form-data" in ctype.lower():
        from email.parser import BytesParser
        from email.policy import default as email_default_policy

        msg_bytes = f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + raw_bytes
        msg = BytesParser(policy=email_default_policy).parsebytes(msg_bytes)
        fields = {}
        if msg.is_multipart():
            for part in msg.iter_parts():
                cd_name = part.get_param("name", header="content-disposition")
                if not cd_name:
                    continue
                payload_bytes = part.get_payload(decode=True) or b""
                text_val = payload_bytes.decode("utf-8", errors="replace")
                fields.setdefault(cd_name, []).append(text_val)
        return fields
    return parse_qs(raw_bytes.decode("utf-8", errors="replace"), keep_blank_values=True)


_FORMAT_ALIASES = {
    "mobileconfig": "mobileconfig",
    "dns.mobileconfig": "mobileconfig",
    "shadowrocket": "shadowrocket",
    "conf": "shadowrocket",
    "sr": "shadowrocket",
    "tg": "tg",
    "telegram": "tg",
    "mtproto": "tg",
    "clash": "clash",
    "mihomo": "clash",
    "meta": "clash",
    "yaml": "clash",
    "karing": "clash",
    "stash": "clash",
    "singbox": "singbox",
    "sing-box": "singbox",
    "json": "singbox",
    "awg-zip": "awg-zip",
    "zip": "awg-zip",
    "awg": "awg",
    "amneziawg": "awg",
    "amnezia": "amnezia",
    "vpn": "amnezia",
    "amnezia-uri": "amnezia-uri",
    "amnezia-url": "amnezia-uri",
    "base64": "base64",
    "b64": "base64",
    "uri": "base64",
    "uris": "base64",
    "txt": "base64",
    "html": "html",
    "web": "html",
    "dashboard": "html",
}


def resolve_client_profile(user_agent: str, accept: str, query: dict, path_flags: dict) -> dict:
    """Resolve subscription response format, sing-box profile, and Happ flag from request metadata."""
    ua_lower = (user_agent or "").lower()
    accept_lower = (accept or "").lower()
    query = query or {}
    path_flags = path_flags or {}

    fmt = (query.get("format") or [None])[0]
    fmt_lower = fmt.lower() if isinstance(fmt, str) else ""
    is_happ = "happ" in ua_lower or (query.get("happ") or [None])[0] == "1"

    selected_format = "base64"
    singbox_profile = "default"

    if fmt_lower in ("tg_data", "tg-data", "data"):
        selected_format = "tg_data"
    elif path_flags.get("mobileconfig"):
        selected_format = "mobileconfig"
    elif path_flags.get("tg"):
        selected_format = "tg"
    elif path_flags.get("shadowrocket"):
        selected_format = "shadowrocket"
    elif fmt_lower:
        if fmt_lower in ("sfi", "singbox-ios", "sing-box-ios"):
            selected_format = "singbox"
            singbox_profile = "ios"
        elif fmt_lower in ("sfm", "singbox-mac", "sing-box-mac", "singbox-macos"):
            selected_format = "singbox"
            singbox_profile = "macos"
        elif fmt_lower in _FORMAT_ALIASES:
            selected_format = _FORMAT_ALIASES[fmt_lower]
    else:
        if "sfi/" in ua_lower:
            selected_format = "singbox"
            singbox_profile = "ios"
        elif "sfm/" in ua_lower:
            selected_format = "singbox"
            singbox_profile = "macos"
        elif any(t in ua_lower for t in ("sing-box", "singbox", "sfa/", "sft/")):
            selected_format = "singbox"
        elif any(t in ua_lower for t in ("clash", "mihomo", "karing", "stash", "flclash")):
            selected_format = "clash"
        elif any(
            t in ua_lower
            for t in (
                "happ",
                "streisand",
                "v2box",
                "v2raytun",
                "foxray",
                "v2ray",
                "shadowrocket",
                "nekobox",
                "curl",
                "wget",
            )
        ):
            selected_format = "base64"
        elif "text/html" in accept_lower:
            selected_format = "html"
        else:
            selected_format = "base64"

    if selected_format != "base64":
        is_happ = False

    return {
        "selected_format": selected_format,
        "singbox_profile": singbox_profile,
        "is_happ": is_happ,
    }


class SubscriptionHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.do_GET()

    def log_message(self, format, *args):
        sys.stderr.write(f"[sub-server] {self.address_string()} - {format % args}\n")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)

        # Static Gemini SmartDNS auto-selector script for Shadowrocket
        if path in ("/sub/scripts/gemini-auto.js", "/sub/gemini-auto.js", "/gemini-auto.js"):
            js_candidates = [
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "templates", "gemini-auto.js"),
                os.path.join(self.server.vpn_dir, "templates", "gemini-auto.js"),
                os.path.join(self.server.vpn_dir, "gemini-auto.js"),
            ]
            js_data = None
            for cand in js_candidates:
                if os.path.isfile(cand):
                    try:
                        with open(cand, "rb") as f:
                            js_data = f.read()
                            break
                    except Exception:
                        pass
            if js_data is None:
                js_data = b"// gemini-auto.js\n"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(js_data)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            self.wfile.write(js_data)
            return

        # Self-hosted GeoIP / GeoSite / .srs / .mrs rule asset cache
        m_geo = re.match(r"^/sub/geo/([a-zA-Z0-9_.-]+)$", path)
        if m_geo:
            geo_name = m_geo.group(1)
            if geo_name not in GEO_ASSET_SOURCES:
                not_found_body = b"Not Found\n"
                self.send_response(HTTPStatus.NOT_FOUND)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(not_found_body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(not_found_body)
                return
            geo_bytes, fallback_url = get_or_fetch_geo_asset(self.server.vpn_dir, geo_name)
            if geo_bytes is not None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(geo_bytes)))
                self.send_header("Cache-Control", "public, max-age=3600")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(geo_bytes)
                return
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", fallback_url)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        # Protected SmartDNS Inbox admin page
        m_inbox = re.match(r"^/sub/smartdns-inbox/([a-zA-Z0-9_-]+)$", path)
        if m_inbox:
            adm_token = m_inbox.group(1)
            inbox = _load_smartdns_inbox_mod()
            if not inbox.verify_inbox_token(self.server.vpn_dir, adm_token):
                self.send_response(HTTPStatus.NOT_FOUND)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Not Found\n")
                return
            job_snapshot = dict(getattr(self.server, "_inbox_job", {}) or {})
            payload = build_smartdns_inbox_html(self.server.vpn_dir, adm_token, inbox_job=job_snapshot).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
            return

        path_format_tg = False
        path_format_shadowrocket = False
        path_format_mobileconfig = False
        m_sr = re.match(r"^/sub/shadowrocket/([a-zA-Z0-9_-]+)$", path)
        if m_sr:
            token = m_sr.group(1)
            path_format_shadowrocket = True
        else:
            m = re.match(r"^/sub/([a-zA-Z0-9_-]+)(?:/(tg|telegram|mtproto|shadowrocket|conf|dns\.mobileconfig))?$", path)
            if not m:
                m_tg = re.match(r"^/tg/([a-zA-Z0-9_-]+)$", path)
                if m_tg:
                    token = m_tg.group(1)
                    path_format_tg = True
                else:
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Not Found\n")
                    return
            else:
                token = m.group(1)
                sub_tail = m.group(2)
                if sub_tail in ("tg", "telegram", "mtproto"):
                    path_format_tg = True
                elif sub_tail in ("shadowrocket", "conf"):
                    path_format_shadowrocket = True
                elif sub_tail == "dns.mobileconfig":
                    path_format_mobileconfig = True
        vpn_dir = self.server.vpn_dir
        users_file = os.path.join(vpn_dir, "users.json")
        manifest_file = os.path.join(vpn_dir, "manifest.json")

        if not os.path.isfile(users_file):
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Not Found\n")
            return

        try:
            with open(users_file, "r", encoding="utf-8") as uf:
                users_data = json.load(uf)
        except Exception:
            self.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
            self.end_headers()
            return

        manifest_data = {}
        if os.path.isfile(manifest_file):
            try:
                with open(manifest_file, "r", encoding="utf-8") as mf:
                    manifest_data = json.load(mf)
            except Exception:
                pass

        target_user = None
        for u in users_data.get("users", []):
            if u.get("sub_token") == token:
                if u.get("status") == "active":
                    target_user = dict(u)
                break

        if not target_user:
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Not Found\n")
            return

        # Query parameter overrides: ?all=1, ?tier=test, ?nodes=Node-1,Node-4
        if query.get("all", [None])[0] in ("1", "true", "yes") or query.get("tier", [None])[0] in ("test", "all"):
            target_user["allowed_nodes"] = ["*"]
            target_user["is_tester"] = True
        elif query.get("nodes", [None])[0]:
            target_user["allowed_nodes"] = [x.strip() for x in query["nodes"][0].split(",") if x.strip()]

        user_agent = self.headers.get("User-Agent", "")
        accept = self.headers.get("Accept", "")
        resolved = resolve_client_profile(
            user_agent,
            accept,
            query,
            {
                "mobileconfig": path_format_mobileconfig,
                "tg": path_format_tg,
                "shadowrocket": path_format_shadowrocket,
            },
        )
        selected_format = resolved["selected_format"]
        singbox_profile = resolved["singbox_profile"]
        is_happ = resolved["is_happ"]

        # Host / Base URL for self-referencing links
        host_hdr = self.headers.get("Host") or manifest_data.get("server", {}).get("domain") or manifest_data.get("server", {}).get("ipv4") or "127.0.0.1"
        base_url = f"https://{host_hdr}/sub/{token}"

        extra_headers = []
        is_attachment = False

        if selected_format == "tg":
            payload = build_telegram_portal_html(manifest_data, target_user, vpn_dir, base_url).encode("utf-8")
            content_type = "text/html; charset=utf-8"
            filename = "telegram-proxies.html"
        elif selected_format == "tg_data":
            cards_html, count = build_telegram_cards_html(manifest_data, target_user, vpn_dir)
            payload = json.dumps({"cards_html": cards_html, "count": count}).encode("utf-8")
            content_type = "application/json; charset=utf-8"
            filename = "telegram-proxies.json"
        elif selected_format == "html":
            payload = build_dashboard_html(manifest_data, target_user, vpn_dir, base_url).encode("utf-8")
            content_type = "text/html; charset=utf-8"
            filename = "dashboard.html"
        elif selected_format == "mobileconfig":
            payload = build_dns_mobileconfig(base_url, token, host_hdr).encode("utf-8")
            content_type = "application/x-apple-aspen-config; charset=utf-8"
            filename = "smartdns.mobileconfig"
            is_attachment = True
        elif selected_format == "shadowrocket":
            payload = build_shadowrocket_conf(manifest_data, target_user, vpn_dir, base_url).encode("utf-8")
            content_type = "text/plain; charset=utf-8"
            filename = "gemini.conf"
        elif selected_format == "clash":
            payload = build_clash_yaml(manifest_data, target_user, vpn_dir, base_url=base_url).encode("utf-8")
            content_type = "application/x-yaml; charset=utf-8"
            filename = "vpn-clash.yaml"
        elif selected_format == "singbox":
            lan_val = (query.get("lan") or [None])[0] or (query.get("remote") or [None])[0]
            lan_access = str(lan_val).lower() in ("1", "true", "yes") if lan_val is not None else False
            api_val = (query.get("api") or [None])[0]
            explicit_api = True if (api_val is not None and str(api_val).lower() in ("1", "true", "yes")) else None
            if lan_access:
                explicit_api = True
            api_port_val = (query.get("api_port") or [None])[0]
            api_port = 9090
            if api_port_val:
                try:
                    p = int(api_port_val)
                    if 1024 <= p <= 65535:
                        api_port = p
                except (ValueError, TypeError):
                    pass
            payload = build_singbox_json(
                manifest_data,
                target_user,
                vpn_dir,
                lan_access=lan_access,
                api_port=api_port,
                profile=singbox_profile,
                include_api=explicit_api,
                base_url=base_url,
            ).encode("utf-8")
            content_type = "application/json; charset=utf-8"
            filename = "config.json"
        elif selected_format == "awg":
            target_node = query.get("node", [None])[0]
            target_device = query.get("device", [None])[0]
            conf_text, resolved_node, resolved_dev = build_awg_conf(manifest_data, target_user, vpn_dir, target_node, target_device, return_meta=True)
            payload = conf_text.encode("utf-8")
            content_type = "text/plain; charset=utf-8"
            filename = f"{resolved_node}_{resolved_dev}.conf"
            is_attachment = True
        elif selected_format == "awg-zip":
            payload = build_awg_zip(manifest_data, target_user, vpn_dir)
            content_type = "application/zip"
            filename = "vpn-amnezia-configs.zip"
            is_attachment = True
        elif selected_format == "amnezia":
            target_node = query.get("node", [None])[0]
            target_device = query.get("device", [None])[0]
            cfg_obj, vpn_uri = build_amnezia_config(manifest_data, target_user, vpn_dir, target_node, target_device)
            want_json = query.get("json", [None])[0] == "1" or query.get("raw", [None])[0] == "1"
            if want_json:
                payload = json.dumps(cfg_obj, indent=2, ensure_ascii=False).encode("utf-8")
                content_type = "application/json; charset=utf-8"
                filename = "vpn-amnezia.json"
            else:
                payload = (vpn_uri + "\n").encode("utf-8")
                content_type = "application/x-amnezia-vpn; charset=utf-8"
                filename = "vpn-amnezia.vpn"
            is_attachment = True
            extra_headers.append(("X-Amnezia-Vpn-Uri", vpn_uri))
        elif selected_format == "amnezia-uri":
            target_node = query.get("node", [None])[0]
            target_device = query.get("device", [None])[0]
            _, vpn_uri = build_amnezia_config(manifest_data, target_user, vpn_dir, target_node, target_device)
            payload = (vpn_uri + "\n").encode("utf-8")
            content_type = "text/plain; charset=utf-8"
            filename = "amnezia.uri"
        else:
            payload = build_base64_uris(manifest_data, target_user, vpn_dir, is_happ=is_happ).encode("utf-8")
            content_type = "text/plain; charset=utf-8"
            filename = "subscription.txt"

        disposition = "attachment" if is_attachment else "inline"

        # Fail-safe: if nodes.json exists on disk but resulting payload has 0 proxies,
        # return HTTP 503 instead of HTTP 200 with an empty list.
        # This protects client apps (sing-box, Happ, Clash) from wiping existing working servers.
        if selected_format in ("base64", "clash", "singbox") and vpn_dir:
            nodes_file = os.path.join(vpn_dir, "nodes.json")
            if os.path.isfile(nodes_file) and os.path.getsize(nodes_file) > 100:
                is_empty = False
                if selected_format == "base64":
                    try:
                        decoded_uris = base64.b64decode(payload).decode("utf-8", errors="ignore").strip()
                        if not decoded_uris or len([l for l in decoded_uris.splitlines() if "://" in l]) == 0:
                            is_empty = True
                    except Exception:
                        pass
                elif selected_format == "singbox":
                    try:
                        sb_obj = json.loads(payload.decode("utf-8", errors="ignore"))
                        proxy_tags = [o.get("tag") for o in sb_obj.get("outbounds", []) if o.get("type") not in ("direct", "block", "dns")]
                        if not proxy_tags:
                            is_empty = True
                    except Exception:
                        pass
                elif selected_format == "clash":
                    try:
                        clash_text = payload.decode("utf-8", errors="ignore")
                        if "proxies:" not in clash_text or "name:" not in clash_text:
                            is_empty = True
                    except Exception:
                        pass

                if is_empty:
                    self.send_response(HTTPStatus.SERVICE_UNAVAILABLE)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Retry-After", "5")
                    self.end_headers()
                    self.wfile.write(b"Service Unavailable: Node registry temporarily reloading. Keeping existing client configuration.\n")
                    return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Disposition", f'{disposition}; filename="{filename}"')
        username = target_user.get("name") or "user"
        profile_title_b64 = base64.b64encode(f"VPN - {username}".encode("utf-8")).decode("ascii")
        self.send_header("Profile-Title", f"base64:{profile_title_b64}")
        self.send_header("Profile-Update-Interval", "24")
        self.send_header("Subscription-Userinfo", "upload=0; download=0; total=1073741824000; expire=0")
        self.send_header("Routing", get_happ_routing_link())
        self.send_header("Routing-Enable", "true")
        for h_k, h_v in extra_headers:
            self.send_header(h_k, h_v)
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        m_inbox = re.match(r"^/sub/smartdns-inbox/([a-zA-Z0-9_-]+)$", path)
        if not m_inbox:
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Not Found\n")
            return

        adm_token = m_inbox.group(1)
        inbox = _load_smartdns_inbox_mod()
        if not inbox.verify_inbox_token(self.server.vpn_dir, adm_token):
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Not Found\n")
            return

        try:
            clen = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            clen = -1
        if clen < 0:
            self.send_response(HTTPStatus.BAD_REQUEST)
            self.end_headers()
            return
        if clen > MAX_INBOX_POST_BYTES:
            self.send_response(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Payload Too Large\n")
            return

        raw_bytes = self.rfile.read(clen)
        form = _parse_inbox_post_form(self.headers.get("Content-Type", ""), raw_bytes)
        action = (form.get("action") or ["import"])[0]

        if action == "dismiss_url":
            target_url = (form.get("url") or [""])[0]
            cstate = inbox.load_candidates_state(self.server.vpn_dir)
            if inbox.dismiss_unparsed_url(cstate, target_url):
                inbox.save_candidates_state(self.server.vpn_dir, cstate)
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", f"/sub/smartdns-inbox/{adm_token}")
            self.end_headers()
            return

        if not hasattr(self.server, "_inbox_job"):
            import threading
            self.server._inbox_lock = threading.Lock()
            self.server._inbox_job = {"running": False, "done": 0, "total": 0, "enqueue": None, "report": None, "error": None}

        if action == "process_batch":
            self._start_inbox_batch_worker(enqueue_summary=None)
        else:
            raw_text = (form.get("raw_text") or [""])[0]
            file_text = (form.get("html_file") or [""])[0]
            combined_text = "\n".join(x for x in (raw_text, file_text) if x)
            source_url = (form.get("source_url") or [""])[0].strip()
            watch_flag = (form.get("watch_url") or [""])[0] in ("1", "true", "on", "yes")

            with self.server._inbox_lock:
                enq = inbox.enqueue_inbox_text(
                    self.server.vpn_dir,
                    raw_text=combined_text,
                    urls=[source_url] if source_url else None,
                    watch=watch_flag,
                    crawl=True,
                    source_origin="web_inbox",
                )

            if enq["pending_total"] > 0 or enq["crawl_pending_total"] > 0:
                self._start_inbox_batch_worker(enqueue_summary=enq)
            elif not self.server._inbox_job.get("running"):
                self.server._inbox_job = {
                    "running": False,
                    "done": 0,
                    "total": 0,
                    "enqueue": enq,
                    "report": None,
                    "error": None,
                }

        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", f"/sub/smartdns-inbox/{adm_token}")
        self.end_headers()

    def _start_inbox_batch_worker(self, enqueue_summary=None):
        """Kick off a background worker to process one incremental SmartDNS inbox batch."""
        import threading
        if self.server._inbox_job.get("running"):
            if enqueue_summary is not None:
                self.server._inbox_job["enqueue"] = enqueue_summary
            return

        inbox = _load_smartdns_inbox_mod()
        self.server._inbox_job = {
            "running": True,
            "done": 0,
            "total": 0,
            "enqueue": enqueue_summary,
            "report": None,
            "error": None,
        }

        def _progress(done_n, total_n):
            self.server._inbox_job["done"] = done_n
            self.server._inbox_job["total"] = total_n

        def _worker(q_fn, p_fn, enq_rep):
            with self.server._inbox_lock:
                try:
                    rep = inbox.process_inbox_batch(
                        self.server.vpn_dir,
                        max_candidates=10,
                        max_crawl_urls=3,
                        query_fn=q_fn,
                        probe_fn=p_fn,
                        progress_cb=_progress,
                    )
                    self.server._inbox_job = {
                        "running": False,
                        "done": rep.get("candidates_checked", 0),
                        "total": rep.get("candidates_checked", 0),
                        "enqueue": enq_rep,
                        "report": rep,
                        "error": None,
                    }
                except Exception as exc:
                    self.server._inbox_job = {
                        "running": False,
                        "done": 0,
                        "total": 0,
                        "enqueue": enq_rep,
                        "report": None,
                        "error": str(exc),
                    }

        # Snapshot module hooks on request thread so test mocks stay deterministic
        q_hook = _smartdns_query_fn
        p_hook = _smartdns_probe_fn
        t = threading.Thread(target=_worker, args=(q_hook, p_hook, enqueue_summary), daemon=True)
        t.start()


class SubServer(ThreadingHTTPServer):
    def __init__(self, server_address, RequestHandlerClass, vpn_dir):
        super().__init__(server_address, RequestHandlerClass)
        self.vpn_dir = vpn_dir
        import threading
        self._inbox_lock = threading.Lock()
        self._inbox_job = {"running": False, "done": 0, "total": 0, "enqueue": None, "report": None, "error": None}
        try:
            _load_smartdns_inbox_mod().ensure_inbox_auth_token(vpn_dir)
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="VPN Installer Subscription Responder")
    parser.add_argument("--host", default=os.environ.get("SUB_HOST", "127.0.0.1"), help="Host IP to bind to")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SUB_PORT", "8088")), help="Port to listen on")
    parser.add_argument("--vpn-dir", default=os.environ.get("VPN_DIR", "/opt/vpn-installer"), help="VPN directory path")
    args = parser.parse_args()

    server_address = (args.host, args.port)
    httpd = SubServer(server_address, SubscriptionHandler, args.vpn_dir)
    sys.stderr.write(f"[sub-server] Serving subscriptions on {args.host}:{args.port} (vpn-dir={args.vpn_dir})\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
