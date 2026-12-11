#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VPN_DIR="${VPN_DIR:-/opt/vpn-installer}"
MANIFEST_FILE="${VPN_DIR}/manifest.json"
USERS_FILE="${VPN_DIR}/users.json"
CONFIG_FILE="${VPN_DIR}/config.json"
TEMPLATE_FILE="${VPN_DIR}/templates/config.json.template"
COMPOSE_FILE="${VPN_DIR}/docker-compose.yml"
MOCK_SIGHUP_FILE="${MOCK_SIGHUP_FILE:-}"

run_python() {
    if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
        python3 "$@"
    elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
        python "$@"
    else
        echo "Error: Python runtime not found." >&2
        return 1
    fi
}

if [[ ! -f "$TEMPLATE_FILE" && -f "${REPO_ROOT}/templates/config.json.template" ]]; then
    TEMPLATE_FILE="${REPO_ROOT}/templates/config.json.template"
fi

sync_users() {
    local tmp_config="${CONFIG_FILE}.tmp.$$"

    # Clean up temporary config on unexpected exit
    trap 'rm -f "${tmp_config:-}"' EXIT INT TERM

    # Render temporary config with active users
    run_python -c '
import json, sys, os

manifest_file = sys.argv[1]
users_file = sys.argv[2]
config_file = sys.argv[3]
template_file = sys.argv[4]
output_file = sys.argv[5]

# Load active users
active_users = []
if os.path.exists(users_file):
    try:
        with open(users_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            for u in data.get("users", []):
                if u.get("status") == "active":
                    active_users.append(u)
    except Exception as e:
        sys.exit(f"Error reading {users_file}: {e}")

# Load base config
m = {}
server_domain = ""
if os.path.exists(manifest_file):
    try:
        with open(manifest_file, "r", encoding="utf-8") as mf:
            m = json.load(mf)
            server_domain = m.get("server", {}).get("domain", "")
    except Exception:
        pass
if not server_domain:
    server_domain = os.environ.get("VPN_DOMAIN", "") or os.environ.get("SERVER_DOMAIN", "")

if os.path.exists(config_file):
    with open(config_file, "r", encoding="utf-8") as f:
        config = json.load(f)
elif os.path.exists(template_file):
    with open(template_file, "r", encoding="utf-8") as f:
        t_text = f.read()
    if m:
        node_uuid = m.get("node_uuid", "")
        reality = m.get("protocols", {}).get("vless_reality", {})
        hy2 = m.get("protocols", {}).get("hysteria2", {})
        warp = m.get("protocols", {}).get("warp", {})
        reality_sni = server_domain if server_domain else reality.get("sni", "")
        reality_handshake = reality.get("handshake", {})
        handshake_server = "127.0.0.1" if server_domain else reality_handshake.get("server", reality_sni)
        handshake_port = str(8444 if server_domain else reality_handshake.get("server_port", 443))
        t_text = t_text.replace("__NODE_UUID__", node_uuid)
        t_text = t_text.replace("__REALITY_SNI__", reality_sni)
        t_text = t_text.replace("__REALITY_HANDSHAKE_SERVER__", handshake_server)
        t_text = t_text.replace("__REALITY_HANDSHAKE_PORT__", handshake_port)
        t_text = t_text.replace("__REALITY_PRIVATE_KEY__", reality.get("private_key", ""))
        t_text = t_text.replace("__REALITY_SHORT_ID__", reality.get("short_id", ""))
        t_text = t_text.replace("__HYSTERIA2_PASSWORD__", hy2.get("password", ""))
        t_text = t_text.replace("__HYSTERIA2_OBFS_PASSWORD__", hy2.get("obfs_password", ""))
        t_text = t_text.replace("__WARP_LOCAL_IPV4__", warp.get("local_address", ["172.16.0.2/32"])[0])
        t_text = t_text.replace("__WARP_LOCAL_IPV6__", warp.get("local_address", ["", "2606:4700:110:8fbb:bdf2:a2f6:a188:94d6/128"])[1])
        t_text = t_text.replace("__WARP_PRIVATE_KEY__", warp.get("private_key", ""))
        t_text = t_text.replace("__WARP_PEER_PUBLIC_KEY__", warp.get("peer_public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="))
        t_text = t_text.replace("__WARP_RESERVED__", json.dumps(warp.get("reserved", [0, 0, 0])))
        t_text = t_text.replace("__WARP_SERVER__", warp.get("server", "162.159.192.1"))
        t_text = t_text.replace("__WARP_PORT__", str(warp.get("server_port", 2408)))
        stls = m.get("protocols", {}).get("shadowtls", {})
        t_text = t_text.replace("__SHADOWTLS_PASSWORD__", stls.get("password", ""))
        t_text = t_text.replace("__SHADOWTLS_DECOY_SERVER__", stls.get("decoy_sni", "gateway.icloud.com"))
        t_text = t_text.replace("__SS_2022_KEY__", stls.get("ss_key", ""))
    config = json.loads(t_text)
else:
    sys.exit("Error: Neither config.json nor config.json.template was found.")

# Update inbounds with active users
for inbound in config.get("inbounds", []):
    ib_type = inbound.get("type")
    if ib_type == "vless":
        if server_domain and "tls" in inbound and "reality" in inbound["tls"]:
            inbound["tls"]["server_name"] = server_domain
            inbound["tls"]["reality"]["handshake"] = {
                "server": "127.0.0.1",
                "server_port": 8444
            }
        vless_users = [
            {
                "name": u.get("name", "user"),
                "uuid": u.get("uuid", "00000000-0000-0000-0000-000000000000"),
                "flow": "xtls-rprx-vision"
            }
            for u in active_users if u.get("uuid")
        ]
        inbound["users"] = vless_users if vless_users else [
            {
                "name": "default-admin",
                "uuid": "00000000-0000-0000-0000-000000000000",
                "flow": "xtls-rprx-vision"
            }
        ]
    elif ib_type == "hysteria2":
        hy2_users = [
            {
                "name": u.get("name", "user"),
                "password": u.get("password", "disabled")
            }
            for u in active_users if u.get("password")
        ]
        inbound["users"] = hy2_users if hy2_users else [
            {
                "name": "default-admin",
                "password": "disabled"
            }
        ]
    elif ib_type == "shadowsocks":
        # Internal loopback detour for ShadowTLS should not have multi-user overrides
        if inbound.get("tag") == "ss-in":
            if "users" in inbound:
                del inbound["users"]
            continue
        ss_users = [
            {
                "name": u.get("name", "user"),
                "password": u.get("sub_key", "")
            }
            for u in active_users if u.get("sub_key")
        ]
        inbound["users"] = ss_users if ss_users else [
            {
                "name": "default-admin",
                "password": "disabled"
            }
        ]
    elif ib_type == "tuic":
        tuic_users = [
            {
                "name": u.get("name", "user"),
                "uuid": u.get("uuid", "00000000-0000-0000-0000-000000000000"),
                "password": u.get("password", "disabled")
            }
            for u in active_users if u.get("uuid") and u.get("password")
        ]
        inbound["users"] = tuic_users if tuic_users else [
            {
                "name": "default-admin",
                "uuid": "00000000-0000-0000-0000-000000000000",
                "password": "disabled"
            }
        ]

# Apply WARP profile and BitTorrent rules from manifest
warp_meta = m.get("protocols", {}).get("warp", {})
warp_profile = warp_meta.get("profile", "ai")
warp_enabled = warp_meta.get("enabled", True) if warp_profile != "disabled" else False

if not warp_enabled or warp_profile == "disabled":
    config["endpoints"] = [ep for ep in config.get("endpoints", []) if ep.get("tag") != "warp-out"]
    config["outbounds"] = [ob for ob in config.get("outbounds", []) if ob.get("tag") != "warp-failover"]
    for r in config.get("route", {}).get("rules", []):
        if r.get("outbound") == "warp-failover":
            r["outbound"] = "direct"
    config.get("route", {})["final"] = "direct"
elif warp_profile == "full":
    config.get("route", {})["final"] = "warp-failover"
    filtered_rules = []
    for r in config.get("route", {}).get("rules", []):
        if r.get("rule_set") == ["geosite-google"] and r.get("outbound") == "direct":
            continue
        if r.get("domain_suffix") == [".cloudflare.com"] and r.get("outbound") == "direct":
            continue
        filtered_rules.append(r)
    config["route"]["rules"] = filtered_rules
else:
    config.get("route", {})["final"] = "direct"

# Strip IPv6 from warp-out if host lacks default IPv6 route
import subprocess
has_ipv6_route = False
try:
    r_v6 = subprocess.run(["ip", "-6", "route", "show", "default"], capture_output=True, text=True, timeout=2)
    if r_v6.returncode == 0 and "default" in r_v6.stdout:
        has_ipv6_route = True
except Exception:
    pass

if not has_ipv6_route:
    for ep in config.get("endpoints", []):
        if ep.get("tag") == "warp-out":
            ep["address"] = [a for a in ep.get("address", []) if ":" not in a]
            for p in ep.get("peers", []):
                p["allowed_ips"] = [ip for ip in p.get("allowed_ips", []) if ":" not in ip]

sec = m.get("security", {})
block_torrents = sec.get("block_torrents", True)
for r in config.get("route", {}).get("rules", []):
    if r.get("protocol") == "bittorrent":
        r["outbound"] = "block" if block_torrents else "direct"

if m.get("adguard", {}).get("enabled", False):
    config["dns"] = {
        "servers": [
            {"tag": "dns-adguard", "type": "udp", "server": "127.0.0.1", "server_port": 53},
            {"tag": "dns-direct", "type": "local"}
        ],
        "final": "dns-adguard"
    }

with open(output_file, "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2, ensure_ascii=False)
' "$MANIFEST_FILE" "$USERS_FILE" "$CONFIG_FILE" "$TEMPLATE_FILE" "$tmp_config"

    # Validation: syntax check
    if ! run_python -m json.tool "$tmp_config" >/dev/null 2>&1; then
        echo "Error: Generated sing-box configuration failed JSON syntax validation." >&2
        rm -f "$tmp_config"
        return 1
    fi

    # Validation: sing-box schema check (if container or binary available)
    if [[ -f "$COMPOSE_FILE" ]] && command -v docker >/dev/null 2>&1; then
        if docker compose -f "$COMPOSE_FILE" ps sing-box 2>/dev/null | grep -E -q "Up|running"; then
            if ! docker compose -f "$COMPOSE_FILE" exec -T sing-box sing-box check -c /dev/stdin < "$tmp_config" 2>/dev/null; then
                echo "Error: sing-box check failed inside running container." >&2
                rm -f "$tmp_config"
                return 1
            fi
        fi
    elif command -v sing-box >/dev/null 2>&1; then
        if ! sing-box check -c "$tmp_config" 2>/dev/null; then
            echo "Error: sing-box check validation failed." >&2
            rm -f "$tmp_config"
            return 1
        fi
    fi

    # Atomic write to target config
    cp -f "$tmp_config" "$CONFIG_FILE"
    if [[ -d "${VPN_DIR}/config" ]]; then
        cp -f "$tmp_config" "${VPN_DIR}/config/sing-box.json" 2>/dev/null || true
    fi

    # Remove temporary config and clear trap
    rm -f "$tmp_config"
    trap - EXIT INT TERM

    # Hot reload: send SIGHUP
    if [[ -n "$MOCK_SIGHUP_FILE" ]]; then
        mkdir -p "$(dirname "$MOCK_SIGHUP_FILE")"
        echo "SIGHUP $(date)" >> "$MOCK_SIGHUP_FILE"
    fi

    if [[ -f "$COMPOSE_FILE" ]] && command -v docker >/dev/null 2>&1; then
        if docker compose -f "$COMPOSE_FILE" ps sing-box 2>/dev/null | grep -E -q "Up|running"; then
            docker compose -f "$COMPOSE_FILE" kill -s HUP sing-box 2>/dev/null || true
        fi
    fi

    # Update AmneziaWG configuration
    local awg_dir="${VPN_DIR}/awg"
    mkdir -p "$awg_dir"
    local awg_conf="${awg_dir}/awg0.conf"
    if [[ -f "$MANIFEST_FILE" ]]; then
        run_python -c '
import json, sys, os
mf, uf, out = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(mf, "r", encoding="utf-8") as f:
        m = json.load(f)
except Exception:
    sys.exit(0)

awg = m.get("protocols", {}).get("amneziawg", {})
if not awg or not awg.get("enabled", True):
    sys.exit(0)

awg_port = awg.get("port", 48291)
awg_priv = awg.get("private_key", "")
awg_hpk = awg.get("header_protection_key", "")
awg_psk = awg.get("preshared_key", "")
awg_jc = awg.get("jc", 5)
awg_jmin = awg.get("jmin", 10)
awg_jmax = awg.get("jmax", 50)
awg_s1 = awg.get("s1", 15)
awg_s2 = awg.get("s2", 15)
awg_s3 = awg.get("s3", 15)
awg_s4 = awg.get("s4", 15)
awg_h1 = awg.get("h1", 1)
awg_h2 = awg.get("h2", 2)
awg_h3 = awg.get("h3", 3)
awg_h4 = awg.get("h4", 4)
rekey_after = awg.get("rekey_after_time", "100-120")
rekey_timeout = awg.get("rekey_timeout", "3-7")
reject_after = awg.get("reject_after_time", "150-180")
keepalive_timeout = awg.get("keepalive_timeout", "5-15")
max_handshakes = awg.get("max_handshake_attempts", "15-20")
random_trailers = awg.get("random_trailers", True)
disable_cookies = awg.get("disable_cookies", True)
i1 = awg.get("i1", "")

lines = [
    "[Interface]",
    "Address = 10.8.0.1/16",
    f"ListenPort = {awg_port}",
    f"PrivateKey = {awg_priv}",
]

if awg_hpk:
    lines.append(f"HeaderProtectionKey = {awg_hpk}")

lines.extend([
    f"Jc = {awg_jc}",
    f"Jmin = {awg_jmin}",
    f"Jmax = {awg_jmax}",
    f"S1 = {awg_s1}",
    f"S2 = {awg_s2}",
    f"S3 = {awg_s3}",
    f"S4 = {awg_s4}",
    f"H1 = {awg_h1}",
    f"H2 = {awg_h2}",
    f"H3 = {awg_h3}",
    f"H4 = {awg_h4}",
])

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
lines.append("")

users = []
if os.path.exists(uf):
    try:
        with open(uf, "r", encoding="utf-8") as f:
            users = json.load(f).get("users", [])
    except Exception:
        pass

for u in users:
    if u.get("status") != "active":
        continue
    u_name = u.get("name", "unknown")
    devs = u.get("devices", {})
    if not devs and u.get("awg"):
        devs = {"device-1": u["awg"]}
    for dev_name, dev_info in devs.items():
        dev_pub = dev_info.get("public_key", "")
        dev_ip = dev_info.get("ip", "10.8.0.2/32")
        dev_psk = dev_info.get("preshared_key") or awg_psk
        if dev_pub:
            lines.append("[Peer]")
            lines.append(f"# User: {u_name} (device: {dev_name})")
            lines.append(f"PublicKey = {dev_pub}")
            if dev_psk:
                lines.append(f"PresharedKey = {dev_psk}")
            lines.append(f"AllowedIPs = {dev_ip}")
            lines.append("")

with open(out, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
' "$MANIFEST_FILE" "$USERS_FILE" "$awg_conf"
    fi

    if [[ -f "$COMPOSE_FILE" ]] && command -v docker >/dev/null 2>&1; then
        local awg_cnt=""
        if docker compose -f "$COMPOSE_FILE" ps amnezia-awg2 2>/dev/null | grep -E -q "Up|running"; then
            awg_cnt="amnezia-awg2"
        elif docker compose -f "$COMPOSE_FILE" ps amneziawg 2>/dev/null | grep -E -q "Up|running"; then
            awg_cnt="amneziawg"
        fi
        if [[ -n "$awg_cnt" ]]; then
            if ! docker compose -f "$COMPOSE_FILE" exec -T "$awg_cnt" sh -c 'awg syncconf awg0 <(awg-quick strip /opt/amnezia/awg/awg0.conf)' 2>/dev/null; then
                docker compose -f "$COMPOSE_FILE" restart "$awg_cnt" 2>/dev/null || true
            fi
        fi
    fi

    return 0
}

sync_users "$@"
