#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VPN_DIR="${VPN_DIR:-/opt/vpn-installer}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
SINGBOX_IMAGE="${SINGBOX_IMAGE:-ghcr.io/sagernet/sing-box:latest}"
TELEMT_IMAGE="${TELEMT_IMAGE:-ghcr.io/telemt/telemt:latest}"
MTPROTO_DOMAIN="${MTPROTO_DOMAIN:-wb.ru}"

SKIP_ROOT_CHECK="${SKIP_ROOT_CHECK:-0}"
FORCE_NON_ROOT="${FORCE_NON_ROOT:-0}"
SKIP_OS_CHECK="${SKIP_OS_CHECK:-0}"
SKIP_DOCKER_INSTALL="${SKIP_DOCKER_INSTALL:-0}"
SKIP_CONTAINER_START="${SKIP_CONTAINER_START:-0}"

run_python() {
    if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
        python3 "$@"
    elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
        python "$@"
    else
        return 1
    fi
}

get_json_val() {
    local key="$1"
    local file="$2"
    grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" | head -n1 | sed -E 's/.*:[[:space:]]*"([^"]*)".*/\1/'
}
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

INSTALL_LOG="${INSTALL_LOG:-${VPN_DIR}/install.log}"
VERBOSE="${VERBOSE:-0}"

log_to_file() {
    local level="$1"
    shift
    local ts
    ts="$(date -u +'%Y-%m-%d %H:%M:%SZ' 2>/dev/null || date +'%Y-%m-%d %H:%M:%S')"
    if [[ -n "${INSTALL_LOG:-}" ]]; then
        mkdir -p "$(dirname "$INSTALL_LOG")" 2>/dev/null || true
        echo "[${ts}] [${level}] $*" >> "$INSTALL_LOG" 2>/dev/null || true
    fi
}

log_info() {
    log_to_file "INFO" "$*"
    echo -e "${GREEN}[+]${NC} $*"
}

log_warn() {
    log_to_file "WARN" "$*"
    echo -e "${YELLOW}[!]${NC} $*"
}

log_error() {
    log_to_file "ERROR" "$*"
    echo -e "${RED}[x]${NC} $*" >&2
}

assert_step() {
    local step_name="$1"
    local check_cmd="$2"
    local error_msg="${3:-Assertion failed for ${step_name}}"

    log_info "Asserting: ${step_name}..."
    if eval "$check_cmd" >> "${INSTALL_LOG}" 2>&1; then
        log_info "  [OK] ${step_name}"
        return 0
    else
        log_error "  [FAILED] ${step_name}"
        log_error "${error_msg}"
        echo "" >&2
        echo "==========================================================" >&2
        echo "             POST-FLIGHT ASSERTION FAILED                 " >&2
        echo "Step:        ${step_name}" >&2
        echo "Error:       ${error_msg}" >&2
        echo "Recent logs from ${INSTALL_LOG}:" >&2
        if [[ -f "$INSTALL_LOG" ]]; then
            tail -n 25 "$INSTALL_LOG" >&2 || true
        fi
        echo "==========================================================" >&2
        exit 1
    fi
}

check_root() {
    if [[ "$FORCE_NON_ROOT" == "1" ]]; then
        log_error "Root privileges required to run this installer."
        exit 1
    fi
    if [[ "$SKIP_ROOT_CHECK" == "1" ]]; then
        return 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        log_error "Root privileges required. Please execute with sudo or as root."
        exit 1
    fi
}

check_os() {
    if [[ "$SKIP_OS_CHECK" == "1" ]]; then
        return 0
    fi

    if [[ ! -f "$OS_RELEASE_FILE" ]]; then
        log_error "Unsupported OS: $OS_RELEASE_FILE not found."
        exit 1
    fi

    local os_id=""
    local version_id=""
    # shellcheck disable=SC1090
    os_id="$(grep -E '^ID=' "$OS_RELEASE_FILE" | head -n1 | cut -d'=' -f2 | tr -d '"')"
    version_id="$(grep -E '^VERSION_ID=' "$OS_RELEASE_FILE" | head -n1 | cut -d'=' -f2 | tr -d '"')"

    log_info "Detected OS: $os_id, Version: $version_id"

    local is_supported=0
    case "$os_id" in
        ubuntu)
            if [[ "$version_id" =~ ^(22\.04|24\.04) ]]; then
                is_supported=1
            fi
            ;;
        debian)
            if [[ "$version_id" =~ ^(11|12) ]]; then
                is_supported=1
            fi
            ;;
    esac

    if [[ "$is_supported" -ne 1 ]]; then
        log_error "Unsupported OS: $os_id $version_id. Supported distributions: Ubuntu 22.04/24.04, Debian 11/12."
        exit 1
    fi
}

ensure_dependencies() {
    if [[ "$SKIP_DOCKER_INSTALL" == "1" ]]; then
        return 0
    fi

    local need_docker=0
    if ! command -v docker >/dev/null 2>&1; then
        need_docker=1
    elif ! docker compose version >/dev/null 2>&1 && ! command -v docker-compose >/dev/null 2>&1; then
        need_docker=1
    fi

    if [[ "$need_docker" -eq 1 ]]; then
        log_info "Installing Docker and Docker Compose plugin..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -y
            apt-get install -y ca-certificates curl gnupg qrencode jq python3-paramiko
            curl -fsSL https://get.docker.com | sh
        else
            curl -fsSL https://get.docker.com | sh
        fi
    else
        if command -v apt-get >/dev/null 2>&1; then
            local missing_pkgs=""
            for pkg in qrencode jq python3-paramiko; do
                if ! command -v "$pkg" >/dev/null 2>&1 && ! dpkg -l "$pkg" >/dev/null 2>&1; then
                    missing_pkgs="${missing_pkgs} ${pkg}"
                fi
            done
            if [[ -n "$missing_pkgs" ]]; then
                log_info "Installing required packages:${missing_pkgs}..."
                apt-get update -y >/dev/null 2>&1 || true
                apt-get install -y $missing_pkgs >/dev/null 2>&1 || true
            fi
        fi
    fi

    # Ensure docker daemon and socket are running
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reset-failed docker docker.socket 2>/dev/null || true
        systemctl enable --now docker.socket docker.service 2>/dev/null || systemctl enable --now docker 2>/dev/null || true
    fi

    if ! command -v docker >/dev/null 2>&1; then
        log_error "Docker installation failed or docker binary missing."
        exit 1
    fi
}

setup_directories() {
    log_info "Setting up directory structure at $VPN_DIR..."
    mkdir -p "$VPN_DIR"/{bin,config,certs,templates,scripts,telemt,caddy/html,caddy/data,caddy/config,adguard/work,adguard/conf}
    chmod 700 "$VPN_DIR"

    # Copy templates, scripts and CLI
    if [[ -f "${VPN_DIR}/templates/docker-compose.yml" ]]; then
        cp -f "${VPN_DIR}/templates/docker-compose.yml" "$VPN_DIR/docker-compose.yml"
    fi

    if [[ "$REPO_ROOT" != "$VPN_DIR" ]]; then
        cp -f "${REPO_ROOT}/templates/docker-compose.yml" "$VPN_DIR/docker-compose.yml"
        cp -f "${REPO_ROOT}/templates/config.json.template" "$VPN_DIR/templates/config.json.template"
        cp -f "${REPO_ROOT}/templates/Caddyfile" "$VPN_DIR/templates/Caddyfile" 2>/dev/null || true
        cp -f "${REPO_ROOT}/templates/AdGuardHome.yaml.template" "$VPN_DIR/templates/AdGuardHome.yaml.template" 2>/dev/null || true
        cp -f "${REPO_ROOT}/templates/telemt.toml.template" "$VPN_DIR/templates/telemt.toml.template" 2>/dev/null || true
        mkdir -p "$VPN_DIR/templates/html"
        cp -rf "${REPO_ROOT}/templates/html/"* "$VPN_DIR/templates/html/" 2>/dev/null || true
        cp -f "${REPO_ROOT}/scripts/user-sync.sh" "$VPN_DIR/scripts/user-sync.sh"
        if [[ -f "${REPO_ROOT}/scripts/generate-warp-keys.py" ]]; then
            cp -f "${REPO_ROOT}/scripts/generate-warp-keys.py" "$VPN_DIR/scripts/generate-warp-keys.py"
        fi
        if [[ -f "${REPO_ROOT}/scripts/warp-watchdog.py" ]]; then
            cp -f "${REPO_ROOT}/scripts/warp-watchdog.py" "$VPN_DIR/scripts/warp-watchdog.py"
        fi
        if [[ -f "${REPO_ROOT}/templates/warp-watchdog.service" ]]; then
            cp -f "${REPO_ROOT}/templates/warp-watchdog.service" "$VPN_DIR/templates/warp-watchdog.service" 2>/dev/null || true
        fi
        if [[ -f "${REPO_ROOT}/templates/warp-watchdog.timer" ]]; then
            cp -f "${REPO_ROOT}/templates/warp-watchdog.timer" "$VPN_DIR/templates/warp-watchdog.timer" 2>/dev/null || true
        fi
        if [[ -f "${REPO_ROOT}/scripts/sub-server.py" ]]; then
            cp -f "${REPO_ROOT}/scripts/sub-server.py" "$VPN_DIR/scripts/sub-server.py"
        fi
        if [[ -f "${REPO_ROOT}/scripts/firewall-setup.sh" ]]; then
            cp -f "${REPO_ROOT}/scripts/firewall-setup.sh" "$VPN_DIR/scripts/firewall-setup.sh"
        fi
        if [[ -f "${REPO_ROOT}/scripts/baseline.sh" ]]; then
            cp -f "${REPO_ROOT}/scripts/baseline.sh" "$VPN_DIR/scripts/baseline.sh"
        fi
        if [[ -f "${REPO_ROOT}/scripts/doctor.py" ]]; then
            cp -f "${REPO_ROOT}/scripts/doctor.py" "$VPN_DIR/scripts/doctor.py"
        fi
        if [[ -f "${REPO_ROOT}/scripts/fleet-manager.py" ]]; then
            cp -f "${REPO_ROOT}/scripts/fleet-manager.py" "$VPN_DIR/scripts/fleet-manager.py"
        fi
        cp -f "${REPO_ROOT}/bin/vpn" "$VPN_DIR/bin/vpn"
    fi
    chmod 755 "$VPN_DIR/scripts/user-sync.sh" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/generate-warp-keys.py" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/warp-watchdog.py" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/sub-server.py" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/firewall-setup.sh" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/baseline.sh" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/doctor.py" 2>/dev/null || true
    chmod 755 "$VPN_DIR/scripts/fleet-manager.py" 2>/dev/null || true
    chmod 755 "$VPN_DIR/bin/vpn" 2>/dev/null || true

    # Install CLI symlink
    mkdir -p "$BIN_DIR"
    ln -sf "$VPN_DIR/bin/vpn" "$BIN_DIR/vpn"
    log_info "Installed CLI to $BIN_DIR/vpn"
}

get_warp_credentials() {
    local warp_script="${REPO_ROOT}/scripts/generate-warp-keys.py"
    if [[ ! -f "$warp_script" ]]; then
        warp_script="${VPN_DIR}/scripts/generate-warp-keys.py"
    fi

    warp_priv=""
    warp_pub=""
    warp_peer_pub=""
    warp_v4=""
    warp_v6=""
    warp_reserved=""
    warp_server=""
    warp_port=""
    warp_license_applied="false"

    if [[ -f "$warp_script" ]]; then
        log_info "Generating Cloudflare WARP registration and WireGuard keys..."
        local warp_json=""
        local warp_cmd_args=(--probe-endpoints)
        if [[ -n "${WARP_API_URL:-}" ]]; then
            warp_cmd_args+=(--api-url "$WARP_API_URL")
        fi
        if [[ -n "${WARP_LICENSE_KEY:-}" ]]; then
            warp_cmd_args+=(--license-key "$WARP_LICENSE_KEY")
        fi
        warp_json=$(run_python "$warp_script" "${warp_cmd_args[@]}" 2>/dev/null || true)
        if [[ -n "$warp_json" ]]; then
            local parsed_warp=""
            parsed_warp=$(echo "$warp_json" | run_python -c '
import json, sys
try:
    data = json.loads(sys.stdin.read())
    print(data.get("private_key", ""))
    print(data.get("public_key", ""))
    print(data.get("peer_public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="))
    print(data.get("v4", "172.16.0.2/32"))
    print(data.get("v6", "2606:4700:110:8fbb:bdf2:a2f6:a188:94d6/128"))
    print(json.dumps(data.get("reserved", [0, 0, 0])))
    print(data.get("server", "162.159.192.1"))
    print(data.get("server_port", 2408))
    print("true" if data.get("license_applied") else "false")
except Exception:
    pass
' 2>/dev/null || true)
            if [[ -n "$parsed_warp" ]]; then
                warp_priv=$(echo "$parsed_warp" | sed -n '1p')
                warp_pub=$(echo "$parsed_warp" | sed -n '2p')
                warp_peer_pub=$(echo "$parsed_warp" | sed -n '3p')
                warp_v4=$(echo "$parsed_warp" | sed -n '4p')
                warp_v6=$(echo "$parsed_warp" | sed -n '5p')
                warp_reserved=$(echo "$parsed_warp" | sed -n '6p')
                warp_server=$(echo "$parsed_warp" | sed -n '7p')
                warp_port=$(echo "$parsed_warp" | sed -n '8p')
                warp_license_applied=$(echo "$parsed_warp" | sed -n '9p')
            fi
        fi
    fi

    warp_priv="${warp_priv:-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}"
    warp_pub="${warp_pub:-bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=}"
    warp_peer_pub="${warp_peer_pub:-bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=}"
    warp_v4="${warp_v4:-172.16.0.2/32}"
    warp_v6="${warp_v6:-2606:4700:110:8fbb:bdf2:a2f6:a188:94d6/128}"
    warp_reserved="${warp_reserved:-[0, 0, 0]}"
    warp_server="${warp_server:-162.159.192.1}"
    warp_port="${warp_port:-2408}"
}

generate_mtproto_secret() {
    local domain="${1:-$MTPROTO_DOMAIN}"
    local secret=""
    secret=$(run_python -c '
import secrets, sys
domain = sys.argv[1]
domain_hex = domain.encode("utf-8").hex()
print(f"ee{secrets.token_hex(16)}{domain_hex}")
' "$domain" 2>/dev/null || true)
    if [[ -z "$secret" ]]; then
        local rand_hex dom_hex
        rand_hex=$(head -c 16 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \r\n' || echo "000102030405060708090a0b0c0d0e0f")
        dom_hex=$(printf "%s" "$domain" | od -An -tx1 2>/dev/null | tr -d ' \r\n' || echo "77622e7275")
        secret="ee${rand_hex}${dom_hex}"
    fi
    echo "$secret"
}

generate_crypto_keys() {
    local manifest_file="$VPN_DIR/manifest.json"
    local vpn_domain="${VPN_DOMAIN:-${SERVER_DOMAIN:-}}"
    if [[ -f "$manifest_file" ]]; then
        if [[ -n "$vpn_domain" ]]; then
            run_python -c '
import json, sys
mf, d = sys.argv[1], sys.argv[2]
try:
    with open(mf, "r", encoding="utf-8") as f:
        m = json.load(f)
    if "server" not in m:
        m["server"] = {}
    m["server"]["domain"] = d
    if "protocols" in m and "vless_reality" in m["protocols"]:
        m["protocols"]["vless_reality"]["sni"] = d
        m["protocols"]["vless_reality"]["handshake"] = {
            "server": "127.0.0.1",
            "server_port": 8444
        }
    with open(mf, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=2)
except Exception:
    pass
' "$manifest_file" "$vpn_domain" 2>/dev/null || true
        fi
        local has_warp=""
        has_warp=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if m.get('protocols',{}).get('warp') else 'no')" 2>/dev/null || echo "no")
        if [[ "$has_warp" != "yes" ]]; then
            log_info "Manifest exists at $manifest_file but lacks WARP. Generating WARP credentials..."
            local warp_priv="" warp_pub="" warp_peer_pub="" warp_v4="" warp_v6="" warp_reserved="" warp_server="" warp_port=""
            get_warp_credentials
            run_python -c '
import json, sys
manifest_file = sys.argv[1]
with open(manifest_file, "r", encoding="utf-8") as f:
    m = json.load(f)
if "protocols" not in m:
    m["protocols"] = {}
m["protocols"]["warp"] = {
    "enabled": True,
    "private_key": sys.argv[2],
    "public_key": sys.argv[3],
    "peer_public_key": sys.argv[4],
    "local_address": [sys.argv[5], sys.argv[6]],
    "reserved": json.loads(sys.argv[7]),
    "server": sys.argv[8],
    "server_port": int(sys.argv[9])
}
with open(manifest_file, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
' "$manifest_file" "$warp_priv" "$warp_pub" "$warp_peer_pub" "$warp_v4" "$warp_v6" "$warp_reserved" "$warp_server" "$warp_port"
            log_info "Saved WARP credentials to $manifest_file"
        fi

        # Synchronize protocol enable/disable flags if explicit or profile was set
        local sync_awg="true"
        if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
            sync_awg="false"
        fi
        local sync_mtp="true"
        if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
            sync_mtp="false"
        fi

        run_python -c '
import json, sys
mf, awg_en, mtp_en, explicit_awg, explicit_mtp = sys.argv[1], (sys.argv[2] == "true"), (sys.argv[3] == "true"), (sys.argv[4] == "1"), (sys.argv[5] == "1")
try:
    with open(mf, "r", encoding="utf-8") as f:
        m = json.load(f)
    if "protocols" in m:
        if explicit_awg and "amneziawg" in m["protocols"]:
            m["protocols"]["amneziawg"]["enabled"] = awg_en
        if explicit_mtp and "mtproto" in m["protocols"]:
            m["protocols"]["mtproto"]["enabled"] = mtp_en
    with open(mf, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=2)
except Exception:
    pass
' "$manifest_file" "$sync_awg" "$sync_mtp" "${explicit_amnezia:-0}" "${explicit_mtproto:-0}" 2>/dev/null || true

        local has_mtproto=""
        has_mtproto=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if m.get('protocols',{}).get('mtproto') else 'no')" 2>/dev/null || echo "no")
        if [[ "$has_mtproto" != "yes" ]]; then
            log_info "Manifest lacks MTProto. Generating MTProto Fake-TLS secret..."
            local mtg_secret
            mtg_secret=$(generate_mtproto_secret "$MTPROTO_DOMAIN")
            run_python -c '
import json, sys
manifest_file, secret, domain = sys.argv[1], sys.argv[2], sys.argv[3]
with open(manifest_file, "r", encoding="utf-8") as f:
    m = json.load(f)
if "protocols" not in m:
    m["protocols"] = {}
m["protocols"]["mtproto"] = {
    "enabled": True,
    "port": 8443,
    "secret": secret,
    "domain": domain
}
with open(manifest_file, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
' "$manifest_file" "$mtg_secret" "$MTPROTO_DOMAIN"
            log_info "Saved MTProto credentials to $manifest_file"
        fi

        local has_awg_v31=""
        has_awg_v31=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if m.get('protocols',{}).get('amneziawg',{}).get('header_protection_key') else 'no')" 2>/dev/null || echo "no")
        if [[ "$has_awg_v31" != "yes" ]]; then
            log_info "Manifest lacks AmneziaWG 3.1 parameters. Upgrading AmneziaWG to 3.1 Transport Protection..."
            run_python -c '
import json, sys, secrets, base64
manifest_file = sys.argv[1]
with open(manifest_file, "r", encoding="utf-8") as f:
    m = json.load(f)

awg = m.setdefault("protocols", {}).setdefault("amneziawg", {})
awg["enabled"] = True
awg["version"] = "3.1"
awg.setdefault("port", 48291)

if not awg.get("private_key") or not awg.get("public_key"):
    try:
        from cryptography.hazmat.primitives.asymmetric import x25519
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key()
        awg["private_key"] = base64.b64encode(priv.private_bytes_raw()).decode()
        awg["public_key"] = base64.b64encode(pub.public_bytes_raw()).decode()
    except Exception:
        awg["private_key"] = base64.b64encode(secrets.token_bytes(32)).decode()
        awg["public_key"] = base64.b64encode(secrets.token_bytes(32)).decode()

if not awg.get("header_protection_key"):
    awg["header_protection_key"] = base64.b64encode(secrets.token_bytes(32)).decode()
if not awg.get("preshared_key"):
    awg["preshared_key"] = base64.b64encode(secrets.token_bytes(32)).decode()

awg["s1"] = awg.get("s1", secrets.randbelow(30) + 15)
awg["s2"] = awg.get("s2", secrets.randbelow(30) + 15)
if awg["s1"] < 12: awg["s1"] = 15
if awg["s2"] < 12: awg["s2"] = 15
awg["s3"] = awg.get("s3", secrets.randbelow(30) + 15)
awg["s4"] = awg.get("s4", secrets.randbelow(30) + 15)

awg["h1"] = 1
awg["h2"] = 2
awg["h3"] = 3
awg["h4"] = 4

awg["jc"] = awg.get("jc", 5)
awg["jmin"] = awg.get("jmin", 10)
awg["jmax"] = awg.get("jmax", 50)
awg["rekey_after_time"] = awg.get("rekey_after_time", "100-120")
awg["rekey_timeout"] = awg.get("rekey_timeout", "3-7")
awg["reject_after_time"] = awg.get("reject_after_time", "150-180")
awg["keepalive_timeout"] = awg.get("keepalive_timeout", "5-15")
awg["max_handshake_attempts"] = awg.get("max_handshake_attempts", "15-20")
awg["random_trailers"] = True
awg["disable_cookies"] = True
awg["i1"] = awg.get("i1", "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>")

with open(manifest_file, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)

import os
users_file = os.path.join(os.path.dirname(manifest_file), "users.json")
if os.path.exists(users_file):
    try:
        with open(users_file, "r", encoding="utf-8") as uf:
            udata = json.load(uf)
        modified = False
        node_psk = awg.get("preshared_key", "")
        for u in udata.get("users", []):
            devs = u.setdefault("devices", {})
            if "awg" in u and isinstance(u["awg"], dict) and not u["awg"].get("preshared_key"):
                u["awg"]["preshared_key"] = base64.b64encode(secrets.token_bytes(32)).decode()
                modified = True
            for d in devs.values():
                if isinstance(d, dict) and not d.get("preshared_key"):
                    d["preshared_key"] = base64.b64encode(secrets.token_bytes(32)).decode()
                    modified = True
        if modified:
            with open(users_file, "w", encoding="utf-8") as uf:
                json.dump(udata, uf, indent=2)
    except Exception:
        pass
' "$manifest_file"
            log_info "Saved AmneziaWG 3.1 parameters to $manifest_file"
        fi

        local has_sub=""
        has_sub=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if 'subscription' in m else 'no')" 2>/dev/null || echo "no")
        local req_sub_enabled="false"
        if [[ "${ENABLE_SUB_WEB:-0}" == "1" || "${VPN_ENABLE_SUB_WEB:-0}" == "1" ]]; then
            req_sub_enabled="true"
        fi
        if [[ "$has_sub" != "yes" || "$req_sub_enabled" == "true" ]]; then
            run_python -c '
import json, sys
manifest_file = sys.argv[1]
sub_req = (sys.argv[2] == "true")
with open(manifest_file, "r", encoding="utf-8") as f:
    m = json.load(f)
m["subscription"] = {
    "enabled": sub_req or m.get("subscription", {}).get("enabled", False),
    "port": 8088
}
with open(manifest_file, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
' "$manifest_file" "$req_sub_enabled"
        fi

        local has_adguard=""
        has_adguard=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if 'adguard' in m else 'no')" 2>/dev/null || echo "no")
        local req_adguard_enabled="false"
        if [[ "${ENABLE_ADGUARD:-0}" == "1" || "${VPN_ENABLE_ADGUARD:-0}" == "1" ]]; then
            req_adguard_enabled="true"
        fi
        local req_filtering="true"
        if [[ "${ADGUARD_FILTERING:-1}" == "0" ]]; then
            req_filtering="false"
        fi
        if [[ "$has_adguard" != "yes" || "$req_adguard_enabled" == "true" ]]; then
            run_python -c '
import json, sys, secrets
manifest_file = sys.argv[1]
adguard_req = (sys.argv[2] == "true")
filtering_req = (sys.argv[3] == "true")
with open(manifest_file, "r", encoding="utf-8") as f:
    m = json.load(f)
existing_adg = m.get("adguard", {})
was_enabled = existing_adg.get("enabled", False)
is_en = adguard_req or was_enabled
pwd = existing_adg.get("password") or secrets.token_urlsafe(12)
domain = m.get("server", {}).get("domain") or m.get("server", {}).get("ipv4", "127.0.0.1")
filt = filtering_req if adguard_req else existing_adg.get("filtering", True)
m["dns"] = {
    "engine": "adguard" if is_en else "singbox",
    "filtering": filt
}
m["adguard"] = {
    "enabled": is_en,
    "filtering": filt,
    "web_url": "http://127.0.0.1:3000",
    "tunnel_url": "http://10.8.0.1:3000",
    "doh_url": f"https://{domain}/dns-query",
    "username": "admin",
    "password": pwd
}
with open(manifest_file, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
' "$manifest_file" "$req_adguard_enabled" "$req_filtering"
        fi

        local has_stls=""
        has_stls=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('yes' if m.get('protocols',{}).get('shadowtls') else 'no')" 2>/dev/null || echo "no")
        if [[ "$has_stls" != "yes" ]]; then
            log_info "Manifest lacks ShadowTLS. Generating ShadowTLS v3 credentials..."
            local stls_pwd="" ss_key=""
            stls_pwd=$(run_python -c 'import secrets; print(secrets.token_urlsafe(16))' 2>/dev/null || openssl rand -hex 16)
            ss_key=$(run_python -c 'import secrets, base64; print(base64.b64encode(secrets.token_bytes(16)).decode())' 2>/dev/null || openssl rand -base64 16)
            run_python -c '
import json, sys
manifest_file = sys.argv[1]
pwd = sys.argv[2]
key = sys.argv[3]
try:
    with open(manifest_file, "r", encoding="utf-8") as f:
        m = json.load(f)
    m.setdefault("protocols", {})["shadowtls"] = {
        "enabled": True,
        "port": 2083,
        "version": 3,
        "decoy_sni": "gateway.icloud.com",
        "password": pwd,
        "ss_method": "2022-blake3-aes-128-gcm",
        "ss_key": key
    }
    with open(manifest_file, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=2)
except Exception:
    pass
' "$manifest_file" "$stls_pwd" "$ss_key" 2>/dev/null || true
        fi

        log_info "Manifest verified at $manifest_file, skipping core key generation."
        return 0
    fi

    log_info "Generating cryptographic keys for Reality and node..."

    # Node UUID
    local node_uuid=""
    if command -v sing-box >/dev/null 2>&1; then
        node_uuid=$(sing-box generate uuid 2>/dev/null || true)
    fi
    if [[ -z "$node_uuid" ]] && command -v uuidgen >/dev/null 2>&1; then
        node_uuid=$(uuidgen | tr '[:upper:]' '[:lower:]' || true)
    fi
    if [[ -z "$node_uuid" ]]; then
        node_uuid=$(run_python -c 'import uuid; print(uuid.uuid4())' 2>/dev/null || true)
    fi
    if [[ -z "$node_uuid" ]] && [[ -f /proc/sys/kernel/random/uuid ]]; then
        node_uuid=$(cat /proc/sys/kernel/random/uuid || true)
    fi
    if [[ -z "$node_uuid" ]]; then
        node_uuid=$(od -x /dev/urandom 2>/dev/null | head -1 | awk '{OFS="-"; print $2$3,$4,$5,$6,$7$8$9}' || true)
    fi
    if [[ -z "$node_uuid" ]]; then
        node_uuid="e0a75d9e-29f1-4db4-bb14-e0c1f516a5b3"
    fi

    # Reality Keypair
    local priv_key=""
    local pub_key=""
    local keypair_out=""

    if command -v sing-box >/dev/null 2>&1; then
        keypair_out=$(sing-box generate reality-keypair 2>/dev/null || true)
    fi
    if [[ -z "$keypair_out" ]] && command -v docker >/dev/null 2>&1; then
        keypair_out=$(docker run --rm "$SINGBOX_IMAGE" generate reality-keypair 2>/dev/null || true)
    fi

    if [[ -n "$keypair_out" ]]; then
        priv_key=$(echo "$keypair_out" | grep -i 'PrivateKey:' | awk '{print $2}' | tr -d '\r\n')
        pub_key=$(echo "$keypair_out" | grep -i 'PublicKey:' | awk '{print $2}' | tr -d '\r\n')
    fi

    # Fallback key generation if docker/sing-box not available during unit tests
    if [[ -z "$priv_key" || -z "$pub_key" ]]; then
        local py_keys=""
        py_keys=$(run_python -c '
import base64
try:
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b = priv.private_bytes(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw, encryption_algorithm=serialization.NoEncryption())
    pub_b = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    print(base64.urlsafe_b64encode(priv_b).decode().rstrip("=") + " " + base64.urlsafe_b64encode(pub_b).decode().rstrip("="))
except Exception:
    import secrets
    p1 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    p2 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    print(p1 + " " + p2)
' 2>/dev/null || true)
        if [[ -n "$py_keys" ]]; then
            priv_key=$(echo "$py_keys" | awk '{print $1}')
            pub_key=$(echo "$py_keys" | awk '{print $2}')
        fi
    fi

    if [[ -z "$priv_key" || -z "$pub_key" ]]; then
        priv_key=$(head -c 32 /dev/urandom 2>/dev/null | base64 | tr '+/' '-_' | tr -d '=\r\n' || echo "uHnwBnsTXhS5jWwzEtc_WTvZGp50EL7j9eK_rcX0mXA")
        pub_key=$(head -c 32 /dev/urandom 2>/dev/null | base64 | tr '+/' '-_' | tr -d '=\r\n' || echo "8LkMiKb-zjDMuTw_HJaL0DuxoQXK2_5x6KGOrfZFghk")
    fi

    # Short ID (8 bytes = 16 hex characters)
    local short_id=""
    if command -v sing-box >/dev/null 2>&1; then
        short_id=$(sing-box generate rand --hex 8 2>/dev/null || true)
    fi
    if [[ -z "$short_id" ]] && command -v openssl >/dev/null 2>&1; then
        short_id=$(openssl rand -hex 8 2>/dev/null || true)
    fi
    if [[ -z "$short_id" ]]; then
        short_id=$(run_python -c 'import secrets; print(secrets.token_hex(8))' 2>/dev/null || true)
    fi
    if [[ -z "$short_id" ]]; then
        short_id=$(head -c 8 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \r\n' || echo "0123456789abcdef")
    fi

    # Hysteria 2 passwords
    local hy2_pwd=""
    local hy2_obfs=""
    if command -v openssl >/dev/null 2>&1; then
        hy2_pwd=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 24 || true)
        hy2_obfs=$(openssl rand -base64 12 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16 || true)
    fi
    if [[ -z "$hy2_pwd" ]]; then
        hy2_pwd=$(run_python -c 'import secrets; print(secrets.token_urlsafe(18))' 2>/dev/null || true)
        hy2_obfs=$(run_python -c 'import secrets; print(secrets.token_urlsafe(12))' 2>/dev/null || true)
    fi
    if [[ -z "$hy2_pwd" ]]; then
        hy2_pwd="hy2pwd$(date +%s%N 2>/dev/null || date +%s)"
        hy2_obfs="obfs$(date +%s%N 2>/dev/null || date +%s)"
    fi

    # ShadowTLS v3 and Shadowsocks-2022 credentials
    local stls_pwd=""
    local ss_key=""
    if [[ -f "$VPN_DIR/manifest.json" ]]; then
        stls_pwd=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print(m.get('protocols', {}).get('shadowtls', {}).get('password', ''))" 2>/dev/null || true)
        ss_key=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print(m.get('protocols', {}).get('shadowtls', {}).get('ss_key', ''))" 2>/dev/null || true)
    fi
    if [[ -z "$stls_pwd" ]]; then
        stls_pwd=$(run_python -c 'import secrets; print(secrets.token_urlsafe(16))' 2>/dev/null || (command -v openssl >/dev/null 2>&1 && openssl rand -hex 16) || echo "stls$(date +%s%N)")
    fi
    if [[ -z "$ss_key" ]]; then
        ss_key=$(run_python -c 'import secrets, base64; print(base64.b64encode(secrets.token_bytes(16)).decode())' 2>/dev/null || (command -v openssl >/dev/null 2>&1 && openssl rand -base64 16) || echo "AAAAAAAAAAAAAAAAAAAAAA==")
    fi

    # Cloudflare WARP Egress Keypair and Registration
    local warp_priv="" warp_pub="" warp_peer_pub="" warp_v4="" warp_v6="" warp_reserved="" warp_server="" warp_port=""
    get_warp_credentials

    # Detect public IP
    local server_ip="${SERVER_IP:-}"
    if [[ -z "$server_ip" ]]; then
        server_ip=$(curl -s4 --max-time 3 https://api.ipify.org 2>/dev/null || \
                    curl -s4 --max-time 3 https://ifconfig.me 2>/dev/null || \
                    curl -s4 --max-time 3 https://icanhazip.com 2>/dev/null || \
                    echo "127.0.0.1")
    fi

    local sni="${VPN_SNI:-gateway.icloud.com}"
    local handshake_server="${sni}"
    local handshake_port=443
    if [[ -n "$vpn_domain" ]]; then
        sni="$vpn_domain"
        handshake_server="127.0.0.1"
        handshake_port=8444
    fi
    local created_at
    created_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "2026-11-10T10:00:00Z")

    local mtg_secret
    mtg_secret=$(generate_mtproto_secret "$MTPROTO_DOMAIN")

    local sub_enabled="false"
    if [[ "${ENABLE_SUB_WEB:-0}" == "1" || "${VPN_ENABLE_SUB_WEB:-0}" == "1" ]]; then
        sub_enabled="true"
    fi

    local awg_enabled="true"
    if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
        awg_enabled="false"
    fi

    local mtproto_enabled="true"
    if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
        mtproto_enabled="false"
    fi

    local adguard_enabled="false"
    if [[ "${ENABLE_ADGUARD:-0}" == "1" || "${VPN_ENABLE_ADGUARD:-0}" == "1" ]]; then
        adguard_enabled="true"
    fi
    local adguard_filt="true"
    if [[ "${ADGUARD_FILTERING:-1}" == "0" ]]; then
        adguard_filt="false"
    fi
    local dns_engine="singbox"
    if [[ "$adguard_enabled" == "true" ]]; then
        dns_engine="adguard"
    fi
    local adguard_pwd
    adguard_pwd=$(run_python -c 'import secrets; print(secrets.token_urlsafe(12))' 2>/dev/null || echo "vpn-admin-pass")

    local awg_vals
    awg_vals=$(run_python -c '
import secrets, base64
try:
    from cryptography.hazmat.primitives.asymmetric import x25519
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = base64.b64encode(priv.private_bytes_raw()).decode()
    pub_b64 = base64.b64encode(pub.public_bytes_raw()).decode()
except Exception:
    priv_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
    pub_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
hpk = base64.b64encode(secrets.token_bytes(32)).decode()
psk = base64.b64encode(secrets.token_bytes(32)).decode()
# AWG 3.1: H1..H4 are 1, 2, 3, 4 for compatibility with HeaderProtectionKey
h1, h2, h3, h4 = 1, 2, 3, 4
jc = secrets.randbelow(5) + 4
s1 = secrets.randbelow(30) + 15
s2 = secrets.randbelow(30) + 15
s3 = secrets.randbelow(30) + 15
s4 = secrets.randbelow(30) + 15
print(f"{priv_b64} {pub_b64} {hpk} {psk} {h1} {h2} {h3} {h4} {jc} 10 50 {s1} {s2} {s3} {s4}")
')
    local awg_priv awg_pub awg_hpk awg_psk awg_h1 awg_h2 awg_h3 awg_h4 awg_jc awg_jmin awg_jmax awg_s1 awg_s2 awg_s3 awg_s4
    read -r awg_priv awg_pub awg_hpk awg_psk awg_h1 awg_h2 awg_h3 awg_h4 awg_jc awg_jmin awg_jmax awg_s1 awg_s2 awg_s3 awg_s4 <<< "$awg_vals"

    local warp_enabled="true"
    if [[ "$WARP_PROFILE" == "disabled" ]]; then
        warp_enabled="false"
    fi
    local block_torrents_bool="true"
    if [[ "$BLOCK_TORRENTS" == "0" || "$BLOCK_TORRENTS" == "false" ]]; then
        block_torrents_bool="false"
    fi

    cat << EOF > "$manifest_file"
{
  "version": "1.0.0",
  "created_at": "${created_at}",
  "node_uuid": "${node_uuid}",
  "server": {
    "ipv4": "${server_ip}",
    "ipv6": "",
    "domain": "${vpn_domain}"
  },
  "protocols": {
    "vless_reality": {
      "enabled": true,
      "port": 443,
      "sni": "${sni}",
      "handshake": {
        "server": "${handshake_server}",
        "server_port": ${handshake_port}
      },
      "private_key": "${priv_key}",
      "public_key": "${pub_key}",
      "short_id": "${short_id}",
      "short_ids": [
        "${short_id}"
      ]
    },
    "hysteria2": {
      "enabled": true,
      "port": 443,
      "password": "${hy2_pwd}",
      "obfs_password": "${hy2_obfs}"
    },
    "warp": {
      "enabled": ${warp_enabled},
      "profile": "${WARP_PROFILE}",
      "private_key": "${warp_priv}",
      "public_key": "${warp_pub}",
      "peer_public_key": "${warp_peer_pub}",
      "local_address": [
        "${warp_v4}",
        "${warp_v6}"
      ],
      "reserved": ${warp_reserved},
      "server": "${warp_server}",
      "server_port": ${warp_port},
      "license_applied": ${warp_license_applied:-false}
    },
    "mtproto": {
      "enabled": ${mtproto_enabled},
      "port": 8443,
      "secret": "${mtg_secret}",
      "domain": "${MTPROTO_DOMAIN}"
    },
    "tuic": {
      "enabled": true,
      "port": 8443,
      "congestion_control": "bbr"
    },
    "shadowtls": {
      "enabled": true,
      "port": 2083,
      "version": 3,
      "decoy_sni": "gateway.icloud.com",
      "password": "${stls_pwd}",
      "ss_method": "2022-blake3-aes-128-gcm",
      "ss_key": "${ss_key}"
    },
    "amneziawg": {
      "enabled": ${awg_enabled},
      "version": "3.1",
      "port": 48291,
      "private_key": "${awg_priv}",
      "public_key": "${awg_pub}",
      "header_protection_key": "${awg_hpk}",
      "preshared_key": "${awg_psk}",
      "jc": ${awg_jc},
      "jmin": ${awg_jmin},
      "jmax": ${awg_jmax},
      "s1": ${awg_s1},
      "s2": ${awg_s2},
      "s3": ${awg_s3},
      "s4": ${awg_s4},
      "h1": ${awg_h1},
      "h2": ${awg_h2},
      "h3": ${awg_h3},
      "h4": ${awg_h4},
      "rekey_after_time": "100-120",
      "rekey_timeout": "3-7",
      "reject_after_time": "150-180",
      "keepalive_timeout": "5-15",
      "max_handshake_attempts": "15-20",
      "random_trailers": true,
      "disable_cookies": true,
      "i1": "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
    }
  },
  "dns": {
    "engine": "${dns_engine}",
    "filtering": ${adguard_filt}
  },
  "subscription": {
    "enabled": ${sub_enabled},
    "port": 8088
  },
  "adguard": {
    "enabled": ${adguard_enabled},
    "filtering": ${adguard_filt},
    "web_url": "http://127.0.0.1:3000",
    "tunnel_url": "http://10.8.0.1:3000",
    "doh_url": "https://${vpn_domain:-$server_ip}/dns-query",
    "username": "admin",
    "password": "${adguard_pwd}"
  },
  "security": {
    "block_torrents": ${block_torrents_bool}
  }
}
EOF
    chmod 600 "$manifest_file"
    log_info "Saved node manifest to $manifest_file"
}

setup_tls_certificates() {
    local cert_file="$VPN_DIR/certs/fullchain.pem"
    local key_file="$VPN_DIR/certs/privkey.pem"

    if [[ ! -f "$cert_file" || ! -f "$key_file" ]]; then
        log_info "Generating initial self-signed TLS certificates for Hysteria 2..."
        mkdir -p "$VPN_DIR/certs"
        local subj_val="/CN=vpn-installer-node"
        if [[ -n "${MSYSTEM:-}" || "${OSTYPE:-}" == "msys" ]]; then
            subj_val="//CN=vpn-installer-node"
        fi
        if command -v openssl >/dev/null 2>&1; then
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
                -keyout "$key_file" \
                -out "$cert_file" \
                -days 3650 \
                -subj "$subj_val" >/dev/null 2>&1 || \
            openssl req -x509 -newkey rsa:2048 -nodes \
                -keyout "$key_file" \
                -out "$cert_file" \
                -days 3650 \
                -subj "$subj_val" >/dev/null 2>&1 || true
            chmod 600 "$key_file"
        else
            touch "$key_file" "$cert_file"
        fi
    fi

    local cert_fingerprint=""
    if [[ -f "$cert_file" ]] && command -v openssl >/dev/null 2>&1; then
        cert_fingerprint=$(openssl x509 -in "$cert_file" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]' | tr -d ' \r\n')
    fi
    if [[ -n "$cert_fingerprint" && -f "$VPN_DIR/manifest.json" ]]; then
        run_python -c "
import json
try:
    with open('$VPN_DIR/manifest.json', 'r', encoding='utf-8') as f:
        data = json.load(f)
    data.setdefault('protocols', {}).setdefault('hysteria2', {})['pin_sha256'] = '$cert_fingerprint'
    with open('$VPN_DIR/manifest.json', 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
except Exception:
    pass
" 2>/dev/null || true
    fi
}

setup_caddy_decoy() {
    log_info "Configuring Caddy decoy website and Let's Encrypt automation..."
    mkdir -p "$VPN_DIR/caddy/html" "$VPN_DIR/caddy/data" "$VPN_DIR/caddy/config"

    # Copy decoy static content
    if [[ -d "${REPO_ROOT}/templates/html" ]]; then
        cp -rf "${REPO_ROOT}/templates/html/"* "$VPN_DIR/caddy/html/"
    elif [[ -d "${VPN_DIR}/templates/html" ]]; then
        cp -rf "${VPN_DIR}/templates/html/"* "$VPN_DIR/caddy/html/"
    fi

    local vpn_domain="${VPN_DOMAIN:-${SERVER_DOMAIN:-}}"
    if [[ -z "$vpn_domain" && -f "$VPN_DIR/manifest.json" ]]; then
        vpn_domain=$(get_json_val "domain" "$VPN_DIR/manifest.json" || true)
    fi

    local caddyfile_target="$VPN_DIR/caddy/Caddyfile"
    if [[ -n "$vpn_domain" ]]; then
        cat << EOF > "$caddyfile_target"
{
    admin off
    http_port 80
    https_port 8444
    default_sni localhost
}

(security_headers) {
    header {
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
        Referrer-Policy "strict-origin-when-cross-origin"
        X-XSS-Protection "1; mode=block"
    }
}

${vpn_domain}:8444 {
    tls {
        issuer acme {
            challenges http
        }
    }
    import security_headers
    root * /usr/share/caddy
    file_server
}

localhost:8444, :8444 {
    tls internal
    import security_headers
    root * /usr/share/caddy
    file_server
}

:80 {
    import security_headers
    root * /usr/share/caddy
    file_server
}
EOF
    else
        if [[ -f "${REPO_ROOT}/templates/Caddyfile" ]]; then
            cp -f "${REPO_ROOT}/templates/Caddyfile" "$caddyfile_target"
        elif [[ -f "${VPN_DIR}/templates/Caddyfile" ]]; then
            cp -f "${VPN_DIR}/templates/Caddyfile" "$caddyfile_target"
        else
            cat << EOF > "$caddyfile_target"
{
    admin off
    http_port 80
    https_port 8444
    default_sni localhost
}

(security_headers) {
    header {
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
        Referrer-Policy "strict-origin-when-cross-origin"
        X-XSS-Protection "1; mode=block"
    }
}

localhost:8444, :8444 {
    tls internal
    import security_headers
    root * /usr/share/caddy
    file_server
}

:80 {
    import security_headers
    root * /usr/share/caddy
    file_server
}
EOF
        fi
    fi
}

setup_mtproto() {
    local manifest_file="$VPN_DIR/manifest.json"
    local mtproto_en="true"
    if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
        mtproto_en="false"
    elif [[ -f "$manifest_file" ]]; then
        mtproto_en=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('true' if m.get('protocols',{}).get('mtproto',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    if [[ "$mtproto_en" != "true" ]]; then
        log_info "MTProto proxy is disabled by installation profile. Skipping configuration."
        return 0
    fi

    log_info "Configuring MTProto Proxy (Telemt v3)..."
    local mtp_secret=""
    local mtp_domain=""
    local mtp_port="8443"
    if [[ -f "$manifest_file" ]]; then
        mtp_secret=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('mtproto',{}).get('secret',''))" 2>/dev/null || true)
        mtp_domain=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('mtproto',{}).get('domain',''))" 2>/dev/null || true)
        mtp_port=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('mtproto',{}).get('port', 8443))" 2>/dev/null || echo "8443")
    fi
    if [[ -z "$mtp_domain" ]]; then
        mtp_domain="$MTPROTO_DOMAIN"
    fi
    if [[ -z "$mtp_secret" ]]; then
        mtp_secret=$(generate_mtproto_secret "$mtp_domain")
    fi

    local template_file=""
    if [[ -f "${VPN_DIR}/templates/telemt.toml.template" ]]; then
        template_file="${VPN_DIR}/templates/telemt.toml.template"
    elif [[ -f "${REPO_ROOT}/templates/telemt.toml.template" ]]; then
        template_file="${REPO_ROOT}/templates/telemt.toml.template"
    fi

    mkdir -p "$VPN_DIR/telemt"
    chmod 755 "$VPN_DIR/telemt"
    local conf_file="$VPN_DIR/telemt/config.toml"

    run_python -c '
import sys

manifest_file, template_path, conf_path, default_secret, default_domain, default_port = sys.argv[1:7]
secret = default_secret
domain = default_domain
port = str(default_port)

try:
    with open(manifest_file, "r", encoding="utf-8") as f:
        import json
        m = json.load(f)
        proto = m.get("protocols", {}).get("mtproto", {})
        secret = proto.get("secret") or secret
        domain = proto.get("domain") or domain
        port = str(proto.get("port") or port)
except Exception:
    pass

raw_secret = secret
if raw_secret.startswith("ee") and len(raw_secret) >= 34:
    raw_secret = raw_secret[2:34]
elif len(raw_secret) > 32:
    raw_secret = raw_secret[:32]

content = ""
if template_path:
    try:
        with open(template_path, "r", encoding="utf-8") as tf:
            content = tf.read()
    except Exception:
        content = ""

if not content:
    content = """[general]
use_middle_proxy = true
log_level = "normal"

[general.modes]
classic = false
secure = false
tls = true

[general.links]
show = "*"
public_port = __PORT__

[server]
port = __PORT__

[server.api]
enabled = false

[[server.listeners]]
ip = "0.0.0.0"

[censorship]
tls_domain = "__DOMAIN__"
mask = true
tls_emulation = false

[access.users]
tguser = "__RAW_SECRET__"
"""

content = content.replace("__PORT__", port)
content = content.replace("__DOMAIN__", domain)
content = content.replace("__RAW_SECRET__", raw_secret)

with open(conf_path, "w", encoding="utf-8") as f:
    f.write(content)
' "$manifest_file" "$template_file" "$conf_file" "$mtp_secret" "$mtp_domain" "$mtp_port"

    chmod 644 "$conf_file"
    log_info "Rendered Telemt configuration to $conf_file (domain: $mtp_domain, port: $mtp_port)"

    local env_file="$VPN_DIR/.env"
    if [[ -f "$env_file" ]]; then
        sed -i.bak "/^MTG_/d" "$env_file" 2>/dev/null && rm -f "${env_file}.bak"
    fi
}

setup_compose_env() {
    local env_file="$VPN_DIR/.env"
    local active_profiles=()

    local awg_en="true"
    if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
        awg_en="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        awg_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('amneziawg',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local mtp_en="true"
    if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
        mtp_en="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        mtp_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('mtproto',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local adg_en="false"
    if [[ "$ENABLE_ADGUARD" == "1" || "$ENABLE_ADGUARD" == "true" ]]; then
        adg_en="true"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        adg_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('adguard',{}).get('enabled') else 'false')" 2>/dev/null || echo "false")
    fi

    if [[ "$awg_en" == "true" ]]; then
        active_profiles+=("amnezia")
        active_profiles+=("full")
    fi
    if [[ "$mtp_en" == "true" ]]; then
        active_profiles+=("mtproto")
        if [[ ! " ${active_profiles[*]} " =~ " full " ]]; then
            active_profiles+=("full")
        fi
    fi
    if [[ "$adg_en" == "true" ]]; then
        active_profiles+=("adguard")
        if [[ "$awg_en" != "true" && "$mtp_en" != "true" ]]; then
            active_profiles+=("singbox-adguard")
        fi
    fi

    local prof_str
    prof_str=$(printf "%s\n" "${active_profiles[@]}" | sort -u | tr '\n' ',' | sed 's/,$//')

    touch "$env_file"
    if grep -q "^COMPOSE_PROFILES=" "$env_file" 2>/dev/null; then
        sed -i.bak "s|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=${prof_str}|" "$env_file" && rm -f "${env_file}.bak"
    else
        echo "COMPOSE_PROFILES=${prof_str}" >> "$env_file"
    fi
    chmod 600 "$env_file" 2>/dev/null || true
}

setup_adguard() {
    local enabled="false"
    if [[ "${ENABLE_ADGUARD:-0}" == "1" || "${VPN_ENABLE_ADGUARD:-0}" == "1" ]]; then
        enabled="true"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        local adg_en
        adg_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('adguard', {}).get('enabled') else 'false')" 2>/dev/null || echo "false")
        if [[ "$adg_en" == "true" ]]; then
            enabled="true"
        fi
    fi

    if [[ "$enabled" != "true" ]]; then
        return 0
    fi

    log_info "Configuring AdGuard Home DNS and DoH..."
    mkdir -p "$VPN_DIR/adguard/work" "$VPN_DIR/adguard/conf"

    local template_file=""
    if [[ -f "${VPN_DIR}/templates/AdGuardHome.yaml.template" ]]; then
        template_file="${VPN_DIR}/templates/AdGuardHome.yaml.template"
    elif [[ -f "${REPO_ROOT}/templates/AdGuardHome.yaml.template" ]]; then
        template_file="${REPO_ROOT}/templates/AdGuardHome.yaml.template"
    fi

    local conf_file="$VPN_DIR/adguard/conf/AdGuardHome.yaml"
    if [[ -f "$template_file" ]]; then
        local adg_pwd=""
        local filt_val="true"
        if [[ -f "$VPN_DIR/manifest.json" ]]; then
            adg_pwd=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print(m.get('adguard', {}).get('password', ''))" 2>/dev/null || echo "")
            filt_val=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('adguard', {}).get('filtering', True) else 'false')" 2>/dev/null || echo "true")
        fi
        if [[ "${ADGUARD_FILTERING:-1}" == "0" ]]; then
            filt_val="false"
        fi
        if [[ -z "$adg_pwd" ]]; then
            adg_pwd="admin-secret-pass"
        fi

        local awg_is_active="false"
        if [[ -f "$VPN_DIR/manifest.json" ]]; then
            awg_is_active=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols', {}).get('amneziawg', {}).get('enabled', False) else 'false')" 2>/dev/null || echo "false")
        fi

        run_python -c '
import sys
template_path = sys.argv[1]
conf_path = sys.argv[2]
pwd = sys.argv[3]
protection_val = sys.argv[4]
awg_active = (sys.argv[5].lower() == "true") if len(sys.argv) > 5 else True
try:
    import bcrypt
    pwd_hash = bcrypt.hashpw(pwd.encode("utf-8"), bcrypt.gensalt(10)).decode("utf-8")
except Exception:
    pwd_hash = "$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012"

with open(template_path, "r", encoding="utf-8") as f:
    content = f.read()
content = content.replace("__ADGUARD_PASSWORD_HASH__", pwd_hash)
content = content.replace("__ADGUARD_PROTECTION_ENABLED__", protection_val)
if not awg_active:
    content = content.replace("    - 10.8.0.1\n", "").replace("    - 10.8.0.1", "")
with open(conf_path, "w", encoding="utf-8") as f:
    f.write(content)
' "$template_file" "$conf_file" "$adg_pwd" "$filt_val" "$awg_is_active"
        chmod 600 "$conf_file"
        log_info "Rendered AdGuard Home configuration to $conf_file (filtering: $filt_val, awg_bind: $awg_is_active)"
    fi

    setup_compose_env
}

render_singbox_config() {
    log_info "Rendering sing-box configuration..."
    local manifest_file="$VPN_DIR/manifest.json"
    local template_file="$VPN_DIR/templates/config.json.template"
    local config_target="$VPN_DIR/config.json"
    local config_sub="$VPN_DIR/config/sing-box.json"

    local node_uuid reality_sni priv_key short_id hy2_pwd hy2_obfs
    local warp_priv warp_peer_pub warp_v4 warp_v6 warp_reserved warp_server warp_port
    node_uuid=$(get_json_val "node_uuid" "$manifest_file")
    reality_sni=$(get_json_val "sni" "$manifest_file")
    priv_key=$(get_json_val "private_key" "$manifest_file")
    short_id=$(get_json_val "short_id" "$manifest_file")
    hy2_pwd=$(get_json_val "password" "$manifest_file")
    hy2_obfs=$(get_json_val "obfs_password" "$manifest_file")

    local vpn_domain="${VPN_DOMAIN:-${SERVER_DOMAIN:-}}"
    if [[ -z "$vpn_domain" && -f "$manifest_file" ]]; then
        vpn_domain=$(get_json_val "domain" "$manifest_file" || true)
    fi

    local handshake_server handshake_port
    if [[ -n "$vpn_domain" ]]; then
        handshake_server="127.0.0.1"
        handshake_port=8444
        reality_sni="$vpn_domain"
    else
        handshake_server="${reality_sni}"
        handshake_port=443
    fi

    warp_priv=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('private_key',''))" 2>/dev/null || true)
    warp_peer_pub=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('peer_public_key','bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo='))" 2>/dev/null || true)
    warp_v4=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('local_address',['172.16.0.2/32'])[0])" 2>/dev/null || true)
    warp_v6=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('local_address',['','2606:4700:110:8fbb:bdf2:a2f6:a188:94d6/128'])[1])" 2>/dev/null || true)
    warp_reserved=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(json.dumps(m.get('protocols',{}).get('warp',{}).get('reserved',[0,0,0])))" 2>/dev/null || true)
    warp_server=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('server','162.159.192.1'))" 2>/dev/null || true)
    warp_port=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('warp',{}).get('server_port',2408))" 2>/dev/null || true)

    # Fallbacks if python parsing returned empty
    warp_priv="${warp_priv:-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}"
    warp_peer_pub="${warp_peer_pub:-bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=}"
    warp_v4="${warp_v4:-172.16.0.2/32}"
    warp_v6="${warp_v6:-2606:4700:110:8fbb:bdf2:a2f6:a188:94d6/128}"
    warp_reserved="${warp_reserved:-[0, 0, 0]}"
    warp_server="${warp_server:-162.159.192.1}"
    warp_port="${warp_port:-2408}"

    local stls_pwd stls_sni ss_key
    stls_pwd=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('shadowtls',{}).get('password',''))" 2>/dev/null || true)
    stls_sni=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('shadowtls',{}).get('decoy_sni','gateway.icloud.com'))" 2>/dev/null || true)
    ss_key=$(run_python -c "import json; m=json.load(open('$manifest_file')); print(m.get('protocols',{}).get('shadowtls',{}).get('ss_key',''))" 2>/dev/null || true)

    stls_pwd="${stls_pwd:-stls_secret_password}"
    stls_sni="${stls_sni:-gateway.icloud.com}"
    ss_key="${ss_key:-AAAAAAAAAAAAAAAAAAAAAA==}"

    # Substitute placeholders
    sed \
        -e "s|__NODE_UUID__|${node_uuid}|g" \
        -e "s|__REALITY_SNI__|${reality_sni}|g" \
        -e "s|__REALITY_HANDSHAKE_SERVER__|${handshake_server}|g" \
        -e "s|__REALITY_HANDSHAKE_PORT__|${handshake_port}|g" \
        -e "s|__REALITY_PRIVATE_KEY__|${priv_key}|g" \
        -e "s|__REALITY_SHORT_ID__|${short_id}|g" \
        -e "s|__HYSTERIA2_PASSWORD__|${hy2_pwd}|g" \
        -e "s|__HYSTERIA2_OBFS_PASSWORD__|${hy2_obfs}|g" \
        -e "s|__WARP_LOCAL_IPV4__|${warp_v4}|g" \
        -e "s|__WARP_LOCAL_IPV6__|${warp_v6}|g" \
        -e "s|__WARP_PRIVATE_KEY__|${warp_priv}|g" \
        -e "s|__WARP_PEER_PUBLIC_KEY__|${warp_peer_pub}|g" \
        -e "s|__WARP_RESERVED__|${warp_reserved}|g" \
        -e "s|__WARP_SERVER__|${warp_server}|g" \
        -e "s|__WARP_PORT__|${warp_port}|g" \
        -e "s|__SHADOWTLS_PASSWORD__|${stls_pwd}|g" \
        -e "s|__SHADOWTLS_DECOY_SERVER__|${stls_sni}|g" \
        -e "s|__SS_2022_KEY__|${ss_key}|g" \
        "$template_file" > "$config_target"

    # Configure DNS Engine in sing-box config
    run_python -c '
import json, sys
cfg_path = sys.argv[1]
manifest_path = sys.argv[2]
try:
    with open(manifest_path, "r", encoding="utf-8") as f:
        mf = json.load(f)
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    # 1. Customise WARP profile
    warp_meta = mf.get("protocols", {}).get("warp", {})
    warp_profile = warp_meta.get("profile", "ai")
    warp_enabled = warp_meta.get("enabled", True) if warp_profile != "disabled" else False

    if not warp_enabled or warp_profile == "disabled":
        cfg["endpoints"] = [ep for ep in cfg.get("endpoints", []) if ep.get("tag") != "warp-out"]
        cfg["outbounds"] = [ob for ob in cfg.get("outbounds", []) if ob.get("tag") != "warp-failover"]
        for r in cfg.get("route", {}).get("rules", []):
            if r.get("outbound") == "warp-failover":
                r["outbound"] = "direct"
        cfg.get("route", {})["final"] = "direct"
    elif warp_profile == "full":
        cfg.get("route", {})["final"] = "warp-failover"
        filtered_rules = []
        for r in cfg.get("route", {}).get("rules", []):
            if r.get("rule_set") == ["geosite-google"] and r.get("outbound") == "direct":
                continue
            if r.get("domain_suffix") == [".cloudflare.com"] and r.get("outbound") == "direct":
                continue
            filtered_rules.append(r)
        cfg["route"]["rules"] = filtered_rules
    else:
        cfg.get("route", {})["final"] = "direct"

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
        for ep in cfg.get("endpoints", []):
            if ep.get("tag") == "warp-out":
                ep["address"] = [a for a in ep.get("address", []) if ":" not in a]
                for p in ep.get("peers", []):
                    p["allowed_ips"] = [ip for ip in p.get("allowed_ips", []) if ":" not in ip]

    # 2. Customise BitTorrent Policy
    sec = mf.get("security", {})
    block_torrents = sec.get("block_torrents", True)
    for r in cfg.get("route", {}).get("rules", []):
        if r.get("protocol") == "bittorrent":
            r["outbound"] = "block" if block_torrents else "direct"

    # 3. Customise DNS Engine
    adg_en = mf.get("adguard", {}).get("enabled", False)
    awg_en = mf.get("protocols", {}).get("amneziawg", {}).get("enabled", False)
    if not adg_en:
        inbounds = cfg.get("inbounds", [])
        if not any(i.get("tag") == "dns-in" for i in inbounds):
            inbounds.insert(0, {
                "type": "dns",
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "listen_port": 53
            })
            if awg_en:
                inbounds.insert(1, {
                    "type": "dns",
                    "tag": "dns-awg-in",
                    "listen": "10.8.0.1",
                    "listen_port": 53
                })
        cfg["dns"] = {
            "servers": [
                {"tag": "dns-remote", "type": "tls", "server": "1.1.1.1"},
                {"tag": "dns-direct", "type": "udp", "server": "77.88.8.8"}
            ],
            "rules": [
                {"rule_set": "geosite-ru", "server": "dns-direct"}
            ],
            "final": "dns-remote"
        }
    else:
        cfg["dns"] = {
            "servers": [
                {"tag": "dns-adguard", "type": "udp", "server": "127.0.0.1", "server_port": 53},
                {"tag": "dns-direct", "type": "local"}
            ],
            "final": "dns-adguard"
        }
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
except Exception:
    pass
' "$config_target" "$manifest_file"

    cp -f "$config_target" "$config_sub"
    log_info "Config written to $config_target"
}

render_awg_config() {
    local manifest_file="$VPN_DIR/manifest.json"
    local awg_en="true"
    if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
        awg_en="false"
    elif [[ -f "$manifest_file" ]]; then
        awg_en=$(run_python -c "import json; m=json.load(open('$manifest_file')); print('true' if m.get('protocols',{}).get('amneziawg',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    if [[ "$awg_en" != "true" ]]; then
        log_info "AmneziaWG is disabled by installation profile. Skipping awg0.conf generation."
        return 0
    fi

    log_info "Rendering AmneziaWG configuration..."
    local awg_dir="$VPN_DIR/awg"
    mkdir -p "$awg_dir"
    local awg_conf="$awg_dir/awg0.conf"
    local users_file="$VPN_DIR/users.json"

    if [[ ! -f "$manifest_file" ]]; then
        return 0
    fi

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
' "$manifest_file" "$users_file" "$awg_conf"
    log_info "AmneziaWG config written to $awg_conf"
}

start_services() {
    if [[ "$SKIP_CONTAINER_START" == "1" ]]; then
        log_info "Skipping container start as requested."
        return 0
    fi

    log_info "Starting services via Docker Compose..."
    cd "$VPN_DIR"
    setup_compose_env

    local compose_args=()
    local awg_en="true"
    if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
        awg_en="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        awg_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('amneziawg',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local mtp_en="true"
    if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
        mtp_en="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        mtp_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('mtproto',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local adg_en="false"
    if [[ "$ENABLE_ADGUARD" == "1" || "$ENABLE_ADGUARD" == "true" ]]; then
        adg_en="true"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        adg_en=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('adguard',{}).get('enabled') else 'false')" 2>/dev/null || echo "false")
    fi

    if [[ "$awg_en" == "true" ]]; then
        compose_args+=(--profile amnezia)
    fi
    if [[ "$mtp_en" == "true" ]]; then
        compose_args+=(--profile mtproto)
    fi
    if [[ "$adg_en" == "true" ]]; then
        compose_args+=(--profile adguard)
    fi

    docker compose "${compose_args[@]}" up -d --remove-orphans
    docker compose kill -s HUP sing-box 2>/dev/null || docker compose restart sing-box 2>/dev/null || true

    local watchdog_svc="${VPN_DIR}/templates/warp-watchdog.service"
    local watchdog_tmr="${VPN_DIR}/templates/warp-watchdog.timer"
    if [[ -f "$watchdog_svc" && -f "$watchdog_tmr" && -d "/etc/systemd/system" ]]; then
        cp -f "$watchdog_svc" /etc/systemd/system/warp-watchdog.service
        cp -f "$watchdog_tmr" /etc/systemd/system/warp-watchdog.timer
        if command -v systemctl >/dev/null 2>&1; then
            systemctl daemon-reload 2>/dev/null || true
            local w_prof="ai"
            if [[ -f "$VPN_DIR/manifest.json" ]]; then
                w_prof=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print(m.get('protocols',{}).get('warp',{}).get('profile','ai'))" 2>/dev/null || echo "ai")
            fi
            if [[ "$w_prof" != "disabled" ]]; then
                systemctl enable --now warp-watchdog.timer 2>/dev/null || true
                log_info "Cloudflare WARP watchdog timer enabled and started."
            else
                systemctl stop warp-watchdog.timer 2>/dev/null || true
                systemctl disable warp-watchdog.timer 2>/dev/null || true
            fi
        fi
    fi

    log_info "Verifying open ports (80/TCP, 443/TCP, 443/UDP, 8443/TCP)..."
    sleep 2
    if command -v ss >/dev/null 2>&1; then
        ss -tulpn | grep -E ':(80|443|8443)\b' || true
    fi

    log_info "Installation and startup complete! Current status:"
    "${BIN_DIR}/vpn" status || true
}

configure_firewall() {
    if [[ "${SKIP_FIREWALL:-0}" == "1" ]]; then
        log_info "Skipping firewall configuration as requested."
        return 0
    fi
    log_info "Configuring UFW and Port Hopping iptables rules..."
    if [[ -f "${VPN_DIR}/scripts/firewall-setup.sh" ]]; then
        "${VPN_DIR}/scripts/firewall-setup.sh" || true
    elif [[ -f "${REPO_ROOT}/scripts/firewall-setup.sh" ]]; then
        "${REPO_ROOT}/scripts/firewall-setup.sh" || true
    fi
}

take_baseline_snapshot() {
    if [[ "${SKIP_BASELINE:-0}" == "1" ]]; then
        log_info "Skipping OS baseline snapshot as requested."
        return 0
    fi
    local b_script=""
    if [[ -f "${VPN_DIR}/scripts/baseline.sh" ]]; then
        b_script="${VPN_DIR}/scripts/baseline.sh"
    elif [[ -f "${REPO_ROOT}/scripts/baseline.sh" ]]; then
        b_script="${REPO_ROOT}/scripts/baseline.sh"
    fi

    if [[ -n "$b_script" ]]; then
        log_info "Capturing OS baseline snapshot prior to applying modifications..."
        SKIP_ROOT_CHECK="${SKIP_ROOT_CHECK:-0}" "$b_script" snapshot || log_warn "Baseline snapshot returned non-zero code; proceeding with installation."
    fi
}

main() {
    INSTALL_PROFILE="${INSTALL_PROFILE:-full}"
    ENABLE_SUB_WEB="${ENABLE_SUB_WEB:-0}"
    ENABLE_ADGUARD="${ENABLE_ADGUARD:-0}"
    ADGUARD_FILTERING="${ADGUARD_FILTERING:-1}"
    ENABLE_AMNEZIA="${ENABLE_AMNEZIA:-0}"
    ENABLE_MTPROTO="${ENABLE_MTPROTO:-1}"
    ROLLBACK_BASELINE="${ROLLBACK_BASELINE:-0}"
    SKIP_ASSERTIONS="${SKIP_ASSERTIONS:-0}"
    local rollback_target="latest"
    local explicit_amnezia=""
    local explicit_mtproto=""
    local explicit_adguard=""

    WARP_PROFILE="${WARP_PROFILE:-ai}"
    WARP_LICENSE_KEY="${WARP_LICENSE_KEY:-}"
    BLOCK_TORRENTS="${BLOCK_TORRENTS:-1}"

    if [[ "${WITHOUT_AMNEZIA:-0}" == "1" || "${WITHOUT_AMNEZIA:-false}" == "true" ]]; then
        ENABLE_AMNEZIA=0
        explicit_amnezia=1
    fi
    if [[ "${WITHOUT_MTPROTO:-0}" == "1" || "${WITHOUT_MTPROTO:-false}" == "true" ]]; then
        ENABLE_MTPROTO=0
        explicit_mtproto=1
    fi
    if [[ "${ENABLE_ADGUARD:-0}" == "1" || "${ENABLE_ADGUARD:-false}" == "true" ]]; then
        explicit_adguard=1
    fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --warp-profile)
                WARP_PROFILE="$2"
                shift 2
                ;;
            --warp-profile=*)
                WARP_PROFILE="${1#*=}"
                shift
                ;;
            --without-warp|--no-warp)
                WARP_PROFILE="disabled"
                shift
                ;;
            --warp-license-key)
                WARP_LICENSE_KEY="$2"
                shift 2
                ;;
            --warp-license-key=*)
                WARP_LICENSE_KEY="${1#*=}"
                shift
                ;;
            --allow-torrents|--with-torrents)
                BLOCK_TORRENTS=0
                shift
                ;;
            --block-torrents|--no-torrents)
                BLOCK_TORRENTS=1
                shift
                ;;
            --profile)
                INSTALL_PROFILE="$2"
                shift 2
                ;;
            --profile=*)
                INSTALL_PROFILE="${1#*=}"
                shift
                ;;
            --without-amnezia|--no-amnezia)
                ENABLE_AMNEZIA=0
                explicit_amnezia=1
                shift
                ;;
            --with-amnezia)
                ENABLE_AMNEZIA=1
                explicit_amnezia=1
                shift
                ;;
            --without-mtproto|--no-mtproto)
                ENABLE_MTPROTO=0
                explicit_mtproto=1
                shift
                ;;
            --with-mtproto)
                ENABLE_MTPROTO=1
                explicit_mtproto=1
                shift
                ;;
            --enable-adguard|--with-adguard)
                ENABLE_ADGUARD=1
                explicit_adguard=1
                shift
                ;;
            --without-adguard|--no-adguard)
                ENABLE_ADGUARD=0
                explicit_adguard=1
                shift
                ;;
            --enable-sub-web)
                ENABLE_SUB_WEB=1
                shift
                ;;
            --no-filter|--without-filtering)
                ADGUARD_FILTERING=0
                shift
                ;;
            --dns-engine)
                local eng="$2"
                if [[ "$eng" == "adguard" ]]; then
                    ENABLE_ADGUARD=1
                    explicit_adguard=1
                else
                    ENABLE_ADGUARD=0
                    explicit_adguard=1
                fi
                shift 2
                ;;
            --dns-engine=*)
                local eng="${1#*=}"
                if [[ "$eng" == "adguard" ]]; then
                    ENABLE_ADGUARD=1
                    explicit_adguard=1
                else
                    ENABLE_ADGUARD=0
                    explicit_adguard=1
                fi
                shift
                ;;
            --rollback|-r)
                ROLLBACK_BASELINE=1
                shift
                ;;
            --rollback=*)
                ROLLBACK_BASELINE=1
                rollback_target="${1#*=}"
                shift
                ;;
            --verbose|-v)
                VERBOSE=1
                shift
                ;;
            --skip-assertions)
                SKIP_ASSERTIONS=1
                shift
                ;;
            *)
                shift
                ;;
        esac
    done

    case "$INSTALL_PROFILE" in
        singbox-adguard)
            [[ -z "$explicit_amnezia" ]] && ENABLE_AMNEZIA=0
            [[ -z "$explicit_mtproto" ]] && ENABLE_MTPROTO=0
            [[ -z "$explicit_adguard" ]] && ENABLE_ADGUARD=1
            ;;
        singbox-only)
            [[ -z "$explicit_amnezia" ]] && ENABLE_AMNEZIA=0
            [[ -z "$explicit_mtproto" ]] && ENABLE_MTPROTO=0
            [[ -z "$explicit_adguard" ]] && ENABLE_ADGUARD=0
            ;;
        full)
            [[ -z "$explicit_amnezia" ]] && ENABLE_AMNEZIA=0
            [[ -z "$explicit_mtproto" ]] && ENABLE_MTPROTO=1
            ;;
        *)
            log_warn "Unknown installation profile '$INSTALL_PROFILE'. Falling back to 'full'."
            INSTALL_PROFILE="full"
            ;;
    esac

    if [[ "$ROLLBACK_BASELINE" == "1" ]]; then
        local b_script=""
        if [[ -f "${VPN_DIR}/scripts/baseline.sh" ]]; then
            b_script="${VPN_DIR}/scripts/baseline.sh"
        elif [[ -f "${REPO_ROOT}/scripts/baseline.sh" ]]; then
            b_script="${REPO_ROOT}/scripts/baseline.sh"
        fi
        if [[ -n "$b_script" ]]; then
            exec "$b_script" rollback "$rollback_target"
        else
            log_error "baseline.sh not found for rollback."
            exit 1
        fi
    fi

    log_info "Starting VPN Installer bootstrap..."
    log_info "Active installation profile: ${INSTALL_PROFILE} (AmneziaWG: ${ENABLE_AMNEZIA}, MTProto: ${ENABLE_MTPROTO}, AdGuard: ${ENABLE_ADGUARD})"
    log_info "Logging detailed installation output to ${INSTALL_LOG}"
    check_root
    check_os
    ensure_dependencies
    if [[ "$SKIP_ASSERTIONS" != "1" && "$SKIP_DOCKER_INSTALL" != "1" ]]; then
        assert_step "Docker & Compose Availability" 'command -v docker >/dev/null 2>&1 && (docker compose version >/dev/null 2>&1 || command -v docker-compose >/dev/null 2>&1)' 'Docker or docker compose plugin is not installed or accessible.'
    fi

    setup_directories
    assert_step "Directory Structure" '[[ -d "$VPN_DIR" && -d "$VPN_DIR/certs" && -d "$VPN_DIR/templates" ]]' 'Required directories were not created.'

    take_baseline_snapshot
    generate_crypto_keys
    assert_step "Manifest & Crypto Keys" '[[ -f "$VPN_DIR/manifest.json" && -s "$VPN_DIR/manifest.json" ]]' 'manifest.json missing or empty.'

    setup_tls_certificates
    assert_step "TLS Certificates" '[[ -f "$VPN_DIR/certs/fullchain.pem" && -f "$VPN_DIR/certs/privkey.pem" ]]' 'TLS fullchain.pem or privkey.pem missing.'

    setup_caddy_decoy
    setup_mtproto
    setup_adguard
    render_singbox_config
    render_awg_config
    if [[ -f "$VPN_DIR/users.json" && -f "$VPN_DIR/scripts/user-sync.sh" ]]; then
        log_info "Synchronizing existing users into sing-box config..."
        "$VPN_DIR/scripts/user-sync.sh" 2>/dev/null || true
    elif [[ -f "$VPN_DIR/users.json" && -f "${REPO_ROOT}/scripts/user-sync.sh" ]]; then
        "${REPO_ROOT}/scripts/user-sync.sh" 2>/dev/null || true
    fi
    assert_step "Sing-Box Config Schema" '[[ -f "$VPN_DIR/config.json" && -s "$VPN_DIR/config.json" ]]' 'config.json missing or empty.'

    local awg_is_active="true"
    if [[ "$ENABLE_AMNEZIA" == "0" || "$ENABLE_AMNEZIA" == "false" ]]; then
        awg_is_active="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        awg_is_active=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('amneziawg',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local mtp_is_active="true"
    if [[ "$ENABLE_MTPROTO" == "0" || "$ENABLE_MTPROTO" == "false" ]]; then
        mtp_is_active="false"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        mtp_is_active=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('protocols',{}).get('mtproto',{}).get('enabled', True) else 'false')" 2>/dev/null || echo "true")
    fi

    local adg_is_active="false"
    if [[ "$ENABLE_ADGUARD" == "1" || "$ENABLE_ADGUARD" == "true" ]]; then
        adg_is_active="true"
    elif [[ -f "$VPN_DIR/manifest.json" ]]; then
        adg_is_active=$(run_python -c "import json; m=json.load(open('$VPN_DIR/manifest.json')); print('true' if m.get('adguard',{}).get('enabled') else 'false')" 2>/dev/null || echo "false")
    fi

    if [[ "$awg_is_active" == "true" ]]; then
        assert_step "AmneziaWG Configuration" '[[ -f "$VPN_DIR/awg/awg0.conf" && -s "$VPN_DIR/awg/awg0.conf" ]]' 'awg0.conf missing or empty.'
    fi

    configure_firewall
    if [[ "$SKIP_ASSERTIONS" != "1" && "${SKIP_FIREWALL:-0}" != "1" && "$(id -u)" -eq 0 ]]; then
        assert_step "IPv4 Forwarding" '[[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 1)" == "1" ]]' 'Kernel net.ipv4.ip_forward is disabled.'
        if [[ "$awg_is_active" == "true" ]]; then
            if command -v iptables >/dev/null 2>&1; then
                assert_step "Firewall Forward Rules" 'iptables -C FORWARD -s 10.8.0.0/16 -j ACCEPT 2>/dev/null || iptables -L FORWARD -n 2>/dev/null | grep -q "10.8.0.0/16"' 'iptables FORWARD rule for 10.8.0.0/16 is not active.'
            fi
        fi
    fi

    start_services
    if [[ "$SKIP_ASSERTIONS" != "1" && "$SKIP_CONTAINER_START" != "1" ]]; then
        local core_check='docker inspect -f "{{.State.Running}}" sing-box-vpn 2>/dev/null | grep -q true'
        if [[ "$awg_is_active" == "true" ]]; then
            core_check+=' && (docker inspect -f "{{.State.Running}}" amnezia-awg2 2>/dev/null | grep -q true || docker inspect -f "{{.State.Running}}" amneziawg 2>/dev/null | grep -q true)'
        fi
        if [[ "$adg_is_active" == "true" ]]; then
            core_check+=' && docker inspect -f "{{.State.Running}}" adguardhome 2>/dev/null | grep -q true'
        fi
        if [[ "$mtp_is_active" == "true" ]]; then
            core_check+=' && docker inspect -f "{{.State.Running}}" mtproto-proxy 2>/dev/null | grep -q true'
        fi
        assert_step "Core Containers Running" "$core_check" 'Required containers are not running.'

        local port_pattern="443|2083"
        if [[ "$mtp_is_active" == "true" ]]; then
            port_pattern+="|8443"
        fi
        if [[ "$awg_is_active" == "true" ]]; then
            port_pattern+="|48291"
        fi
        if [[ "$adg_is_active" == "true" ]]; then
            port_pattern+="|53"
        fi
        assert_step "Listening VPN Ports" "ss -tulpn 2>/dev/null | grep -E ':($port_pattern)\\b' >/dev/null" 'Expected VPN ports are not listening.'
    fi

    log_info "All installation steps and post-flight assertions passed successfully!"
}

main "$@"
