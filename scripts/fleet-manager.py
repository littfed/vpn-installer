#!/usr/bin/env python3
"""
scripts/fleet-manager.py - Automated fleet management and node provisioning
"""

import sys
import os
import json
import argparse
import subprocess
import tarfile
import io
import time
import warnings
warnings.filterwarnings("ignore")
from pathlib import Path

GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
BOLD = "\033[1m"
NC = "\033[0m"

NODE_NAMES_POOL = [
    "Асгард", "Готэм", "Камелот", "Спарта", "Атлантида",
    "Мордор", "Зион", "Вайс-Сити", "Найт-Сити", "Простоквашино",
    "Гондор", "Мория", "Хогвартс", "Даларан", "Лордерон",
    "Сити-17", "Раккун-Сити", "Шиганшина", "Помпеи", "Вавилон"
]

def get_country_flag(country_code):
    if not country_code or len(country_code) != 2:
        return ""
    code = country_code.upper()
    try:
        return chr(127397 + ord(code[0])) + chr(127397 + ord(code[1]))
    except Exception:
        return ""

def get_nodes_path(vpn_dir):
    return Path(vpn_dir) / "nodes.json"

def load_nodes(vpn_dir):
    npath = get_nodes_path(vpn_dir)
    if not npath.exists():
        return {"nodes": []}
    try:
        with open(npath, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Warning: error reading {npath}: {e}", file=sys.stderr)
        return {"nodes": []}

def save_nodes(vpn_dir, data):
    npath = get_nodes_path(vpn_dir)
    npath.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = npath.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    tmp_path.replace(npath)

def restart_sub_server():
    # Try systemctl first
    code, _, _ = run_local("systemctl is-active vpn-sub-server.service")
    if code == 0:
        run_local("systemctl restart vpn-sub-server.service")
        return True
    # Try docker compose
    code, _, _ = run_local("docker compose restart sub-server 2>/dev/null")
    return code == 0

def run_local(cmd):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as e:
        return 1, "", str(e)

def node_list(vpn_dir, as_json=False):
    data = load_nodes(vpn_dir)
    nodes = data.get("nodes", [])

    if as_json:
        print(json.dumps(nodes, indent=2))
        return 0

    print("\n==========================================================")
    print("             VPN Installer - Fleet Nodes                  ")
    print(f"Total Configured Nodes: {len(nodes)}")
    print("==========================================================")

    if not nodes:
        print("No foreign nodes registered. (Standalone / Single Node)")
        print("To add a node: vpn node add <ip> [--password <pwd>]")
        print("==========================================================\n")
        return 0

    print(f"{'NAME':<12} {'SERVER IP':<18} {'PROTOCOLS':<30}")
    print("-" * 62)
    for n in nodes:
        name = n.get("name", "Unknown")
        ip = n.get("server", "Unknown")
        protos = []
        pdict = n.get("protocols", {})
        if pdict.get("vless_reality", {}).get("enabled"):
            protos.append("Reality")
        if pdict.get("hysteria2", {}).get("enabled"):
            protos.append("Hy2")
        if pdict.get("tuic", {}).get("enabled"):
            protos.append("TUIC")
        if pdict.get("amneziawg", {}).get("enabled"):
            protos.append("AWG")
        if pdict.get("mtproto", {}).get("enabled"):
            protos.append("Telemt")
        pstr = ", ".join(protos) if protos else "None"
        print(f"{name:<12} {ip:<18} {pstr:<30}")

    print("==========================================================\n")
    return 0

def node_remove(name_or_ip, vpn_dir):
    data = load_nodes(vpn_dir)
    nodes = data.get("nodes", [])

    filtered = [n for n in nodes if n.get("name") != name_or_ip and n.get("server") != name_or_ip]
    if len(filtered) == len(nodes):
        print(f"[x] Error: Node '{name_or_ip}' not found in registry.", file=sys.stderr)
        return 1

    data["nodes"] = filtered
    save_nodes(vpn_dir, data)
    restart_sub_server()
    print(f"[✓] Node '{name_or_ip}' removed from fleet registry and subscription service reloaded.")
    return 0

def node_add(ip, name=None, user="root", password=None, key_path=None, port=22, vpn_dir=None):
    if not vpn_dir:
        vpn_dir = os.environ.get("VPN_DIR", "/opt/vpn-installer")

    print(f"[+] Initiating automated node provisioning for target: {user}@{ip}:{port}...")

    try:
        import paramiko
    except ImportError:
        print("[x] Error: python library 'paramiko' is required for automated SSH node provisioning.", file=sys.stderr)
        print("Install via: pip install paramiko", file=sys.stderr)
        return 1

    # 1. SSH Connect
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs = {
        "hostname": ip,
        "port": port,
        "username": user,
        "timeout": 15
    }
    if password:
        connect_kwargs["password"] = password
    if key_path:
        connect_kwargs["key_filename"] = key_path

    try:
        ssh.connect(**connect_kwargs)
        print(f"[✓] SSH authentication successful to {ip}")
    except Exception as e:
        print(f"[x] SSH connection failed to {ip}: {e}", file=sys.stderr)
        return 1

    def run_ssh(cmd, check=True):
        stdin, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode("utf-8", errors="ignore").strip()
        err = stderr.read().decode("utf-8", errors="ignore").strip()
        rc = stdout.channel.recv_exit_status()
        if check and rc != 0:
            raise RuntimeError(f"Remote command failed ({rc}): {cmd}\nOutput: {out}\nError: {err}")
        return rc, out, err

    try:
        # 2. Pre-flight check on remote host
        print("[+] Performing remote pre-flight checks (OS & privileges)...")
        rc, os_out, _ = run_ssh("cat /etc/os-release 2>/dev/null || true", check=False)
        if "ubuntu" not in os_out.lower() and "debian" not in os_out.lower():
            print("[!] Warning: Remote OS does not appear to be Ubuntu or Debian. Proceeding with caution...")

        # 3. Ensure remote directory structure and Docker
        print("[+] Ensuring remote directories and prerequisites at /opt/vpn-installer...")
        run_ssh("mkdir -p /opt/vpn-installer/{bin,scripts,templates,certs,awg,backup}")

        # Check docker
        rc, _, _ = run_ssh("command -v docker", check=False)
        if rc != 0:
            print("[+] Installing Docker on remote host...")
            run_ssh("curl -fsSL https://get.docker.com | sh")

        # 4. Upload files
        print("[+] Uploading installer codebase to remote host...")
        sftp = ssh.open_sftp()

        local_vpn_dir = Path(vpn_dir)
        repo_root = local_vpn_dir
        if not (repo_root / "scripts" / "install.sh").exists():
            repo_root = Path(__file__).resolve().parent.parent

        files_to_sync = [
            ("bin/vpn", "/opt/vpn-installer/bin/vpn", 0o755),
            ("scripts/install.sh", "/opt/vpn-installer/scripts/install.sh", 0o755),
            ("scripts/baseline.sh", "/opt/vpn-installer/scripts/baseline.sh", 0o755),
            ("scripts/doctor.py", "/opt/vpn-installer/scripts/doctor.py", 0o755),
            ("scripts/firewall-setup.sh", "/opt/vpn-installer/scripts/firewall-setup.sh", 0o755),
            ("scripts/user-sync.sh", "/opt/vpn-installer/scripts/user-sync.sh", 0o755),
            ("templates/docker-compose.yml", "/opt/vpn-installer/docker-compose.yml", 0o644),
            ("templates/docker-compose.yml", "/opt/vpn-installer/templates/docker-compose.yml", 0o644),
            ("templates/config.json.template", "/opt/vpn-installer/templates/config.json.template", 0o644),
        ]

        if (repo_root / "templates" / "Caddyfile").exists():
            files_to_sync.append(("templates/Caddyfile", "/opt/vpn-installer/templates/Caddyfile", 0o644))
        if (repo_root / "templates" / "AdGuardHome.yaml.template").exists():
            files_to_sync.append(("templates/AdGuardHome.yaml.template", "/opt/vpn-installer/templates/AdGuardHome.yaml.template", 0o644))
        if (repo_root / "templates" / "telemt.toml.template").exists():
            files_to_sync.append(("templates/telemt.toml.template", "/opt/vpn-installer/templates/telemt.toml.template", 0o644))
        if (repo_root / "templates" / "warp-watchdog.service").exists():
            files_to_sync.append(("templates/warp-watchdog.service", "/opt/vpn-installer/templates/warp-watchdog.service", 0o644))
        if (repo_root / "templates" / "warp-watchdog.timer").exists():
            files_to_sync.append(("templates/warp-watchdog.timer", "/opt/vpn-installer/templates/warp-watchdog.timer", 0o644))
        if (repo_root / "scripts" / "generate-warp-keys.py").exists():
            files_to_sync.append(("scripts/generate-warp-keys.py", "/opt/vpn-installer/scripts/generate-warp-keys.py", 0o755))
        if (repo_root / "scripts" / "warp-watchdog.py").exists():
            files_to_sync.append(("scripts/warp-watchdog.py", "/opt/vpn-installer/scripts/warp-watchdog.py", 0o755))
        if (repo_root / "scripts" / "sub-server.py").exists():
            files_to_sync.append(("scripts/sub-server.py", "/opt/vpn-installer/scripts/sub-server.py", 0o755))

        for local_rel, remote_dst, mode in files_to_sync:
            lpath = repo_root / local_rel
            if lpath.exists():
                try:
                    sftp.put(str(lpath), remote_dst)
                    sftp.chmod(remote_dst, mode)
                except Exception as ex:
                    print(f"[!] Warning uploading {local_rel}: {ex}", file=sys.stderr)

        # Sync users.json if exists locally
        local_users = local_vpn_dir / "users.json"
        if not local_users.exists():
            local_users = repo_root / "users.json"
        if local_users.exists():
            try:
                sftp.put(str(local_users), "/opt/vpn-installer/users.json")
                sftp.chmod("/opt/vpn-installer/users.json", 0o600)
            except Exception:
                pass

        # 5. Run installation on remote node
        print("[+] Executing install.sh on remote node (with baseline snapshot & post-flight assertions)...")
        rc, out, err = run_ssh("cd /opt/vpn-installer && bash scripts/install.sh --enable-adguard", check=False)
        if rc != 0:
            print(f"[x] Remote installation failed with code {rc}!", file=sys.stderr)
            print("=== REMOTE INSTALL ERROR ===", file=sys.stderr)
            print(err if err else out, file=sys.stderr)
            ssh.close()
            return 1

        print("[✓] Remote installation and post-flight assertions passed!")

        # Sync users if present
        run_ssh("if [[ -f /opt/vpn-installer/users.json ]]; then bash /opt/vpn-installer/scripts/user-sync.sh; fi", check=False)

        # 6. Retrieve remote manifest.json & credentials
        print("[+] Retrieving remote node manifest.json...")
        manifest_remote = "/opt/vpn-installer/manifest.json"
        with sftp.file(manifest_remote, "r") as f:
            manifest_data = json.load(f)

        protos = manifest_data.get("protocols", {})
        hy2_proto = protos.get("hysteria2", {})
        if hy2_proto.get("enabled") and not hy2_proto.get("pin_sha256"):
            code, out, _ = run_ssh("openssl x509 -in /opt/vpn-installer/certs/fullchain.pem -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]' | tr -d ' \\r\\n'", check=False)
            if code == 0 and out.strip():
                hy2_proto["pin_sha256"] = out.strip()
                print(f"[✓] Auto-detected Hysteria 2 certificate pin: {hy2_proto['pin_sha256']}")

        # Test Cloudflare WARP egress reachability
        warp_proto = protos.get("warp", {})
        if warp_proto.get("enabled"):
            print("[+] Testing remote Cloudflare WARP egress connectivity...")
            rc, _, _ = run_ssh("timeout 3 bash -c 'cat < /dev/null > /dev/udp/162.159.192.1/2408' 2>/dev/null", check=False)
            if rc != 0:
                print("[!] Outbound Cloudflare Anycast UDP is blocked on this host. Disabling WARP & stopping watchdog...", file=sys.stderr)
                warp_proto["enabled"] = False
                warp_proto["profile"] = "disabled"
                run_ssh("systemctl stop warp-watchdog.timer warp-watchdog.service 2>/dev/null || true", check=False)
                run_ssh("systemctl disable warp-watchdog.timer warp-watchdog.service 2>/dev/null || true", check=False)

        sftp.close()
        ssh.close()

        # 7. Register node into master nodes.json
        data = load_nodes(vpn_dir)
        nodes = data.get("nodes", [])

        if not name:
            # Auto-assign next Node-N
            existing_indices = []
            for n in nodes:
                nname = n.get("name", "")
                if nname.startswith("Node-"):
                    try:
                        existing_indices.append(int(nname.split("-")[1]))
                    except Exception:
                        pass
            next_idx = max(existing_indices, default=0) + 1
            name = f"Node-{next_idx}"

        # Auto-assign display_name from list if not already present
        used_display_names = {n.get("display_name") for n in nodes if n.get("display_name")}
        next_dname = None
        for cand in NODE_NAMES_POOL:
            if cand not in used_display_names:
                next_dname = cand
                break
        if not next_dname:
            next_dname = f"Узелок-{len(nodes) + 1}"

        # Detect country
        country_code = ""
        try:
            import urllib.request
            req = urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=countryCode", timeout=3)
            country_code = json.loads(req.read().decode()).get("countryCode", "")
        except Exception:
            pass
        country_flag = get_country_flag(country_code)

        node_entry = {
            "name": name,
            "display_name": next_dname,
            "country_code": country_code,
            "country_flag": country_flag,
            "server": ip,
            "status": "active",
            "tier": "prod",
            "protocols": protos
        }

        # Update or append
        existing = [n for n in nodes if n.get("name") == name or n.get("server") == ip]
        if existing:
            existing[0]["name"] = name
            existing[0]["server"] = ip
            existing[0]["display_name"] = existing[0].get("display_name") or next_dname
            existing[0]["country_code"] = existing[0].get("country_code") or country_code
            existing[0]["country_flag"] = existing[0].get("country_flag") or country_flag
            existing[0]["protocols"] = protos
            if "status" not in existing[0]:
                existing[0]["status"] = "active"
            if "tier" not in existing[0]:
                existing[0]["tier"] = "prod"
        else:
            nodes.append(node_entry)

        data["nodes"] = nodes
        save_nodes(vpn_dir, data)
        print(f"[✓] Node registered as '{name}' in {get_nodes_path(vpn_dir)}")

        # 8. Reload subscription server
        restart_sub_server()
        print(f"[✓] Subscription service restarted. Node '{name}' ({ip}) is now active in fleet and client subscriptions!")

        return 0

    except Exception as e:
        print(f"[x] Error during node provisioning: {e}", file=sys.stderr)
        try:
            ssh.close()
        except Exception:
            pass
        return 1

def load_inventory(vpn_dir):
    vpn_p = Path(vpn_dir)
    repo_p = Path(__file__).resolve().parent.parent
    candidates = [
        vpn_p / "inventory.json",
        vpn_p / "test-servers.local.json",
        repo_p / "test-servers.local.json",
        repo_p / "inventory.json",
    ]
    for c in candidates:
        if c.exists():
            try:
                with open(c, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return data.get("servers", data)
            except Exception:
                pass
    return {}

def node_sync_users(vpn_dir, target_node=None, quiet=False):
    vpn_p = Path(vpn_dir)
    repo_p = Path(__file__).resolve().parent.parent
    users_path = vpn_p / "users.json"
    if not users_path.exists():
        users_path = repo_p / "users.json"
    if not users_path.exists():
        if not quiet:
            print(f"[x] Error: users.json not found in {vpn_dir} or {repo_p}", file=sys.stderr)
        return 1

    try:
        users_content = users_path.read_text(encoding="utf-8")
        users_obj = json.loads(users_content)
        user_list = [u.get("name") for u in users_obj.get("users", [])]
    except Exception as e:
        if not quiet:
            print(f"[x] Error parsing users.json: {e}", file=sys.stderr)
        return 1

    data = load_nodes(vpn_dir)
    nodes = data.get("nodes", [])
    if not nodes:
        if not quiet:
            print("[!] No registered fleet nodes found to synchronize.")
        return 0

    inventory = load_inventory(vpn_dir)
    if not inventory:
        if not quiet:
            print("[!] No server inventory (inventory.json or test-servers.local.json) found for SSH credentials.", file=sys.stderr)
        return 1

    try:
        import paramiko
    except ImportError:
        if not quiet:
            print("[x] Error: paramiko is required for fleet user sync.", file=sys.stderr)
        return 1

    if not quiet:
        print(f"[+] Synchronizing users {user_list} across fleet nodes...")

def find_node_cred(node_item, inventory):
    srv_ip = node_item.get("server")
    srv_name = node_item.get("name", "").lower()
    for k, v in inventory.items():
        if isinstance(v, dict) and v.get("ip") == srv_ip:
            return v
    for k, v in inventory.items():
        if not isinstance(v, dict):
            continue
        k_low = k.lower()
        if srv_name and srv_name == k_low:
            return v
        if srv_name.startswith("node-"):
            num = srv_name.replace("node-", "")
            if num == "1" and k_low == "exit_node":
                return v
            elif f"exit_node_{num}" == k_low:
                return v
    return None

def connect_node_ssh(node_item, inventory, jump_candidates=None, timeout=10):
    try:
        import paramiko
    except ImportError:
        return None

    cred = find_node_cred(node_item, inventory)
    if not cred:
        return None

    n_ip = node_item.get("server")
    c_user = cred.get("user", "root")
    c_pwd = cred.get("password")
    c_key = cred.get("key_filename") or cred.get("key")
    c_port = cred.get("port", 22)

    for attempt in range(2):
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = {"hostname": n_ip, "port": c_port, "username": c_user, "timeout": timeout, "banner_timeout": 30, "auth_timeout": 30}
            if c_pwd:
                kwargs["password"] = c_pwd
            if c_key:
                kwargs["key_filename"] = c_key
            ssh.connect(**kwargs)
            return ssh
        except Exception:
            time.sleep(1)

    if jump_candidates:
        for jc in jump_candidates:
            j_ip = jc.get("ip")
            if j_ip == n_ip:
                continue
            try:
                j_ssh = paramiko.SSHClient()
                j_ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                j_kwargs = {"hostname": j_ip, "port": jc.get("port", 22), "username": jc.get("user", "root"), "timeout": timeout, "banner_timeout": 30}
                if jc.get("password"):
                    j_kwargs["password"] = jc.get("password")
                if jc.get("key"):
                    j_kwargs["key_filename"] = jc.get("key")
                j_ssh.connect(**j_kwargs)
                transport = j_ssh.get_transport()
                channel = transport.open_channel("direct-tcpip", (n_ip, c_port), ('127.0.0.1', 0))
                ssh = paramiko.SSHClient()
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                kwargs = {"hostname": n_ip, "username": c_user, "sock": channel, "timeout": timeout}
                if c_pwd:
                    kwargs["password"] = c_pwd
                if c_key:
                    kwargs["key_filename"] = c_key
                ssh.connect(**kwargs)
                return ssh
            except Exception:
                continue

    return None

COLLECTOR_SNIPPET = r'''
import json, re, subprocess, os, time

results = []
active_ips = set()
ss_sessions = {}

try:
    ss_out = subprocess.check_output(
        "ss -tnp state established",
        shell=True, text=True, stderr=subprocess.DEVNULL
    )
    for line in ss_out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] != "Recv-Q":
            local_addr = parts[2]
            peer = parts[3]
            if ":" in peer:
                raw_ip = peer.rsplit(":", 1)[0]
                ip = raw_ip.strip("[]").replace("::ffff:", "")
                if not ip.startswith("127.") and not ip.startswith("10.") and not ip.startswith("172.") and "8888" not in peer:
                    active_ips.add(ip)
                    if ("telemt" in line or "mtg" in line) and (":8443" in local_addr or ":443" in local_addr):
                        ss_sessions[("user", "MTProto", ip)] = {
                            "user": "user",
                            "protocol": "MTProto",
                            "client_ip": ip,
                            "status": "Online",
                            "last_seen": "Active",
                            "target": "Telegram"
                        }
                    elif "sing-box" in line and (local_addr.endswith(":443") or ":443" in local_addr or ":8443" in local_addr):
                        ss_sessions[("user", "Reality", ip)] = {
                            "user": "user",
                            "protocol": "Reality",
                            "client_ip": ip,
                            "status": "Online",
                            "last_seen": "Active",
                            "target": "VPN"
                        }
except Exception:
    pass

try:
    log_out = subprocess.check_output(
        "docker logs --tail 2500 sing-box-vpn 2>&1",
        shell=True, text=True
    )
    log_out = re.sub(r'\\x1b\\[[0-9;]*[a-zA-Z]', '', log_out)
    conn_ips = {}
    last_seen_ip = {}
    re_from = re.compile(r'(?:(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+)?(?:INFO|DEBUG|TRACE)(?:\[\d+\])?\s+\[(\d+)\s+[^\]]+\]\s+inbound/([^\[]+)\[([^\]]+)\]:\s+inbound connection from\s+([0-9a-fA-F\.\:]+):(\d+)')
    re_user = re.compile(r'(?:(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+)?(?:INFO|DEBUG|TRACE)(?:\[\d+\])?\s+\[(\d+)\s+[^\]]+\]\s+inbound/([^\[]+)\[([^\]]+)\]:\s+\[([^\]]+)\]\s+inbound connection to\s+(.*)')

    proto_names = {
        "vless": "Reality",
        "vless-reality-in": "Reality",
        "hysteria2": "Hysteria 2",
        "hysteria2-in": "Hysteria 2",
        "tuic": "TUIC",
        "tuic-in": "TUIC",
        "shadowtls": "ShadowTLS",
        "shadowtls-in": "ShadowTLS",
        "shadowsocks": "Shadowsocks",
        "ss-in": "Shadowsocks"
    }

    recent_sessions = {}
    for line in log_out.splitlines():
        m_from = re_from.search(line)
        if m_from:
            ts, cid, proto_raw, in_tag, ip, port = m_from.groups()
            ip = ip.strip("[]").replace("::ffff:", "")
            conn_ips[cid] = (ip, ts, in_tag)
            last_seen_ip[in_tag] = ip
            continue
        m_usr = re_user.search(line)
        if m_usr:
            ts, cid, proto_raw, in_tag, uname, dest = m_usr.groups()
            ip = "-"
            if cid in conn_ips:
                ip, orig_ts, orig_tag = conn_ips[cid]
            elif in_tag in last_seen_ip:
                ip = last_seen_ip[in_tag]
            
            key = (uname, in_tag, ip)
            proto_label = proto_names.get(in_tag, proto_names.get(proto_raw, in_tag))
            time_str = (ts.split()[-1] if " " in ts else ts) if ts else "Recent"
            status = "Online" if ip in active_ips else "Recent"
            recent_sessions[key] = {
                "user": uname,
                "protocol": proto_label,
                "client_ip": ip,
                "status": status,
                "last_seen": time_str,
                "full_ts": ts or "",
                "target": dest
            }
            # Remove generic fallback from ss_sessions if present
            for k in list(ss_sessions.keys()):
                if k[2] == ip:
                    del ss_sessions[k]

    results.extend(list(recent_sessions.values()))
except Exception:
    pass

for sess in ss_sessions.values():
    results.append(sess)

try:
    awg_out = subprocess.check_output(
        "docker exec amnezia-awg2 awg show 2>/dev/null || docker exec amnezia-awg awg show 2>/dev/null || awg show 2>/dev/null || true",
        shell=True, text=True, stderr=subprocess.DEVNULL
    )
    current_peer = None
    for line in awg_out.splitlines():
        line = line.strip()
        if line.startswith("peer:"):
            current_peer = {"protocol": "AmneziaWG"}
        elif current_peer:
            if line.startswith("endpoint:"):
                ep = line.split(":", 1)[1].strip()
                current_peer["client_ip"] = ep.rsplit(":", 1)[0] if ":" in ep else ep
            elif line.startswith("allowed ips:"):
                aip = line.split(":", 1)[1].strip().split("/")[0]
                current_peer["user"] = f"awg-{aip}"
            elif line.startswith("latest handshake:"):
                hs = line.split(":", 1)[1].strip()
                current_peer["last_seen"] = hs
                current_peer["status"] = "Online" if ("second" in hs or ("minute" in hs and int(hs.split()[0]) < 3)) else "Idle"
                if "user" in current_peer and current_peer.get("client_ip"):
                    results.append(current_peer)
                current_peer = None
except Exception:
    pass

print(json.dumps({"active_ips": list(active_ips), "sessions": results}))
'''

def node_clients(vpn_dir, target_node=None, target_user=None, as_json=False, quiet=False):
    import base64

    vpn_p = Path(vpn_dir)
    repo_p = Path(__file__).resolve().parent.parent

    users_path = vpn_p / "users.json"
    if not users_path.exists():
        users_path = repo_p / "users.json"

    users_map = {}
    if users_path.exists():
        try:
            with open(users_path, "r", encoding="utf-8") as f:
                udata = json.load(f)
                for u in udata.get("users", []):
                    uname = u.get("name")
                    if u.get("awg", {}).get("ip"):
                        users_map[u["awg"]["ip"].split("/")[0]] = uname
                    devs = u.get("devices", {})
                    if isinstance(devs, dict):
                        for d_name, d in devs.items():
                            if isinstance(d, dict) and d.get("ip"):
                                users_map[d["ip"].split("/")[0]] = f"{uname} ({d_name})"
                    elif isinstance(devs, list):
                        for d in devs:
                            if isinstance(d, dict) and d.get("ip"):
                                users_map[d["ip"].split("/")[0]] = f"{uname} ({d.get('name', 'dev')})"
        except Exception:
            pass

    nodes_data = load_nodes(vpn_dir)
    nodes = nodes_data.get("nodes", [])

    all_sessions = []
    b64_payload = base64.b64encode(COLLECTOR_SNIPPET.encode()).decode()
    run_cmd = f'python3 -c "import base64; exec(base64.b64decode(\'{b64_payload}\').decode())"'

    if not nodes:
        try:
            local_out = subprocess.check_output(
                ["python3", "-c", COLLECTOR_SNIPPET],
                text=True, stderr=subprocess.DEVNULL
            )
            cdata = json.loads(local_out)
            active_ips = set(cdata.get("active_ips", []))
            for sess in cdata.get("sessions", []):
                cip = sess.get("client_ip")
                status = sess.get("status")
                if not status:
                    status = "Online" if cip in active_ips else "Recent"
                sess["status"] = status
                sess["node"] = "Local Node"
                if sess.get("user", "").startswith("awg-"):
                    raw_ip = sess["user"].replace("awg-", "")
                    sess["user"] = users_map.get(raw_ip, sess["user"])
                all_sessions.append(sess)
        except Exception as e:
            if not quiet:
                print(f"[!] Error inspecting local node: {e}", file=sys.stderr)
    else:
        inventory = load_inventory(vpn_dir)
        jump_candidates = []
        if inventory:
            for k, v in inventory.items():
                if isinstance(v, dict) and "ru" not in k.lower():
                    jump_candidates.append(v)

        if not quiet and not as_json:
            print("[+] Querying connected clients across fleet nodes...")

        for n in nodes:
            n_name = n.get("name", "Unknown")
            n_ip = n.get("server", "Unknown")
            if target_node:
                if target_node.lower() != n_name.lower() and target_node != n_ip:
                    continue

            flag = n.get("country_flag", "")
            disp = n.get("display_name", "")
            node_title = f"{flag} {disp} ({n_name})".strip() if (flag or disp) else n_name

            client = connect_node_ssh(n, inventory, jump_candidates=jump_candidates, timeout=8)
            if not client:
                if not quiet and target_node:
                    print(f"[!] Could not connect to {n_name} ({n_ip})", file=sys.stderr)
                continue

            try:
                stdin, stdout, stderr = client.exec_command(run_cmd, timeout=15)
                raw_out = stdout.read().decode('utf-8').strip()
                try:
                    stderr.read()
                    stdout.close()
                    stderr.close()
                    stdin.close()
                except Exception:
                    pass
                try:
                    client.close()
                except Exception:
                    pass
                if not raw_out:
                    continue
                cdata = json.loads(raw_out)
                active_ips = set(cdata.get("active_ips", []))
                for sess in cdata.get("sessions", []):
                    cip = sess.get("client_ip")
                    status = sess.get("status")
                    if not status:
                        status = "Online" if cip in active_ips else "Recent"
                    sess["status"] = status
                    sess["node"] = node_title
                    if sess.get("user", "").startswith("awg-"):
                        raw_ip = sess["user"].replace("awg-", "")
                        sess["user"] = users_map.get(raw_ip, sess["user"])
                    all_sessions.append(sess)
            except Exception as ex:
                try:
                    client.close()
                except Exception:
                    pass

    if target_user:
        all_sessions = [s for s in all_sessions if s.get("user", "").lower() == target_user.lower()]

    all_sessions.sort(key=lambda x: (0 if x.get("status") == "Online" else 1, x.get("node", "")))

    if as_json:
        print(json.dumps(all_sessions, indent=2, ensure_ascii=False))
        return 0

    print("\n==================================================================")
    print("              Active VPN Clients & Fleet Sessions                 ")
    print("==================================================================")

    if not all_sessions:
        print("No active or recent client connections detected.")
        print("==================================================================\n")
        return 0

    header = f"{'USER':<14} {'NODE':<26} {'PROTOCOL':<14} {'CLIENT IP':<18} {'STATUS':<10} {'LAST SEEN':<10}"
    print(header)
    print("-" * len(header))

    for s in all_sessions:
        u = s.get("user", "-")
        n = s.get("node", "-")
        p = s.get("protocol", "-")
        ip = s.get("client_ip", "-")
        st = s.get("status", "-")
        ls = s.get("last_seen", "-")

        if st == "Online":
            st_colored = f"{GREEN}{st}{NC}"
        elif st == "Recent":
            st_colored = f"{YELLOW}{st}{NC}"
        else:
            st_colored = st

        print(f"{u:<14} {n:<26} {p:<14} {ip:<18} {st_colored:<19} {ls:<10}")

    print("-" * len(header))
    print(f"Total sessions: {len(all_sessions)}")
    print("==================================================================\n")
    return 0

def node_sync_users(vpn_dir, target_node=None, quiet=False):
    vpn_p = Path(vpn_dir)
    repo_p = Path(__file__).resolve().parent.parent
    users_path = vpn_p / "users.json"
    if not users_path.exists():
        users_path = repo_p / "users.json"
    if not users_path.exists():
        if not quiet:
            print(f"[x] Error: users.json not found in {vpn_dir} or {repo_p}", file=sys.stderr)
        return 1

    try:
        users_content = users_path.read_text(encoding="utf-8")
        users_obj = json.loads(users_content)
        user_list = [u.get("name") for u in users_obj.get("users", [])]
    except Exception as e:
        if not quiet:
            print(f"[x] Error parsing users.json: {e}", file=sys.stderr)
        return 1

    data = load_nodes(vpn_dir)
    nodes = data.get("nodes", [])
    if not nodes:
        if not quiet:
            print("[!] No registered fleet nodes found to synchronize.")
        return 0

    inventory = load_inventory(vpn_dir)
    if not inventory:
        if not quiet:
            print("[!] No server inventory (inventory.json or test-servers.local.json) found for SSH credentials.", file=sys.stderr)
        return 1

    if not quiet:
        print(f"[+] Synchronizing users {user_list} across fleet nodes...")

    jump_candidates = []
    for k, v in inventory.items():
        if isinstance(v, dict) and "ru" not in k.lower():
            jump_candidates.append(v)

    synced_count = 0
    fail_count = 0

    for n in nodes:
        n_name = n.get("name", "Unknown")
        n_ip = n.get("server", "Unknown")

        if target_node:
            if target_node.lower() != n_name.lower() and target_node != n_ip:
                continue

        client = connect_node_ssh(n, inventory, jump_candidates=jump_candidates, timeout=10)
        if not client:
            if not quiet:
                print(f"[!] Warning: No SSH connection possible for {n_name} ({n_ip}). Skipping.")
            fail_count += 1
            continue

        try:
            sftp = client.open_sftp()
            with sftp.file('/opt/vpn-installer/users.json', 'w') as f:
                f.write(users_content)
            sftp.chmod('/opt/vpn-installer/users.json', 0o600)
            sftp.close()

            sync_cmd = "bash /opt/vpn-installer/scripts/user-sync.sh && (docker compose -f /opt/vpn-installer/docker-compose.yml kill -s HUP sing-box || docker restart sing-box-vpn || true)"
            stdin, stdout, stderr = client.exec_command(sync_cmd, timeout=30)
            rc = stdout.channel.recv_exit_status()
            if rc == 0:
                if not quiet:
                    print(f"[✓] {n_name} ({n_ip}): users.json synced and sing-box reloaded.")
                synced_count += 1
            else:
                err_msg = stderr.read().decode('utf-8').strip()
                if not quiet:
                    print(f"[!] {n_name} ({n_ip}): user-sync.sh returned exit code {rc}: {err_msg}", file=sys.stderr)
                fail_count += 1
            client.close()
        except Exception as ex:
            if not quiet:
                print(f"[x] Error during sync on {n_name} ({n_ip}): {ex}", file=sys.stderr)
            fail_count += 1
            try:
                client.close()
            except Exception:
                pass

    if not quiet:
        print(f"[✓] Fleet user sync finished: {synced_count} succeeded, {fail_count} failed.")
    return 0 if synced_count > 0 or fail_count == 0 else 1

def node_verify(vpn_dir, target_node=None, as_json=False):
    import socket
    data = load_nodes(vpn_dir)
    nodes = data.get("nodes", [])
    if target_node:
        nodes = [n for n in nodes if n.get("name") == target_node or n.get("server") == target_node]
        if not nodes:
            print(f"[x] Error: Node '{target_node}' not found.", file=sys.stderr)
            return 1

    inventory = load_inventory(vpn_dir)
    results = []

    print("\n==========================================================")
    print("             Fleet Pre-Activation Verification            ")
    print("==========================================================")

    for n in nodes:
        name = n.get("name", "Unknown")
        ip = n.get("server", "")
        status = n.get("status", "active")
        tier = n.get("tier", "prod")
        print(f"\n[*] Auditing Node {name} ({ip}) [current: {status}/{tier}]...")
        node_res = {
            "name": name,
            "server": ip,
            "checks": {},
            "current_status": status,
            "current_tier": tier
        }

        # Check 1: L4 Ingress TCP 443 Reachability (Reality)
        l4_ok = True
        try:
            with socket.create_connection((ip, 443), timeout=3):
                node_res["checks"]["tcp_443_reality"] = "PASS"
                print(f"  [✓] L4 Ingress TCP 443 (Reality): Reachable")
        except Exception as e:
            l4_ok = False
            node_res["checks"]["tcp_443_reality"] = f"FAIL ({e})"
            print(f"  [!] L4 Ingress TCP 443 (Reality): UNREACHABLE ({e})")

        # Check 2: Hysteria 2 TLS Pin Integrity
        hy2 = n.get("protocols", {}).get("hysteria2", {})
        if hy2.get("enabled"):
            pin = hy2.get("pin_sha256")
            if pin and len(pin) == 64:
                node_res["checks"]["hy2_pin_sha256"] = "PASS"
                print(f"  [✓] Hysteria 2 TLS Pin: Present ({pin[:8]}...{pin[-8:]})")
            else:
                node_res["checks"]["hy2_pin_sha256"] = "FAIL (Missing/invalid pin)"
                print(f"  [!] Hysteria 2 TLS Pin: MISSING/INVALID (causes client err_connection_closed!)")

        # Check 3: Remote Node Deep Audit (if SSH credentials available)
        cred = find_node_cred(n, inventory)
        if cred:
            client = connect_node_ssh(n, inventory, timeout=5)
            if client:
                try:
                    # Check core Docker containers
                    stdin, stdout, stderr = client.exec_command("docker ps --format '{{.Names}}: {{.Status}}' 2>/dev/null", timeout=10)
                    containers_out = stdout.read().decode().strip()
                    has_singbox = any("sing-box" in c and "Up" in c for c in containers_out.splitlines())
                    if has_singbox:
                        print(f"  [✓] Core Containers: sing-box is running")
                        node_res["checks"]["containers"] = "PASS"
                    else:
                        print(f"  [!] Core Containers: sing-box container is NOT running!")
                        node_res["checks"]["containers"] = "FAIL"

                    # Check WARP & Watchdog configuration
                    warp_enabled = n.get("protocols", {}).get("warp", {}).get("enabled", False)
                    stdin, stdout, stderr = client.exec_command("systemctl is-active warp-watchdog.timer 2>/dev/null", timeout=10)
                    watchdog_active = "active" in stdout.read().decode().strip().lower()

                    if watchdog_active and not warp_enabled:
                        print(f"  [!] Watchdog: warp-watchdog.timer is active but WARP is disabled!")
                        node_res["checks"]["watchdog"] = "WARNING"
                    elif watchdog_active and warp_enabled:
                        stdin, stdout, stderr = client.exec_command("curl -s --connect-timeout 3 https://cloudflare.com/cdn-cgi/trace 2>/dev/null", timeout=10)
                        trace_out = stdout.read().decode()
                        if "warp=on" in trace_out:
                            print(f"  [✓] WARP Egress: Connected and healthy (warp=on)")
                            node_res["checks"]["warp_egress"] = "PASS"
                        else:
                            print(f"  [!] WARP Egress: FAILING! Watchdog will periodically restart Sing-box!")
                            node_res["checks"]["warp_egress"] = "FAIL"
                    else:
                        print(f"  [✓] WARP Egress: Disabled, direct egress clean")
                        node_res["checks"]["warp_egress"] = "DISABLED"

                    client.close()
                except Exception as ex:
                    print(f"  [!] Remote SSH audit error: {ex}")
            else:
                print(f"  [-] SSH connection unreachable")
        else:
            print(f"  [-] SSH credentials not in inventory (remote inspection skipped)")

        # Evaluate final verdict
        if not l4_ok:
            node_res["verdict"] = "BLOCKED (TSPU/Network Drop)"
            node_res["recommended_action"] = "Set status='blocked', tier='test'"
            print(f"  => VERDICT: BLOCKED (Traffic dropped at carrier/DPI level)")
        elif "FAIL" in str(node_res["checks"]):
            node_res["verdict"] = "DEGRADED (Defects detected)"
            node_res["recommended_action"] = "Fix defects before activating"
            print(f"  => VERDICT: DEGRADED (Check failed tests above)")
        else:
            node_res["verdict"] = "READY (All systems operational)"
            node_res["recommended_action"] = "Safe to mark status='active', tier='prod'"
            print(f"  => VERDICT: READY (Safe for production subscriber traffic)")

        results.append(node_res)

    print("\n==========================================================")
    if as_json:
        print(json.dumps(results, indent=2))
    return 0

def main():
    parser = argparse.ArgumentParser(description="Fleet Node Manager CLI")
    parser.add_argument("--vpn-dir", default=None, help="VPN directory")
    subparsers = parser.add_subparsers(dest="subcommand")

    # list
    p_list = subparsers.add_parser("list", help="List registered nodes")
    p_list.add_argument("--json", action="store_true", help="Output JSON")

    # remove
    p_rm = subparsers.add_parser("remove", help="Remove a node from registry")
    p_rm.add_argument("name", help="Node name or IP to remove")

    # add
    p_add = subparsers.add_parser("add", help="Add and provision a new node")
    p_add.add_argument("ip", help="Remote server IP address")
    p_add.add_argument("--name", default=None, help="Node name (e.g. Node-4)")
    p_add.add_argument("--user", default="root", help="Remote SSH user")
    p_add.add_argument("--password", default=None, help="Remote SSH password")
    p_add.add_argument("--key", default=None, help="Remote SSH private key path")
    p_add.add_argument("--port", type=int, default=22, help="Remote SSH port")

    # sync-users
    p_sync = subparsers.add_parser("sync-users", help="Synchronize users.json and reload sing-box across fleet nodes")
    p_sync.add_argument("--node", default=None, help="Specific node name or IP (default: all nodes)")
    p_sync.add_argument("--quiet", action="store_true", help="Suppress non-error output")

    # clients
    p_clients = subparsers.add_parser("clients", help="Show active connected clients, nodes, and protocols")
    p_clients.add_argument("--node", default=None, help="Filter by node name or IP")
    p_clients.add_argument("--user", default=None, help="Filter by user name")
    p_clients.add_argument("--json", action="store_true", help="Output as JSON")
    p_clients.add_argument("--quiet", action="store_true", help="Suppress non-error output")

    # verify
    p_verify = subparsers.add_parser("verify", help="Run pre-activation verification audit on nodes")
    p_verify.add_argument("node", nargs="?", default=None, help="Specific node name or IP (default: all nodes)")
    p_verify.add_argument("--json", action="store_true", help="Output as JSON")

    args = parser.parse_args()

    vpn_dir = args.vpn_dir or os.environ.get("VPN_DIR", "/opt/vpn-installer")

    if args.subcommand == "list":
        sys.exit(node_list(vpn_dir, args.json))
    elif args.subcommand == "remove":
        sys.exit(node_remove(args.name, vpn_dir))
    elif args.subcommand == "add":
        sys.exit(node_add(args.ip, name=args.name, user=args.user, password=args.password, key_path=args.key, port=args.port, vpn_dir=vpn_dir))
    elif args.subcommand == "sync-users":
        sys.exit(node_sync_users(vpn_dir, target_node=args.node, quiet=args.quiet))
    elif args.subcommand == "clients":
        sys.exit(node_clients(vpn_dir, target_node=args.node, target_user=args.user, as_json=args.json, quiet=args.quiet))
    elif args.subcommand == "verify":
        sys.exit(node_verify(vpn_dir, target_node=args.node, as_json=args.json))
    else:
        parser.print_help()
        sys.exit(1)

if __name__ == "__main__":
    main()
