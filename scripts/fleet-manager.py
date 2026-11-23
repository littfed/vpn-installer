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

        # 6. Retrieve remote manifest.json
        print("[+] Retrieving remote node manifest.json...")
        manifest_remote = "/opt/vpn-installer/manifest.json"
        with sftp.file(manifest_remote, "r") as f:
            manifest_data = json.load(f)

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
            "protocols": manifest_data.get("protocols", {})
        }

        # Update or append
        existing = [n for n in nodes if n.get("name") == name or n.get("server") == ip]
        if existing:
            existing[0]["name"] = name
            existing[0]["server"] = ip
            existing[0]["display_name"] = existing[0].get("display_name") or next_dname
            existing[0]["country_code"] = existing[0].get("country_code") or country_code
            existing[0]["country_flag"] = existing[0].get("country_flag") or country_flag
            existing[0]["protocols"] = manifest_data.get("protocols", {})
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

    def find_cred(node_item):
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

        cred = find_cred(n)
        if not cred:
            if not quiet:
                print(f"[!] Warning: No SSH credentials found in inventory for {n_name} ({n_ip}). Skipping.")
            fail_count += 1
            continue

        c_user = cred.get("user", "root")
        c_pwd = cred.get("password")
        c_key = cred.get("key_filename") or cred.get("key")
        c_port = cred.get("port", 22)

        client = None
        for attempt in range(2):
            try:
                ssh = paramiko.SSHClient()
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                kwargs = {"hostname": n_ip, "port": c_port, "username": c_user, "timeout": 10, "banner_timeout": 30, "auth_timeout": 30}
                if c_pwd:
                    kwargs["password"] = c_pwd
                if c_key:
                    kwargs["key_filename"] = c_key
                ssh.connect(**kwargs)
                client = ssh
                break
            except Exception:
                time.sleep(1)

        if not client:
            for jc in jump_candidates:
                j_ip = jc.get("ip")
                if j_ip == n_ip:
                    continue
                try:
                    j_ssh = paramiko.SSHClient()
                    j_ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    j_kwargs = {"hostname": j_ip, "port": jc.get("port", 22), "username": jc.get("user", "root"), "timeout": 10, "banner_timeout": 30}
                    if jc.get("password"):
                        j_kwargs["password"] = jc.get("password")
                    if jc.get("key"):
                        j_kwargs["key_filename"] = jc.get("key")
                    j_ssh.connect(**j_kwargs)
                    transport = j_ssh.get_transport()
                    channel = transport.open_channel("direct-tcpip", (n_ip, c_port), ('127.0.0.1', 0))
                    ssh = paramiko.SSHClient()
                    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    kwargs = {"hostname": n_ip, "username": c_user, "sock": channel, "timeout": 10}
                    if c_pwd:
                        kwargs["password"] = c_pwd
                    if c_key:
                        kwargs["key_filename"] = c_key
                    ssh.connect(**kwargs)
                    client = ssh
                    break
                except Exception:
                    continue

        if not client:
            if not quiet:
                print(f"[x] Connection failed to {n_name} ({n_ip}).", file=sys.stderr)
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
    else:
        parser.print_help()
        sys.exit(1)

if __name__ == "__main__":
    main()
