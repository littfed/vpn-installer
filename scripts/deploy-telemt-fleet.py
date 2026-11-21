#!/usr/bin/env python3
"""
scripts/deploy-telemt-fleet.py
Orchestrates fleet-wide migration from mtg to telemt across Node-1, Node-2, and Node-3,
and updates central registry on ru_master.
"""

import sys
import os
import json
import time
import secrets
from pathlib import Path
import paramiko

REPO_ROOT = Path(__file__).resolve().parent.parent

def load_inventory():
    inv_path = REPO_ROOT / "test-servers.local.json"
    if not inv_path.exists():
        raise FileNotFoundError(f"Inventory file {inv_path} not found.")
    with open(inv_path, "r", encoding="utf-8") as f:
        return json.load(f)["servers"]

def get_ssh(ip, user, password):
    for attempt in range(3):
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                ip,
                username=user,
                password=password,
                timeout=15,
                banner_timeout=30,
                auth_timeout=30
            )
            return client
        except Exception as e:
            if attempt == 2:
                raise
            time.sleep(2)

def exec_cmd(client, cmd, timeout=30):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    code = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8").strip()
    err = stderr.read().decode("utf-8").strip()
    return code, out, err

def sftp_put_content(sftp, remote_path, content):
    with sftp.file(remote_path, "w") as f:
        f.write(content)

def sftp_put_file(sftp, local_path, remote_path):
    sftp.put(str(local_path), remote_path)

def render_telemt_config(port, domain, raw_secret):
    template_path = REPO_ROOT / "templates" / "telemt.toml.template"
    content = template_path.read_text(encoding="utf-8")
    content = content.replace("__PORT__", str(port))
    content = content.replace("__DOMAIN__", domain)
    content = content.replace("__RAW_SECRET__", raw_secret)
    return content

def main():
    inventory = load_inventory()
    print("=" * 60)
    print("FLEET TELEMT DEPLOYMENT & VERIFICATION")
    print("=" * 60)

    # Fixed secret for Node-1 as verified with user
    node1_raw = "47bfb597252d85733d3a9a7d595a4c50"
    node1_secret = f"ee{node1_raw}77622e7275"

    fleet_secrets = {
        "103.54.16.241": (node1_raw, node1_secret),
        "45.81.243.59": None, # Will generate
        "93.177.116.42": None # Will generate
    }

    # Generate secrets for Node-2 and Node-3
    for ip in ["45.81.243.59", "93.177.116.42"]:
        raw = secrets.token_hex(16)
        full = f"ee{raw}77622e7275"
        fleet_secrets[ip] = (raw, full)

    nodes_to_deploy = [
        ("exit_node", "103.54.16.241"),
        ("exit_node_2", "45.81.243.59"),
        ("exit_node_3", "93.177.116.42")
    ]

    for key, ip in nodes_to_deploy:
        srv = inventory.get(key)
        if not srv:
            print(f"[-] Node {key} ({ip}) not found in inventory. Skipping.")
            continue
        print(f"\n[+] Deploying Telemt on {key} ({ip})...")
        client = get_ssh(srv["ip"], srv["user"], srv["password"])
        sftp = client.open_sftp()

        try:
            # 1. Upload updated repository files
            print("    * Uploading updated docker-compose.yml and templates...")
            exec_cmd(client, "mkdir -p /opt/vpn-installer/{templates,telemt,scripts,bin}")
            sftp_put_file(sftp, REPO_ROOT / "templates" / "docker-compose.yml", "/opt/vpn-installer/docker-compose.yml")
            sftp_put_file(sftp, REPO_ROOT / "templates" / "docker-compose.yml", "/opt/vpn-installer/templates/docker-compose.yml")
            sftp_put_file(sftp, REPO_ROOT / "templates" / "telemt.toml.template", "/opt/vpn-installer/templates/telemt.toml.template")
            sftp_put_file(sftp, REPO_ROOT / "scripts" / "install.sh", "/opt/vpn-installer/scripts/install.sh")
            sftp_put_file(sftp, REPO_ROOT / "scripts" / "image-check.py", "/opt/vpn-installer/scripts/image-check.py")
            sftp_put_file(sftp, REPO_ROOT / "bin" / "vpn", "/opt/vpn-installer/bin/vpn")
            exec_cmd(client, "chmod +x /opt/vpn-installer/scripts/*.sh /opt/vpn-installer/scripts/*.py /opt/vpn-installer/bin/vpn 2>/dev/null")
            exec_cmd(client, "cp -f /opt/vpn-installer/bin/vpn /usr/local/bin/vpn 2>/dev/null || true")

            # 2. Render and write telemt config.toml
            raw_sec, full_sec = fleet_secrets[ip]
            telemt_conf = render_telemt_config(8443, "wb.ru", raw_sec)
            sftp_put_content(sftp, "/opt/vpn-installer/telemt/config.toml", telemt_conf)
            exec_cmd(client, "chmod 755 /opt/vpn-installer/telemt && chmod 644 /opt/vpn-installer/telemt/config.toml")
            print("    * Rendered /opt/vpn-installer/telemt/config.toml (domain: wb.ru, port: 8443)")

            # 3. Update manifest.json
            update_manifest_cmd = f"""python3 -c '
import json
mf = "/opt/vpn-installer/manifest.json"
try:
    with open(mf, "r", encoding="utf-8") as f:
        data = json.load(f)
    if "protocols" not in data:
        data["protocols"] = {{}}
    data["protocols"]["mtproto"] = {{
        "enabled": True,
        "port": 8443,
        "secret": "{full_sec}",
        "domain": "wb.ru"
    }}
    with open(mf, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print("SUCCESS")
except Exception as e:
    print(f"ERROR: {{e}}")
'"""
            code, out, _ = exec_cmd(client, update_manifest_cmd)
            print(f"    * Manifest update: {out}")

            # 4. Stop any old mtg/mtproto-telemt containers and run compose up
            print("    * Stopping stale MTProto containers...")
            exec_cmd(client, "docker stop mtproto-proxy mtproto-telemt 2>/dev/null; docker rm mtproto-proxy mtproto-telemt 2>/dev/null || true")
            
            print("    * Starting mtproto via Docker Compose...")
            code_up, out_up, err_up = exec_cmd(client, "cd /opt/vpn-installer && docker compose --profile full up -d --remove-orphans")
            print(f"    * Compose up result: code={code_up}")

            # Wait for Telemt STUN and Middle Proxy bootstrap
            time.sleep(6)

            # 5. Verify container and port
            code_ps, out_ps, _ = exec_cmd(client, "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' | grep -E 'mtproto'")
            print(f"    * Container: {out_ps}")

            code_ss, out_ss, _ = exec_cmd(client, "ss -tlnp | grep 8443")
            print(f"    * Port 8443: {out_ss}")

            # 6. Check image-check.py output on the node
            code_chk, out_chk, _ = exec_cmd(client, "python3 /opt/vpn-installer/scripts/image-check.py --json")
            if code_chk == 0:
                try:
                    cdata = json.loads(out_chk)
                    mtp_item = next((x for x in cdata if x["service"] == "mtproto"), None)
                    if mtp_item:
                        print(f"    * image-check: {mtp_item['service']} -> {mtp_item['installed_version']} ({mtp_item['status']})")
                except Exception:
                    pass

        finally:
            sftp.close()
            client.close()

    # 4. Update ru_master central registry
    ru_srv = inventory.get("ru_master")
    if ru_srv:
        print("\n" + "=" * 60)
        print("[+] Updating Central Registry (nodes.json) on ru_master (82.146.63.67)...")
        print("=" * 60)
        ru_client = get_ssh(ru_srv["ip"], ru_srv["user"], ru_srv["password"])
        ru_sftp = ru_client.open_sftp()
        try:
            # Check where nodes.json is located on ru_master
            code_f, out_f, _ = exec_cmd(ru_client, "ls -la /opt/vpn-installer/nodes.json 2>/dev/null || ls -la /etc/sing-box/nodes.json 2>/dev/null || find / -name nodes.json 2>/dev/null")
            print(f"    * Found nodes.json: {out_f}")
            
            # Read current nodes.json
            code_read, out_read, _ = exec_cmd(ru_client, "cat /opt/vpn-installer/nodes.json 2>/dev/null || cat /etc/sing-box/nodes.json 2>/dev/null")
            target_nodes_file = "/opt/vpn-installer/nodes.json"
            if "/opt/vpn-installer/nodes.json" not in out_f and "/etc/sing-box/nodes.json" in out_f:
                target_nodes_file = "/etc/sing-box/nodes.json"

            if code_read == 0 and out_read.strip():
                try:
                    ndata = json.loads(out_read)
                    for n in ndata.get("nodes", []):
                        n_ip = n.get("ip") or n.get("server") or n.get("ipv4")
                        if n_ip in fleet_secrets:
                            raw_s, full_s = fleet_secrets[n_ip]
                            if "protocols" not in n:
                                n["protocols"] = {}
                            n["protocols"]["mtproto"] = {
                                "enabled": True,
                                "port": 8443,
                                "secret": full_s,
                                "domain": "wb.ru"
                            }
                            print(f"    * Updated node in registry: {n.get('name', n_ip)} ({n_ip}) with wb.ru")

                    sftp_put_content(ru_sftp, target_nodes_file, json.dumps(ndata, indent=2))
                    print(f"    * Saved updated {target_nodes_file}")

                except Exception as e:
                    print(f"    [-] Error parsing nodes.json: {e}")

            # Restart sub-server / reload
            exec_cmd(ru_client, "systemctl restart vpn-sub-server 2>/dev/null || true")
            exec_cmd(ru_client, "docker restart vpn-sub-server 2>/dev/null || true")
            exec_cmd(ru_client, "pkill -HUP -f sub-server.py 2>/dev/null || true")
            print("    * Reloaded subscription server.")

            # Probes from ru_master to Node-1, Node-2, Node-3
            print("\n[+] Canary Probes from ru_master (82.146.63.67) to MTProto Nodes:")
            for node_name, node_ip in [("Node-1", "103.54.16.241"), ("Node-2", "45.81.243.59"), ("Node-3", "93.177.116.42")]:
                probe_cmd = f"""python3 -c "
import socket, time
t0 = time.time()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5.0)
try:
    s.connect(('{node_ip}', 8443))
    rtt = (time.time() - t0) * 1000
    print('OK (' + str(round(rtt, 1)) + ' ms)')
    s.close()
except Exception as e:
    print('FAIL: ' + str(e))
" """
                _, probe_out, _ = exec_cmd(ru_client, probe_cmd)
                print(f"    -> {node_name} ({node_ip}:8443): {probe_out}")

            # Check Telegram portal links for a user
            print("\n[+] Testing Telegram Subscription Portal on ru_master:")
            code_tg, out_tg, _ = exec_cmd(ru_client, "curl -s http://127.0.0.1:8088/users.json 2>/dev/null || true")
            if code_tg == 0 and out_tg:
                try:
                    udata = json.loads(out_tg)
                    users = udata.get("users", [])
                    if users:
                        u = users[0]
                        sub_token = u.get("sub_token")
                        uname = u.get("username")
                        portal_url = f"https://zzz.littfed.ru/tg/{sub_token}"
                        print(f"    * Verified User: {uname}")
                        print(f"    * Telegram Portal URL: {portal_url}")
                except Exception:
                    pass

        finally:
            ru_sftp.close()
            ru_client.close()

    print("\n" + "=" * 60)
    print("DEPLOYMENT & LIVE AUDIT COMPLETED")
    print("=" * 60)

if __name__ == "__main__":
    main()
