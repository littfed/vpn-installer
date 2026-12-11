#!/usr/bin/env python3
"""
scripts/verify-telemt-fleet.py
Runs end-to-end status, canary probes, and portal verification for MTProto proxies.
"""

import sys
import os
import json
import time
from pathlib import Path
import paramiko

REPO_ROOT = Path(__file__).resolve().parent.parent

def load_inventory():
    inv_path = REPO_ROOT / "test-servers.local.json"
    with open(inv_path, "r", encoding="utf-8") as f:
        return json.load(f)["servers"]

def get_ssh(ip, user, password):
    for attempt in range(3):
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(ip, username=user, password=password, timeout=15, banner_timeout=30, auth_timeout=30)
            return client
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2)

def exec_cmd(client, cmd, timeout=20):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    code = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8").strip()
    err = stderr.read().decode("utf-8").strip()
    return code, out, err

def main():
    inventory = load_inventory()
    print("=" * 65)
    print("FLEET TELEMT STATUS & CANARY PROBE VERIFICATION")
    print("=" * 65)

    nodes = [
        ("exit_node", "Node-1", "103.54.16.241"),
        ("exit_node_2", "Node-2", "45.81.243.59"),
        ("exit_node_3", "Node-3", "93.177.116.42"),
        ("exit_node_4", "Node-4", "88.218.93.209")
    ]

    for key, label, ip in nodes:
        srv = inventory.get(key)
        if not srv:
            continue
        try:
            c = get_ssh(srv["ip"], srv["user"], srv["password"])
            code_ps, out_ps, _ = exec_cmd(c, "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' | grep -E 'mtproto|telemt'")
            code_ss, out_ss, _ = exec_cmd(c, "ss -tlnp | grep 8443")
            print(f"\n[+] {label} ({ip}):")
            print(f"    Container: {out_ps}")
            print(f"    Port 8443: {out_ss}")
            if not out_ss and "exit_node_2" in key:
                # check logs
                _, logs, _ = exec_cmd(c, "docker logs --tail 15 mtproto-proxy")
                print(f"    Logs:\n{logs}")
            c.close()
        except Exception as e:
            print(f"[-] {label} ({ip}) error: {e}")

    # Ru master checks
    ru_srv = inventory.get("ru_master")
    if ru_srv:
        print("\n" + "=" * 65)
        print("[+] RU Master (82.146.63.67) Canary Probes (TCP Socket to 8443):")
        print("=" * 65)
        ru_c = get_ssh(ru_srv["ip"], ru_srv["user"], ru_srv["password"])
        try:
            for _, label, ip in nodes:
                cmd = f"""python3 -c "
import socket, time
t0 = time.time()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5.0)
try:
    s.connect(('{ip}', 8443))
    rtt = (time.time() - t0) * 1000
    print('CONNECTED (' + str(round(rtt, 1)) + ' ms)')
    s.close()
except Exception as e:
    print('CONNECTION FAILED: ' + str(e))
" """
                _, probe_out, _ = exec_cmd(ru_c, cmd)
                print(f"    -> {label:<8} ({ip}:8443): {probe_out}")

            print("\n[+] Subscription & Telegram Portal Check on ru_master:")
            code_u, out_u, _ = exec_cmd(ru_c, "cat /opt/vpn-installer/users.json 2>/dev/null")
            if code_u == 0 and out_u:
                udata = json.loads(out_u)
                users = udata.get("users", [])
                if users:
                    u = users[0]
                    token = u.get("sub_token")
                    uname = u.get("username")
                    print(f"    * Test user: {uname}")
                    print(f"    * Web portal: https://zzz.littfed.ru/tg/{token}")
                    
                    code_h, html_out, _ = exec_cmd(ru_c, f"curl -s http://127.0.0.1:8088/tg/{token} 2>/dev/null || true")
                    if "tg://proxy?" in html_out:
                        import re
                        links = re.findall(r'tg://proxy\?[^"\'<\s]+', html_out)
                        print(f"    * Found {len(links)} MTProto link(s) on portal:")
                        for l in links:
                            # Verify Fake-TLS domain in secret
                            m_sec = re.search(r'secret=([a-f0-9]+)', l)
                            sec_hex = m_sec.group(1) if m_sec else ""
                            dom = ""
                            if len(sec_hex) > 34:
                                try:
                                    dom = bytes.fromhex(sec_hex[34:]).decode('utf-8', errors='ignore')
                                except Exception:
                                    pass
                            m_srv = re.search(r'server=([^&]+)', l)
                            srv_ip = m_srv.group(1) if m_srv else "unknown"
                            print(f"      - Server: {srv_ip} | Domain: {dom} | Link: {l}")
        finally:
            ru_c.close()

if __name__ == "__main__":
    main()
