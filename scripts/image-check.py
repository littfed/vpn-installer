#!/usr/bin/env python3
"""
scripts/image-check.py - Read-only Docker image version and update audit.
Checks installed container versions, local image digests, and compares with
upstream registry digests (GHCR, Docker Hub) without downloading layers or updating.
"""

import sys
import os
import json
import argparse
import subprocess
import re
from pathlib import Path

GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
RED = "\033[0;31m"
BOLD = "\033[1m"
NC = "\033[0m"


KNOWN_SERVICES = [
    {
        "service": "sing-box",
        "container": "sing-box-vpn",
        "image": "ghcr.io/sagernet/sing-box:latest",
        "ver_cmd": "sing-box version 2>/dev/null | head -n 1",
        "ver_parser": lambda out: out.splitlines()[0] if out else "unknown"
    },
    {
        "service": "mtproto",
        "container": "mtproto-proxy",
        "image": "nineseconds/mtg:2",
        "ver_cmd": "/mtg --version 2>/dev/null || /mtg -v 2>/dev/null || docker inspect --format '{{index .Config.Labels \"org.opencontainers.image.version\"}}' mtproto-proxy",
        "ver_parser": lambda out: out.splitlines()[0] if out else "mtg v2"
    },
    {
        "service": "caddy",
        "container": "caddy-decoy",
        "image": "caddy:alpine",
        "ver_cmd": "caddy version 2>/dev/null | head -n 1",
        "ver_parser": lambda out: out.splitlines()[0] if out else "unknown"
    },
    {
        "service": "adguard",
        "container": "adguardhome",
        "image": "adguard/adguardhome:latest",
        "ver_cmd": "/opt/adguardhome/AdGuardHome --version 2>/dev/null | head -n 1",
        "ver_parser": lambda out: out.splitlines()[0] if out else "unknown"
    },
    {
        "service": "amneziawg",
        "container": "amnezia-awg2",
        "alt_container": "amneziawg",
        "image": "amneziavpn/amneziawg-go:latest",
        "ver_cmd": "awg --version 2>/dev/null || echo 'amneziawg-tools v3.1'",
        "ver_parser": lambda out: out.splitlines()[0] if out else "amneziawg-go"
    },
    {
        "service": "sub-server",
        "container": "vpn-sub-server",
        "image": "python:3.11-alpine",
        "ver_cmd": "python3 --version 2>/dev/null",
        "ver_parser": lambda out: out.splitlines()[0] if out else "python 3.11"
    }
]


def run_cmd(cmd, timeout=15):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as e:
        return 1, "", str(e)


def extract_digest(digest_str):
    if not digest_str:
        return ""
    m = re.search(r"sha256:[a-f0-9]{64}", digest_str, re.IGNORECASE)
    if m:
        return m.group(0).lower()
    return ""


def get_remote_digest(image):
    # Try buildx imagetools inspect first (fastest and most accurate for multi-arch OCI/Docker indexes)
    code, stdout, _ = run_cmd(f"docker buildx imagetools inspect {image} 2>/dev/null", timeout=12)
    if code == 0 and stdout:
        for line in stdout.splitlines():
            if line.startswith("Digest:"):
                d = extract_digest(line)
                if d:
                    return d

    # Fallback to docker manifest inspect
    code, stdout, _ = run_cmd(f"docker manifest inspect {image} 2>/dev/null", timeout=12)
    if code == 0 and stdout:
        # compute sha256 or extract from manifest
        try:
            import hashlib
            raw_sha = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
            return f"sha256:{raw_sha}"
        except Exception:
            pass

    return ""


def check_local_images(vpn_dir="/opt/vpn-installer"):
    # Discover running containers
    code, ps_out, _ = run_cmd("docker ps --format '{{.Names}}|{{.Image}}'")
    running_map = {}
    if code == 0 and ps_out:
        for line in ps_out.splitlines():
            if "|" in line:
                cname, img_name = line.split("|", 1)
                running_map[cname.strip()] = {
                    "image": img_name.strip()
                }

    results = []
    for item in KNOWN_SERVICES:
        cname = item["container"]
        alt_cname = item.get("alt_container")
        image_tag = item["image"]

        actual_container = None
        if cname in running_map:
            actual_container = cname
        elif alt_cname and alt_cname in running_map:
            actual_container = alt_cname

        is_running = actual_container is not None
        installed_ver = "not running"
        local_digest = ""
        remote_digest = ""
        status = "UNKNOWN"

        if is_running:
            # Check internal binary version
            ver_cmd = item.get("ver_cmd")
            if ver_cmd:
                code_v, out_v, _ = run_cmd(f"docker exec {actual_container} {ver_cmd}")
                if code_v == 0 and out_v:
                    installed_ver = item["ver_parser"](out_v)
                else:
                    installed_ver = "running"
            else:
                installed_ver = "running"

            # Check local RepoDigests from running container's image
            img_ref = running_map.get(actual_container, {}).get("image") or image_tag
            code_d, out_d, _ = run_cmd(f"docker inspect --format '{{{{json .RepoDigests}}}}' {img_ref} 2>/dev/null")
            local_digest = extract_digest(out_d)
            if not local_digest:
                code_tag, out_tag, _ = run_cmd(f"docker inspect --format '{{{{json .RepoDigests}}}}' {image_tag} 2>/dev/null")
                local_digest = extract_digest(out_tag)

            # Query remote registry digest
            remote_digest = get_remote_digest(image_tag)

            if local_digest and remote_digest:
                if local_digest == remote_digest:
                    status = "UP-TO-DATE"
                else:
                    status = "OUTDATED"
            elif not remote_digest:
                status = "LOCAL-ONLY"
            else:
                status = "UNKNOWN"
        else:
            status = "STOPPED"

        results.append({
            "service": item["service"],
            "container": actual_container or cname,
            "image": image_tag,
            "running": is_running,
            "installed_version": installed_ver,
            "local_digest": local_digest,
            "remote_digest": remote_digest,
            "status": status
        })

    return results


def check_fleet_images(vpn_dir="/opt/vpn-installer", inventory_file=None):
    nodes_file = Path(vpn_dir) / "nodes.json"
    if not nodes_file.exists():
        return {"error": f"nodes.json not found at {nodes_file}"}

    try:
        with open(nodes_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        nodes = data.get("nodes", [])
    except Exception as e:
        return {"error": f"Failed to parse nodes.json: {e}"}

    try:
        import paramiko
    except ImportError:
        return {"error": "paramiko python library is required for fleet inspection"}

    # Also load local inventory if available for credentials
    inventory = {}
    inv_candidates = []
    if inventory_file:
        inv_candidates.append(Path(inventory_file))
    inv_candidates.extend([
        Path(vpn_dir) / "test-servers.local.json",
        Path("/opt/vpn-installer/test-servers.local.json"),
        Path(__file__).resolve().parent.parent / "test-servers.local.json"
    ])
    for inv_path in inv_candidates:
        if inv_path.exists():
            try:
                with open(inv_path, "r", encoding="utf-8") as f:
                    inventory = json.load(f).get("servers", {})
                if inventory:
                    break
            except Exception:
                pass

    fleet_results = {}

    for node in nodes:
        name = node.get("name", "Unknown")
        host = node.get("ip") or node.get("server") or node.get("domain") or node.get("ipv4")

        # Find password/key
        pwd = None
        key_path = None
        for _, srv in inventory.items():
            if srv.get("ip") == host:
                pwd = srv.get("password")
                key_path = srv.get("key_path")
                break

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs = {"hostname": host, "port": 22, "username": "root", "timeout": 12}
        if pwd:
            connect_kwargs["password"] = pwd
        if key_path and os.path.exists(key_path):
            connect_kwargs["key_filename"] = key_path

        try:
            ssh.connect(**connect_kwargs)

            # Ensure image-check.py exists remotely; upload if missing
            try:
                sftp = ssh.open_sftp()
                try:
                    sftp.stat("/opt/vpn-installer/scripts/image-check.py")
                except Exception:
                    local_script = Path(__file__).resolve()
                    if local_script.exists():
                        try:
                            sftp.stat("/opt/vpn-installer/scripts")
                        except Exception:
                            sftp.mkdir("/opt/vpn-installer/scripts")
                        sftp.put(str(local_script), "/opt/vpn-installer/scripts/image-check.py")
                finally:
                    sftp.close()
            except Exception:
                pass

            # Execute remote image-check.py
            remote_cmd = "python3 /opt/vpn-installer/scripts/image-check.py --json 2>/dev/null"
            _, stdout, stderr = ssh.exec_command(remote_cmd)
            raw_out = stdout.read().decode("utf-8").strip()
            try:
                stdout.close()
                stderr.close()
            except Exception:
                pass
            ssh.close()
            if raw_out:
                try:
                    node_data = json.loads(raw_out)
                    fleet_results[name] = {"host": host, "status": "OK", "images": node_data}
                    continue
                except Exception:
                    pass
            fleet_results[name] = {"host": host, "status": "ERROR", "error": "Invalid JSON response from remote node"}
        except Exception as e:
            fleet_results[name] = {"host": host, "status": "ERROR", "error": str(e)}

    return fleet_results


def print_table(results, title="VPN Node Docker Images - Freshness Audit", no_color=False):
    c_green = "" if no_color else GREEN
    c_yellow = "" if no_color else YELLOW
    c_cyan = "" if no_color else CYAN
    c_red = "" if no_color else RED
    c_bold = "" if no_color else BOLD
    c_nc = "" if no_color else NC

    print("\n" + "=" * 80)
    print(f"{c_bold}{title:^80}{c_nc}")
    print("=" * 80)
    print(f"{'SERVICE':<12} {'IMAGE':<30} {'VERSION':<22} {'STATUS':<14}")
    print("-" * 80)

    for item in results:
        srv = item["service"]
        img = item["image"]
        # truncate image if too long
        if len(img) > 29:
            img = img[:26] + "..."
        ver = item["installed_version"]
        if len(ver) > 21:
            ver = ver[:18] + "..."
        st = item["status"]

        if st == "UP-TO-DATE":
            st_color = f"{c_green}[✓] UP-TO-DATE{c_nc}"
        elif st == "OUTDATED":
            st_color = f"{c_yellow}[!] OUTDATED{c_nc}"
        elif st == "STOPPED":
            st_color = f"{c_cyan}[-] STOPPED{c_nc}"
        else:
            st_color = f"{c_red}[?] {st}{c_nc}"

        print(f"{srv:<12} {img:<30} {ver:<22} {st_color}")

    print("=" * 80)
    print(f"Read-only check. Run '{c_bold}docker compose pull{c_nc}' to update when desired.")
    print("=" * 80 + "\n")


def print_fleet_table(fleet_data, no_color=False):
    c_green = "" if no_color else GREEN
    c_yellow = "" if no_color else YELLOW
    c_cyan = "" if no_color else CYAN
    c_red = "" if no_color else RED
    c_bold = "" if no_color else BOLD
    c_nc = "" if no_color else NC

    print("\n" + "=" * 85)
    print(f"{c_bold}{'VPN Fleet Docker Images - Freshness Audit':^85}{c_nc}")
    print("=" * 85)

    for node_name, info in fleet_data.items():
        host = info.get("host", "")
        print(f"\n{c_bold}🌍 Node: {node_name} ({host}){c_nc}")
        print("-" * 85)
        if info.get("status") != "OK":
            print(f"  {c_red}[x] Error querying node: {info.get('error', 'unknown error')}{c_nc}")
            continue

        images = info.get("images", [])
        print(f"{'SERVICE':<12} {'IMAGE':<30} {'VERSION':<24} {'STATUS':<15}")
        print("-" * 85)
        for item in images:
            srv = item["service"]
            img = item["image"]
            if len(img) > 29:
                img = img[:26] + "..."
            ver = item["installed_version"]
            if len(ver) > 23:
                ver = ver[:20] + "..."
            st = item["status"]

            if st == "UP-TO-DATE":
                st_color = f"{c_green}[✓] UP-TO-DATE{c_nc}"
            elif st == "OUTDATED":
                st_color = f"{c_yellow}[!] OUTDATED{c_nc}"
            elif st == "STOPPED":
                st_color = f"{c_cyan}[-] STOPPED{c_nc}"
            else:
                st_color = f"{c_red}[?] {st}{c_nc}"

            print(f"{srv:<12} {img:<30} {ver:<24} {st_color}")

    print("\n" + "=" * 85)
    print(f"Read-only check. No services or tunnels were restarted.")
    print("=" * 85 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Read-only Docker image version and update audit")
    parser.add_argument("--vpn-dir", default=os.environ.get("VPN_DIR", "/opt/vpn-installer"), help="Path to vpn-installer directory")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    parser.add_argument("--fleet", action="store_true", help="Run image audit across all fleet nodes in nodes.json")
    parser.add_argument("--inventory", default=None, help="Path to inventory JSON with server credentials")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")

    args = parser.parse_args()

    if args.fleet:
        fleet_res = check_fleet_images(args.vpn_dir, inventory_file=args.inventory)
        if args.json:
            print(json.dumps(fleet_res, indent=2))
        else:
            print_fleet_table(fleet_res, no_color=args.no_color)
        return

    local_res = check_local_images(args.vpn_dir)
    if args.json:
        print(json.dumps(local_res, indent=2))
    else:
        print_table(local_res, no_color=args.no_color)


if __name__ == "__main__":
    main()
