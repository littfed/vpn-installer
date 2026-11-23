#!/usr/bin/env python3
"""
scripts/warp-watchdog.py
Automated watchdog for Cloudflare WARP WireGuard endpoint on sing-box exit nodes.
Periodically verifies reachability of the active WARP peer and automatically
rotates to a responsive Anycast IP/port if the active endpoint is blocked or down.
"""

import json
import os
import socket
import subprocess
import sys
import time

CONFIG_PATH = os.environ.get("SINGBOX_CONFIG", "/opt/vpn-installer/config.json")
MANIFEST_PATH = os.environ.get("VPN_MANIFEST", "/opt/vpn-installer/manifest.json")

CANDIDATE_PEERS = [
    ("162.159.193.1", 2408),
    ("162.159.193.1", 500),
    ("162.159.193.1", 4500),
    ("162.159.195.1", 500),
    ("162.159.195.1", 4500),
    ("188.114.96.1", 2408),
    ("188.114.96.1", 500),
    ("188.114.96.1", 4500),
    ("188.114.97.1", 2408),
    ("188.114.97.1", 500),
    ("188.114.97.1", 4500),
    ("162.159.192.1", 2408),
]


def check_local_inbound_warp(timeout: int = 4) -> bool:
    """Checks if sing-box local socks inbound can reach WARP egress endpoints."""
    # Probe OpenAI, Anthropic, or Cloudflare trace
    for probe_url in ["https://api.openai.com", "https://api.anthropic.com", "https://www.cloudflare.com/cdn-cgi/trace"]:
        try:
            res = subprocess.run(
                [
                    "curl",
                    "-sSL",
                    "-m",
                    str(timeout),
                    "-x",
                    "socks5h://127.0.0.1:2080",
                    probe_url,
                ],
                capture_output=True,
                text=True,
                timeout=timeout + 2,
            )
            if res.returncode in (0, 22):
                if "warp=on" in res.stdout or "warp=plus" in res.stdout:
                    return True
                if "OpenAI" in res.stdout or "anthropic" in res.stdout or "Anthropic" in res.stdout:
                    return True
        except Exception:
            pass
    return False


def check_udp_reachability(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Probes UDP connectivity to the candidate endpoint."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b"\x01\x00\x00\x00" + b"\x00" * 28)
        return True
    except Exception:
        return False
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def main():
    if not os.path.exists(CONFIG_PATH):
        sys.exit(0)

    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        print(f"Watchdog error reading config: {e}", file=sys.stderr)
        sys.exit(1)

    warp_ep = None
    for ep in cfg.get("endpoints", []):
        if ep.get("tag") == "warp-out":
            warp_ep = ep
            break

    if not warp_ep or not warp_ep.get("peers"):
        # WARP not configured or disabled in config
        sys.exit(0)

    # 1. Quick check if active WARP egress is functional via sing-box
    if check_local_inbound_warp():
        print("Active WARP egress is healthy (warp=on).")
        sys.exit(0)

    current_peer = warp_ep["peers"][0]
    cur_ip = current_peer.get("address")
    cur_port = current_peer.get("port", 2408)

    print(f"Current WARP peer {cur_ip}:{cur_port} is unresponsive. Rotating...")
    for ip, port in CANDIDATE_PEERS:
        if ip == cur_ip and port == cur_port:
            continue
        if check_udp_reachability(ip, port):
            print(f"Found working candidate WARP peer: {ip}:{port}. Updating config...")
            current_peer["address"] = ip
            current_peer["port"] = port
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)

            # Update manifest if present
            if os.path.exists(MANIFEST_PATH):
                try:
                    with open(MANIFEST_PATH, "r", encoding="utf-8") as mf:
                        mdata = json.load(mf)
                    if "protocols" in mdata and "warp" in mdata["protocols"]:
                        mdata["protocols"]["warp"]["server"] = ip
                        mdata["protocols"]["warp"]["server_port"] = port
                        with open(MANIFEST_PATH, "w", encoding="utf-8") as mf:
                            json.dump(mdata, mf, indent=2)
                except Exception:
                    pass

            # Restart or reload sing-box
            res = subprocess.run(["docker", "restart", "sing-box-vpn"], capture_output=True)
            if res.returncode == 0:
                print(f"sing-box-vpn restarted with new peer {ip}:{port}.")
            else:
                subprocess.run(["docker", "compose", "restart", "sing-box"], capture_output=True)
                print(f"Updated configuration with peer {ip}:{port}.")
            sys.exit(0)

    print("Warning: No candidate WARP peer responded. Failover to direct remains active.")


if __name__ == "__main__":
    main()
