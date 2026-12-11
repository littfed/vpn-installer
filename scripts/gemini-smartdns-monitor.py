#!/usr/bin/env python3
"""
Gemini SmartDNS Auto-Healing Health Monitor
Monitors a pool of SmartDNS upstreams (Xbox, GeoHide, Bezmezhau, Comss),
validates live HTTPS access to Google Gemini without regional blocks,
and dynamically manages Sing-box split-routing on exit nodes.

Adapted from zeklop/shadowrocket-configs architecture for server-side execution.
"""

import os
import sys
import json
import time
import socket
import ssl
import struct
import base64
import argparse
import subprocess
import urllib.request
import urllib.error
import shutil
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Any

PROVIDERS = [
    {
        "id": "xbox",
        "name": "Xbox DNS",
        "url": "https://xbox-dns.ru/dns-query",
        "server": "xbox-dns.ru",
        "path": "/dns-query",
        "probe": "ai.google.dev"
    },
    {
        "id": "geohide",
        "name": "GeoHide DNS",
        "url": "https://geohide.ru/dns-query",
        "server": "geohide.ru",
        "path": "/dns-query",
        "probe": "makersuite.google.com"
    },
    {
        "id": "bezmezhau",
        "name": "Bezmezhau DNS",
        "url": "https://dns.bezmezhau.com/dns-query",
        "server": "dns.bezmezhau.com",
        "path": "/dns-query",
        "probe": "bard.google.com"
    },
    {
        "id": "comss",
        "name": "Comss DNS",
        "url": "https://dns.comss.one/dns-query",
        "server": "dns.comss.one",
        "path": "/dns-query",
        "probe": "gemini.google"
    }
]

DEFAULT_STATE_FILE = "/opt/vpn-installer/state/smartdns_state.json"
DEFAULT_CONFIG_FILE = "/opt/vpn-installer/config.json"
TARGET_HOST = "gemini.google.com"

# ==============================================================================
# Binary DNS Wireformat (RFC 1035 / RFC 8484)
# ==============================================================================

def build_dns_query(domain: str) -> bytes:
    """Build standard RFC 1035 A-record recursive query."""
    header = struct.pack(">HHHHHH", 0x474D, 0x0100, 1, 0, 0, 0)
    qname = b""
    for part in domain.strip(".").split("."):
        b = part.encode("latin1", errors="replace")
        qname += bytes([len(b)]) + b
    qname += b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def parse_dns_ips(data: bytes) -> List[str]:
    """Parse public IPv4 addresses from DNS response."""
    if len(data) < 12:
        return []
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", data[:12])
    if (flags & 0x000F) != 0:  # RCODE != NOERROR
        return []
        
    offset = 12
    for _ in range(qdcount):
        while offset < len(data):
            l = data[offset]
            if l == 0:
                offset += 5
                break
            elif (l & 0xC0) == 0xC0:
                offset += 6
                break
            else:
                offset += 1 + l
                
    ips = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        if (data[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(data) and data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
            
        if offset + 10 > len(data):
            break
        atype, aclass, ttl, rdlen = struct.unpack(">HHIH", data[offset:offset+10])
        offset += 10
        rdata = data[offset:offset+rdlen]
        offset += rdlen
        if atype == 1 and rdlen == 4:
            octets = list(rdata)
            # Filter out blackholes (0.0.0.0), loopback, RFC 1918 private IPs
            if octets[0] not in (0, 10, 127) and not (octets[0] == 172 and 16 <= octets[1] <= 31) and not (octets[0] == 192 and octets[1] == 168):
                ips.append(socket.inet_ntoa(rdata))
                
    return list(dict.fromkeys(ips))

# ==============================================================================
# Health Validation Engine
# ==============================================================================

def resolve_provider_doh(provider: Dict[str, str], domain: str, timeout: int = 4) -> List[str]:
    """Resolve domain via provider DoH endpoint using curl/urllib."""
    pkt = build_dns_query(domain)
    b64 = base64.urlsafe_b64encode(pkt).decode().rstrip("=")
    url = f"{provider['url']}?dns={b64}"
    
    # Try curl HTTP/2
    try:
        cmd = ["curl", "-s", "--http2", "-m", str(timeout), "-H", "Accept: application/dns-message", url]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode == 0 and len(res.stdout) >= 12:
            return parse_dns_ips(res.stdout)
    except Exception:
        pass
        
    # Fallback to urllib
    ctx = ssl._create_unverified_context()
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/dns-message", "User-Agent": "curl/7.88.1"})
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            data = resp.read()
            return parse_dns_ips(data)
    except Exception:
        pass
        
    return []


def validate_gemini_page(ip: str, probe_domain: str, timeout: int = 5) -> Tuple[bool, str, float]:
    """
    Test live HTTPS connection to the SNI proxy IP for Gemini access.
    Validates:
    - TLS Handshake passes with SNI gemini.google.com.
    - HTTP 200 OK response.
    - HTML body contains <title>...Gemini</title>.
    - HTML body does NOT contain 'Gemini isn't currently supported in your country'.
    """
    t0 = time.time()
    url = f"https://{probe_domain}/app?health={int(t0)}"
    cmd = [
        "curl", "-s", "-i", "--http2", "-m", str(timeout),
        "--resolve", f"{probe_domain}:443:{ip}",
        "-H", f"Host: {TARGET_HOST}",
        "-H", "Cache-Control: no-cache",
        "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        url
    ]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        rtt = (time.time() - t0) * 1000
        output = res.stdout.decode("utf-8", errors="replace")
        
        # Check HTTP status
        first_line = output.split("\r\n")[0] if "\r\n" in output else output.split("\n")[0]
        if "200" not in first_line:
            return False, f"Non-200 status: {first_line.strip()}", rtt
            
        # Check for Gemini title
        has_title = ("<title" in output and "Gemini" in output) or "BardChatUi" in output
        if not has_title:
            return False, "Page title does not match Gemini", rtt
            
        # Check for regional block string
        block_markers = [
            "isn't currently supported in your country",
            "is not supported in your country",
            "currently not supported in your country",
            "country is not supported"
        ]
        for marker in block_markers:
            if marker in output.lower():
                return False, "Regional restriction detected in body", rtt
                
        return True, "Healthy (HTTP 200, valid Gemini UI)", rtt
    except Exception as e:
        return False, f"Connection error: {e}", (time.time() - t0) * 1000


def test_provider(provider: Dict[str, str], timeout: int = 5) -> Dict[str, Any]:
    """Execute complete healthcheck for a single SmartDNS provider."""
    result: Dict[str, Any] = {
        "id": provider["id"],
        "name": provider["name"],
        "url": provider["url"],
        "server": provider["server"],
        "path": provider["path"],
        "resolved_ips": [],
        "healthy": False,
        "status": "UNKNOWN",
        "rtt_ms": 0.0
    }
    
    ips = resolve_provider_doh(provider, TARGET_HOST, timeout=timeout)
    result["resolved_ips"] = ips
    if not ips:
        result["status"] = "DoH resolve failed or no public IPv4 returned"
        return result
        
    # Test HTTPS to the resolved SNI proxy IP
    primary_ip = ips[0]
    ok, status_msg, rtt = validate_gemini_page(primary_ip, provider["probe"], timeout=timeout)
    result["healthy"] = ok
    result["status"] = status_msg
    result["rtt_ms"] = round(rtt, 1)
    return result

# ==============================================================================
# State & Sing-box Config Management
# ==============================================================================

def load_state(state_file: str = DEFAULT_STATE_FILE) -> Dict[str, Any]:
    """Load cached state from disk."""
    if os.path.exists(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"selected": None, "last_check": None, "providers": {}}


def save_state(state: Dict[str, Any], state_file: str = DEFAULT_STATE_FILE) -> None:
    """Save state to disk."""
    os.makedirs(os.path.dirname(os.path.abspath(state_file)), exist_ok=True)
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def update_singbox_smartdns_upstream(provider: Optional[Dict[str, str]], config_file: str = DEFAULT_CONFIG_FILE) -> bool:
    """
    Update Sing-box config.json with the chosen SmartDNS upstream.
    If provider is None (all SmartDNS down), switch AI domains to warp-failover.
    """
    if not os.path.exists(config_file):
        print(f"Config file {config_file} not found; skipping Sing-box update.")
        return False
        
    try:
        with open(config_file, "r", encoding="utf-8") as f:
            cfg = json.load(f)
            
        changed = False
        
        # 1. Update dns.servers
        dns_block = cfg.setdefault("dns", {})
        servers = dns_block.get("servers", [])
        
        if provider:
            smart_srv = {
                "tag": "dns-smart-ai",
                "type": "https",
                "server": provider["server"],
                "server_port": 443,
                "path": provider["path"],
                "domain_resolver": "dns-direct"
            }
            # Check if already present and identical
            existing = next((s for s in servers if s.get("tag") == "dns-smart-ai"), None)
            if not existing or existing.get("server") != provider["server"]:
                new_servers = [s for s in servers if s.get("tag") != "dns-smart-ai"]
                dns_block["servers"] = [smart_srv] + new_servers
                changed = True
        else:
            # Remove dns-smart-ai if all down
            if any(s.get("tag") == "dns-smart-ai" for s in servers):
                dns_block["servers"] = [s for s in servers if s.get("tag") != "dns-smart-ai"]
                changed = True
                
        # 2. Update route.rules for AI domains
        ai_web_domains = [
            "gemini.google.com",
            "aistudio.google.com",
            "notebooklm.google.com",
            "deepmind.google",
            "deepmind.com",
            "makersuite.google.com"
        ]
        ai_api_domains = [
            "generativelanguage.googleapis.com",
            "alkalimining-pa.googleapis.com",
            "proactivebackend-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com"
        ]
        target_web_outbound = "direct" if provider else "warp-failover"
        
        # Ensure dns.rules directs web domains to dns-smart-ai when active
        if provider:
            dns_rules = dns_block.setdefault("rules", [])
            existing_rule = next((r for r in dns_rules if r.get("server") == "dns-smart-ai"), None)
            if not existing_rule or existing_rule.get("domain") != ai_web_domains:
                new_dns_rules = [r for r in dns_rules if r.get("server") != "dns-smart-ai"]
                dns_block["rules"] = [{"domain": ai_web_domains, "server": "dns-smart-ai"}] + new_dns_rules
                changed = True
        else:
            dns_rules = dns_block.get("rules", [])
            if any(r.get("server") == "dns-smart-ai" for r in dns_rules):
                dns_block["rules"] = [r for r in dns_rules if r.get("server") != "dns-smart-ai"]
                changed = True
                
        # Reconstruct route rules cleanly
        route_rules = cfg.get("route", {}).get("rules", [])
        new_route_rules = []
        has_web_rule = False
        has_api_rule = False
        
        for rule in route_rules:
            doms = rule.get("domain", [])
            if any(d in doms for d in ["gemini.google.com", "aistudio.google.com"]):
                new_route_rules.append({
                    "domain": ai_web_domains,
                    "outbound": target_web_outbound
                })
                has_web_rule = True
            elif any(d in doms for d in ["generativelanguage.googleapis.com", "alkalimining-pa.googleapis.com"]):
                new_route_rules.append({
                    "domain": ai_api_domains,
                    "outbound": "warp-failover"
                })
                has_api_rule = True
            else:
                new_route_rules.append(rule)
                
        if not has_api_rule and has_web_rule:
            # Insert API rule right after web rule
            idx = next(i for i, r in enumerate(new_route_rules) if "gemini.google.com" in r.get("domain", []))
            new_route_rules.insert(idx + 1, {
                "domain": ai_api_domains,
                "outbound": "warp-failover"
            })
            changed = True
            
        if cfg.get("route", {}).get("rules") != new_route_rules:
            cfg["route"]["rules"] = new_route_rules
            changed = True
                    
        if changed:
            # Preserve bind-mount inode by writing to temp and catting
            temp_path = config_file + ".tmp"
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
                
            shutil.copyfile(temp_path, config_file)
            if os.path.exists(temp_path):
                os.remove(temp_path)
                
            # Reload Sing-box
            res = subprocess.run(["docker", "kill", "-s", "HUP", "sing-box-vpn"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            print(f"Sing-box config updated (upstream: {provider['name'] if provider else 'WARP-FALLBACK'}) and reloaded.")
            return True
        else:
            print("Sing-box config already matches current healthy provider.")
            return False
    except Exception as e:
        print(f"Error updating Sing-box config: {e}")
        return False

# ==============================================================================
# Health Check Runner Loop
# ==============================================================================

def run_healthcheck(config_path: str = DEFAULT_CONFIG_FILE, state_path: str = DEFAULT_STATE_FILE, force: bool = False) -> Optional[str]:
    """Execute provider healthcheck, stick to current if healthy, fail over if degraded."""
    state = load_state(state_path)
    current_selected = state.get("selected")
    
    print(f"\n[{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}] Running Gemini SmartDNS Healthcheck...")
    
    # Sort providers so currently selected is tested first (avoid flapping)
    ordered_providers = sorted(PROVIDERS, key=lambda p: 0 if p["id"] == current_selected else 1)
    
    chosen_provider: Optional[Dict[str, str]] = None
    all_results = {}
    
    for p in ordered_providers:
        res = test_provider(p, timeout=5)
        all_results[p["id"]] = res
        status_tag = "✓ HEALTHY" if res["healthy"] else "✗ FAILED"
        print(f"  [{res['id']:9s}] {p['name']:14s} -> {status_tag:10s} ({res['rtt_ms']} ms) - {res['status']}")
        
        if res["healthy"] and not chosen_provider:
            chosen_provider = p
            if not force:
                # First healthy wins, keep running
                break
                
    # Update state
    state["last_check"] = datetime.now(timezone.utc).isoformat()
    state["providers"] = all_results
    state["selected"] = chosen_provider["id"] if chosen_provider else None
    save_state(state, state_path)
    
    # If selected provider changed or was updated
    if chosen_provider:
        print(f"\n=> Active SmartDNS: {chosen_provider['name']} ({chosen_provider['server']})")
        update_singbox_smartdns_upstream(chosen_provider, config_path)
        return chosen_provider["id"]
    else:
        print("\n=> ALL SmartDNS providers failed! Falling back to Cloudflare WARP failover.")
        update_singbox_smartdns_upstream(None, config_path)
        return None

# ==============================================================================
# CLI Entrypoint
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(description="Gemini SmartDNS Auto-Healing Health Monitor")
    parser.add_argument("--once", action="store_true", help="Run once and exit (for systemd timer/cron)")
    parser.add_argument("--loop", action="store_true", help="Run continuously in background daemon loop")
    parser.add_argument("--interval", type=int, default=120, help="Check interval in seconds for daemon loop (default: 120)")
    parser.add_argument("--force", action="store_true", help="Test all providers without stopping at first healthy")
    parser.add_argument("--config", default=DEFAULT_CONFIG_FILE, help=f"Path to Sing-box config (default: {DEFAULT_CONFIG_FILE})")
    parser.add_argument("--state", default=DEFAULT_STATE_FILE, help=f"Path to state JSON (default: {DEFAULT_STATE_FILE})")
    
    args = parser.parse_args()
    
    if args.loop:
        print(f"Starting Gemini SmartDNS Health Monitor daemon (interval: {args.interval}s)...")
        while True:
            try:
                run_healthcheck(config_path=args.config, state_path=args.state, force=args.force)
            except Exception as e:
                print(f"Unexpected monitor error: {e}")
            time.sleep(args.interval)
    else:
        run_healthcheck(config_path=args.config, state_path=args.state, force=args.force)


if __name__ == "__main__":
    main()
