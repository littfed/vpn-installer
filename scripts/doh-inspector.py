#!/usr/bin/env python3
"""
DoH Inspector & Security/Filter Audit Tool
Zero-dependency diagnostic utility to probe, audit, and compare DNS-over-HTTPS (DoH) servers.

Features:
- Binary DNS wireformat encoder/decoder (RFC 1035 / RFC 8484).
- Protocol audit: HTTP/1.1, HTTP/2, HTTP/3, GET/POST (RFC 8484), JSON DoH, RTT measurement.
- SmartDNS / AntiZapret detector: detects SNI proxy IP rewrites with ASN/GeoIP enrichment.
- Content filter detector: AdBlock (0.0.0.0/NXDOMAIN), Censorship/RKN/Meta.
- ECS (EDNS Client Subnet) privacy leak probe.
- Multi-perspective vantage point runner (Local ISP vs Remote VPS via SSH).
- Colored ANSI terminal tables and auto-generated Markdown + HTML reports.
"""

import sys
import os
import json
import socket
import ssl
import struct
import base64
import time
import argparse
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Any

# ==============================================================================
# Constants & Defaults
# ==============================================================================

DEFAULT_ENDPOINTS = [
    "https://sync.bezmezhau.com/dns-query",
    "https://dns.dns-ai.ru/dns-query",
    "https://doh.dagami.ru/dns-query"
]

CANONICAL_RESOLVER = "https://1.1.1.1/dns-query"
CANONICAL_BACKUP = "https://dns.google/dns-query"

DEFAULT_DOMAINS = [
    # AI Services
    {"domain": "gemini.google.com", "category": "AI"},
    {"domain": "chatgpt.com", "category": "AI"},
    {"domain": "claude.ai", "category": "AI"},
    {"domain": "aistudio.google.com", "category": "AI"},
    
    # Censored / Blocked in RU
    {"domain": "rutracker.org", "category": "Blocked"},
    {"domain": "instagram.com", "category": "Blocked"},
    {"domain": "ntc.party", "category": "Blocked"},
    
    # Ads & Telemetry
    {"domain": "doubleclick.net", "category": "Ads"},
    {"domain": "mc.yandex.ru", "category": "Ads"},
    {"domain": "google-analytics.com", "category": "Ads"},
    
    # Clean Reference
    {"domain": "google.com", "category": "Clean"},
    {"domain": "cloudflare.com", "category": "Clean"}
]

# In-memory GeoIP/ASN Cache to avoid repeat queries
_GEO_CACHE: Dict[str, Dict[str, str]] = {}
_CANONICAL_CACHE: Dict[str, List[str]] = {}

# ANSI Colors
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"
C_BLUE = "\033[34m"
C_CYAN = "\033[36m"
C_MAGENTA = "\033[35m"
C_GRAY = "\033[90m"

# ==============================================================================
# Binary DNS Packet Builder & Parser (RFC 1035)
# ==============================================================================

def build_dns_query(domain: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    """Build a standard RFC 1035 recursive DNS query packet."""
    # Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for part in domain.strip(".").split("."):
        encoded = part.encode("latin1", errors="replace")
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"
    question = qname + struct.pack(">HH", qtype, 1)  # QTYPE, QCLASS=1 (IN)
    return header + question


def parse_dns_response(data: bytes) -> Dict[str, Any]:
    """Parse a binary DNS response into structured fields."""
    if len(data) < 12:
        return {"error": "Truncated header", "rcode": "FORMERR", "answers": []}
    
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", data[:12])
    rcode_num = flags & 0x000F
    rcode_names = {
        0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
        4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"
    }
    rcode = rcode_names.get(rcode_num, f"RCODE_{rcode_num}")
    
    offset = 12
    # Skip Question section
    for _ in range(qdcount):
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 5  # Null byte + QTYPE (2) + QCLASS (2)
                break
            elif (length & 0xC0) == 0xC0:
                offset += 6  # Pointer (2) + QTYPE (2) + QCLASS (2)
                break
            else:
                offset += 1 + length
    
    answers = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        # Skip name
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
        
        if atype == 1 and rdlen == 4:  # A (IPv4)
            ip_str = socket.inet_ntoa(rdata)
            answers.append({"type": "A", "ip": ip_str, "ttl": ttl})
        elif atype == 28 and rdlen == 16:  # AAAA (IPv6)
            ip6_str = socket.inet_ntop(socket.AF_INET6, rdata)
            answers.append({"type": "AAAA", "ip": ip6_str, "ttl": ttl})
        elif atype == 5:  # CNAME
            answers.append({"type": "CNAME", "ttl": ttl})
        elif atype == 16:  # TXT
            txt_parts = []
            to_read = rdlen
            txt_off = 0
            while txt_off < to_read:
                tlen = rdata[txt_off]
                txt_off += 1
                txt_parts.append(rdata[txt_off:txt_off+tlen].decode('latin1', errors='replace'))
                txt_off += tlen
            answers.append({"type": "TXT", "txt": " ".join(txt_parts), "ttl": ttl})
            
    # Check OPT records in ARCOUNT for ECS
    has_ecs = False
    ecs_data = ""
    for _ in range(arcount):
        if offset >= len(data):
            break
        # Name (Root 0x00 for OPT)
        if data[offset] == 0:
            offset += 1
        elif (data[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(data) and data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
        if offset + 10 > len(data):
            break
        opt_type, udp_payload, rcode_ext, rdlen = struct.unpack(">HHIH", data[offset:offset+10])
        offset += 10
        opt_rdata = data[offset:offset+rdlen]
        offset += rdlen
        if opt_type == 41:  # OPT RR
            # Check for ECS option code 8 (RFC 7871)
            opt_idx = 0
            while opt_idx + 4 <= rdlen:
                opt_code, opt_len = struct.unpack(">HH", opt_rdata[opt_idx:opt_idx+4])
                opt_idx += 4
                if opt_code == 8:
                    has_ecs = True
                    ecs_data = f"Code 8 found (len {opt_len})"
                opt_idx += opt_len
                
    return {
        "rcode": rcode,
        "flags": flags,
        "answers": answers,
        "has_ecs": has_ecs,
        "ecs_data": ecs_data
    }

# ==============================================================================
# Wireformat DoH Transports & Probing
# ==============================================================================

def execute_doh_curl(endpoint: str, domain: str, method: str = "GET", http_ver: str = "--http2", timeout: int = 5) -> Tuple[Optional[bytes], float, Optional[str]]:
    """Execute DoH query via curl with specified HTTP version and method."""
    pkt = build_dns_query(domain, 1)
    t0 = time.time()
    
    if method == "GET":
        b64 = base64.urlsafe_b64encode(pkt).decode().rstrip("=")
        url = f"{endpoint}?dns={b64}"
        cmd = ["curl", "-s", "-i", "-m", str(timeout), http_ver, "-H", "Accept: application/dns-message", url]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            rtt = (time.time() - t0) * 1000
            if res.returncode != 0:
                return None, rtt, f"curl error (code {res.returncode})"
            
            # Split headers and body
            header_end = res.stdout.find(b"\r\n\r\n")
            if header_end == -1:
                header_end = res.stdout.find(b"\n\n")
                body = res.stdout[header_end+2:] if header_end != -1 else res.stdout
            else:
                body = res.stdout[header_end+4:]
                
            return body, rtt, None
        except Exception as e:
            return None, (time.time() - t0) * 1000, str(e)
            
    else:  # POST
        cmd = [
            "curl", "-s", "-i", "-m", str(timeout), http_ver,
            "-H", "Content-Type: application/dns-message",
            "-H", "Accept: application/dns-message",
            "--data-binary", "@-",
            endpoint
        ]
        try:
            res = subprocess.run(cmd, input=pkt, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            rtt = (time.time() - t0) * 1000
            if res.returncode != 0:
                return None, rtt, f"curl error (code {res.returncode})"
            
            header_end = res.stdout.find(b"\r\n\r\n")
            body = res.stdout[header_end+4:] if header_end != -1 else res.stdout
            return body, rtt, None
        except Exception as e:
            return None, (time.time() - t0) * 1000, str(e)


def execute_doh_urllib(endpoint: str, domain: str, method: str = "GET", timeout: int = 5) -> Tuple[Optional[bytes], float, Optional[str]]:
    """Fallback DoH execution using Python urllib (HTTP/1.1)."""
    pkt = build_dns_query(domain, 1)
    t0 = time.time()
    ctx = ssl._create_unverified_context()
    
    try:
        if method == "GET":
            b64 = base64.urlsafe_b64encode(pkt).decode().rstrip("=")
            url = f"{endpoint}?dns={b64}"
            req = urllib.request.Request(url, headers={
                "Accept": "application/dns-message",
                "User-Agent": "DoH-Inspector/1.0"
            })
        else:
            req = urllib.request.Request(endpoint, data=pkt, headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
                "User-Agent": "DoH-Inspector/1.0"
            })
            
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            data = resp.read()
            rtt = (time.time() - t0) * 1000
            return data, rtt, None
    except urllib.error.HTTPError as e:
        rtt = (time.time() - t0) * 1000
        return None, rtt, f"HTTP {e.code}: {e.reason}"
    except Exception as e:
        rtt = (time.time() - t0) * 1000
        return None, rtt, str(e)


def query_doh(endpoint: str, domain: str, timeout: int = 5) -> Tuple[Dict[str, Any], float]:
    """Execute DoH query trying curl HTTP/2 first, falling back to urllib."""
    # First try curl with HTTP/2 (standard DoH RFC 8484)
    data, rtt, err = execute_doh_curl(endpoint, domain, method="GET", http_ver="--http2", timeout=timeout)
    if data and len(data) >= 12:
        parsed = parse_dns_response(data)
        return parsed, rtt
        
    # If curl failed or returned empty, try urllib
    data, rtt, err2 = execute_doh_urllib(endpoint, domain, method="GET", timeout=timeout)
    if data and len(data) >= 12:
        parsed = parse_dns_response(data)
        return parsed, rtt
        
    return {"error": err or err2 or "No data received", "rcode": "TIMEOUT", "answers": []}, rtt


def query_json_doh(endpoint: str, domain: str, timeout: int = 4) -> Tuple[bool, Optional[str]]:
    """Test if endpoint supports JSON format (e.g. /resolve or Accept: application/dns-json)."""
    ctx = ssl._create_unverified_context()
    base = endpoint.replace("/dns-query", "/resolve")
    url = f"{base}?name={domain}&type=A"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            if resp.status == 200:
                data = resp.read().decode('utf-8', errors='ignore')
                if "Status" in data or "Answer" in data:
                    return True, "Supported (/resolve)"
    except Exception:
        pass
    return False, "Not supported"

# ==============================================================================
# Protocol & Server Audit
# ==============================================================================

def audit_endpoint_protocols(endpoint: str) -> Dict[str, Any]:
    """Audit supported HTTP versions, methods, and measure RTT."""
    audit: Dict[str, Any] = {
        "host": endpoint.split("/")[2],
        "resolved_ips": [],
        "server_header": "Unknown",
        "http1": False,
        "http2": False,
        "http3": False,
        "post_rfc8484": False,
        "json_doh": False,
        "avg_rtt_ms": 0.0,
        "status": "ONLINE"
    }
    
    # 1. Resolve host IP
    try:
        audit["resolved_ips"] = socket.gethostbyname_ex(audit["host"])[2]
    except Exception as e:
        audit["resolved_ips"] = [f"DNS err: {e}"]
        audit["status"] = "HOST_UNRESOLVED"
        return audit
        
    # 2. Test HTTP/1.1
    b1, rtt1, err1 = execute_doh_curl(endpoint, "google.com", method="GET", http_ver="--http1.1", timeout=4)
    if b1 and len(b1) >= 12:
        audit["http1"] = True
    elif not b1 and "505" in str(err1):
        audit["http1"] = False
        
    # 3. Test HTTP/2
    b2, rtt2, err2 = execute_doh_curl(endpoint, "google.com", method="GET", http_ver="--http2", timeout=4)
    if b2 and len(b2) >= 12:
        audit["http2"] = True
        audit["avg_rtt_ms"] = round(rtt2, 1)
        
    # 4. Test HTTP/3 (QUIC)
    b3, rtt3, err3 = execute_doh_curl(endpoint, "google.com", method="GET", http_ver="--http3-only", timeout=4)
    if b3 and len(b3) >= 12:
        audit["http3"] = True
        
    # 5. Test POST RFC 8484
    b_post, rtt_post, err_post = execute_doh_curl(endpoint, "google.com", method="POST", http_ver="--http2", timeout=4)
    if b_post and len(b_post) >= 12:
        audit["post_rfc8484"] = True
        
    # 6. Test JSON DoH
    json_ok, json_msg = query_json_doh(endpoint, "google.com")
    audit["json_doh"] = json_ok
    
    if not audit["http1"] and not audit["http2"]:
        audit["status"] = "UNREACHABLE_OR_BLOCKED"
        
    return audit

# ==============================================================================
# ASN & GeoIP Enrichment
# ==============================================================================

def get_ip_asn_info(ip: str) -> Dict[str, str]:
    """Retrieve Country, ASN, and Org for an IP using public ip-api with in-memory caching."""
    if not ip or ip in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        return {"country": "-", "asn": "-", "org": "Sinkhole / Blackhole"}
    
    if ip in _GEO_CACHE:
        return _GEO_CACHE[ip]
        
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,as,org,query"
        req = urllib.request.Request(url, headers={"User-Agent": "DoH-Inspector/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "success":
                info = {
                    "country": data.get("country", "Unknown"),
                    "code": data.get("countryCode", "??"),
                    "asn": data.get("as", "Unknown"),
                    "org": data.get("org", "Unknown")
                }
                _GEO_CACHE[ip] = info
                return info
    except Exception:
        pass
        
    fallback = {"country": "Unknown", "code": "??", "asn": "Unknown", "org": "Unknown"}
    _GEO_CACHE[ip] = fallback
    return fallback

# ==============================================================================
# SmartDNS & Content Filter Classifier
# ==============================================================================

def get_canonical_ips(domain: str) -> List[str]:
    """Get canonical reference IPs from Cloudflare 1.1.1.1 (or Google backup)."""
    if domain in _CANONICAL_CACHE:
        return _CANONICAL_CACHE[domain]
        
    parsed, _ = query_doh(CANONICAL_RESOLVER, domain, timeout=5)
    ips = [ans["ip"] for ans in parsed.get("answers", []) if ans.get("type") == "A"]
    if not ips:
        parsed2, _ = query_doh(CANONICAL_BACKUP, domain, timeout=5)
        ips = [ans["ip"] for ans in parsed2.get("answers", []) if ans.get("type") == "A"]
        
    _CANONICAL_CACHE[domain] = ips
    return ips


def classify_verdict(domain: str, category: str, resp: Dict[str, Any], canonical_ips: List[str]) -> Tuple[str, str, Dict[str, Any]]:
    """
    Classify resolution result:
    Verdicts:
    - [MATCH]: Returns expected clean IP.
    - [SMART-DNS: PROXY]: IP rewritten to foreign reverse proxy.
    - [AD-BLOCKED]: Tracker blocked (0.0.0.0 or NXDOMAIN).
    - [CENSORED]: Content blocked / sinkholed.
    - [TIMEOUT/BLOCKED]: No response / TSPU drop.
    """
    rcode = resp.get("rcode", "UNKNOWN")
    answers = resp.get("answers", [])
    resolved_ips = [ans["ip"] for ans in answers if ans.get("type") == "A"]
    
    if rcode == "TIMEOUT" or resp.get("error"):
        return "TIMEOUT/BLOCKED", "Connection timed out or reset by firewall/TSPU", {}
        
    # Check for Ad-blocking
    if category == "Ads":
        if rcode == "NXDOMAIN" or (resolved_ips and resolved_ips[0] in ("0.0.0.0", "127.0.0.1")):
            return "AD-BLOCKED", "Ad/tracker blocked by resolver policy", {}
        elif not resolved_ips and rcode == "NOERROR":
            return "AD-BLOCKED", "Filtered (Empty NOERROR)", {}
            
    # Check for 0.0.0.0 on non-ad domains -> Censorship
    if resolved_ips and resolved_ips[0] in ("0.0.0.0", "127.0.0.1", "10.10.10.10"):
        return "CENSORED", f"Domain sinkholed to {resolved_ips[0]}", {}
        
    if rcode == "NXDOMAIN":
        if canonical_ips:
            return "CENSORED", "Resolver returned NXDOMAIN for existing domain", {}
        return "NXDOMAIN", "Domain does not exist", {}
        
    if not resolved_ips:
        return "NO_A_RECORD", f"RCODE: {rcode}, no IPv4 answers", {}
        
    # Compare with canonical IPs
    first_ip = resolved_ips[0]
    first_canon = canonical_ips[0] if canonical_ips else ""
    
    # Check exact match
    if set(resolved_ips).intersection(set(canonical_ips)):
        return "MATCH", "Resolved to canonical IP", {}
        
    # Check ASN of resolved IP vs canonical IP
    res_asn_info = get_ip_asn_info(first_ip)
    canon_asn_info = get_ip_asn_info(first_canon) if first_canon else {}
    
    # Authoritative provider checks
    dom_lower = domain.lower()
    is_google = "google" in dom_lower or dom_lower.endswith(".google")
    is_cloudflare = "cloudflare" in dom_lower or "chatgpt" in dom_lower or "claude.ai" in dom_lower
    is_meta = "instagram" in dom_lower or "facebook" in dom_lower
    
    res_org = res_asn_info.get("org", "").lower()
    res_asn_str = res_asn_info.get("asn", "").lower()
    
    if is_google and "google" not in res_org and "as15169" not in res_asn_str:
        details = f"IP {first_ip} in {res_asn_info.get('country')} ({res_asn_info.get('org')})"
        return "SMART-DNS: PROXY", details, res_asn_info
        
    if is_cloudflare and "cloudflare" not in res_org and "as13335" not in res_asn_str:
        details = f"IP {first_ip} in {res_asn_info.get('country')} ({res_asn_info.get('org')})"
        return "SMART-DNS: PROXY", details, res_asn_info

    if is_meta and "meta" not in res_org and "facebook" not in res_org and "as32934" not in res_asn_str:
        details = f"IP {first_ip} in {res_asn_info.get('country')} ({res_asn_info.get('org')})"
        return "SMART-DNS: PROXY", details, res_asn_info

    res_asn = res_asn_info.get("asn", "")
    canon_asn = canon_asn_info.get("asn", "")
    
    # Are ASNs different?
    if canon_asn and res_asn and (canon_asn.split()[0] != res_asn.split()[0]):
        details = f"IP {first_ip} in {res_asn_info.get('country')} ({res_asn_info.get('org')})"
        return "SMART-DNS: PROXY", details, res_asn_info
        
    return "MATCH (GEO/CDN)", f"IP {first_ip} matches canonical ASN ({res_asn_info.get('asn')})", res_asn_info

# ==============================================================================
# Full Inspection Runner
# ==============================================================================

def inspect_endpoint(endpoint: str, domains: List[Dict[str, str]], timeout: int = 5) -> Dict[str, Any]:
    """Execute complete audit for a single DoH endpoint."""
    print(f"\n{C_BOLD}{C_CYAN}>>> Auditing DoH Endpoint:{C_RESET} {endpoint}")
    
    # 1. Audit Protocols
    proto = audit_endpoint_protocols(endpoint)
    proto_str = []
    if proto["http1"]: proto_str.append("HTTP/1.1")
    if proto["http2"]: proto_str.append(f"{C_GREEN}HTTP/2{C_RESET}")
    if proto["http3"]: proto_str.append(f"{C_GREEN}HTTP/3{C_RESET}")
    if proto["post_rfc8484"]: proto_str.append("POST-RFC8484")
    if proto["json_doh"]: proto_str.append("JSON-API")
    
    print(f"  {C_BOLD}Host IPs:{C_RESET} {', '.join(proto['resolved_ips'])}")
    print(f"  {C_BOLD}Protocols:{C_RESET} {', '.join(proto_str) if proto_str else f'{C_RED}None (Offline/Blocked){C_RESET}'}")
    print(f"  {C_BOLD}Base Latency:{C_RESET} {proto['avg_rtt_ms']} ms | {C_BOLD}Status:{C_RESET} {proto['status']}")
    
    # 2. Domain Audit
    domain_results = []
    for d_item in domains:
        domain = d_item["domain"]
        category = d_item["category"]
        
        # Get canonical IP
        canonical_ips = get_canonical_ips(domain)
        
        # Query target DoH
        resp, rtt = query_doh(endpoint, domain, timeout=timeout)
        
        # Classify
        verdict, details, asn_info = classify_verdict(domain, category, resp, canonical_ips)
        
        resolved_ips = [ans["ip"] for ans in resp.get("answers", []) if ans.get("type") == "A"]
        
        domain_results.append({
            "domain": domain,
            "category": category,
            "rcode": resp.get("rcode"),
            "resolved_ips": resolved_ips,
            "canonical_ips": canonical_ips,
            "rtt_ms": round(rtt, 1),
            "verdict": verdict,
            "details": details,
            "asn_info": asn_info,
            "has_ecs": resp.get("has_ecs", False)
        })
        
        # Console output row
        v_color = C_GREEN if "MATCH" in verdict else (
            C_YELLOW if "SMART-DNS" in verdict else (
                C_BLUE if "AD-BLOCKED" in verdict else (
                    C_RED if "CENSORED" in verdict else C_MAGENTA
                )
            )
        )
        ip_disp = resolved_ips[0] if resolved_ips else "-"
        canon_disp = canonical_ips[0] if canonical_ips else "-"
        print(f"  [{category:7s}] {domain:24s} -> {ip_disp:15s} {v_color}[{verdict}]{C_RESET} {C_GRAY}({details}){C_RESET}")
        
    return {
        "endpoint": endpoint,
        "protocol_audit": proto,
        "domains": domain_results,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

# ==============================================================================
# Remote Vantage Point Runner via SSH
# ==============================================================================

def run_remote_vantage_point(node_name: str, args: argparse.Namespace) -> None:
    """Run doh-inspector remotely on a fleet node via SSH."""
    servers_file = "test-servers.local.json"
    if not os.path.exists(servers_file):
        print(f"{C_RED}Error:{C_RESET} {servers_file} not found for remote execution.")
        sys.exit(1)
        
    with open(servers_file, "r", encoding="utf-8") as f:
        data = json.load(f)
        servers = data.get("servers", {})
        
    if node_name not in servers:
        print(f"{C_RED}Error:{C_RESET} Server '{node_name}' not found in {servers_file}. Available: {list(servers.keys())}")
        sys.exit(1)
        
    s = servers[node_name]
    ip = s.get("ip")
    user = s.get("user", "root")
    pwd = s.get("password")
    port = s.get("port", 22)
    
    print(f"\n{C_BOLD}{C_CYAN}>>> Executing DoH Inspector remotely on {node_name} ({ip}:{port})...{C_RESET}")
    
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=port, username=user, password=pwd, timeout=10)
    except Exception as e:
        print(f"{C_RED}SSH connection failed to {node_name}:{C_RESET} {e}")
        sys.exit(1)
        
    # Upload current script to /tmp/doh-inspector.py
    sftp = client.open_sftp()
    with open(__file__, "rb") as local_f:
        sftp.putfo(local_f, "/tmp/doh-inspector.py")
    sftp.close()
    
    # Execute script remotely
    cmd = "python3 /tmp/doh-inspector.py"
    if args.url:
        cmd += f" --url {args.url}"
    if args.category:
        cmd += f" --category {args.category}"
    if args.no_html:
        cmd += " --no-html"
    if args.no_md:
        cmd += " --no-md"
    cmd += " --output-dir /tmp/reports/doh"
    
    stdin, stdout, stderr = client.exec_command(cmd)
    for line in iter(stdout.readline, ""):
        print(line, end="")
        
    err_out = stderr.read().decode("utf-8", errors="replace")
    if err_out:
        print(f"{C_RED}{err_out}{C_RESET}")
        
    # Download remote reports to local output-dir
    try:
        sftp = client.open_sftp()
        remote_files = sftp.listdir("/tmp/reports/doh")
        os.makedirs(args.output_dir, exist_ok=True)
        for r_file in remote_files:
            if r_file.endswith(".md") or r_file.endswith(".html"):
                local_dest = os.path.join(args.output_dir, f"{node_name}_{r_file}")
                sftp.get(f"/tmp/reports/doh/{r_file}", local_dest)
                print(f"{C_GREEN}✓ Downloaded remote report:{C_RESET} {local_dest}")
        sftp.close()
    except Exception:
        pass
        
    client.close()

# ==============================================================================
# Report Generators (Markdown & HTML)
# ==============================================================================

def generate_markdown_report(results: List[Dict[str, Any]], output_path: str) -> None:
    """Generate a clean Markdown report summarizing audit results."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    
    lines = [
        f"# DoH Inspector & Security Audit Report",
        f"",
        f"- **Date & Time:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Audited Endpoints:** {len(results)}",
        f"",
        f"---",
        f""
    ]
    
    for r in results:
        ep = r["endpoint"]
        p = r["protocol_audit"]
        lines.extend([
            f"## Endpoint: `{ep}`",
            f"",
            f"- **Host IPs:** `{', '.join(p['resolved_ips'])}`",
            f"- **Supported Protocols:** HTTP/1.1: `{'Yes' if p['http1'] else 'No'}`, HTTP/2: `{'Yes' if p['http2'] else 'No'}`, HTTP/3: `{'Yes' if p['http3'] else 'No'}`, POST: `{'Yes' if p['post_rfc8484'] else 'No'}`",
            f"- **Base RTT:** `{p['avg_rtt_ms']} ms` | **Status:** `{p['status']}`",
            f"",
            f"### Domain Probe Matrix",
            f"",
            f"| Category | Domain | Resolved IP | Canonical IP | Verdict | Details |",
            f"| :--- | :--- | :--- | :--- | :--- | :--- |"
        ])
        for d in r["domains"]:
            res_ip = d["resolved_ips"][0] if d["resolved_ips"] else "-"
            can_ip = d["canonical_ips"][0] if d["canonical_ips"] else "-"
            lines.append(f"| **{d['category']}** | `{d['domain']}` | `{res_ip}` | `{can_ip}` | `{d['verdict']}` | {d['details']} |")
        lines.append("")
        
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\n{C_GREEN}✓ Markdown report saved:{C_RESET} {output_path}")


def generate_html_report(results: List[Dict[str, Any]], output_path: str) -> None:
    """Generate a standalone responsive dark/light styled HTML report."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    
    cards_html = ""
    for r in results:
        ep = r["endpoint"]
        p = r["protocol_audit"]
        
        status_badge = "badge-success" if p["status"] == "ONLINE" else "badge-danger"
        
        rows_html = ""
        for d in r["domains"]:
            v = d["verdict"]
            v_class = "badge-match" if "MATCH" in v else (
                "badge-proxy" if "SMART-DNS" in v else (
                    "badge-adblock" if "AD-BLOCKED" in v else (
                        "badge-censored" if "CENSORED" in v else "badge-timeout"
                    )
                )
            )
            res_ip = d["resolved_ips"][0] if d["resolved_ips"] else "-"
            can_ip = d["canonical_ips"][0] if d["canonical_ips"] else "-"
            rows_html += f"""
            <tr>
                <td><span class="cat-tag">{d['category']}</span></td>
                <td><strong>{d['domain']}</strong></td>
                <td><code>{res_ip}</code></td>
                <td><span class="text-muted">{can_ip}</span></td>
                <td><span class="badge {v_class}">{v}</span></td>
                <td><small>{d['details']}</small></td>
            </tr>
            """
            
        cards_html += f"""
        <div class="card">
            <div class="card-header">
                <div>
                    <h2>{ep}</h2>
                    <div class="meta">Host: {', '.join(p['resolved_ips'])} &bull; Base RTT: {p['avg_rtt_ms']} ms</div>
                </div>
                <div>
                    <span class="badge {status_badge}">{p['status']}</span>
                </div>
            </div>
            <div class="proto-bar">
                <span class="proto-tag {'proto-on' if p['http1'] else 'proto-off'}">HTTP/1.1</span>
                <span class="proto-tag {'proto-on' if p['http2'] else 'proto-off'}">HTTP/2</span>
                <span class="proto-tag {'proto-on' if p['http3'] else 'proto-off'}">HTTP/3</span>
                <span class="proto-tag {'proto-on' if p['post_rfc8484'] else 'proto-off'}">RFC 8484 POST</span>
                <span class="proto-tag {'proto-on' if p['json_doh'] else 'proto-off'}">JSON API</span>
            </div>
            <table>
                <thead>
                    <tr>
                        <th>Category</th>
                        <th>Domain</th>
                        <th>Resolved IP</th>
                        <th>Canonical IP</th>
                        <th>Verdict</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    {rows_html}
                </tbody>
            </table>
        </div>
        """
        
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DoH Inspector & Audit Report</title>
    <style>
        :root {{
            --bg: #0f172a;
            --card-bg: #1e293b;
            --border: #334155;
            --text: #f8fafc;
            --text-muted: #94a3b8;
            --accent: #38bdf8;
            --green: #22c55e;
            --yellow: #eab308;
            --red: #ef4444;
            --blue: #3b82f6;
            --purple: #a855f7;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
            padding: 2rem;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{ margin-bottom: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 1rem; display: flex; justify-content: space-between; align-items: flex-end; }}
        h1 {{ font-size: 1.75rem; font-weight: 700; color: var(--accent); }}
        .header-meta {{ color: var(--text-muted); font-size: 0.9rem; }}
        .card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 12px;
            margin-bottom: 2rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0,0,0,0.2);
        }}
        .card-header {{
            padding: 1.25rem 1.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
        }}
        .card-header h2 {{ font-size: 1.25rem; word-break: break-all; }}
        .meta {{ font-size: 0.85rem; color: var(--text-muted); margin-top: 0.25rem; }}
        .proto-bar {{
            padding: 0.75rem 1.5rem;
            background: rgba(15,23,42,0.4);
            border-bottom: 1px solid var(--border);
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
        }}
        .proto-tag {{
            font-size: 0.75rem;
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            font-weight: 600;
        }}
        .proto-on {{ background: rgba(34,197,94,0.15); color: var(--green); border: 1px solid rgba(34,197,94,0.3); }}
        .proto-off {{ background: rgba(148,163,184,0.1); color: var(--text-muted); border: 1px solid rgba(148,163,184,0.2); }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
            text-align: left;
        }}
        th, td {{
            padding: 0.85rem 1.5rem;
            border-bottom: 1px solid var(--border);
        }}
        th {{ background: rgba(15,23,42,0.2); color: var(--text-muted); font-weight: 600; text-transform: uppercase; font-size: 0.75rem; }}
        tr:last-child td {{ border-bottom: none; }}
        tr:hover td {{ background: rgba(255,255,255,0.02); }}
        code {{ background: rgba(0,0,0,0.3); padding: 0.2rem 0.4rem; border-radius: 4px; font-family: monospace; font-size: 0.85rem; }}
        .badge {{
            display: inline-block;
            font-size: 0.75rem;
            font-weight: 600;
            padding: 0.25rem 0.6rem;
            border-radius: 6px;
            text-transform: uppercase;
        }}
        .badge-success {{ background: rgba(34,197,94,0.2); color: var(--green); }}
        .badge-danger {{ background: rgba(239,68,68,0.2); color: var(--red); }}
        .badge-match {{ background: rgba(34,197,94,0.15); color: var(--green); }}
        .badge-proxy {{ background: rgba(234,179,8,0.15); color: var(--yellow); }}
        .badge-adblock {{ background: rgba(59,130,246,0.15); color: var(--blue); }}
        .badge-censored {{ background: rgba(239,68,68,0.15); color: var(--red); }}
        .badge-timeout {{ background: rgba(168,85,247,0.15); color: var(--purple); }}
        .cat-tag {{ font-size: 0.75rem; font-weight: 600; color: var(--accent); background: rgba(56,189,248,0.1); padding: 0.15rem 0.4rem; border-radius: 4px; }}
        .text-muted {{ color: var(--text-muted); }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>DoH Inspector & Audit</h1>
                <div class="header-meta">Comprehensive DNS-over-HTTPS protocol, SmartDNS, and filtering analysis</div>
            </div>
            <div class="header-meta">
                Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
            </div>
        </header>
        {cards_html}
    </div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"{C_GREEN}✓ HTML report saved:{C_RESET} {output_path}")

# ==============================================================================
# CLI Main
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(description="DoH Inspector: Audit DoH protocols, SmartDNS, and filtering.")
    parser.add_argument("--url", help="Custom DoH endpoint to inspect (e.g. https://example.com/dns-query)")
    parser.add_argument("--file", help="File with list of DoH endpoints")
    parser.add_argument("--domains", help="File with custom domain list to test")
    parser.add_argument("--category", choices=["AI", "Blocked", "Ads", "Clean", "All"], default="All", help="Filter domains by category")
    parser.add_argument("--timeout", type=int, default=5, help="Query timeout in seconds (default: 5)")
    parser.add_argument("--remote", help="Execute inspection remotely from a fleet node (e.g. exit_node_4, ru_master)")
    parser.add_argument("--output-dir", default="reports/doh", help="Directory for reports (default: reports/doh)")
    parser.add_argument("--no-html", action="store_true", help="Disable HTML report generation")
    parser.add_argument("--no-md", action="store_true", help="Disable Markdown report generation")
    
    args = parser.parse_args()
    
    # Handle remote execution
    if args.remote:
        run_remote_vantage_point(args.remote, args)
        return
        
    # Determine endpoints to check
    endpoints = []
    if args.url:
        endpoints.append(args.url)
    elif args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            endpoints = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        endpoints = DEFAULT_ENDPOINTS
        
    # Determine domains to check
    domain_list = DEFAULT_DOMAINS
    if args.domains:
        domain_list = []
        with open(args.domains, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split()
                    d = parts[0]
                    cat = parts[1] if len(parts) > 1 else "Custom"
                    domain_list.append({"domain": d, "category": cat})
                    
    if args.category != "All":
        domain_list = [d for d in domain_list if d["category"].lower() == args.category.lower()]
        
    print(f"{C_BOLD}{C_GREEN}==================================================================={C_RESET}")
    print(f"{C_BOLD}{C_GREEN}            DoH Inspector & Security/Filter Audit Tool            {C_RESET}")
    print(f"{C_BOLD}{C_GREEN}==================================================================={C_RESET}")
    print(f"Endpoints to audit : {len(endpoints)}")
    print(f"Domains per endpoint: {len(domain_list)}")
    print(f"Query timeout       : {args.timeout}s")
    
    results = []
    for ep in endpoints:
        res = inspect_endpoint(ep, domain_list, timeout=args.timeout)
        results.append(res)
        
    # Save reports
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    os.makedirs(args.output_dir, exist_ok=True)
    
    if not args.no_md:
        md_file = os.path.join(args.output_dir, f"report_{ts}.md")
        generate_markdown_report(results, md_file)
        
    if not args.no_html:
        html_file = os.path.join(args.output_dir, f"report_{ts}.html")
        generate_html_report(results, html_file)
        
    print(f"\n{C_BOLD}{C_GREEN}Audit completed successfully!{C_RESET}")


if __name__ == "__main__":
    main()
