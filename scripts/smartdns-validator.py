#!/usr/bin/env python3
"""SmartDNS Pool Validator and Staged Node-7 Sync."""

import argparse
import base64
import copy
import http.client
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from vpn_core.dns_wire import build_a_query, parse_ipv4_answers
from vpn_core.smartdns_store import (
    build_default_providers_config,
    is_valid_public_ipv4,
    load_json_safe,
    save_json_atomic,
)
from vpn_core.smartdns_inbox import (
    dismiss_unparsed_url,
    enqueue_inbox_text,
    import_inbox_text,
    load_candidates_state,
    process_inbox_batch,
    refresh_watch_urls,
    save_candidates_state,
    update_inbox_lifecycle_from_health,
)
from vpn_core.transport import NodeTransport, ParamikoNodeTransport

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

_ADGUARD_REMOTE_PATH = "/opt/vpn-installer/adguard/conf/AdGuardHome.yaml"
_SINGBOX_REMOTE_PATH = "/opt/vpn-installer/config.json"


def _parse_host_port(endpoint: str, default_port: int) -> Tuple[str, int]:
    ep = (endpoint or "").strip()
    if not ep:
        raise ValueError("Empty DNS endpoint")
    if ep.startswith("["):
        end_bracket = ep.find("]")
        if end_bracket == -1:
            raise ValueError(f"Malformed IPv6 endpoint: {endpoint}")
        host = ep[1:end_bracket]
        rest = ep[end_bracket + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port
    if ep.count(":") == 1:
        host, port_s = ep.split(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return ep, default_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF reading DNS stream")
        buf.extend(chunk)
    return bytes(buf)


def _filter_valid_ips(packet: bytes) -> List[str]:
    ips = parse_ipv4_answers(packet)
    seen = set()
    out: List[str] = []
    for ip in ips:
        if ip not in seen and is_valid_public_ipv4(ip):
            seen.add(ip)
            out.append(ip)
    return out


# ==============================================================================
# Upstream DNS Query Functions
# ==============================================================================


def query_provider_udp(domain: str, endpoint: str, timeout: float = 4.0) -> List[str]:
    """Query an upstream plain-UDP DNS resolver and return valid public IPv4s."""
    host, port = _parse_host_port(endpoint, 53)
    pkt = build_a_query(domain)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    if not infos:
        return []
    family, socktype, proto, _, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    try:
        sock.settimeout(timeout)
        sock.sendto(pkt, sockaddr)
        resp, _ = sock.recvfrom(4096)
        return _filter_valid_ips(resp)
    finally:
        sock.close()


def query_provider_tcp(domain: str, endpoint: str, timeout: float = 4.0) -> List[str]:
    """Query an upstream plain-TCP DNS resolver (2-byte length prefix)."""
    host, port = _parse_host_port(endpoint, 53)
    pkt = build_a_query(domain)
    framed = struct.pack(">H", len(pkt)) + pkt
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(framed)
        len_hdr = _recv_exact(sock, 2)
        resp_len = struct.unpack(">H", len_hdr)[0]
        if resp_len < 12:
            return []
        resp = _recv_exact(sock, resp_len)
        return _filter_valid_ips(resp)
    finally:
        sock.close()


def query_provider_doh(domain: str, endpoint: str, timeout: float = 5.0) -> List[str]:
    """Query an upstream RFC 8484 DoH endpoint (GET with POST fallback)."""
    pkt = build_a_query(domain)
    b64 = base64.urlsafe_b64encode(pkt).decode("ascii").rstrip("=")
    sep = "&" if "?" in endpoint else "?"
    url = f"{endpoint}{sep}dns={b64}"
    headers_get = {"Accept": "application/dns-message", "User-Agent": USER_AGENT}
    req = urllib.request.Request(url, headers=headers_get, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
            return _filter_valid_ips(data)
    except urllib.error.HTTPError as e:
        if e.code not in (400, 405, 501):
            raise
    headers_post = {
        "Accept": "application/dns-message",
        "Content-Type": "application/dns-message",
        "User-Agent": USER_AGENT,
    }
    req_post = urllib.request.Request(endpoint, data=pkt, headers=headers_post, method="POST")
    with urllib.request.urlopen(req_post, timeout=timeout) as resp:
        data = resp.read()
        return _filter_valid_ips(data)


def query_provider_dot(domain: str, endpoint: str, timeout: float = 5.0) -> List[str]:
    """Query an upstream DNS-over-TLS resolver (port 853, optional ?sni=)."""
    ep = (endpoint or "").strip()
    sni_host: Optional[str] = None
    if "://" in ep or "?" in ep:
        parsed = urllib.parse.urlsplit(ep if "://" in ep else f"tls://{ep}")
        host = parsed.hostname or ""
        port = parsed.port or 853
        qs = urllib.parse.parse_qs(parsed.query)
        if "sni" in qs and qs["sni"]:
            sni_host = qs["sni"][0]
    else:
        host, port = _parse_host_port(ep, 853)
    if not sni_host:
        sni_host = host

    pkt = build_a_query(domain)
    framed = struct.pack(">H", len(pkt)) + pkt
    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    try:
        raw_sock.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni_host)
        try:
            tls_sock.sendall(framed)
            len_hdr = _recv_exact(tls_sock, 2)
            resp_len = struct.unpack(">H", len_hdr)[0]
            if resp_len < 12:
                return []
            resp = _recv_exact(tls_sock, resp_len)
            return _filter_valid_ips(resp)
        finally:
            tls_sock.close()
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def query_provider(provider: Dict[str, Any], domain: str, timeout: float = 5.0) -> Tuple[List[str], Optional[str], float]:
    """Dispatch DNS query to provider based on type; return (ips, error, latency_ms)."""
    ptype = (provider.get("type") or "").strip().lower()
    endpoint = (provider.get("endpoint") or "").strip()
    t0 = time.monotonic()
    try:
        if ptype == "udp":
            ips = query_provider_udp(domain, endpoint, timeout=timeout)
        elif ptype == "tcp":
            ips = query_provider_tcp(domain, endpoint, timeout=timeout)
        elif ptype == "doh":
            ips = query_provider_doh(domain, endpoint, timeout=timeout)
        elif ptype == "dot":
            ips = query_provider_dot(domain, endpoint, timeout=timeout)
        else:
            return [], f"unsupported_provider_type:{ptype}", 0.0
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if not ips:
            return [], "no_public_ipv4", latency_ms
        return ips, None, latency_ms
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return [], str(exc), latency_ms


# ==============================================================================
# Live SNI / HTTPS Probes (Direct IP:443 without touching host DNS)
# ==============================================================================


def probe_tls_port(ip: str, hostname: str, timeout: float = 5.0) -> Tuple[bool, float]:
    """Connect directly to ip:443 and verify TLS handshake with SNI hostname."""
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ip, 443), timeout=timeout)
        raw_sock.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return True, latency_ms
    except Exception:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return False, latency_ms
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass


def _tls_http_get(
    ip: str,
    hostname: str,
    path: str = "/",
    timeout: float = 6.0,
) -> Tuple[int, Dict[str, str], str, float]:
    """Perform an HTTPS GET directly against ip:443 with SNI=hostname over HTTP/1.1."""
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((ip, 443), timeout=timeout)
    tls_sock = None
    try:
        raw_sock.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Accept: text/html,application/xhtml+xml,application/json,*/*\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req)
        resp = http.client.HTTPResponse(tls_sock)
        resp.begin()
        status = resp.status
        headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read(262144).decode("utf-8", errors="replace")
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return status, headers, body, latency_ms
    finally:
        for sock_obj in (tls_sock, raw_sock):
            if sock_obj is not None:
                try:
                    sock_obj.close()
                except Exception:
                    pass


def probe_gemini(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Probe Gemini via direct TLS/HTTP GET /app on candidate proxy IP."""
    try:
        status, headers, body, latency_ms = _tls_http_get(
            ip, "gemini.google.com", "/app", timeout=timeout
        )
    except Exception as exc:
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": 9999.0, "error": str(exc)}

    location = (headers.get("location") or "").lower()
    body_lower = body.lower()
    if "/sorry" in location or "/sorry/" in body_lower or "unusual traffic" in body_lower:
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": latency_ms, "error": "sorry_redirect"}

    block_markers = (
        "isn't currently supported in your country",
        "is not supported in your country",
        "currently not supported in your country",
    )
    if any(m in body_lower for m in block_markers):
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": latency_ms, "error": "unsupported_country"}

    country = ""
    m_country = re.search(r'"vXmutd"\s*:\s*"((?:[^"\\]|\\.)*)"', body)
    if m_country:
        m_cc = re.search(r'(?:^|["\\])([A-Za-z]{2})(?:$|["\\,])', m_country.group(1))
        if m_cc:
            country = m_cc.group(1).upper()

    arr9x = False
    m_arr = re.search(r'"ARR9x"\s*:\s*(true|false|1|0|"[^"]*")', body, re.IGNORECASE)
    if m_arr:
        raw_val = m_arr.group(1).strip().strip('"').lower()
        arr9x = raw_val in ("true", "1")

    if country in ("RU", "IR"):
        return {
            "ok": False,
            "country": country,
            "arr9x": arr9x,
            "latency_ms": latency_ms,
            "error": f"blocked_country:{country}",
        }

    if status != 200:
        return {
            "ok": False,
            "country": country,
            "arr9x": arr9x,
            "latency_ms": latency_ms,
            "error": f"http_{status}",
        }

    cdn_ok, _ = probe_tls_port(ip, "lh3.googleusercontent.com", timeout=timeout)
    return {
        "ok": True,
        "country": country,
        "arr9x": arr9x,
        "assets_ok": cdn_ok,
        "latency_ms": latency_ms,
        "error": None,
    }


def probe_antigravity(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Probe Antigravity Cloud Code endpoint via direct TLS/HTTP."""
    try:
        status, _, _, latency_ms = _tls_http_get(
            ip, "daily-cloudcode-pa.googleapis.com", "/", timeout=timeout
        )
        ok = status < 500
        return {
            "ok": ok,
            "country": "",
            "arr9x": False,
            "latency_ms": latency_ms,
            "error": None if ok else f"http_{status}",
        }
    except Exception as exc:
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": 9999.0, "error": str(exc)}


def probe_chatgpt(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Probe ChatGPT via direct TLS/HTTP."""
    try:
        status, headers, body, latency_ms = _tls_http_get(ip, "chatgpt.com", "/", timeout=timeout)
        combined = f"{headers.get('location', '')}\n{body}".lower()
        if "unsupported_country" in combined:
            return {"ok": False, "country": "", "arr9x": False, "latency_ms": latency_ms, "error": "unsupported_country"}
        ok = status in (200, 301, 302, 403)
        return {
            "ok": ok,
            "country": "",
            "arr9x": False,
            "latency_ms": latency_ms,
            "error": None if ok else f"http_{status}",
        }
    except Exception as exc:
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": 9999.0, "error": str(exc)}


def probe_claude(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Probe Claude via direct TLS/HTTP."""
    try:
        status, _, _, latency_ms = _tls_http_get(ip, "claude.ai", "/", timeout=timeout)
        ok = status < 500
        return {
            "ok": ok,
            "country": "",
            "arr9x": False,
            "latency_ms": latency_ms,
            "error": None if ok else f"http_{status}",
        }
    except Exception as exc:
        return {"ok": False, "country": "", "arr9x": False, "latency_ms": 9999.0, "error": str(exc)}


def probe_cursor(ip: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Probe Cursor via TLS SNI handshake on api2.cursor.sh / cursor.com."""
    ok, latency_ms = probe_tls_port(ip, "api2.cursor.sh", timeout=timeout)
    if not ok:
        ok, latency_ms = probe_tls_port(ip, "cursor.com", timeout=timeout)
    return {
        "ok": ok,
        "country": "",
        "arr9x": False,
        "latency_ms": latency_ms,
        "error": None if ok else "tls_handshake_failed",
    }


def probe_category(slug: str, ip: str, probe_domain: str = "", timeout: float = 6.0) -> Dict[str, Any]:
    """Run the category-specific live SNI/HTTPS probe for candidate IP."""
    if slug == "gemini":
        return probe_gemini(ip, timeout=timeout)
    if slug == "antigravity":
        return probe_antigravity(ip, timeout=timeout)
    if slug == "chatgpt":
        return probe_chatgpt(ip, timeout=timeout)
    if slug == "claude":
        return probe_claude(ip, timeout=timeout)
    if slug == "cursor":
        return probe_cursor(ip, timeout=timeout)
    host = probe_domain or "gemini.google.com"
    ok, latency_ms = probe_tls_port(ip, host, timeout=timeout)
    return {
        "ok": ok,
        "country": "",
        "arr9x": False,
        "latency_ms": latency_ms,
        "error": None if ok else "tls_handshake_failed",
    }


# ==============================================================================
# Ranking & State Failover
# ==============================================================================


def select_best_candidate(
    candidates: List[Dict[str, Any]],
    prefer_country: Sequence[str],
) -> Optional[Dict[str, Any]]:
    """Select best healthy candidate preferring arr9x, country preference order, then lowest latency."""
    prefer_upper = [str(c).upper() for c in (prefer_country or [])]
    eligible = []
    for cand in candidates:
        if not cand.get("ok"):
            continue
        country = (cand.get("country") or "").upper()
        if country in ("RU", "IR"):
            continue
        eligible.append(cand)
    if not eligible:
        return None

    def _rank_key(cand: Dict[str, Any]) -> Tuple[int, int, int, float]:
        country = (cand.get("country") or "").upper()
        assets_rank = 0 if cand.get("assets_ok", True) else 1
        arr9x_rank = 0 if cand.get("arr9x") else 1
        country_rank = prefer_upper.index(country) if country in prefer_upper else len(prefer_upper)
        lat = float(cand.get("latency_ms", 999999.0))
        return (assets_rank, arr9x_rank, country_rank, lat)

    return sorted(eligible, key=_rank_key)[0]


def _extract_fallback_ips(fallbacks: Sequence[Any], active_ip: str) -> List[str]:
    out: List[str] = []
    seen = {active_ip}
    for item in fallbacks or []:
        ip = item.get("ip") if isinstance(item, dict) else item
        if isinstance(ip, str) and ip not in seen and is_valid_public_ipv4(ip):
            seen.add(ip)
            out.append(ip)
    return out


def apply_category_result(
    slug: str,
    winner: Optional[Dict[str, Any]],
    fallbacks: List[Dict[str, Any]],
    prev_state: Dict[str, Any],
    stale_tls_ok: bool = False,
) -> Dict[str, Any]:
    """Compute updated category state with stale failover up to 3 consecutive TLS failures."""
    prev_cat = ((prev_state or {}).get("categories") or {}).get(slug) or {}
    now_iso = datetime.now(timezone.utc).isoformat()

    if winner is not None:
        active_ip = winner["ip"]
        return {
            "active_ip": active_ip,
            "fallback_ips": _extract_fallback_ips(fallbacks, active_ip),
            "provider_id": winner.get("provider_id"),
            "detected_country": (winner.get("country") or "").upper() or None,
            "latency_ms": winner.get("latency_ms"),
            "status": "healthy",
            "stale_failures": 0,
            "last_success_at": now_iso,
        }

    prev_ip = prev_cat.get("active_ip")
    prev_status = prev_cat.get("status")
    if prev_ip and prev_status in ("healthy", "stale"):
        failures = 0 if stale_tls_ok else int(prev_cat.get("stale_failures", 0)) + 1
        updated = dict(prev_cat)
        updated["stale_failures"] = failures
        if stale_tls_ok or failures < 3:
            updated["status"] = "stale"
            updated["active_ip"] = prev_ip
        else:
            updated["status"] = "disabled"
            updated["active_ip"] = None
        return updated

    return {
        "active_ip": None,
        "fallback_ips": [],
        "provider_id": None,
        "detected_country": None,
        "latency_ms": None,
        "status": "disabled",
        "stale_failures": int(prev_cat.get("stale_failures", 0)),
        "last_success_at": prev_cat.get("last_success_at"),
    }


# ==============================================================================
# Validation Runner
# ==============================================================================


def run_check(
    vpn_dir: Union[str, Path],
    providers_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Probe enabled providers and all categories, updating smartdns-state.json atomically."""
    vpn_path = Path(vpn_dir)
    cfg_path = vpn_path / "smartdns-providers.json"
    state_path = vpn_path / "smartdns-state.json"

    cfg = providers_cfg if providers_cfg is not None else load_json_safe(cfg_path, default=build_default_providers_config())
    prev_state = load_json_safe(state_path, default={"categories": {}, "providers": {}})

    providers = [p for p in (cfg.get("providers") or []) if p.get("enabled", True)]
    providers.sort(key=lambda p: int(p.get("priority", 100)))

    provider_health: Dict[str, Any] = {}
    categories = cfg.get("categories") or {}

    # Seed provider health by resolving default probe domain (gemini.google.com or first category)
    first_probe = "gemini.google.com"
    for cat in categories.values():
        if isinstance(cat, dict) and cat.get("probe_domain"):
            first_probe = cat["probe_domain"]
            break

    for p in providers:
        pid = p.get("id") or p.get("endpoint", "unknown")
        ips, err, lat = query_provider(p, first_probe)
        provider_health[pid] = {
            "healthy": err is None and bool(ips),
            "latency_ms": lat,
            "resolved_ips": ips,
            "last_error": err,
        }

    new_categories: Dict[str, Any] = {}
    gemini_ok_ips: set = set()
    gemini_ok_providers: set = set()
    ordered_cat_items = sorted(
        ((slug, cat) for slug, cat in categories.items() if isinstance(cat, dict)),
        key=lambda item: (0 if item[0] == "gemini" else 1),
    )
    for slug, cat in ordered_cat_items:
        probe_domain = cat.get("probe_domain") or ""
        prefer_country = cat.get("prefer_country") or []

        ip_to_provider: Dict[str, str] = {}
        ordered_ips: List[str] = []
        for p in providers:
            pid = p.get("id") or p.get("endpoint", "unknown")
            if probe_domain == first_probe and pid in provider_health:
                ips = provider_health[pid].get("resolved_ips") or []
            else:
                ips, _, _ = query_provider(p, probe_domain)
            for ip in ips:
                if ip not in ip_to_provider:
                    ip_to_provider[ip] = pid
                    ordered_ips.append(ip)

        candidates: List[Dict[str, Any]] = []
        for ip in ordered_ips:
            pid = ip_to_provider[ip]
            res = probe_category(slug, ip, probe_domain=probe_domain)
            is_ok = bool(res.get("ok"))
            err = res.get("error")
            if slug == "antigravity" and gemini_ok_providers and ip not in gemini_ok_ips and pid not in gemini_ok_providers:
                is_ok = False
                err = err or "non_gemini_provider"
            candidates.append(
                {
                    "ip": ip,
                    "provider_id": pid,
                    "ok": is_ok,
                    "country": res.get("country") or "",
                    "arr9x": bool(res.get("arr9x")),
                    "assets_ok": bool(res.get("assets_ok", True)),
                    "latency_ms": float(res.get("latency_ms", 9999.0)),
                    "error": err,
                }
            )

        if slug == "gemini":
            for c in candidates:
                if c.get("ok"):
                    gemini_ok_ips.add(c["ip"])
                    gemini_ok_providers.add(c["provider_id"])

        winner = select_best_candidate(candidates, prefer_country)
        fallbacks = [c for c in candidates if c.get("ok") and (not winner or c["ip"] != winner["ip"])]

        stale_tls_ok = False
        if winner is None:
            prev_ip = ((prev_state.get("categories") or {}).get(slug) or {}).get("active_ip")
            if prev_ip and probe_domain:
                stale_tls_ok, _ = probe_tls_port(prev_ip, probe_domain)

        new_categories[slug] = apply_category_result(
            slug,
            winner,
            fallbacks,
            prev_state,
            stale_tls_ok=stale_tls_ok,
        )

    new_state = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "providers": provider_health,
        "categories": new_categories,
    }
    save_json_atomic(state_path, new_state, mode=0o644)

    if (vpn_path / "smartdns-candidates.json").is_file():
        try:
            update_inbox_lifecycle_from_health(vpn_path, provider_health, cfg)
            refresh_watch_urls(vpn_path, query_fn=query_provider, probe_fn=probe_category)
            process_inbox_batch(
                vpn_path,
                max_candidates=10,
                max_crawl_urls=3,
                query_fn=query_provider,
                probe_fn=probe_category,
            )
        except Exception:
            pass

    return new_state


# ==============================================================================
# AdGuard + Sing-Box Sync Rendering & Patching
# ==============================================================================


def _collect_active_rewrites(cfg: Dict[str, Any], state: Dict[str, Any]) -> Tuple[List[Tuple[str, str]], set]:
    categories = cfg.get("categories") or {}
    state_cats = (state or {}).get("categories") or {}
    all_smartdns_domains = set()
    active_rewrites: List[Tuple[str, str]] = []
    seen_active = set()

    for slug, cat in categories.items():
        if not isinstance(cat, dict):
            continue
        domains = cat.get("domains") or []
        cat_state = state_cats.get(slug) or {}
        is_active = (
            cat_state.get("status") in ("healthy", "stale")
            and is_valid_public_ipv4(cat_state.get("active_ip"))
        )
        active_ip = cat_state.get("active_ip") if is_active else None
        for dom in domains:
            if not isinstance(dom, str):
                continue
            norm = dom.strip().rstrip(".").lower()
            if not norm:
                continue
            all_smartdns_domains.add(norm)
            if active_ip and norm not in seen_active:
                seen_active.add(norm)
                active_rewrites.append((norm, active_ip))

    return active_rewrites, all_smartdns_domains


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _find_yaml_section_bounds(lines: List[str], section_name: str) -> Optional[Tuple[int, int, str]]:
    sec_re = re.compile(rf"^{re.escape(section_name)}:\s*(?:#.*)?$")
    sec_idx = None
    for idx, line in enumerate(lines):
        if sec_re.match(line):
            sec_idx = idx
            break
    if sec_idx is None:
        return None
    sec_end = len(lines)
    for idx in range(sec_idx + 1, len(lines)):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _leading_spaces(lines[idx]) == 0:
            sec_end = idx
            break
    sec_indent = "  "
    for idx in range(sec_idx + 1, sec_end):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent_n = _leading_spaces(lines[idx])
        if indent_n > 0 and not stripped.startswith("-"):
            sec_indent = " " * indent_n
            break
    return sec_idx, sec_end, sec_indent


def render_adguard_with_smartdns_rewrites(
    yaml_text: str,
    cfg: Dict[str, Any],
    state: Dict[str, Any],
) -> str:
    """Update filtering.rewrites (or dns.rewrites) in AdGuardHome.yaml without PyYAML."""
    active_rewrites, all_smartdns_domains = _collect_active_rewrites(cfg, state)
    lines = yaml_text.splitlines()
    had_trailing_nl = yaml_text.endswith("\n") or not yaml_text

    filtering_bounds = _find_yaml_section_bounds(lines, "filtering")
    dns_bounds = _find_yaml_section_bounds(lines, "dns")
    rewrites_re = re.compile(r"^\s+rewrites:\s*(?:\[\s*\])?\s*(?:#.*)?$")

    # Prefer section that already contains rewrites: (checking filtering: first, then dns:).
    target_bounds = None
    rewrites_idx = None
    for candidate in (filtering_bounds, dns_bounds):
        if candidate is None:
            continue
        c_idx, c_end, _ = candidate
        for idx in range(c_idx + 1, c_end):
            if rewrites_re.match(lines[idx]):
                target_bounds = candidate
                rewrites_idx = idx
                break
        if target_bounds is not None:
            break

    if target_bounds is None:
        target_bounds = filtering_bounds or dns_bounds

    if target_bounds is None:
        block = ["filtering:", "  rewrites:"]
        if not active_rewrites:
            block = ["filtering:", "  rewrites: []"]
        else:
            for dom, ip in active_rewrites:
                block.append(f"    - domain: {dom}")
                block.append(f"      answer: {ip}")
                block.append("      enabled: true")
        out_lines = lines + block
        return "\n".join(out_lines) + ("\n" if had_trailing_nl else "")

    sec_idx, sec_end, sec_indent = target_bounds

    preserved_items: List[List[str]] = []
    item_indent_n: Optional[int] = None
    if rewrites_idx is not None:
        rewrites_indent_n = _leading_spaces(lines[rewrites_idx])
        rewrites_indent = " " * rewrites_indent_n
        rewrites_end = sec_end
        for idx in range(rewrites_idx + 1, sec_end):
            stripped = lines[idx].strip()
            if not stripped or stripped.startswith("#"):
                continue
            ind = _leading_spaces(lines[idx])
            if ind < rewrites_indent_n or (ind == rewrites_indent_n and not stripped.startswith("-")):
                rewrites_end = idx
                break

        # Parse existing list items under rewrites:
        current_item: List[str] = []
        for idx in range(rewrites_idx + 1, rewrites_end):
            raw = lines[idx]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                if current_item:
                    current_item.append(raw)
                continue
            ind = _leading_spaces(raw)
            if stripped.startswith("-") and (item_indent_n is None or ind <= item_indent_n):
                if current_item:
                    preserved_items.append(current_item)
                item_indent_n = ind
                current_item = [raw]
            elif current_item:
                current_item.append(raw)
        if current_item:
            preserved_items.append(current_item)

        filtered_items: List[List[str]] = []
        for item_lines in preserved_items:
            dom_found = ""
            for il in item_lines:
                m = re.match(r"^\s*(?:-\s*)?domain:\s*['\"]?([^'\"\s#]+)['\"]?", il)
                if m:
                    dom_found = m.group(1).strip().rstrip(".").lower()
                    break
            if dom_found not in all_smartdns_domains:
                filtered_items.append(item_lines)
        preserved_items = filtered_items
    else:
        rewrites_indent = sec_indent
        rewrites_idx = sec_end
        while rewrites_idx > sec_idx + 1 and not lines[rewrites_idx - 1].strip():
            rewrites_idx -= 1
        rewrites_end = rewrites_idx

    if preserved_items and item_indent_n is not None:
        item_indent = " " * item_indent_n
    else:
        item_indent = rewrites_indent + "  "
    entry_indent = item_indent + "  "

    new_block: List[str] = []
    if not preserved_items and not active_rewrites:
        new_block.append(f"{rewrites_indent}rewrites: []")
    else:
        new_block.append(f"{rewrites_indent}rewrites:")
        for item_lines in preserved_items:
            new_block.extend(item_lines)
        for dom, ip in active_rewrites:
            new_block.append(f"{item_indent}- domain: {dom}")
            new_block.append(f"{entry_indent}answer: {ip}")
            new_block.append(f"{entry_indent}enabled: true")

    out_lines = lines[:rewrites_idx] + new_block + lines[rewrites_end:]
    return "\n".join(out_lines) + ("\n" if had_trailing_nl else "")


def patch_singbox_for_smartdns(
    sb_cfg: Dict[str, Any],
    cfg: Dict[str, Any],
    state: Dict[str, Any],
) -> Dict[str, Any]:
    """Patch sing-box config with ipv4_only DNS strategy, dns-adguard resolver, and direct SmartDNS routing."""
    patched = copy.deepcopy(sb_cfg)
    dns_section = patched.setdefault("dns", {})
    dns_section["strategy"] = "ipv4_only"

    route_section = patched.setdefault("route", {})
    route_section["default_domain_resolver"] = "dns-adguard"

    active_rewrites, all_smartdns_domains = _collect_active_rewrites(cfg, state)
    active_domains = [dom for dom, _ in active_rewrites]

    old_rules = list(route_section.get("rules") or [])
    new_rules: List[Dict[str, Any]] = []
    smartdns_rule = {"domain": active_domains, "outbound": "direct"} if active_domains else None
    placed = False

    for rule in old_rules:
        if not isinstance(rule, dict):
            new_rules.append(rule)
            continue

        rule_domains = rule.get("domain")
        if isinstance(rule_domains, list):
            norm_rule_domains = [d.strip().rstrip(".").lower() for d in rule_domains if isinstance(d, str)]
            has_smartdns = any(d in all_smartdns_domains for d in norm_rule_domains)
            remaining = [d for d in rule_domains if not isinstance(d, str) or d.strip().rstrip(".").lower() not in all_smartdns_domains]

            if has_smartdns:
                other_keys = {k for k in rule.keys() if k not in ("domain", "outbound")}
                if not remaining and not other_keys:
                    if smartdns_rule is not None and not placed:
                        new_rules.append(smartdns_rule)
                        placed = True
                    continue
                updated_rule = copy.deepcopy(rule)
                if remaining:
                    updated_rule["domain"] = remaining
                else:
                    updated_rule.pop("domain", None)
                if smartdns_rule is not None and not placed and str(rule.get("outbound", "")).startswith("warp"):
                    new_rules.append(smartdns_rule)
                    placed = True
                new_rules.append(updated_rule)
                continue

        if smartdns_rule is not None and not placed and str(rule.get("outbound", "")).startswith("warp"):
            new_rules.append(smartdns_rule)
            placed = True

        new_rules.append(rule)

    if smartdns_rule is not None and not placed:
        insert_idx = 0
        for idx, rule in enumerate(new_rules):
            if isinstance(rule, dict) and (rule.get("action") in ("sniff", "hijack-dns") or rule.get("protocol") == "dns"):
                insert_idx = idx + 1
        new_rules.insert(insert_idx, smartdns_rule)

    route_section["rules"] = new_rules
    return patched


# ==============================================================================
# Staged Fleet Sync
# ==============================================================================


def select_sync_targets(
    nodes: List[Dict[str, Any]],
    cfg: Dict[str, Any],
    target_node: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Select target nodes for sync, defaulting strictly to rollout.sync_nodes (Node-7)."""
    active_nodes = [n for n in (nodes or []) if (n.get("status") or "active") != "blocked"]
    if target_node:
        return [
            n
            for n in active_nodes
            if n.get("name") == target_node or n.get("server") == target_node
        ]
    allowed_names = set((cfg.get("rollout") or {}).get("sync_nodes") or ["Node-7"])
    return [n for n in active_nodes if n.get("name") in allowed_names]


def _load_inventory(vpn_dir: Union[str, Path]) -> Dict[str, Any]:
    vpn_p = Path(vpn_dir)
    repo_p = SCRIPT_DIR.parent
    for cand in (
        vpn_p / "inventory.json",
        vpn_p / "test-servers.local.json",
        repo_p / "test-servers.local.json",
        repo_p / "inventory.json",
    ):
        data = load_json_safe(cand)
        if data:
            return data.get("servers", data)
    return {}


def _find_node_cred(node: Dict[str, Any], inventory: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    srv_ip = node.get("server")
    srv_name = (node.get("name") or "").lower()
    for _, v in inventory.items():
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
            if f"exit_node_{num}" == k_low:
                return v
    return None


def _open_ssh_transport(node: Dict[str, Any], vpn_dir: Union[str, Path]) -> ParamikoNodeTransport:
    import paramiko

    inventory = _load_inventory(vpn_dir)
    cred = _find_node_cred(node, inventory) or {}
    host = node.get("server") or cred.get("ip")
    if not host:
        raise RuntimeError(f"Missing server IP for node {node.get('name')}")
    user = cred.get("user", "root")
    port = int(cred.get("port", 22))
    password = cred.get("password")
    key_file = cred.get("key_filename") or cred.get("key")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: Dict[str, Any] = {
        "hostname": host,
        "port": port,
        "username": user,
        "timeout": 15,
        "banner_timeout": 30,
        "auth_timeout": 30,
    }
    if password:
        kwargs["password"] = password
    if key_file:
        kwargs["key_filename"] = key_file
    client.connect(**kwargs)
    return ParamikoNodeTransport(client)


def sync_node(
    node: Dict[str, Any],
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    transport: Optional[NodeTransport] = None,
    vpn_dir: Optional[Union[str, Path]] = None,
) -> Tuple[bool, str]:
    """Synchronize AdGuardHome.yaml and sing-box config.json on target node with pre-flight and rollback."""
    active_rewrites, _ = _collect_active_rewrites(cfg, state)
    active_ips = list(dict.fromkeys(ip for _, ip in active_rewrites))

    owned_transport = False
    t = transport
    if t is None:
        try:
            t = _open_ssh_transport(node, vpn_dir or "/opt/vpn-installer")
            owned_transport = True
        except Exception as exc:
            return False, f"SSH connection failed: {exc}"

    try:
        # Step 1: Pre-flight TCP 443 check from the target node to every active SmartDNS IP
        for ip in active_ips:
            probe_cmd = (
                f"python3 -c \"import socket; s=socket.create_connection(('{ip}', 443), 5); s.close(); print('ok')\""
            )
            rc, out, err = t.exec_cmd(probe_cmd, timeout=15)
            if rc != 0:
                return False, f"Target node cannot reach {ip}:443 ({err or out})"

        # Step 2: Read existing AdGuardHome.yaml and sing-box config.json
        rc_ag, ag_yaml, err_ag = t.exec_cmd(f"cat {_ADGUARD_REMOTE_PATH}", timeout=15)
        if rc_ag != 0:
            return False, f"Failed to read {_ADGUARD_REMOTE_PATH}: {err_ag}"

        rc_sb, sb_raw, err_sb = t.exec_cmd(f"cat {_SINGBOX_REMOTE_PATH}", timeout=15)
        if rc_sb != 0:
            return False, f"Failed to read {_SINGBOX_REMOTE_PATH}: {err_sb}"

        try:
            sb_cfg = json.loads(sb_raw)
        except json.JSONDecodeError as exc:
            return False, f"Invalid JSON in {_SINGBOX_REMOTE_PATH}: {exc}"

        # Step 3: Render updated configs
        new_ag_yaml = render_adguard_with_smartdns_rewrites(ag_yaml, cfg, state)
        new_sb_cfg = patch_singbox_for_smartdns(sb_cfg, cfg, state)
        new_sb_raw = json.dumps(new_sb_cfg, indent=2, ensure_ascii=False) + "\n"

        # Step 4: Back up, stop AdGuard Home before writing YAML so shutdown flush doesn't clobber edits, and write atomically
        t.put_bytes_atomic(ag_yaml.encode("utf-8"), f"{_ADGUARD_REMOTE_PATH}.bak.smartdns", mode=0o644)
        t.put_bytes_atomic(sb_raw.encode("utf-8"), f"{_SINGBOX_REMOTE_PATH}.bak.smartdns", mode=0o600)
        t.exec_cmd("docker stop adguardhome 2>/dev/null || true", timeout=20)
        t.put_bytes_atomic(new_ag_yaml.encode("utf-8"), _ADGUARD_REMOTE_PATH, mode=0o644)
        t.put_bytes_atomic(new_sb_raw.encode("utf-8"), _SINGBOX_REMOTE_PATH, mode=0o600)

        # Step 5: Validate sing-box config before starting/restarting containers
        check_cmd = (
            "if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx sing-box-vpn; then "
            "docker exec sing-box-vpn sing-box check -c /etc/sing-box/config.json; "
            f"else sing-box check -c {_SINGBOX_REMOTE_PATH}; fi"
        )
        rc_chk, out_chk, err_chk = t.exec_cmd(check_cmd, timeout=20)
        if rc_chk != 0:
            t.put_bytes_atomic(ag_yaml.encode("utf-8"), _ADGUARD_REMOTE_PATH, mode=0o644)
            t.put_bytes_atomic(sb_raw.encode("utf-8"), _SINGBOX_REMOTE_PATH, mode=0o600)
            t.exec_cmd("docker start adguardhome 2>/dev/null || true", timeout=20)
            return False, f"sing-box check failed; restored backups: {err_chk or out_chk}"

        # Step 6: Start/restart containers cleanly
        restart_cmd = "(docker start adguardhome && docker restart sing-box-vpn) || systemctl restart adguardhome sing-box"
        rc_rst, out_rst, err_rst = t.exec_cmd(restart_cmd, timeout=45)
        if rc_rst != 0:
            return False, f"Container restart failed: {err_rst or out_rst}"

        node_label = node.get("name") or node.get("server") or "node"
        return True, f"Synced {node_label} ({len(active_ips)} active SmartDNS IP(s))"
    finally:
        if owned_transport:
            t.close()


# ==============================================================================
# CLI
# ==============================================================================


def _sync_targets(vpn_dir: Path, cfg: Dict[str, Any], state: Dict[str, Any], target_node: Optional[str]) -> Dict[str, Any]:
    nodes_data = load_json_safe(vpn_dir / "nodes.json", default={"nodes": []})
    nodes = nodes_data.get("nodes") or []
    targets = select_sync_targets(nodes, cfg, target_node=target_node)
    results: Dict[str, Any] = {}
    for node in targets:
        name = node.get("name") or node.get("server") or "unknown"
        ok, msg = sync_node(node, cfg, state, vpn_dir=vpn_dir)
        results[name] = {"ok": ok, "message": msg}
    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SmartDNS Pool Validator and Staged Node-7 Sync")
    parser.add_argument("--vpn-dir", default=os.environ.get("VPN_DIR", "/opt/vpn-installer"))
    parser.add_argument("--check", action="store_true", help="Probe providers and categories and update smartdns-state.json")
    parser.add_argument("--sync", action="store_true", help="Sync AdGuardHome.yaml and sing-box config.json to target node(s)")
    parser.add_argument("--node", default=None, help="Explicit target node name or IP for --sync")
    parser.add_argument("--json", action="store_true", help="Print output as JSON")
    parser.add_argument("--import", dest="do_import", action="store_true", help="Import raw text / URLs into SmartDNS Inbox")
    parser.add_argument("--file", dest="import_file", default=None, help="Path to text/HTML file for --import")
    parser.add_argument("--url", dest="import_urls", action="append", default=[], help="Source URL to crawl/import (repeatable)")
    parser.add_argument("--text", dest="import_text", default=None, help="Inline text for --import")
    parser.add_argument("--watch", action="store_true", help="Add successful open URLs to periodic watch_urls")
    parser.add_argument("--no-crawl", action="store_true", help="Do not crawl generic URLs during --import")
    parser.add_argument("--max-urls", type=int, default=3, help="Max generic URLs to crawl per batch")
    parser.add_argument("--queue-only", action="store_true", help="Only enqueue candidates/URLs as pending without network checks")
    parser.add_argument("--process-batch", action="store_true", help="Process one incremental batch of pending URLs and candidates")
    parser.add_argument("--batch-size", type=int, default=10, help="Max pending candidates to qualify per batch")
    parser.add_argument("--clear-unparsed", default=None, help="Dismiss a URL from unparsed_urls")
    parser.add_argument("positional_text", nargs="?", default=None, help="Optional inline text for --import")
    args = parser.parse_args(argv)

    vpn_dir = Path(args.vpn_dir)

    if args.clear_unparsed:
        cstate = load_candidates_state(vpn_dir)
        cleared = dismiss_unparsed_url(cstate, args.clear_unparsed)
        if cleared:
            save_candidates_state(vpn_dir, cstate)
        if args.json:
            print(json.dumps({"cleared": cleared, "url": args.clear_unparsed}, indent=2, ensure_ascii=False))
        else:
            status_lbl = "Cleared" if cleared else "Not found"
            print(f"{status_lbl}: {args.clear_unparsed}")
        return 0

    if args.process_batch:
        summary = process_inbox_batch(
            vpn_dir,
            max_candidates=args.batch_size,
            max_crawl_urls=args.max_urls,
            query_fn=query_provider,
            probe_fn=probe_category,
        )
        if args.json:
            print(json.dumps({"batch": summary}, indent=2, ensure_ascii=False))
        else:
            print(
                f"SmartDNS Inbox batch: checked={summary['candidates_checked']} "
                f"promoted={summary['promoted_count']} quarantine={summary['quarantine_count']} "
                f"rejected={summary['rejected_count']} remaining_pending={summary['remaining_pending']} "
                f"remaining_crawl={summary['remaining_crawl']}"
            )
            for item in summary["processed"]:
                print(
                    f"  - [{item['stage']}] {item['type']}:{item['endpoint']} "
                    f"country={item.get('country') or '-'} err={item.get('error') or 'none'}"
                )
            if summary["unparsed_urls"]:
                print("\nUnparsed / Blocked URLs (requires manual copy-paste):")
                for u in summary["unparsed_urls"]:
                    print(f"  ! {u['url']} ({u['reason']}: {u.get('detail', '')})")
        return 0

    if args.do_import:
        parts: List[str] = []
        if args.import_text:
            parts.append(args.import_text)
        if args.positional_text:
            parts.append(args.positional_text)
        if args.import_file:
            parts.append(Path(args.import_file).read_text(encoding="utf-8", errors="replace"))
        if not parts and not args.import_urls and not sys.stdin.isatty():
            parts.append(sys.stdin.read())
        if args.queue_only:
            enq = enqueue_inbox_text(
                vpn_dir,
                raw_text="\n".join(parts),
                urls=args.import_urls,
                watch=args.watch,
                crawl=not args.no_crawl,
            )
            if args.json:
                print(json.dumps({"enqueue": enq}, indent=2, ensure_ascii=False))
            else:
                print(
                    f"SmartDNS Inbox queued: added_candidates={enq['added_candidates']} "
                    f"dup_candidates={enq['duplicate_candidates']} "
                    f"added_urls={enq['added_crawl_urls']} "
                    f"pending_total={enq['pending_total']} "
                    f"crawl_pending_total={enq['crawl_pending_total']}"
                )
            return 0
        summary = import_inbox_text(
            vpn_dir,
            raw_text="\n".join(parts),
            urls=args.import_urls,
            watch=args.watch,
            crawl=not args.no_crawl,
            max_urls=args.max_urls,
            max_candidates=args.batch_size,
            query_fn=query_provider,
            probe_fn=probe_category,
        )
        if args.json:
            print(json.dumps({"import": summary}, indent=2, ensure_ascii=False))
        else:
            print(
                f"SmartDNS Inbox import: discovered={summary['discovered_count']} "
                f"promoted={summary['promoted_count']} quarantine={summary['quarantine_count']} "
                f"rejected={summary['rejected_count']} remaining_pending={summary.get('remaining_pending', 0)} "
                f"remaining_crawl={summary.get('remaining_crawl', 0)}"
            )
            for item in summary["processed"]:
                print(
                    f"  - [{item['stage']}] {item['type']}:{item['endpoint']} "
                    f"country={item.get('country') or '-'} err={item.get('error') or 'none'}"
                )
            if summary["unparsed_urls"]:
                print("\nUnparsed / Blocked URLs (requires manual copy-paste):")
                for u in summary["unparsed_urls"]:
                    print(f"  ! {u['url']} ({u['reason']}: {u.get('detail', '')})")
        return 0

    cfg = load_json_safe(vpn_dir / "smartdns-providers.json", default=build_default_providers_config())

    do_check = args.check or (not args.check and not args.sync)
    state: Dict[str, Any]
    if do_check:
        state = run_check(vpn_dir, providers_cfg=cfg)
    else:
        state = load_json_safe(vpn_dir / "smartdns-state.json", default={"categories": {}, "providers": {}})

    sync_results: Dict[str, Any] = {}
    auto_sync = bool((cfg.get("rollout") or {}).get("auto_sync"))
    if args.sync or (do_check and auto_sync):
        sync_results = _sync_targets(vpn_dir, cfg, state, args.node)

    if args.json:
        payload: Dict[str, Any] = {"state": state}
        if sync_results:
            payload["sync"] = sync_results
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"SmartDNS updated_at: {state.get('updated_at', 'n/a')}")
        for slug, cat_state in (state.get("categories") or {}).items():
            print(
                f"  - {slug}: status={cat_state.get('status')} "
                f"ip={cat_state.get('active_ip')} country={cat_state.get('detected_country')} "
                f"latency_ms={cat_state.get('latency_ms')}"
            )
        for name, res in sync_results.items():
            mark = "OK" if res["ok"] else "FAIL"
            print(f"  [sync:{mark}] {name}: {res['message']}")

    if sync_results and any(not r["ok"] for r in sync_results.values()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
