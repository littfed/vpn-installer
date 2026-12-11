"""SmartDNS Inbox: text/HTML candidate parser, SSRF-safe crawler, and lifecycle state machine."""

import copy
import hmac
import html as html_lib
import re
import secrets
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from vpn_core.smartdns_store import (
    is_valid_public_ipv4,
    load_json_safe,
    save_json_atomic,
)

IGNORED_PUBLIC_DNS: Set[str] = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "77.88.8.8",
    "77.88.8.1",
    "94.140.14.14",
    "94.140.15.15",
}

DEFAULT_SELF_HOSTS: Set[str] = {"zzz.littfed.ru", "localhost"}
DEFAULT_SELF_IPS: Set[str] = {"82.146.63.67"}

DEFAULT_CANDIDATES_STATE: Dict[str, Any] = {
    "updated_at": None,
    "candidates": {},
    "unparsed_urls": [],
    "watch_urls": [],
}

_URL_RE = re.compile(r"(?i)\b(?:https?|tls|udp)://[^\s<>\"'\[\]{}|\\^`]+")
_DOT_HOSTPORT_RE = re.compile(r"(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+):853\b")
_IPV4_PORT_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b")


def candidate_key(ptype: str, endpoint: str) -> str:
    return f"{ptype.strip().lower()}:{endpoint.strip()}"


def collect_excluded_hosts(vpn_dir: Union[str, Path]) -> Tuple[Set[str], Set[str]]:
    """Collect self-hosted and fleet node IPs/domains that must never enter SmartDNS candidates."""
    vpn_path = Path(vpn_dir)
    excluded_ips = set(DEFAULT_SELF_IPS) | set(IGNORED_PUBLIC_DNS)
    excluded_hosts = set(DEFAULT_SELF_HOSTS)

    manifest = load_json_safe(vpn_path / "manifest.json")
    srv = manifest.get("server") or {}
    if isinstance(srv, dict):
        dom = srv.get("domain")
        if isinstance(dom, str) and dom.strip():
            excluded_hosts.add(dom.strip().lower())
        ip = srv.get("ipv4")
        if isinstance(ip, str) and ip.strip():
            excluded_ips.add(ip.strip())

    nodes_data = load_json_safe(vpn_path / "nodes.json")
    for node in nodes_data.get("nodes") or []:
        if isinstance(node, dict):
            sip = node.get("server")
            if isinstance(sip, str) and sip.strip():
                excluded_ips.add(sip.strip())

    return excluded_ips, excluded_hosts


def _strip_url_trailing(raw_url: str) -> str:
    cleaned = html_lib.unescape(raw_url.strip())
    while cleaned and cleaned[-1] in ".,;:!?)>]}'\"":
        if cleaned[-1] == ")" and cleaned.count("(") >= cleaned.count(")"):
            break
        cleaned = cleaned[:-1]
    return cleaned


def _normalize_dot_endpoint(host: str, port: Optional[int]) -> str:
    clean_host = (host or "").strip().lower().rstrip(".")
    p = port if (port and 1 <= port <= 65535) else 853
    return f"{clean_host}:{p}"


def parse_candidates_from_text(
    text: str,
    excluded_ips: Optional[Set[str]] = None,
    excluded_hosts: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Extract DoH, DoT, plain UDP IPv4 DNS candidates and generic URLs from noisy text."""
    if not text or not isinstance(text, str):
        return {"candidates": [], "crawl_urls": []}

    excl_ips = set(IGNORED_PUBLIC_DNS) | set(DEFAULT_SELF_IPS) | (excluded_ips or set())
    excl_hosts = set(DEFAULT_SELF_HOSTS) | (excluded_hosts or set())

    candidates: List[Dict[str, str]] = []
    seen_cands: Set[Tuple[str, str]] = set()
    crawl_urls: List[str] = []
    seen_urls: Set[str] = set()

    def _add_cand(ptype: str, endpoint: str) -> None:
        key = (ptype, endpoint)
        if key not in seen_cands:
            seen_cands.add(key)
            candidates.append({"type": ptype, "endpoint": endpoint})

    def _is_excluded_host(host: str) -> bool:
        h = (host or "").strip().lower().rstrip(".")
        return not h or h in excl_hosts or h in excl_ips

    def _mask_match(match: re.Match) -> str:
        raw = _strip_url_trailing(match.group(0))
        parsed = urllib.parse.urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        path_lower = (parsed.path or "").lower()

        if _is_excluded_host(host):
            return " "

        if scheme in ("http", "https"):
            if "/dns-query" in path_lower or path_lower.endswith("/resolve") or "/resolve?" in raw.lower():
                if scheme == "https":
                    _add_cand("doh", raw)
            else:
                if raw not in seen_urls:
                    seen_urls.add(raw)
                    crawl_urls.append(raw)
        elif scheme == "tls":
            if host and not _is_excluded_host(host):
                _add_cand("dot", _normalize_dot_endpoint(host, parsed.port))
        elif scheme == "udp":
            if host and is_valid_public_ipv4(host) and host not in excl_ips:
                port = parsed.port if (parsed.port and 1 <= parsed.port <= 65535) else 53
                _add_cand("udp", f"{host}:{port}")
        return " "

    masked_text = _URL_RE.sub(_mask_match, text)

    # Scan bare host:853 DoT mentions in remaining text
    for m in _DOT_HOSTPORT_RE.finditer(masked_text):
        host = m.group(1).lower()
        if not _is_excluded_host(host) and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            _add_cand("dot", _normalize_dot_endpoint(host, 853))

    # Scan bare IPv4[:port] in remaining text
    for m in _IPV4_PORT_RE.finditer(masked_text):
        ip_str = m.group(1)
        port_s = m.group(2)
        if not is_valid_public_ipv4(ip_str) or ip_str in excl_ips:
            continue
        port = 53
        if port_s:
            try:
                p_int = int(port_s)
                if 1 <= p_int <= 65535:
                    port = p_int
            except ValueError:
                port = 53
        _add_cand("udp", f"{ip_str}:{port}")

    return {"candidates": candidates, "crawl_urls": crawl_urls}


def ensure_inbox_auth_token(vpn_dir: Union[str, Path]) -> str:
    """Load or generate a 64-char hex admin token in smartdns-inbox-auth.json (mode 0600)."""
    auth_path = Path(vpn_dir) / "smartdns-inbox-auth.json"
    data = load_json_safe(auth_path)
    tok = data.get("admin_token")
    if isinstance(tok, str) and len(tok) >= 32:
        return tok
    tok = secrets.token_hex(32)
    save_json_atomic(auth_path, {"admin_token": tok}, mode=0o600)
    return tok


def verify_inbox_token(vpn_dir: Union[str, Path], token: str) -> bool:
    """Verify admin inbox token using constant-time comparison."""
    if not token or not isinstance(token, str):
        return False
    auth_path = Path(vpn_dir) / "smartdns-inbox-auth.json"
    data = load_json_safe(auth_path)
    expected = data.get("admin_token")
    if not isinstance(expected, str) or not expected:
        return False
    return hmac.compare_digest(token, expected)


def load_candidates_state(vpn_dir: Union[str, Path]) -> Dict[str, Any]:
    path = Path(vpn_dir) / "smartdns-candidates.json"
    data = load_json_safe(path, default=copy.deepcopy(DEFAULT_CANDIDATES_STATE))
    data.setdefault("candidates", {})
    data.setdefault("unparsed_urls", [])
    data.setdefault("watch_urls", [])
    return data


def save_candidates_state(vpn_dir: Union[str, Path], state: Dict[str, Any]) -> None:
    save_json_atomic(Path(vpn_dir) / "smartdns-candidates.json", state, mode=0o644)
