"""SmartDNS Inbox: text/HTML candidate parser, SSRF-safe crawler, and lifecycle state machine."""

import copy
import hashlib
import hmac
import html as html_lib
import ipaddress
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from vpn_core.smartdns_store import (
    build_default_providers_config,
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
    "pending_crawl_urls": [],
    "unparsed_urls": [],
    "watch_urls": [],
}

_URL_RE = re.compile(r"(?i)\b(?:https?|tls|udp)://[^\s<>\"'\[\]{}|\\^`]+")
_DOT_HOSTPORT_RE = re.compile(r"(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+):853\b")
_IPV4_PORT_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b")
_SKIP_STATIC_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".exe",
)
_NOISE_CRAWL_HOSTS: Set[str] = {
    "www.w3.org", "w3.org", "schema.org", "xmlns.com", "ogp.me",
    "fonts.googleapis.com", "fonts.gstatic.com", "ajax.googleapis.com",
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
    "mc.yandex.ru", "yandex.ru", "yastatic.net",
}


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

    is_html_doc = "<html" in text[:4096].lower() or "<!doctype" in text[:4096].lower() or "<div" in text[:8192].lower()
    scan_text = text
    if is_html_doc:
        scan_text = re.sub(r"(?is)<(?:script|style|svg)\b[^>]*>.*?</(?:script|style|svg)>", " ", text)

    def _is_forum_chrome_url(host: str, raw: str) -> bool:
        if host in ("s.4pda.to", "static.4pda.to", "cs.4pda.to"):
            return True
        if is_html_doc and (host == "4pda.to" or host.endswith(".4pda.to")):
            low_u = raw.lower()
            if any(x in low_u for x in ("showuser=", "act=", "view=get", "view=findpost", "findpost=", "#entry", "st=")):
                return True
        return False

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
            elif not path_lower.endswith(_SKIP_STATIC_EXTS) and host not in _NOISE_CRAWL_HOSTS and not _is_forum_chrome_url(host, raw):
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

    masked_text = _URL_RE.sub(_mask_match, scan_text)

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
    data.setdefault("pending_crawl_urls", [])
    data.setdefault("unparsed_urls", [])
    data.setdefault("watch_urls", [])
    return data


def save_candidates_state(vpn_dir: Union[str, Path], state: Dict[str, Any]) -> None:
    save_json_atomic(Path(vpn_dir) / "smartdns-candidates.json", state, mode=0o644)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _inbox_provider_id(ptype: str, endpoint: str) -> str:
    digest = hashlib.sha1(f"{ptype}:{endpoint}".encode("utf-8")).hexdigest()[:8]
    return f"inbox-{ptype}-{digest}"


# ==============================================================================
# SSRF-Safe Crawler & Unparsed URLs Queue
# ==============================================================================


def is_public_crawl_host(
    hostname: str,
    resolver: Callable[..., Any] = socket.getaddrinfo,
) -> bool:
    """Return True only if hostname resolves exclusively to public, non-reserved IP addresses."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or host in ("localhost", "localhost.localdomain"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_global
            and not ip.is_multicast
            and not ip.is_loopback
            and not ip.is_private
            and not ip.is_link_local
            and not ip.is_reserved
        )
    except ValueError:
        pass

    try:
        infos = resolver(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        return False
    if not infos:
        return False
    for info in infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0].split("%")[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        if (
            not addr.is_global
            or addr.is_multicast
            or addr.is_loopback
            or addr.is_private
            or addr.is_link_local
            or addr.is_reserved
        ):
            return False
    return True


def record_unparsed_url(
    state: Dict[str, Any],
    url: str,
    reason: str,
    detail: str = "",
    http_status: Optional[int] = None,
) -> None:
    """Add or update an entry in state['unparsed_urls'] for manual operator review."""
    now = _now_iso()
    unparsed = state.setdefault("unparsed_urls", [])
    for item in unparsed:
        if item.get("url") == url:
            item["reason"] = reason
            item["detail"] = detail
            item["http_status"] = http_status
            item["last_seen_at"] = now
            item["attempts"] = int(item.get("attempts", 0)) + 1
            return
    unparsed.append(
        {
            "url": url,
            "reason": reason,
            "detail": detail,
            "http_status": http_status,
            "first_seen_at": now,
            "last_seen_at": now,
            "attempts": 1,
        }
    )


def dismiss_unparsed_url(state: Dict[str, Any], url: str) -> bool:
    """Remove url from state['unparsed_urls']. Return True if removed."""
    unparsed = state.get("unparsed_urls") or []
    filtered = [item for item in unparsed if item.get("url") != url]
    removed = len(filtered) != len(unparsed)
    state["unparsed_urls"] = filtered
    return removed


class _SSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, host_validator: Callable[[str], bool], max_redirects: int = 3):
        self._host_validator = host_validator
        self._max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._hops += 1
        if self._hops > self._max_redirects:
            raise ValueError("too_many_redirects")
        parsed = urllib.parse.urlsplit(newurl)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme not in ("http", "https") or not host or not self._host_validator(host):
            raise ValueError(f"ssrf_blocked:{host}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _has_antibot_challenge(status: int, headers: Any, body_snippet: str = "") -> bool:
    cf_mitigated = ""
    if headers is not None:
        cf_mitigated = str(headers.get("Cf-Mitigated", "") or headers.get("cf-mitigated", "")).lower()
    if "challenge" in cf_mitigated:
        return True
    if status in (403, 429, 503):
        return True
    low = body_snippet.lower()
    return any(
        marker in low
        for marker in ("cf-browser-verification", "challenges.cloudflare.com", "turnstile", "g-recaptcha")
    )


def crawl_open_url(
    url: str,
    timeout: float = 8.0,
    max_bytes: int = 524288,
    excluded_ips: Optional[Set[str]] = None,
    excluded_hosts: Optional[Set[str]] = None,
    host_validator: Optional[Callable[[str], bool]] = None,
    opener: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fetch an open URL (depth 1, SSRF-guarded, zero challenge bypass) and extract candidates."""
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    validator = host_validator or is_public_crawl_host

    if scheme not in ("http", "https") or not host:
        return {"status": "unparsed", "reason": "ssrf_blocked", "http_status": None, "detail": "Invalid scheme/host", "candidates": []}
    if not validator(host):
        return {"status": "unparsed", "reason": "ssrf_blocked", "http_status": None, "detail": f"Blocked host {host}", "candidates": []}

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; VPNInstallerSmartDNS/1.0)",
            "Accept": "text/html,text/plain,application/json,*/*;q=0.8",
            "Accept-Language": "ru,en;q=0.8",
        },
        method="GET",
    )
    http_opener = opener or urllib.request.build_opener(_SSRFRedirectHandler(validator))

    try:
        with http_opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            hdrs = getattr(resp, "headers", {})
            ctype = str(hdrs.get("Content-Type", "") or "").lower()
            allowed_ct = (
                not ctype
                or ctype.startswith("text/")
                or "application/json" in ctype
                or "application/xml" in ctype
                or "application/xhtml" in ctype
                or "application/javascript" in ctype
            )
            if not allowed_ct:
                return {
                    "status": "unparsed",
                    "reason": "non_text_content",
                    "http_status": status,
                    "detail": f"Content-Type: {ctype}",
                    "candidates": [],
                }
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                return {
                    "status": "unparsed",
                    "reason": "too_large",
                    "http_status": status,
                    "detail": f"Response exceeded {max_bytes} bytes",
                    "candidates": [],
                }
            encoding = "windows-1251" if "1251" in ctype else "utf-8"
            body = raw.decode(encoding, errors="replace")
            if _has_antibot_challenge(status, hdrs, body[:4096]):
                return {
                    "status": "unparsed",
                    "reason": "challenge_skipped",
                    "http_status": status,
                    "detail": f"Anti-bot challenge detected (HTTP {status})",
                    "candidates": [],
                }
            plain_text = re.sub(r"<[^>]+>", " ", body)
            parsed_links = parse_candidates_from_text(
                f"{body}\n{plain_text}",
                excluded_ips=excluded_ips,
                excluded_hosts=excluded_hosts,
            )
            cands = parsed_links["candidates"]
            if not cands:
                return {
                    "status": "unparsed",
                    "reason": "no_candidates_found",
                    "http_status": status,
                    "detail": "Page fetched OK but 0 DNS/DoH/DoT candidates recognized",
                    "candidates": [],
                }
            return {
                "status": "ok",
                "reason": None,
                "http_status": status,
                "detail": f"Extracted {len(cands)} candidate(s)",
                "candidates": cands,
            }
    except urllib.error.HTTPError as err:
        reason = "challenge_skipped" if _has_antibot_challenge(err.code, err.headers) else f"http_{err.code}"
        return {
            "status": "unparsed",
            "reason": reason,
            "http_status": err.code,
            "detail": f"HTTP {err.code}",
            "candidates": [],
        }
    except ValueError as exc:
        msg = str(exc)
        reason = "ssrf_blocked" if msg.startswith("ssrf_blocked") else "redirect_error"
        return {
            "status": "unparsed",
            "reason": reason,
            "http_status": None,
            "detail": msg,
            "candidates": [],
        }
    except ssl.SSLError as exc:
        return {"status": "unparsed", "reason": "tls_error", "http_status": None, "detail": str(exc), "candidates": []}
    except (TimeoutError, socket.timeout) as exc:
        return {"status": "unparsed", "reason": "timeout", "http_status": None, "detail": str(exc), "candidates": []}
    except Exception as exc:
        low = str(exc).lower()
        reason = "timeout" if "timed out" in low else "fetch_error"
        return {"status": "unparsed", "reason": reason, "http_status": None, "detail": str(exc), "candidates": []}


# ==============================================================================
# Anti-Poisoning Qualification & Candidate Lifecycle
# ==============================================================================


def qualify_candidate(
    candidate: Dict[str, Any],
    query_fn: Callable[[Dict[str, Any], str], Tuple[List[str], Optional[str], float]],
    probe_fn: Callable[[str, str, str], Dict[str, Any]],
) -> Dict[str, Any]:
    """Qualify a DNS candidate against control domain anti-hijack and live AI SNI probes."""
    ptype = candidate["type"]
    endpoint = candidate["endpoint"]
    temp_prov = {
        "id": _inbox_provider_id(ptype, endpoint),
        "type": ptype,
        "endpoint": endpoint,
    }

    gem_ips, gem_err, gem_lat = query_fn(temp_prov, "gemini.google.com")
    ag_ips, ag_err, ag_lat = query_fn(temp_prov, "daily-cloudcode-pa.googleapis.com")
    ai_ips = list(dict.fromkeys(gem_ips + ag_ips))

    if not ai_ips:
        return {
            "stage": "quarantine",
            "categories_ok": [],
            "detected_country": None,
            "latency_ms": gem_lat or ag_lat or None,
            "last_error": gem_err or ag_err or "no_public_ipv4",
        }

    # Control check: ensure resolver doesn't wildcard-hijack unrelated public domains
    ex_ips, ex_err, _ = query_fn(temp_prov, "example.com")
    if not ex_ips or bool(set(ex_ips) & set(ai_ips)):
        return {
            "stage": "rejected",
            "categories_ok": [],
            "detected_country": None,
            "latency_ms": gem_lat or ag_lat or None,
            "last_error": "wildcard_hijack" if set(ex_ips) & set(ai_ips) else (ex_err or "wildcard_hijack"),
        }

    categories_ok: List[str] = []
    detected_country: Optional[str] = None
    best_latency: Optional[float] = None
    probe_errors: List[str] = []

    for ip in gem_ips:
        res = probe_fn("gemini", ip, "gemini.google.com")
        if res.get("ok"):
            if "gemini" not in categories_ok:
                categories_ok.append("gemini")
            cc = (res.get("country") or "").upper()
            if cc and not detected_country:
                detected_country = cc
            lat = res.get("latency_ms")
            if isinstance(lat, (int, float)) and (best_latency is None or lat < best_latency):
                best_latency = float(lat)
        elif res.get("error"):
            probe_errors.append(str(res["error"]))

    for ip in ag_ips:
        res = probe_fn("antigravity", ip, "daily-cloudcode-pa.googleapis.com")
        if res.get("ok"):
            if "antigravity" not in categories_ok:
                categories_ok.append("antigravity")
            lat = res.get("latency_ms")
            if isinstance(lat, (int, float)) and (best_latency is None or lat < best_latency):
                best_latency = float(lat)
        elif res.get("error"):
            probe_errors.append(str(res["error"]))

    if "gemini" in categories_ok:
        return {
            "stage": "promoted",
            "categories_ok": categories_ok,
            "detected_country": detected_country,
            "latency_ms": best_latency,
            "last_error": None,
        }

    if any(err.startswith("blocked_country:") for err in probe_errors):
        return {
            "stage": "rejected",
            "categories_ok": [],
            "detected_country": None,
            "latency_ms": None,
            "last_error": probe_errors[0],
        }

    return {
        "stage": "quarantine",
        "categories_ok": [],
        "detected_country": None,
        "latency_ms": None,
        "last_error": probe_errors[0] if probe_errors else "gemini_not_unblocked",
    }


def sync_promoted_to_providers(
    providers_cfg: Dict[str, Any],
    candidates_state: Dict[str, Any],
) -> Dict[str, Any]:
    """Synchronize promoted/quarantined inbox candidates into smartdns-providers.json without touching manual entries."""
    updated = copy.deepcopy(providers_cfg)
    manual_providers = [
        p for p in (updated.get("providers") or []) if isinstance(p, dict) and p.get("source") != "inbox"
    ]
    existing_keys = {(p.get("type"), p.get("endpoint")) for p in manual_providers}

    inbox_entries: List[Dict[str, Any]] = []
    for cand in (candidates_state.get("candidates") or {}).values():
        if not isinstance(cand, dict):
            continue
        stage = cand.get("stage")
        ptype = cand.get("type")
        endpoint = cand.get("endpoint")
        if not ptype or not endpoint or (ptype, endpoint) in existing_keys:
            continue
        if stage == "promoted":
            cats = cand.get("categories_ok")
            if isinstance(cats, list) and "gemini" not in cats:
                continue
            enabled = True
        elif stage == "quarantine" and int(cand.get("success_count", 0)) > 0:
            enabled = False
        else:
            continue
        inbox_entries.append(
            {
                "id": _inbox_provider_id(ptype, endpoint),
                "name": f"Inbox ({ptype.upper()}: {endpoint})",
                "type": ptype,
                "endpoint": endpoint,
                "priority": 50,
                "enabled": enabled,
                "source": "inbox",
            }
        )

    updated["providers"] = manual_providers + inbox_entries
    return updated


def _upsert_qualified_candidate(
    state: Dict[str, Any],
    cand: Dict[str, str],
    qual: Dict[str, Any],
    source_origin: str,
) -> str:
    """Insert or update candidate record in candidates_state and return resulting stage."""
    key = candidate_key(cand["type"], cand["endpoint"])
    cands_map = state.setdefault("candidates", {})
    prev = cands_map.get(key) or {}
    now = _now_iso()
    stage = qual["stage"]

    if stage == "promoted":
        fail_streak = 0
        success_count = int(prev.get("success_count", 0)) + 1
    else:
        fail_streak = int(prev.get("fail_streak", 0)) + 1
        success_count = int(prev.get("success_count", 0))
        if stage == "quarantine" and fail_streak >= 12:
            stage = "pruned"

    cands_map[key] = {
        "key": key,
        "provider_id": _inbox_provider_id(cand["type"], cand["endpoint"]),
        "type": cand["type"],
        "endpoint": cand["endpoint"],
        "source_origin": prev.get("source_origin") or source_origin,
        "stage": stage,
        "fail_streak": fail_streak,
        "success_count": success_count,
        "detected_country": qual.get("detected_country") or prev.get("detected_country"),
        "categories_ok": qual.get("categories_ok") or [],
        "latency_ms": qual.get("latency_ms"),
        "last_error": qual.get("last_error"),
        "first_seen_at": prev.get("first_seen_at") or now,
        "last_checked": now,
    }
    return stage


def _manual_provider_keys(vpn_path: Path) -> Set[Tuple[str, str]]:
    """Return (type, endpoint) pairs configured manually in smartdns-providers.json."""
    providers_cfg = load_json_safe(
        vpn_path / "smartdns-providers.json", default=build_default_providers_config()
    )
    keys: Set[Tuple[str, str]] = set()
    for p in providers_cfg.get("providers") or []:
        if isinstance(p, dict) and p.get("source") != "inbox" and p.get("type") and p.get("endpoint"):
            keys.add((str(p["type"]), str(p["endpoint"])))
    return keys


def _enqueue_candidate_list(
    state: Dict[str, Any],
    candidates: Sequence[Dict[str, str]],
    source_origin: str,
    manual_keys: Set[Tuple[str, str]],
    now_iso: str,
) -> Tuple[int, int]:
    """Insert new unique candidates into state['candidates'] as stage='pending'."""
    cands_map = state.setdefault("candidates", {})
    added = 0
    duplicates = 0
    for cand in candidates:
        ptype = str(cand.get("type") or "")
        endpoint = str(cand.get("endpoint") or "")
        if not ptype or not endpoint:
            continue
        key = candidate_key(ptype, endpoint)
        if key in cands_map or (ptype, endpoint) in manual_keys:
            duplicates += 1
            continue
        cands_map[key] = {
            "key": key,
            "provider_id": _inbox_provider_id(ptype, endpoint),
            "type": ptype,
            "endpoint": endpoint,
            "source_origin": source_origin,
            "stage": "pending",
            "fail_streak": 0,
            "success_count": 0,
            "detected_country": None,
            "categories_ok": [],
            "latency_ms": None,
            "last_error": None,
            "first_seen_at": now_iso,
            "last_checked": None,
        }
        added += 1
    return added, duplicates


def enqueue_inbox_text(
    vpn_dir: Union[str, Path],
    raw_text: str = "",
    urls: Optional[Sequence[str]] = None,
    watch: bool = False,
    crawl: bool = True,
    source_origin: str = "manual",
) -> Dict[str, Any]:
    """Stage 1: Parse text/URLs with zero network calls, deduplicate, and queue as pending."""
    vpn_path = Path(vpn_dir)
    excl_ips, excl_hosts = collect_excluded_hosts(vpn_path)
    state = load_candidates_state(vpn_path)
    manual_keys = _manual_provider_keys(vpn_path)

    combined_input = raw_text or ""
    if urls:
        combined_input = combined_input + "\n" + "\n".join(u for u in urls if u)

    parsed = parse_candidates_from_text(
        combined_input, excluded_ips=excl_ips, excluded_hosts=excl_hosts
    )
    now_iso = _now_iso()
    added_cands, dup_cands = _enqueue_candidate_list(
        state, parsed["candidates"], source_origin, manual_keys, now_iso
    )

    pending_urls = state.setdefault("pending_crawl_urls", [])
    known_urls: Set[str] = {
        str(e.get("url")) for e in pending_urls if isinstance(e, dict) and e.get("url")
    }
    known_urls.update(
        str(e.get("url")) for e in (state.get("watch_urls") or []) if isinstance(e, dict) and e.get("url")
    )
    known_urls.update(
        str(e.get("url")) for e in (state.get("unparsed_urls") or []) if isinstance(e, dict) and e.get("url")
    )

    added_urls = 0
    dup_urls = 0
    for u in parsed["crawl_urls"]:
        if not crawl:
            record_unparsed_url(
                state,
                u,
                reason="crawl_skipped",
                detail="Crawling disabled (--no-crawl); check manually",
            )
            continue
        if u in known_urls:
            dup_urls += 1
            continue
        known_urls.add(u)
        pending_urls.append(
            {
                "url": u,
                "watch": bool(watch),
                "source_origin": source_origin,
                "added_at": now_iso,
            }
        )
        added_urls += 1

    state["updated_at"] = now_iso
    save_candidates_state(vpn_path, state)

    pending_total = sum(
        1 for c in state["candidates"].values() if isinstance(c, dict) and c.get("stage") == "pending"
    )
    return {
        "added_candidates": added_cands,
        "duplicate_candidates": dup_cands,
        "added_crawl_urls": added_urls,
        "duplicate_crawl_urls": dup_urls,
        "pending_total": pending_total,
        "crawl_pending_total": len(pending_urls),
        "unparsed_urls": list(state.get("unparsed_urls") or []),
    }


def process_inbox_batch(
    vpn_dir: Union[str, Path],
    max_candidates: int = 10,
    max_crawl_urls: int = 3,
    query_fn: Optional[Callable[[Dict[str, Any], str], Tuple[List[str], Optional[str], float]]] = None,
    probe_fn: Optional[Callable[[str, str, str], Dict[str, Any]]] = None,
    crawler_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, Any]:
    """Stage 2: Incrementally crawl up to max_crawl_urls and qualify up to max_candidates pending items."""
    if query_fn is None or probe_fn is None:
        raise ValueError("query_fn and probe_fn are required")

    vpn_path = Path(vpn_dir)
    excl_ips, excl_hosts = collect_excluded_hosts(vpn_path)
    state = load_candidates_state(vpn_path)
    manual_keys = _manual_provider_keys(vpn_path)

    pending_urls = state.setdefault("pending_crawl_urls", [])
    crawl_limit = max(0, int(max_crawl_urls))
    batch_urls = pending_urls[:crawl_limit]
    state["pending_crawl_urls"] = pending_urls[crawl_limit:]

    crawl_runner = crawler_fn or (
        lambda u: crawl_open_url(u, excluded_ips=excl_ips, excluded_hosts=excl_hosts)
    )
    crawled_ok: List[str] = []
    if batch_urls:
        with ThreadPoolExecutor(max_workers=min(5, len(batch_urls))) as pool:
            fut_map = {pool.submit(crawl_runner, str(item["url"])): item for item in batch_urls}
            crawl_results: Dict[str, Dict[str, Any]] = {}
            for fut in as_completed(fut_map):
                u = str(fut_map[fut]["url"])
                try:
                    crawl_results[u] = fut.result()
                except Exception as exc:
                    crawl_results[u] = {
                        "status": "unparsed",
                        "reason": "fetch_error",
                        "detail": str(exc),
                        "candidates": [],
                    }
        now_iso = _now_iso()
        for item in batch_urls:
            u = str(item["url"])
            res = crawl_results[u]
            if res.get("status") == "ok" and res.get("candidates"):
                crawled_ok.append(u)
                dismiss_unparsed_url(state, u)
                _enqueue_candidate_list(state, res["candidates"], u, manual_keys, now_iso)
                if item.get("watch"):
                    _upsert_watch_url(state, u, now_ts=time.time())
            else:
                record_unparsed_url(
                    state,
                    u,
                    reason=str(res.get("reason") or "fetch_error"),
                    detail=str(res.get("detail") or ""),
                    http_status=res.get("http_status"),
                )

    cand_limit = max(0, int(max_candidates))
    pending_cands = [
        c for c in state.get("candidates", {}).values() if isinstance(c, dict) and c.get("stage") == "pending"
    ]
    entries = pending_cands[:cand_limit] if cand_limit > 0 else []
    total_entries = len(entries)
    if progress_cb:
        progress_cb(0, total_entries)

    qual_results: Dict[int, Dict[str, Any]] = {}
    if entries:
        with ThreadPoolExecutor(max_workers=min(8, total_entries)) as pool:
            fut_idx = {
                pool.submit(
                    qualify_candidate,
                    {"type": entry["type"], "endpoint": entry["endpoint"]},
                    query_fn,
                    probe_fn,
                ): idx
                for idx, entry in enumerate(entries)
            }
            done_cnt = 0
            for fut in as_completed(fut_idx):
                idx = fut_idx[fut]
                try:
                    qual_results[idx] = fut.result()
                except Exception as exc:
                    qual_results[idx] = {
                        "stage": "quarantine",
                        "categories_ok": [],
                        "detected_country": None,
                        "latency_ms": None,
                        "last_error": str(exc),
                    }
                done_cnt += 1
                if progress_cb:
                    progress_cb(done_cnt, total_entries)

    counts = {"promoted": 0, "quarantine": 0, "rejected": 0, "pruned": 0}
    processed: List[Dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        cand = {"type": entry["type"], "endpoint": entry["endpoint"]}
        qual = qual_results[idx]
        origin = str(entry.get("source_origin") or "manual")
        final_stage = _upsert_qualified_candidate(state, cand, qual, origin)
        counts[final_stage] = counts.get(final_stage, 0) + 1
        processed.append(
            {
                "type": cand["type"],
                "endpoint": cand["endpoint"],
                "stage": final_stage,
                "country": qual.get("detected_country"),
                "categories_ok": qual.get("categories_ok") or [],
                "error": qual.get("last_error"),
            }
        )

    state["updated_at"] = _now_iso()
    save_candidates_state(vpn_path, state)

    providers_path = vpn_path / "smartdns-providers.json"
    providers_cfg = load_json_safe(providers_path, default=build_default_providers_config())
    updated_cfg = sync_promoted_to_providers(providers_cfg, state)
    save_json_atomic(providers_path, updated_cfg, mode=0o644)

    remaining_pending = sum(
        1 for c in state["candidates"].values() if isinstance(c, dict) and c.get("stage") == "pending"
    )
    remaining_crawl = len(state.get("pending_crawl_urls") or [])
    return {
        "crawled_done": len(batch_urls),
        "candidates_checked": len(entries),
        "discovered_count": len(entries),
        "promoted_count": counts["promoted"],
        "quarantine_count": counts["quarantine"],
        "rejected_count": counts["rejected"],
        "pruned_count": counts["pruned"],
        "crawled_ok": crawled_ok,
        "remaining_pending": remaining_pending,
        "remaining_crawl": remaining_crawl,
        "unparsed_urls": list(state.get("unparsed_urls") or []),
        "processed": processed,
    }


def import_inbox_text(
    vpn_dir: Union[str, Path],
    raw_text: str = "",
    urls: Optional[Sequence[str]] = None,
    watch: bool = False,
    crawl: bool = True,
    max_urls: int = 5,
    max_candidates: int = 40,
    source_origin: str = "manual",
    query_fn: Optional[Callable[[Dict[str, Any], str], Tuple[List[str], Optional[str], float]]] = None,
    probe_fn: Optional[Callable[[str, str, str], Dict[str, Any]]] = None,
    crawler_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, Any]:
    """Enqueue parsed candidates/URLs and immediately run one qualification batch."""
    if query_fn is None or probe_fn is None:
        raise ValueError("query_fn and probe_fn are required")

    enq = enqueue_inbox_text(
        vpn_dir,
        raw_text=raw_text,
        urls=urls,
        watch=watch,
        crawl=crawl,
        source_origin=source_origin,
    )
    batch = process_inbox_batch(
        vpn_dir,
        max_candidates=max_candidates,
        max_crawl_urls=max_urls,
        query_fn=query_fn,
        probe_fn=probe_fn,
        crawler_fn=crawler_fn,
        progress_cb=progress_cb,
    )
    batch["discovered_count"] = max(batch["discovered_count"], enq["added_candidates"])
    batch["enqueue"] = enq
    return batch


def _upsert_watch_url(state: Dict[str, Any], url: str, now_ts: float) -> None:
    watches = state.setdefault("watch_urls", [])
    for w in watches:
        if w.get("url") == url:
            w["last_crawled_at"] = now_ts
            w["fail_streak"] = 0
            return
    if len(watches) >= 20:
        return
    watches.append({"url": url, "last_crawled_at": now_ts, "fail_streak": 0})


def update_inbox_lifecycle_from_health(
    vpn_dir: Union[str, Path],
    provider_health: Dict[str, Any],
    providers_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Update fail_streak/stage for inbox providers based on periodic --check health."""
    vpn_path = Path(vpn_dir)
    state = load_candidates_state(vpn_path)
    cands_map = state.get("candidates") or {}
    now = _now_iso()
    changed = False

    for key, cand in cands_map.items():
        if not isinstance(cand, dict):
            continue
        if cand.get("stage") == "promoted" and isinstance(cand.get("categories_ok"), list) and "gemini" not in cand["categories_ok"]:
            cand["stage"] = "quarantine"
            cand["last_error"] = "gemini_not_unblocked"
            cand["last_checked"] = now
            changed = True
            continue
        pid = cand.get("provider_id")
        if not pid or pid not in provider_health:
            continue
        health = provider_health[pid] or {}
        if health.get("healthy"):
            cand["fail_streak"] = 0
            cand["success_count"] = int(cand.get("success_count", 0)) + 1
            cand["stage"] = "promoted"
            cand["last_error"] = None
        else:
            streak = int(cand.get("fail_streak", 0)) + 1
            cand["fail_streak"] = streak
            cand["last_error"] = health.get("last_error") or "probe_failed"
            if streak >= 12:
                cand["stage"] = "pruned"
            elif streak >= 3:
                cand["stage"] = "quarantine"
        cand["last_checked"] = now
        changed = True

    if changed:
        state["updated_at"] = now
        save_candidates_state(vpn_path, state)
        providers_path = vpn_path / "smartdns-providers.json"
        cfg = providers_cfg if providers_cfg is not None else load_json_safe(
            providers_path, default=build_default_providers_config()
        )
        updated_cfg = sync_promoted_to_providers(cfg, state)
        save_json_atomic(providers_path, updated_cfg, mode=0o644)

    return state


def refresh_watch_urls(
    vpn_dir: Union[str, Path],
    now_ts: Optional[float] = None,
    min_interval_sec: float = 3600.0,
    query_fn: Optional[Callable[[Dict[str, Any], str], Tuple[List[str], Optional[str], float]]] = None,
    probe_fn: Optional[Callable[[str, str, str], Dict[str, Any]]] = None,
    crawler_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Re-crawl due watch_urls (>= min_interval_sec since last crawl) and demote repeated failures."""
    if query_fn is None or probe_fn is None:
        raise ValueError("query_fn and probe_fn are required")

    vpn_path = Path(vpn_dir)
    now_epoch = time.time() if now_ts is None else float(now_ts)
    excl_ips, excl_hosts = collect_excluded_hosts(vpn_path)
    state = load_candidates_state(vpn_path)
    watches = state.get("watch_urls") or []
    if not watches:
        return {"refreshed": 0}

    crawl_runner = crawler_fn or (
        lambda u: crawl_open_url(u, excluded_ips=excl_ips, excluded_hosts=excl_hosts)
    )
    remaining_watches: List[Dict[str, Any]] = []
    refreshed = 0
    changed = False

    for w in watches:
        url = w.get("url")
        if not url:
            continue
        last_ts = float(w.get("last_crawled_at", 0.0))
        if now_epoch - last_ts < min_interval_sec:
            remaining_watches.append(w)
            continue

        refreshed += 1
        changed = True
        res = crawl_runner(url)
        if res.get("status") == "ok" and res.get("candidates"):
            w["last_crawled_at"] = now_epoch
            w["fail_streak"] = 0
            dismiss_unparsed_url(state, url)
            for cand in res["candidates"]:
                key = candidate_key(cand["type"], cand["endpoint"])
                existing = (state.get("candidates") or {}).get(key)
                if existing and existing.get("stage") in ("promoted", "rejected", "pruned"):
                    continue
                qual = qualify_candidate(cand, query_fn, probe_fn)
                _upsert_qualified_candidate(state, cand, qual, url)
            remaining_watches.append(w)
        else:
            streak = int(w.get("fail_streak", 0)) + 1
            w["last_crawled_at"] = now_epoch
            w["fail_streak"] = streak
            if streak >= 3:
                record_unparsed_url(
                    state,
                    url,
                    reason=str(res.get("reason") or "fetch_error"),
                    detail=str(res.get("detail") or ""),
                    http_status=res.get("http_status"),
                )
            else:
                remaining_watches.append(w)

    if changed:
        state["watch_urls"] = remaining_watches
        state["updated_at"] = _now_iso()
        save_candidates_state(vpn_path, state)
        providers_path = vpn_path / "smartdns-providers.json"
        cfg = load_json_safe(providers_path, default=build_default_providers_config())
        updated_cfg = sync_promoted_to_providers(cfg, state)
        save_json_atomic(providers_path, updated_cfg, mode=0o644)

    return {"refreshed": refreshed}
