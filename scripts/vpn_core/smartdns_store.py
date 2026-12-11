"""Configuration, domain catalog, and atomic state storage for self-hosted SmartDNS."""

import copy
import ipaddress
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

DOMESTIC_SUFFIXES = (
    ".ru",
    ".su",
    ".xn--p1ai",
    "gosuslugi.ru",
    "sberbank.ru",
    "tbank.ru",
    "vtb.ru",
    "alfabank.ru",
    "nalog.gov.ru",
)

GEMINI_DOMAINS = [
    "gemini.google", "gemini.google.com", "aistudio.google.com", "makersuite.google.com",
    "ai.studio", "ai.dev", "bard.google.com", "ai.google.dev", "generativeai.google",
    "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuite-pa.googleapis.com", "alkalimakersuiteapplets.pa.clients6.google.com",
    "alkalimakersuiteapplets.pa.googleapis.com", "webchannel-alkalimakersuite-pa.clients6.google.com",
    "webchannel-alkalimakersuite-pa.googleapis.com", "alkalicore-pa.clients6.google.com",
    "alkalicore-pa.googleapis.com", "makersuite-pa.clients6.google.com",
    "makersuite-pa.googleapis.com", "waa-pa.clients6.google.com", "waa-pa.googleapis.com",
    "cloudconsole-pa.clients6.google.com", "signaller-pa.clients6.google.com",
    "signaler-pa.clients6.google.com", "signaler-pa.googleapis.com", "scf.usercontent.goog",
    "safecontentframe.static.usercontent.goog", "notebooklm.google", "notebook.google",
    "notebook.google.com", "notebooklm.google.com", "notebook.cloud.google.com",
    "notebooklm.cloud.google.com", "notebooklm-pa.googleapis.com",
    "notebooklm-pa.clients6.google.com", "notebooklm.googleapis.com",
    "notebooklm.clients6.google.com", "labstailwind.pa.googleapis.com",
    "labstailwind-pa.googleapis.com", "labstailwind-pa.clients6.google.com",
    "tailwind-pa.googleapis.com", "tailwind-pa.clients6.google.com", "jules.google",
    "jules.google.com", "labs.google", "labs.google.com", "opal.google", "opal.google.com",
    "aitestkitchen.withgoogle.com", "deepmind.google", "deepmind.com",
    "cloudcode-pa.googleapis.com", "cloudaicompanion.googleapis.com",
    "aiplatform.googleapis.com", "iamcredentials.googleapis.com", "aida.googleapis.com",
    "geller-pa.googleapis.com", "geller-pa.clients6.google.com",
    "proactivebackend-pa.googleapis.com", "proactivebackend-pa.clients6.google.com",
    "robinfrontend-pa.googleapis.com", "robinfrontend-pa.clients6.google.com",
    "speechs3proto2-pa.googleapis.com", "speechs3proto2-pa.clients6.google.com",
    "taskassist-pa.googleapis.com", "taskassist-pa.clients6.google.com",
    "tasks-pa.googleapis.com", "tasks-pa.clients6.google.com", "tasks.googleapis.com",
    "assistantfrontend-pa.googleapis.com", "assistantfrontend-pa.clients6.google.com",
    "assistant-s3-pa.googleapis.com", "lamssettings-pa.googleapis.com",
    "lamssettings-pa.clients6.google.com", "appsgenaiserver-pa.clients.google.com",
    "appsgenaiserver-pa.clients6.google.com", "appsgenaiserver-pa.googleapis.com",
    "stitch.withgoogle.com", "gemini.gstatic.com", "geminiweb-pa.clients.google.com",
    "geminiweb-pa.clients6.google.com", "geminiweb-pa.googleapis.com", "opal.withgoogle.com",
    "notebook-pa.googleapis.com", "playground.google", "lh3.google.com",
    "lh3.googleusercontent.com", "lh4.googleusercontent.com",
    "lh5.googleusercontent.com", "lh6.googleusercontent.com", "usercontent.google.com",
    "contribution.usercontent.google.com",
]

ANTIGRAVITY_DOMAINS = [
    "antigravity.google", "antigravity.google.com", "antigravity-pa.googleapis.com",
    "antigravity.googleapis.com", "antigravity-unleash.goog",
    "antigravity-auto-updater-974169037036.us-central1.run.app",
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com",
    "preprod-daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "staging-cloudaicompanion.sandbox.googleapis.com", "aicode.googleapis.com",
    "businessaicode.googleapis.com", "businessaicode.us.rep.googleapis.com",
    "businessaicode.eu.rep.googleapis.com", "aiplatform.us.rep.googleapis.com",
    "aiplatform.eu.rep.googleapis.com", "discoveryengine.googleapis.com",
    "us-discoveryengine.googleapis.com", "eu-discoveryengine.googleapis.com",
    "jetski-webchannel.googleapis.com", "appcatalyst.pa.googleapis.com",
    "developerprofiles-pa.googleapis.com",
]

CHATGPT_DOMAINS = [
    "openai.com", "api.openai.com", "images.openai.com", "chatgpt.com",
    "oaistatic.com", "persistent.oaistatic.com", "oaiusercontent.com",
    "files.oaiusercontent.com", "oaistatsig.com", "chat.com", "sora.com",
    "chatgpt.site", "searchgpt.com", "auth0.com",
]

CLAUDE_DOMAINS = [
    "claude.ai", "claude.com", "claudeusercontent.com", "anthropic.com",
    "www.anthropic.com", "api.anthropic.com", "sso.claude.com",
]

CURSOR_DOMAINS = [
    "cursor.sh", "cursor.com", "api2.cursor.sh", "cursorapi.com",
    "cursor-cdn.com", "cursorvm.com",
]


def build_default_providers_config() -> Dict[str, Any]:
    """Return the default SmartDNS providers, categories, security, and rollout config."""
    return {
        "providers": [
            {
                "id": "pereval-free-doh",
                "name": "Pereval Free DoH",
                "type": "doh",
                "endpoint": "https://free.pereval.top/dns-query",
                "priority": 1,
                "enabled": True,
            },
            {
                "id": "pereval-free-udp",
                "name": "Pereval Free UDP 53",
                "type": "udp",
                "endpoint": "153.80.200.170:53",
                "priority": 2,
                "enabled": True,
            },
            {
                "id": "geohide-doh",
                "name": "GeoHide DoH",
                "type": "doh",
                "endpoint": "https://geohide.ru/dns-query",
                "priority": 3,
                "enabled": True,
            },
            {
                "id": "bezmezhau-doh",
                "name": "Bezmezhau DoH",
                "type": "doh",
                "endpoint": "https://dns.bezmezhau.com/dns-query",
                "priority": 4,
                "enabled": True,
            },
        ],
        "categories": {
            "gemini": {
                "probe_domain": "gemini.google.com",
                "prefer_country": ["US", "NL", "DE", "GB", "SE"],
                "domains": list(GEMINI_DOMAINS),
            },
            "antigravity": {
                "probe_domain": "daily-cloudcode-pa.googleapis.com",
                "prefer_country": ["US", "NL", "DE", "GB", "SE"],
                "domains": list(ANTIGRAVITY_DOMAINS),
            },
            "chatgpt": {
                "probe_domain": "chatgpt.com",
                "prefer_country": ["US", "NL", "DE", "GB", "SE"],
                "domains": list(CHATGPT_DOMAINS),
            },
            "claude": {
                "probe_domain": "claude.ai",
                "prefer_country": ["US", "NL", "DE", "GB", "SE"],
                "domains": list(CLAUDE_DOMAINS),
            },
            "cursor": {
                "probe_domain": "cursor.com",
                "prefer_country": ["US", "NL", "DE", "GB", "SE"],
                "domains": list(CURSOR_DOMAINS),
            },
        },
        "security": {
            "allowlist_cidrs": [],
            "rrl_rps": 30,
            "rrl_burst": 60,
            "allow_unauthenticated_doh": False,
        },
        "rollout": {
            "sync_nodes": ["Node-7"],
            "auto_sync": False,
        },
    }


def _normalize_domain(domain: str) -> str:
    """Normalize a DNS domain name by trimming whitespace, trailing dots, and casing."""
    if not isinstance(domain, str):
        return ""
    return domain.strip().rstrip(".").lower()


def load_json_safe(
    path: Union[str, Path],
    default: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Load a JSON object from path, returning a deep copy of default on failure or non-dict data."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return copy.deepcopy(default) if default is not None else {}


def save_json_atomic(path: Union[str, Path], data: Dict[str, Any], mode: int = 0o644) -> None:
    """Atomically write JSON data to path with the given file permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.tmp.",
            delete=False,
        ) as f:
            tmp_path = Path(f.name)
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.flush()
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def is_valid_public_ipv4(ip_str: Any) -> bool:
    """Return True if ip_str is a global, non-multicast IPv4 address."""
    if not isinstance(ip_str, str):
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global and not ip.is_multicast


def build_domain_category_index(providers_cfg: Dict[str, Any]) -> Dict[str, str]:
    """Build a normalized domain-to-category-slug lookup index from providers config."""
    index: Dict[str, str] = {}
    categories = providers_cfg.get("categories") or {}
    for slug, cat in categories.items():
        domains = (cat or {}).get("domains") or []
        for dom in domains:
            norm = _normalize_domain(dom)
            if norm and norm not in index:
                index[norm] = slug
    return index


def lookup_domain_override(
    qname: str,
    domain_index: Dict[str, str],
    state: Dict[str, Any],
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve qname to (active_ip, category_slug) via suffix match if healthy or stale."""
    norm = _normalize_domain(qname)
    if not norm:
        return None, None
    parts = norm.split(".")
    matched_slug = None
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in domain_index:
            matched_slug = domain_index[candidate]
            break
    if not matched_slug:
        return None, None
    cat_state = (state.get("categories") or {}).get(matched_slug) or {}
    if cat_state.get("status") not in ("healthy", "stale"):
        return None, None
    active_ip = cat_state.get("active_ip")
    if not active_ip or not is_valid_public_ipv4(active_ip):
        return None, None
    return active_ip, matched_slug


def is_domestic_domain(qname: str) -> bool:
    """Return True if qname matches a domestic Russian domain suffix."""
    norm = _normalize_domain(qname)
    if not norm:
        return False
    for suffix in DOMESTIC_SUFFIXES:
        clean = suffix.lstrip(".")
        if norm == clean or norm.endswith("." + clean):
            return True
    return False
