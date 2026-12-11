# Self-Hosted SmartDNS Aggregator & SNI-Pool Validator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and deploy a self-hosted SmartDNS aggregator, end-to-end SNI-pool validator, DoH/DoT/plain-DNS server on `ru_master` (`82.146.63.67`), subscription portal integration (`zzz.littfed.ru`), and staged single-node (`Node-7` / `Асгард`) AdGuard/sing-box sync.

**Architecture:** `smartdns_store.py` manages atomic configs (`smartdns-providers.json`) and health state (`smartdns-state.json`); `smartdns-validator.py` probes external SmartDNS providers from Russia and validates returned SNI-proxy IPs via real TLS/HTTP checks (`gemini` `vXmutd`/`ARR9x`, `daily-cloudcode-pa`, `chatgpt`, `claude`), then safely syncs `AdGuardHome.yaml` + `config.json` to explicitly opted-in nodes (`rollout.sync_nodes: ["Node-7"]`). `smartdns-server.py` (using `dns_wire.py`) serves DoH behind `nginx` (`127.0.0.1:8053` with `users.json` `sub_token` auth), DoT (`0.0.0.0:853`), and RRL-protected plain DNS (`82.146.63.67:53` UDP/TCP), while `sub-server.py` exposes `/sub/<token>/dns.mobileconfig` and dashboard instructions.

**Tech Stack:** Python 3.10+ (`asyncio`, `ssl`, `struct`, `urllib`, `pytest`), `nginx`, `systemd`, `AdGuardHome`, `sing-box`, existing `ParamikoNodeTransport` / `InMemoryNodeTransport` in `scripts/vpn_core/transport.py`.

---

## File Map

| File | Responsibility |
|---|---|
| `scripts/vpn_core/smartdns_store.py` | Default providers/categories seed, atomic JSON load/save, domain index lookup, state transition helpers |
| `scripts/vpn_core/dns_wire.py` | RFC 1035 parser/builder (`A`, empty `AAAA`, `ANY -> REFUSED`, `TC=1`), DoT framing, RRL token bucket, CIDR allowlist |
| `scripts/smartdns-validator.py` | Query upstream SmartDNS (UDP/TCP/DoH/DoT), live SNI probes, ranking, stale failover, staged `--sync` to `Node-7` |
| `scripts/smartdns-server.py` | `asyncio` DoH (`127.0.0.1:8053`), DoT (`0.0.0.0:853`), plain DNS (`--dns-host:53` UDP/TCP), upstream forwarders & cache |
| `scripts/sub-server.py` | Add `/sub/<token>/dns.mobileconfig` and SmartDNS card in `build_dashboard_html` |
| `bin/vpn` | Add `vpn smartdns <status\|check\|sync>` command handlers |
| `templates/smartdns-providers.json` | Default `smartdns-providers.json` template (`pereval-free`, `geohide`, `bezmezhau`, `rollout.sync_nodes: ["Node-7"]`) |
| `templates/vpn-smartdns.service` | Systemd unit for `smartdns-server.py` on `ru_master` |
| `templates/vpn-smartdns-validator.service` | Oneshot systemd unit for `smartdns-validator.py` |
| `templates/vpn-smartdns-validator.timer` | 10-minute timer for `vpn-smartdns-validator.service` |
| `tests/test_smartdns_store.py` | Unit tests for store defaults, atomic writes, domain matching |
| `tests/test_smartdns_wire_and_server.py` | Unit tests for DNS wire codec, RRL, CIDR allowlist, DoH token auth, DoT framing |
| `tests/test_smartdns_validator.py` | Unit tests for probe ranking (`US` > `GB`, reject `"RU"`/`"IR"`), stale failover |
| `tests/test_smartdns_portal_and_sync.py` | Integration tests for `.mobileconfig`, portal HTML, and `InMemoryNodeTransport` staged sync |

---

### Task 1: SmartDNS Store, Default Catalog & Domain Matcher

**Files:**
- Create: `scripts/vpn_core/smartdns_store.py`
- Create: `templates/smartdns-providers.json`
- Test: `tests/test_smartdns_store.py`

- [ ] **Step 1: Write the failing test**

Create `tests/test_smartdns_store.py`:
```python
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.smartdns_store import (
    build_default_providers_config,
    build_domain_category_index,
    is_domestic_domain,
    load_json_safe,
    lookup_domain_override,
    save_json_atomic,
)


def test_default_config_restricts_rollout_to_node7_and_excludes_oauth():
    cfg = build_default_providers_config()
    assert cfg["rollout"]["sync_nodes"] == ["Node-7"]
    assert cfg["rollout"]["auto_sync"] is False
    assert cfg["security"]["rrl_rps"] == 30
    assert cfg["security"]["rrl_burst"] == 60
    assert cfg["security"]["allow_unauthenticated_doh"] is False

    gemini_domains = set(cfg["categories"]["gemini"]["domains"])
    agy_domains = set(cfg["categories"]["antigravity"]["domains"])
    assert "gemini.google.com" in gemini_domains
    assert "daily-cloudcode-pa.googleapis.com" in agy_domains
    assert "oauth2.googleapis.com" not in gemini_domains | agy_domains
    assert "www.googleapis.com" not in gemini_domains | agy_domains
    assert "play.googleapis.com" not in gemini_domains | agy_domains


def test_domain_index_and_override_lookup(tmp_path):
    cfg = build_default_providers_config()
    idx = build_domain_category_index(cfg)
    state = {
        "updated_at": "2026-12-11T12:00:00+00:00",
        "categories": {
            "gemini": {"active_ip": "162.35.51.215", "status": "healthy"},
            "antigravity": {"active_ip": "162.35.51.217", "status": "stale"},
            "chatgpt": {"active_ip": "144.31.159.235", "status": "disabled"},
        },
    }
    assert lookup_domain_override("gemini.google.com.", idx, state) == ("162.35.51.215", "gemini")
    assert lookup_domain_override("sub.gemini.google.com", idx, state) == ("162.35.51.215", "gemini")
    assert lookup_domain_override("daily-cloudcode-pa.googleapis.com", idx, state) == ("162.35.51.217", "antigravity")
    assert lookup_domain_override("chatgpt.com", idx, state) == (None, None)
    assert lookup_domain_override("oauth2.googleapis.com", idx, state) == (None, None)


def test_domestic_domain_detection():
    assert is_domestic_domain("sberbank.ru") is True
    assert is_domestic_domain("online.sberbank.ru.") is True
    assert is_domestic_domain("kremlin.xn--p1ai") is True
    assert is_domestic_domain("gemini.google.com") is False


def test_atomic_json_roundtrip(tmp_path):
    target = tmp_path / "state.json"
    save_json_atomic(target, {"ok": True, "count": 2})
    assert load_json_safe(target) == {"ok": True, "count": 2}
    assert not list(tmp_path.glob("*.tmp*"))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_smartdns_store.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'vpn_core.smartdns_store'`

- [ ] **Step 3: Implement `scripts/vpn_core/smartdns_store.py` and `templates/smartdns-providers.json`**

Create `scripts/vpn_core/smartdns_store.py`:
```python
"""Configuration, domain catalog, and atomic state storage for self-hosted SmartDNS."""

import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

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


def load_json_safe(path: Path, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else (default or {})
    except Exception:
        return dict(default) if default is not None else {}


def save_json_atomic(path: Path, data: Dict[str, Any], mode: int = 0o644) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)


def is_valid_public_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global and not ip.is_multicast


def build_domain_category_index(providers_cfg: Dict[str, Any]) -> Dict[str, str]:
    index: Dict[str, str] = {}
    for slug, cat in providers_cfg.get("categories", {}).items():
        for dom in cat.get("domains", []):
            norm = dom.strip().rstrip(".").lower()
            if norm and norm not in index:
                index[norm] = slug
    return index


def lookup_domain_override(
    qname: str,
    domain_index: Dict[str, str],
    state: Dict[str, Any],
) -> Tuple[Optional[str], Optional[str]]:
    norm = qname.strip().rstrip(".").lower()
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
    cat_state = state.get("categories", {}).get(matched_slug, {})
    if cat_state.get("status") not in ("healthy", "stale"):
        return None, None
    active_ip = cat_state.get("active_ip")
    if not active_ip or not is_valid_public_ipv4(active_ip):
        return None, None
    return active_ip, matched_slug


def is_domestic_domain(qname: str) -> bool:
    norm = qname.strip().rstrip(".").lower()
    if not norm:
        return False
    for suffix in DOMESTIC_SUFFIXES:
        clean = suffix.lstrip(".")
        if norm == clean or norm.endswith("." + clean):
            return True
    return False
```

Write `templates/smartdns-providers.json` by running a quick Python command or writing the serialized `build_default_providers_config()` JSON directly.

- [ ] **Step 4: Generate `templates/smartdns-providers.json` and run tests**

Run:
```bash
python3 -c "import sys, json; sys.path.insert(0, 'scripts'); from vpn_core.smartdns_store import build_default_providers_config; open('templates/smartdns-providers.json', 'w').write(json.dumps(build_default_providers_config(), indent=2, ensure_ascii=False) + '\n')"
pytest tests/test_smartdns_store.py -v
```
Expected: `4 passed`

- [ ] **Step 5: Commit**

```bash
git add scripts/vpn_core/smartdns_store.py templates/smartdns-providers.json tests/test_smartdns_store.py
git commit -m "feat(smartdns): add store, default provider/category catalog, and domain matcher"
```

---

### Task 2: DNS Wire Codec, RRL Rate Limiter & CIDR Allowlist

**Files:**
- Create: `scripts/vpn_core/dns_wire.py`
- Test: `tests/test_smartdns_wire_and_server.py`

- [ ] **Step 1: Write failing tests for wire codec, RRL, and CIDR allowlist**

Create `tests/test_smartdns_wire_and_server.py`:
```python
import ipaddress
import socket
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.dns_wire import (
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_ANY,
    RCODE_REFUSED,
    TokenBucketRRL,
    build_a_query,
    build_a_response,
    build_empty_noerror_response,
    build_rcode_response,
    extract_max_udp_payload,
    is_ip_allowed,
    parse_dns_query,
    parse_ipv4_answers,
    truncate_udp_response,
)


def test_parse_and_build_a_and_empty_aaaa_and_any_refused():
    q = build_a_query("gemini.google.com", qid=0x4242, qtype=QTYPE_A)
    parsed = parse_dns_query(q)
    assert parsed.qid == 0x4242
    assert parsed.qname == "gemini.google.com"
    assert parsed.qtype == QTYPE_A

    resp_a = build_a_response(q, "162.35.51.215", ttl=60)
    assert parse_ipv4_answers(resp_a) == ["162.35.51.215"]

    q_aaaa = build_a_query("gemini.google.com", qid=0x4243, qtype=QTYPE_AAAA)
    resp_aaaa = build_empty_noerror_response(q_aaaa)
    ancount = struct.unpack(">H", resp_aaaa[6:8])[0]
    rcode = struct.unpack(">H", resp_aaaa[2:4])[0] & 0x0F
    assert ancount == 0
    assert rcode == 0

    q_any = build_a_query("gemini.google.com", qid=0x4244, qtype=QTYPE_ANY)
    resp_any = build_rcode_response(q_any, RCODE_REFUSED)
    assert (struct.unpack(">H", resp_any[2:4])[0] & 0x0F) == RCODE_REFUSED


def test_udp_truncation_sets_tc_bit():
    q = build_a_query("example.com", qid=0x1111)
    assert extract_max_udp_payload(q) == 512
    oversized = bytearray(build_a_response(q, "1.2.3.4", ttl=60)) + b"\x00" * 600
    truncated = truncate_udp_response(bytes(oversized), max_size=512)
    assert len(truncated) <= 512
    flags = struct.unpack(">H", truncated[2:4])[0]
    assert (flags & 0x0200) != 0  # TC bit set


def test_rrl_token_bucket_and_cidr_allowlist():
    now = 100.0
    rrl = TokenBucketRRL(rps=2.0, burst=2, clock=lambda: now)
    assert rrl.allow("1.2.3.4") is True
    assert rrl.allow("1.2.3.4") is True
    assert rrl.allow("1.2.3.4") is False
    now += 1.0
    assert rrl.allow("1.2.3.4") is True

    assert is_ip_allowed("10.0.0.5", []) is True
    assert is_ip_allowed("10.0.0.5", ["10.0.0.0/8"]) is True
    assert is_ip_allowed("1.2.3.4", ["10.0.0.0/8"]) is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_smartdns_wire_and_server.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'vpn_core.dns_wire'`

- [ ] **Step 3: Implement `scripts/vpn_core/dns_wire.py`**

Create `scripts/vpn_core/dns_wire.py`:
```python
"""Pure-Python RFC 1035 DNS wire parser/builder, RRL limiter, and CIDR checks."""

import ipaddress
import socket
import struct
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_OPT = 41
QTYPE_ANY = 255
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_REFUSED = 5


@dataclass
class DNSQuery:
    qid: int
    flags: int
    qname: str
    qtype: int
    qclass: int
    question_end: int
    max_udp_payload: int


def _encode_qname(domain: str) -> bytes:
    clean = domain.strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for part in clean.split("."):
        b = part.encode("idna")
        if len(b) > 63:
            raise ValueError(f"DNS label too long: {part}")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_qname(packet: bytes, offset: int) -> tuple:
    labels: List[str] = []
    pos = offset
    seen = set()
    jumped = False
    end_pos = offset
    while pos < len(packet):
        if pos in seen:
            raise ValueError("DNS compression loop")
        seen.add(pos)
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
            jumped = True
            pos = ptr
        else:
            pos += 1
            if pos + length > len(packet):
                raise ValueError("Truncated DNS label")
            labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
            pos += length
    return ".".join(labels).lower(), end_pos


def build_a_query(domain: str, qid: int = 0x1234, qtype: int = QTYPE_A) -> bytes:
    header = struct.pack(">HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + _encode_qname(domain) + struct.pack(">HH", qtype, QCLASS_IN)


def extract_max_udp_payload(packet: bytes) -> int:
    if len(packet) < 12:
        return 512
    qdcount, ancount, nscount, arcount = struct.unpack(">HHHH", packet[4:12])
    if arcount == 0:
        return 512
    pos = 12
    try:
        for _ in range(qdcount):
            _, pos = _decode_qname(packet, pos)
            pos += 4
        for _ in range(ancount + nscount):
            _, pos = _decode_qname(packet, pos)
            _, _, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10 + rdlen
        for _ in range(arcount):
            _, pos = _decode_qname(packet, pos)
            atype, aclass, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
            pos += 10 + rdlen
            if atype == QTYPE_OPT:
                return max(512, min(4096, aclass))
    except Exception:
        return 512
    return 512


def parse_dns_query(packet: bytes) -> DNSQuery:
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    qid, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet has no question")
    qname, pos = _decode_qname(packet, 12)
    if pos + 4 > len(packet):
        raise ValueError("Truncated question section")
    qtype, qclass = struct.unpack(">HH", packet[pos : pos + 4])
    return DNSQuery(
        qid=qid,
        flags=flags,
        qname=qname,
        qtype=qtype,
        qclass=qclass,
        question_end=pos + 4,
        max_udp_payload=extract_max_udp_payload(packet),
    )


def _response_header(query_packet: bytes, rcode: int, ancount: int) -> bytes:
    qid, req_flags = struct.unpack(">HH", query_packet[:4])
    rd = req_flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080 | (rcode & 0x0F)
    return struct.pack(">HHHHHH", qid, resp_flags, 1, ancount, 0, 0)


def build_a_response(query_packet: bytes, ipv4: str, ttl: int = 60) -> bytes:
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    header = _response_header(query_packet, RCODE_NOERROR, ancount=1)
    rdata = socket.inet_aton(ipv4)
    answer = struct.pack(">HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, ttl, 4) + rdata
    return header + question + answer


def build_empty_noerror_response(query_packet: bytes) -> bytes:
    parsed = parse_dns_query(query_packet)
    question = query_packet[12 : parsed.question_end]
    return _response_header(query_packet, RCODE_NOERROR, ancount=0) + question


def build_rcode_response(query_packet: bytes, rcode: int) -> bytes:
    if len(query_packet) < 12:
        return b""
    try:
        parsed = parse_dns_query(query_packet)
        question = query_packet[12 : parsed.question_end]
        return _response_header(query_packet, rcode, ancount=0) + question
    except Exception:
        qid = struct.unpack(">H", query_packet[:2])[0]
        return struct.pack(">HHHHHH", qid, 0x8000 | (rcode & 0x0F), 0, 0, 0, 0)


def parse_ipv4_answers(packet: bytes) -> List[str]:
    if len(packet) < 12:
        return []
    _, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", packet[:12])
    if (flags & 0x0F) != 0:
        return []
    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_qname(packet, pos)
        pos += 4
    ips: List[str] = []
    for _ in range(ancount):
        if pos >= len(packet):
            break
        _, pos = _decode_qname(packet, pos)
        if pos + 10 > len(packet):
            break
        atype, _, _, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(packet):
            break
        if atype == QTYPE_A and rdlen == 4:
            ips.append(socket.inet_ntoa(packet[pos : pos + 4]))
        pos += rdlen
    return ips


def truncate_udp_response(packet: bytes, max_size: int = 512) -> bytes:
    if len(packet) <= max_size or len(packet) < 12:
        return packet
    qid, flags = struct.unpack(">HH", packet[:4])
    flags |= 0x0200  # TC=1
    try:
        parsed = parse_dns_query(packet)
        q_bytes = packet[12 : parsed.question_end]
        hdr = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0)
        return (hdr + q_bytes)[:max_size]
    except Exception:
        return struct.pack(">HHHHHH", qid, flags, 0, 0, 0, 0)


class TokenBucketRRL:
    """Per-source-IP token-bucket Response Rate Limiter for plain UDP/TCP DNS."""

    def __init__(self, rps: float = 30.0, burst: int = 60, clock: Callable[[], float] = time.monotonic):
        self.rps = max(0.1, float(rps))
        self.burst = max(1, int(burst))
        self._clock = clock
        self._buckets: Dict[str, tuple] = {}

    def allow(self, client_ip: str) -> bool:
        now = self._clock()
        tokens, last = self._buckets.get(client_ip, (float(self.burst), now))
        elapsed = max(0.0, now - last)
        tokens = min(float(self.burst), tokens + elapsed * self.rps)
        if tokens < 1.0:
            self._buckets[client_ip] = (tokens, now)
            return False
        self._buckets[client_ip] = (tokens - 1.0, now)
        if len(self._buckets) > 10000:
            cutoff = now - 60.0
            stale = [k for k, (_, ts) in self._buckets.items() if ts < cutoff]
            for k in stale:
                del self._buckets[k]
        return True


def is_ip_allowed(client_ip: str, allowlist_cidrs: List[str]) -> bool:
    if not allowlist_cidrs:
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for raw in allowlist_cidrs:
        try:
            if addr in ipaddress.ip_network(raw, strict=False):
                return True
        except ValueError:
            continue
    return False
```

- [ ] **Step 4: Run tests**

Run: `pytest tests/test_smartdns_wire_and_server.py -v`
Expected: `3 passed`

- [ ] **Step 5: Commit**

```bash
git add scripts/vpn_core/dns_wire.py tests/test_smartdns_wire_and_server.py
git commit -m "feat(smartdns): add DNS wire codec, RRL rate limiter, and CIDR allowlist"
```

---

### Task 3: SmartDNS Pool Validator & Staged Node-7 Sync

**Files:**
- Create: `scripts/smartdns-validator.py`
- Test: `tests/test_smartdns_validator.py`

- [ ] **Step 1: Write failing tests for ranking, geo filtering, stale failover, and staged sync**

Create `tests/test_smartdns_validator.py`:
```python
import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

spec = importlib.util.spec_from_file_location("smartdns_validator", REPO_ROOT / "scripts" / "smartdns-validator.py")
val = importlib.util.module_from_spec(spec)
spec.loader.exec_module(val)

from vpn_core.smartdns_store import build_default_providers_config
from vpn_core.transport import InMemoryNodeTransport


def test_rank_prefers_us_arr9x_and_rejects_ru_ir_and_sorry():
    candidates = [
        {"ip": "144.31.159.235", "provider_id": "p1", "ok": True, "country": "GB", "arr9x": False, "latency_ms": 50.0},
        {"ip": "46.21.83.253", "provider_id": "p2", "ok": False, "country": "RU", "arr9x": False, "latency_ms": 20.0},
        {"ip": "104.28.217.138", "provider_id": "p3", "ok": False, "country": "IR", "arr9x": False, "latency_ms": 30.0},
        {"ip": "162.35.51.215", "provider_id": "p4", "ok": True, "country": "US", "arr9x": True, "latency_ms": 120.0},
    ]
    winner = val.select_best_candidate(candidates, prefer_country=["US", "NL", "DE", "GB"])
    assert winner["ip"] == "162.35.51.215"
    assert winner["country"] == "US"


def test_stale_failover_keeps_previous_ip_until_3_tls_failures():
    prev_state = {
        "categories": {
            "gemini": {
                "active_ip": "162.35.51.215",
                "fallback_ips": ["144.31.159.235"],
                "provider_id": "pereval-free-doh",
                "detected_country": "US",
                "latency_ms": 110.0,
                "status": "healthy",
                "stale_failures": 0,
            }
        }
    }
    s1 = val.apply_category_result("gemini", None, [], prev_state, stale_tls_ok=True)
    assert s1["status"] == "stale"
    assert s1["active_ip"] == "162.35.51.215"

    prev_state["categories"]["gemini"] = dict(s1, stale_failures=2)
    s2 = val.apply_category_result("gemini", None, [], prev_state, stale_tls_ok=False)
    assert s2["status"] == "disabled"
    assert s2["active_ip"] is None


def test_build_adguard_rewrites_and_singbox_patch_for_node7():
    cfg = build_default_providers_config()
    state = {
        "categories": {
            "gemini": {"active_ip": "162.35.51.215", "status": "healthy"},
            "antigravity": {"active_ip": "162.35.51.215", "status": "healthy"},
        }
    }
    sample_ag = "dns:\n  port: 53\n  rewrites: []\n  safe_fs_patterns: []\n"
    updated_ag = val.render_adguard_with_smartdns_rewrites(sample_ag, cfg, state)
    assert "domain: gemini.google.com" in updated_ag
    assert "answer: 162.35.51.215" in updated_ag
    assert "domain: daily-cloudcode-pa.googleapis.com" in updated_ag

    sample_sb = {
        "dns": {"servers": [{"tag": "dns-adguard", "type": "udp"}], "final": "dns-adguard"},
        "route": {
            "default_domain_resolver": "dns-direct",
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"domain": ["gemini.google.com"], "outbound": "warp-failover"},
            ],
        },
    }
    updated_sb = val.patch_singbox_for_smartdns(sample_sb, cfg, state)
    assert updated_sb["dns"]["strategy"] == "ipv4_only"
    assert updated_sb["route"]["default_domain_resolver"] == "dns-adguard"
    assert updated_sb["route"]["rules"][2]["outbound"] == "direct"
    assert "daily-cloudcode-pa.googleapis.com" in updated_sb["route"]["rules"][2]["domain"]


def test_sync_targets_only_rollout_nodes_unless_explicit():
    cfg = build_default_providers_config()
    nodes = [
        {"name": "Node-2", "server": "45.81.243.59", "status": "active", "tier": "prod"},
        {"name": "Node-7", "server": "87.121.217.78", "status": "active", "tier": "prod"},
    ]
    selected = val.select_sync_targets(nodes, cfg, target_node=None)
    assert [n["name"] for n in selected] == ["Node-7"]

    selected_explicit = val.select_sync_targets(nodes, cfg, target_node="Node-2")
    assert [n["name"] for n in selected_explicit] == ["Node-2"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_smartdns_validator.py -v`
Expected: FAIL with `FileNotFoundError`

- [ ] **Step 3: Implement `scripts/smartdns-validator.py`**

Create `scripts/smartdns-validator.py` with:
- Upstream DNS query functions (`query_provider_udp`, `query_provider_tcp`, `query_provider_doh`, `query_provider_dot`) reusing `vpn_core.dns_wire` (`build_a_query`, `parse_ipv4_answers`).
- Live SNI/HTTPS probes (`probe_gemini`, `probe_antigravity`, `probe_chatgpt`, `probe_claude`, `probe_cursor`, `probe_tls_port`).
- `select_best_candidate`, `apply_category_result` (stale failover after 3 failed TLS probes), `render_adguard_with_smartdns_rewrites`, `patch_singbox_for_smartdns`, `select_sync_targets` (`rollout.sync_nodes` safe default).
- `sync_node(node, cfg, state, transport=None)` which backs up `AdGuardHome.yaml` and `config.json`, checks TCP `443` reachability of active IPs from the target node, validates `sing-box check` before restarting containers, and restarts `adguardhome` + `sing-box-vpn`.
- CLI entrypoint (`--vpn-dir`, `--check`, `--sync`, `--node`, `--json`).

- [ ] **Step 4: Run tests**

Run: `pytest tests/test_smartdns_validator.py -v`
Expected: `4 passed`

- [ ] **Step 5: Commit**

```bash
git add scripts/smartdns-validator.py tests/test_smartdns_validator.py
git commit -m "feat(smartdns): add SmartDNS pool validator and staged Node-7 sync"
```

---

### Task 4: Unified SmartDNS Server (DoH + DoT + Plain UDP/TCP 53)

**Files:**
- Create: `scripts/smartdns-server.py`
- Modify: `tests/test_smartdns_wire_and_server.py` (append server DoH/DoT/UDP tests)

- [ ] **Step 1: Add failing server tests to `tests/test_smartdns_wire_and_server.py`**

Append async/loopback tests for:
- `SmartDNSResolver.resolve_packet(query_bytes, client_ip)` returning overridden `162.35.51.215` for `gemini.google.com` (`A`), empty `NOERROR` for `AAAA`, `REFUSED` for `ANY`, domestic upstream `77.88.8.8` for `.ru`, and general upstream `1.1.1.1` for `example.com`.
- Token validation (`users.json` active `sub_token` -> `200`, revoked/unknown -> `403`).
- DoH `GET /dns-query/<token>?dns=<b64>` and `POST /dns-query/<token>` handling.
- DoT length-prefixed query over TLS on loopback with an ephemeral self-signed cert.

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_smartdns_wire_and_server.py -v`
Expected: FAIL importing `smartdns-server.py`

- [ ] **Step 3: Implement `scripts/smartdns-server.py`**

Create `scripts/smartdns-server.py`:
- `SmartDNSResolver`: caches `users.json`, `smartdns-providers.json`, and `smartdns-state.json` by `mtime`, resolves overrides via `lookup_domain_override`, forwards domestic/general queries asynchronously with an in-memory TTL cache (bounded size, `<= 10000` entries), and handles UDP truncation via `truncate_udp_response`.
- `run_udp_server`, `run_tcp_server` (2-byte length prefix), `run_dot_server` (SSLContext with cert mtime/SIGHUP reload), `run_doh_http_server` (asyncio HTTP/1.1 handler for `GET /dns-query/<token>?dns=...` and `POST /dns-query/<token>`).
- Flags: `--vpn-dir`, `--dns-host` (default `127.0.0.1`, set to `82.146.63.67` in `vpn-smartdns.service`), `--dns-port` (default `53`), `--doh-host` (default `127.0.0.1`), `--doh-port` (default `8053`), `--dot-host` (default `0.0.0.0`), `--dot-port` (default `853`), `--cert`, `--key`.

- [ ] **Step 4: Run tests**

Run: `pytest tests/test_smartdns_wire_and_server.py -v`
Expected: ALL PASS

- [ ] **Step 5: Commit**

```bash
git add scripts/smartdns-server.py tests/test_smartdns_wire_and_server.py
git commit -m "feat(smartdns): add asyncio DoH, DoT, and RRL-protected plain DNS server"
```

---

### Task 5: Subscription Portal Integration (`.mobileconfig` + Dashboard Block) & `bin/vpn` CLI

**Files:**
- Modify: `scripts/sub-server.py`
- Modify: `bin/vpn`
- Create: `templates/vpn-smartdns.service`
- Create: `templates/vpn-smartdns-validator.service`
- Create: `templates/vpn-smartdns-validator.timer`
- Create: `tests/test_smartdns_portal_and_sync.py`

- [ ] **Step 1: Write failing tests for `.mobileconfig`, portal HTML, and systemd templates**

Create `tests/test_smartdns_portal_and_sync.py`:
- Test `GET /sub/<valid_token>/dns.mobileconfig` returns `200`, `Content-Type: application/x-apple-aspen-config`, contains `https://<host>/dns-query/<valid_token>` and `PayloadType` `com.apple.dnsSettings.managed`.
- Test `GET /sub/<bad_token>/dns.mobileconfig` returns `404`.
- Test `GET /sub/<valid_token>?format=html` includes `"SmartDNS без VPN"`, DoH URL, DoT host, Plain DNS IP (`82.146.63.67` or `server_ip`), and `.mobileconfig` download link.
- Test `vpn smartdns status` / `vpn smartdns check` CLI help presence and exit behavior.

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_smartdns_portal_and_sync.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `sub-server.py`, `bin/vpn`, and systemd templates**

- In `scripts/sub-server.py`:
  - Update route regex in `do_GET` (`^/sub/([a-zA-Z0-9_-]+)(?:/(tg|telegram|mtproto|shadowrocket|conf|dns\.mobileconfig))?$`).
  - Add `build_dns_mobileconfig(base_url, sub_token, display_host)` generating deterministic plist XML (`com.apple.dnsSettings.managed`, `DNSProtocol: HTTPS`, `ServerURL: https://<host>/dns-query/<sub_token>`).
  - Add **«SmartDNS без VPN»** card inside `build_dashboard_html` showing DoH URL, DoT host, Plain DNS IPv4, and the `.mobileconfig` download button.
- In `bin/vpn`:
  - Add `cmd_smartdns()` supporting `status`, `check`, `sync [--node <name>]` and add `smartdns)` to `main()` + `show_help()`.
- Create `templates/vpn-smartdns.service`, `templates/vpn-smartdns-validator.service`, `templates/vpn-smartdns-validator.timer`.

- [ ] **Step 4: Run full test suite**

Run: `pytest tests/test_smartdns_store.py tests/test_smartdns_wire_and_server.py tests/test_smartdns_validator.py tests/test_smartdns_portal_and_sync.py tests/test_subscription_endpoint.py -v`
Expected: ALL PASS

- [ ] **Step 5: Commit**

```bash
git add scripts/sub-server.py bin/vpn templates/vpn-smartdns.service templates/vpn-smartdns-validator.service templates/vpn-smartdns-validator.timer tests/test_smartdns_portal_and_sync.py
git commit -m "feat(smartdns): integrate DoH/DoT/mobileconfig portal UI, CLI, and systemd units"
```

---

### Task 6: Deploy on `ru_master` (`82.146.63.67`) & Staged Verification on `Node-7` (`Асгард`)

**Files:** (Operational deployment + verification against `ru_master` & `Node-7`)

- [ ] **Step 1: Deploy SmartDNS scripts & config to `ru_master`**
  - Upload `scripts/vpn_core/smartdns_store.py`, `scripts/vpn_core/dns_wire.py`, `scripts/smartdns-validator.py`, `scripts/smartdns-server.py`, updated `scripts/sub-server.py`, `bin/vpn`, and `templates/smartdns-providers.json` -> `/opt/vpn-installer/smartdns-providers.json` (mode `0644`).
  - Run `python3 /opt/vpn-installer/scripts/smartdns-validator.py --vpn-dir /opt/vpn-installer --check --json` on `ru_master` and verify `smartdns-state.json` has `healthy` US/EU IPs for `gemini` and `antigravity`.

- [ ] **Step 2: Enable `vpn-smartdns.service`, `vpn-smartdns-validator.timer`, Nginx `/dns-query/`, and UFW**
  - Install systemd units (`vpn-smartdns.service` binding `--dns-host 82.146.63.67`, `--doh-host 127.0.0.1 --doh-port 8053`, `--dot-port 853` using `/etc/letsencrypt/live/zzz.littfed.ru/{fullchain,privkey}.pem`).
  - Back up `/etc/nginx/sites-available/zzz.littfed.ru.conf`, add `location /dns-query/ { proxy_pass http://127.0.0.1:8053; ... }`, run `nginx -t && systemctl reload nginx`.
  - Open UFW `53/udp`, `53/tcp`, `853/tcp` and restart `vpn-sub-server.service`.
  - Verify externally:
    - `dig @82.146.63.67 gemini.google.com +short` returns validated SNI IP;
    - `dig @82.146.63.67 sberbank.ru +short` returns real Russian IP;
    - `curl` DoH `https://zzz.littfed.ru/dns-query/<sub_token>?dns=...` returns `200`, invalid token returns `403`;
    - DoT `:853` TLS handshake + query succeeds;
    - `curl -sI https://zzz.littfed.ru/sub/<sub_token>/dns.mobileconfig` returns `200`.

- [ ] **Step 3: Staged Sync ONLY to `Node-7` (`Асгард`, `87.121.217.78`)**
  - Verify `Node-2`, `Node-3`, `Node-4`, `Node-6` are NOT in `rollout.sync_nodes`.
  - Run `python3 /opt/vpn-installer/scripts/smartdns-validator.py --vpn-dir /opt/vpn-installer --sync --node Node-7` on `ru_master`.
  - Verify on `Node-7`:
    - `dig @127.0.0.1 gemini.google.com +short` returns validated SNI IP;
    - `curl -x socks5h://127.0.0.1:2080 https://gemini.google.com/app` shows `ARR9x=True`, `vXmutd="US"`;
    - `canary-probe.py --node Node-7` passes all protocols (`HEALTHY`).
