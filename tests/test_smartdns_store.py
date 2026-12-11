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
