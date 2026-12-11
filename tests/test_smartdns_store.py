import json
import stat
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from vpn_core.smartdns_store import (
    build_default_providers_config,
    build_domain_category_index,
    is_domestic_domain,
    is_valid_public_ipv4,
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


def test_default_template_matches_builder():
    template_path = REPO_ROOT / "templates" / "smartdns-providers.json"
    template_data = json.loads(template_path.read_text(encoding="utf-8"))
    assert template_data == build_default_providers_config()


def test_domain_index_and_override_lookup():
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
    assert lookup_domain_override("GEMINI.GOOGLE.COM", idx, state) == ("162.35.51.215", "gemini")
    assert lookup_domain_override("sub.gemini.google.com", idx, state) == ("162.35.51.215", "gemini")
    assert lookup_domain_override("daily-cloudcode-pa.googleapis.com", idx, state) == ("162.35.51.217", "antigravity")
    assert lookup_domain_override("chatgpt.com", idx, state) == (None, None)
    assert lookup_domain_override("oauth2.googleapis.com", idx, state) == (None, None)
    assert lookup_domain_override("notgemini.google.com", idx, state) == (None, None)
    assert lookup_domain_override("", idx, state) == (None, None)
    assert lookup_domain_override(".", idx, state) == (None, None)


def test_override_rejects_invalid_and_non_public_ips():
    cfg = build_default_providers_config()
    idx = build_domain_category_index(cfg)
    for bad_ip in ("127.0.0.1", "10.0.0.1", "192.0.2.1", "::1", 134744072, None):
        assert is_valid_public_ipv4(bad_ip) is False
        state = {"categories": {"gemini": {"active_ip": bad_ip, "status": "healthy"}}}
        assert lookup_domain_override("gemini.google.com", idx, state) == (None, None)

    assert is_valid_public_ipv4("162.35.51.215") is True


def test_null_fields_in_config_and_state_do_not_crash():
    idx = build_domain_category_index({"categories": None})
    assert idx == {}
    idx_with_null_domains = build_domain_category_index(
        {"categories": {"gemini": None, "claude": {"domains": None}}}
    )
    assert idx_with_null_domains == {}
    assert lookup_domain_override("gemini.google.com", {"gemini.google.com": "gemini"}, {"categories": None}) == (
        None,
        None,
    )
    assert lookup_domain_override(
        "gemini.google.com", {"gemini.google.com": "gemini"}, {"categories": {"gemini": None}}
    ) == (None, None)


def test_domestic_domain_detection():
    assert is_domestic_domain("sberbank.ru") is True
    assert is_domestic_domain("online.sberbank.ru.") is True
    assert is_domestic_domain("SBERBANK.RU.") is True
    assert is_domestic_domain("kremlin.xn--p1ai") is True
    assert is_domestic_domain("gemini.google.com") is False
    assert is_domestic_domain("example.ru.com") is False
    assert is_domestic_domain("") is False
    assert is_domestic_domain(".") is False


def test_atomic_json_roundtrip_and_mode(tmp_path):
    target = tmp_path / "state.json"
    save_json_atomic(target, {"ok": True, "count": 2}, mode=0o600)
    assert load_json_safe(target) == {"ok": True, "count": 2}
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not list(tmp_path.glob("*.tmp*"))


def test_atomic_json_cleans_up_temp_on_serialization_error(tmp_path):
    target = tmp_path / "bad.json"
    with pytest.raises(TypeError):
        save_json_atomic(target, {"bad": object()})
    assert not target.exists()
    assert not list(tmp_path.glob("*.tmp*"))
    assert not list(tmp_path.glob(".*.tmp.*"))


def test_load_json_safe_fallbacks_and_deepcopy(tmp_path):
    default = {"nested": {"items": [1, 2]}}

    missing = tmp_path / "missing.json"
    res_missing = load_json_safe(missing, default=default)
    assert res_missing == {"nested": {"items": [1, 2]}}
    res_missing["nested"]["items"].append(3)
    assert default == {"nested": {"items": [1, 2]}}

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    res_corrupt = load_json_safe(corrupt, default=default)
    assert res_corrupt == {"nested": {"items": [1, 2]}}
    res_corrupt["nested"]["items"].append(4)
    assert default == {"nested": {"items": [1, 2]}}

    non_dict = tmp_path / "list.json"
    non_dict.write_text("[]", encoding="utf-8")
    res_list = load_json_safe(non_dict, default=default)
    assert res_list == {"nested": {"items": [1, 2]}}
    res_list["nested"]["items"].append(5)
    assert default == {"nested": {"items": [1, 2]}}
    assert load_json_safe(non_dict) == {}
