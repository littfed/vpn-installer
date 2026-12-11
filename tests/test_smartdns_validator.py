import importlib.util
import json
import socket
import struct
import sys
import threading
from pathlib import Path
from typing import Tuple
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

spec = importlib.util.spec_from_file_location("smartdns_validator", REPO_ROOT / "scripts" / "smartdns-validator.py")
val = importlib.util.module_from_spec(spec)
spec.loader.exec_module(val)

from vpn_core.dns_wire import build_a_query, build_a_response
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


def test_rank_rejects_ru_and_ir_even_when_ok_true():
    candidates = [
        {"ip": "46.21.83.253", "provider_id": "p1", "ok": True, "country": "RU", "arr9x": True, "latency_ms": 10.0},
        {"ip": "104.28.217.138", "provider_id": "p2", "ok": True, "country": "IR", "arr9x": True, "latency_ms": 12.0},
    ]
    winner = val.select_best_candidate(candidates, prefer_country=["US", "NL", "DE", "GB"])
    assert winner is None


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
    assert "port: 53" in updated_ag
    assert "safe_fs_patterns: []" in updated_ag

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


def test_render_adguard_preserves_custom_rewrites_and_inserts_when_missing():
    cfg = build_default_providers_config()
    state = {
        "categories": {
            "gemini": {"active_ip": "162.35.51.215", "status": "healthy"},
        }
    }
    ag_with_custom = (
        "dns:\n"
        "  port: 53\n"
        "  rewrites:\n"
        "    - domain: custom.internal\n"
        "      answer: 10.0.0.5\n"
        "    - domain: gemini.google.com\n"
        "      answer: 1.1.1.1\n"
        "filtering:\n"
        "  blocking_mode: null_ip\n"
    )
    out = val.render_adguard_with_smartdns_rewrites(ag_with_custom, cfg, state)
    assert "domain: custom.internal" in out
    assert "answer: 10.0.0.5" in out
    assert "answer: 1.1.1.1" not in out
    assert "answer: 162.35.51.215" in out
    assert "filtering:\n  blocking_mode: null_ip" in out

    ag_no_rewrites = "dns:\n  port: 53\n  dnssec: true\nfiltering:\n  blocking_mode: null_ip\n"
    out2 = val.render_adguard_with_smartdns_rewrites(ag_no_rewrites, cfg, state)
    assert "rewrites:\n" in out2
    assert "domain: gemini.google.com" in out2
    assert "dnssec: true" in out2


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


class _FakeSyncTransport(InMemoryNodeTransport):
    def __init__(self, ag_yaml: str, sb_json: str, tcp_ok: bool = True, check_ok: bool = True):
        super().__init__()
        self.ag_yaml = ag_yaml
        self.sb_json = sb_json
        self.tcp_ok = tcp_ok
        self.check_ok = check_ok

    def exec_cmd(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        self.commands.append(cmd)
        if "create_connection" in cmd:
            return (0, "ok", "") if self.tcp_ok else (1, "", "connection refused")
        if "cat /opt/vpn-installer/adguard/conf/AdGuardHome.yaml" in cmd:
            return 0, self.ag_yaml, ""
        if "cat /opt/vpn-installer/config.json" in cmd:
            return 0, self.sb_json, ""
        if "sing-box check" in cmd:
            return (0, "ok", "") if self.check_ok else (1, "", "invalid sing-box config")
        return 0, "", ""


def test_sync_node_happy_path_with_inmemory_transport():
    cfg = build_default_providers_config()
    state = {
        "categories": {
            "gemini": {"active_ip": "162.35.51.215", "status": "healthy"},
            "antigravity": {"active_ip": "162.35.51.215", "status": "healthy"},
        }
    }
    node = {"name": "Node-7", "server": "87.121.217.78", "status": "active"}
    ag_yaml = "dns:\n  port: 53\n  rewrites: []\n"
    sb_json = json.dumps({
        "dns": {"servers": [{"tag": "dns-adguard", "type": "udp"}], "final": "dns-adguard"},
        "route": {
            "default_domain_resolver": "dns-direct",
            "rules": [{"domain": ["gemini.google.com"], "outbound": "warp-failover"}],
        },
    })
    transport = _FakeSyncTransport(ag_yaml, sb_json, tcp_ok=True, check_ok=True)
    ok, msg = val.sync_node(node, cfg, state, transport=transport)

    assert ok is True
    assert "synced" in msg.lower()
    assert "/opt/vpn-installer/adguard/conf/AdGuardHome.yaml.bak.smartdns" in transport.files
    assert "/opt/vpn-installer/config.json.bak.smartdns" in transport.files
    written_ag = transport.files["/opt/vpn-installer/adguard/conf/AdGuardHome.yaml"].decode("utf-8")
    assert "domain: gemini.google.com" in written_ag
    assert "answer: 162.35.51.215" in written_ag
    written_sb = json.loads(transport.files["/opt/vpn-installer/config.json"].decode("utf-8"))
    assert written_sb["dns"]["strategy"] == "ipv4_only"
    assert written_sb["route"]["default_domain_resolver"] == "dns-adguard"
    assert any("sing-box check" in c for c in transport.commands)
    assert any("docker restart" in c and "adguardhome" in c and "sing-box-vpn" in c for c in transport.commands)


def test_sync_node_aborts_on_tcp_443_failure_without_writing_or_restarting():
    cfg = build_default_providers_config()
    state = {"categories": {"gemini": {"active_ip": "162.35.51.215", "status": "healthy"}}}
    node = {"name": "Node-7", "server": "87.121.217.78", "status": "active"}
    transport = _FakeSyncTransport("dns:\n  port: 53\n", "{}", tcp_ok=False, check_ok=True)

    ok, msg = val.sync_node(node, cfg, state, transport=transport)
    assert ok is False
    assert "443" in msg or "reach" in msg.lower()
    assert transport.files == {}
    assert not any("docker restart" in c for c in transport.commands)


def test_sync_node_rolls_back_and_aborts_restart_on_singbox_check_failure():
    cfg = build_default_providers_config()
    state = {"categories": {"gemini": {"active_ip": "162.35.51.215", "status": "healthy"}}}
    node = {"name": "Node-7", "server": "87.121.217.78", "status": "active"}
    orig_ag = "dns:\n  port: 53\n  rewrites: []\n"
    orig_sb = json.dumps({"dns": {}, "route": {"rules": []}})
    transport = _FakeSyncTransport(orig_ag, orig_sb, tcp_ok=True, check_ok=False)

    ok, msg = val.sync_node(node, cfg, state, transport=transport)
    assert ok is False
    assert "sing-box check" in msg.lower()
    assert transport.files["/opt/vpn-installer/adguard/conf/AdGuardHome.yaml"].decode("utf-8") == orig_ag
    assert transport.files["/opt/vpn-installer/config.json"].decode("utf-8") == orig_sb
    assert not any("docker restart" in c for c in transport.commands)


def test_patch_singbox_inserts_before_warp_out_and_splits_mixed_rule():
    cfg = build_default_providers_config()
    state = {"categories": {"gemini": {"active_ip": "162.35.51.215", "status": "healthy"}}}
    sb = {
        "dns": {},
        "route": {
            "rules": [
                {"action": "sniff"},
                {"domain": ["gemini.google.com", "custom.example.org"], "outbound": "warp-out"},
            ]
        },
    }
    patched = val.patch_singbox_for_smartdns(sb, cfg, state)
    rules = patched["route"]["rules"]
    assert rules[1]["outbound"] == "direct"
    assert "gemini.google.com" in rules[1]["domain"]
    assert rules[2]["outbound"] == "warp-out"
    assert rules[2]["domain"] == ["custom.example.org"]


def test_query_provider_udp_and_tcp_against_loopback():
    # UDP loopback responder
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_port = udp_sock.getsockname()[1]

    def _udp_server():
        data, addr = udp_sock.recvfrom(2048)
        resp = build_a_response(data, "162.35.51.215")
        udp_sock.sendto(resp, addr)

    t_udp = threading.Thread(target=_udp_server, daemon=True)
    t_udp.start()
    try:
        ips = val.query_provider_udp("gemini.google.com", f"127.0.0.1:{udp_port}", timeout=2.0)
        assert ips == ["162.35.51.215"]
    finally:
        udp_sock.close()

    # TCP loopback responder
    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(1)
    tcp_port = tcp_srv.getsockname()[1]

    def _tcp_server():
        conn, _ = tcp_srv.accept()
        with conn:
            hdr = conn.recv(2)
            length = struct.unpack(">H", hdr)[0]
            pkt = conn.recv(length)
            resp = build_a_response(pkt, "144.31.159.235")
            conn.sendall(struct.pack(">H", len(resp)) + resp)

    t_tcp = threading.Thread(target=_tcp_server, daemon=True)
    t_tcp.start()
    try:
        ips = val.query_provider_tcp("gemini.google.com", f"127.0.0.1:{tcp_port}", timeout=2.0)
        assert ips == ["144.31.159.235"]
    finally:
        tcp_srv.close()


def test_run_check_writes_atomic_state_with_mocked_probes(tmp_path):
    cfg = {
        "providers": [
            {"id": "p-us", "type": "udp", "endpoint": "198.51.100.10:53", "priority": 1, "enabled": True},
        ],
        "categories": {
            "gemini": {
                "probe_domain": "gemini.google.com",
                "prefer_country": ["US", "GB"],
                "domains": ["gemini.google.com"],
            }
        },
        "rollout": {"sync_nodes": ["Node-7"], "auto_sync": False},
    }
    (tmp_path / "smartdns-providers.json").write_text(json.dumps(cfg), encoding="utf-8")

    with patch.object(val, "query_provider", return_value=(["162.35.51.215"], None, 15.0)), patch.object(
        val,
        "probe_category",
        return_value={"ok": True, "country": "US", "arr9x": True, "latency_ms": 42.0, "error": None},
    ):
        state = val.run_check(tmp_path)

    assert state["providers"]["p-us"]["healthy"] is True
    assert state["categories"]["gemini"]["status"] == "healthy"
    assert state["categories"]["gemini"]["active_ip"] == "162.35.51.215"
    saved = json.loads((tmp_path / "smartdns-state.json").read_text(encoding="utf-8"))
    assert saved["categories"]["gemini"]["active_ip"] == "162.35.51.215"


def test_probe_gemini_parses_wiz_array_format_and_rejects_ru():
    wiz_nl = r'{"jA5b":"","vXmutd":"%.@.\"NL\",\"ZZ\",\"xsd/5Q\u003d\u003d\"]","ARR9x":true}'
    with patch.object(val, "_tls_http_get", return_value=(200, {}, wiz_nl, 95.0)), patch.object(
        val, "probe_tls_port", return_value=(False, 160.0)
    ):
        res_nl = val.probe_gemini("143.20.64.55")
    assert res_nl["ok"] is True
    assert res_nl["country"] == "NL"
    assert res_nl["arr9x"] is True
    assert res_nl["assets_ok"] is False

    wiz_direct = '{"vXmutd":"US","ARR9x":true}'
    with patch.object(val, "_tls_http_get", return_value=(200, {}, wiz_direct, 80.0)), patch.object(
        val, "probe_tls_port", return_value=(True, 110.0)
    ):
        res_us = val.probe_gemini("162.35.51.215")
    assert res_us["ok"] is True
    assert res_us["country"] == "US"
    assert res_us["assets_ok"] is True

    # Candidate supporting CDN image assets beats one whose lh3.googleusercontent.com TLS fails
    winner = val.select_best_candidate(
        [
            {"ip": "143.20.64.55", "ok": True, "country": "NL", "arr9x": True, "assets_ok": False, "latency_ms": 50.0},
            {"ip": "151.247.25.223", "ok": True, "country": "GB", "arr9x": True, "assets_ok": True, "latency_ms": 120.0},
        ],
        prefer_country=["US", "NL", "DE", "GB"],
    )
    assert winner["ip"] == "151.247.25.223"

    wiz_ru = r'{"vXmutd":"%.@.\"RU\",\"ZZ\"]","ARR9x":false}'
    with patch.object(val, "_tls_http_get", return_value=(200, {}, wiz_ru, 40.0)):
        res_ru = val.probe_gemini("46.21.83.253")
    assert res_ru["ok"] is False
    assert res_ru["country"] == "RU"
    assert res_ru["error"] == "blocked_country:RU"


def test_render_adguard_updates_filtering_rewrites_section_with_enabled_true():
    cfg = {
        "categories": {
            "gemini": {"domains": ["gemini.google.com"]},
        }
    }
    state = {
        "categories": {
            "gemini": {"active_ip": "143.20.64.55", "status": "healthy"},
        }
    }
    real_ag = (
        "dns:\n"
        "  port: 53\n"
        "filtering:\n"
        "  filtering_enabled: true\n"
        "  rewrites: []\n"
        "  rewrites_enabled: true\n"
    )
    rendered = val.render_adguard_with_smartdns_rewrites(real_ag, cfg, state)
    assert "filtering:\n  filtering_enabled: true\n  rewrites:\n" in rendered
    assert "    - domain: gemini.google.com\n      answer: 143.20.64.55\n      enabled: true\n" in rendered
    assert rendered.count("rewrites:") == 1


def test_run_check_antigravity_ignores_fast_non_gemini_provider(tmp_path):
    cfg = {
        "providers": [
            {"id": "plain-dns", "type": "doh", "endpoint": "https://dns.adguard-dns.com/dns-query", "priority": 1, "enabled": True},
            {"id": "smart-dns", "type": "doh", "endpoint": "https://free.pereval.top/dns-query", "priority": 2, "enabled": True},
        ],
        "categories": {
            "gemini": {
                "probe_domain": "gemini.google.com",
                "prefer_country": ["US", "NL"],
                "domains": ["gemini.google.com"],
            },
            "antigravity": {
                "probe_domain": "daily-cloudcode-pa.googleapis.com",
                "prefer_country": ["US", "NL"],
                "domains": ["daily-cloudcode-pa.googleapis.com"],
            },
        },
        "rollout": {"sync_nodes": ["Node-7"], "auto_sync": False},
    }
    (tmp_path / "smartdns-providers.json").write_text(json.dumps(cfg), encoding="utf-8")

    def fake_query(prov, dom):
        if prov["id"] == "plain-dns":
            return (["142.250.74.42"], None, 8.0)
        return (["162.35.51.215"], None, 40.0)

    def fake_probe(slug, ip, probe_domain=""):
        if slug == "antigravity":
            lat = 10.0 if ip == "142.250.74.42" else 110.0
            return {"ok": True, "country": "", "arr9x": False, "latency_ms": lat, "error": None}
        if ip == "142.250.74.42":
            return {"ok": False, "country": "RU", "arr9x": False, "latency_ms": 10.0, "error": "blocked_country:RU"}
        return {"ok": True, "country": "US", "arr9x": True, "latency_ms": 110.0, "error": None}

    with patch.object(val, "query_provider", side_effect=fake_query), patch.object(
        val, "probe_category", side_effect=fake_probe
    ):
        state = val.run_check(tmp_path)

    assert state["categories"]["gemini"]["active_ip"] == "162.35.51.215"
    assert state["categories"]["antigravity"]["active_ip"] == "162.35.51.215"




