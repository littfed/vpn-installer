import os
import sys
import json
import tempfile
import struct
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))

import importlib
monitor = importlib.import_module("gemini-smartdns-monitor")


def test_build_dns_query():
    """Verify build_dns_query produces valid RFC 1035 packet."""
    pkt = monitor.build_dns_query("gemini.google.com")
    assert len(pkt) > 12
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", pkt[:12])
    assert qid == 0x474D
    assert qdcount == 1
    assert ancount == 0


def test_parse_dns_ips():
    """Verify parse_dns_ips extracts valid public IPv4 addresses and filters private IPs."""
    # Build a mock DNS response
    header = struct.pack(">HHHHHH", 0x474D, 0x8180, 1, 3, 0, 0)
    qname = b"\x06gemini\x06google\x03com\x00"
    question = qname + struct.pack(">HH", 1, 1)
    
    # Answers:
    # 1: 194.110.174.251 (Valid public)
    # 2: 127.0.0.1 (Loopback/Blackhole - should be filtered)
    # 3: 10.0.0.1 (Private RFC1918 - should be filtered)
    ans1 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([194, 110, 174, 251])
    ans2 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([127, 0, 0, 1])
    ans3 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([10, 0, 0, 1])
    
    mock_resp = header + question + ans1 + ans2 + ans3
    ips = monitor.parse_dns_ips(mock_resp)
    assert ips == ["194.110.174.251"]


def test_validate_gemini_page_mock(monkeypatch):
    """Test validation of Gemini HTTP page."""
    # Test healthy response
    healthy_html = "HTTP/2 200\r\nContent-Type: text/html\r\n\r\n<html><head><title>Gemini - chat to supercharge your ideas</title></head><body>Welcome</body></html>"
    
    class MockCompletedProcess:
        def __init__(self, stdout, returncode=0):
            self.stdout = stdout.encode("utf-8")
            self.returncode = returncode
            self.stderr = b""
            
    monkeypatch.setattr(monitor.subprocess, "run", lambda *args, **kwargs: MockCompletedProcess(healthy_html))
    ok, msg, rtt = monitor.validate_gemini_page("1.2.3.4", "probe.domain")
    assert ok is True
    assert "Healthy" in msg

    # Test regional block
    blocked_html = "HTTP/2 200\r\nContent-Type: text/html\r\n\r\n<html><head><title>Gemini</title></head><body>Gemini isn't currently supported in your country.</body></html>"
    monkeypatch.setattr(monitor.subprocess, "run", lambda *args, **kwargs: MockCompletedProcess(blocked_html))
    ok, msg, rtt = monitor.validate_gemini_page("1.2.3.4", "probe.domain")
    assert ok is False
    assert "Regional restriction" in msg

    # Test HTTP 403
    forbidden_html = "HTTP/2 403\r\n\r\nAccess Denied"
    monkeypatch.setattr(monitor.subprocess, "run", lambda *args, **kwargs: MockCompletedProcess(forbidden_html))
    ok, msg, rtt = monitor.validate_gemini_page("1.2.3.4", "probe.domain")
    assert ok is False
    assert "Non-200 status" in msg


def test_state_persistence():
    """Verify loading and saving state to JSON."""
    with tempfile.TemporaryDirectory() as tmpdir:
        state_file = os.path.join(tmpdir, "state.json")
        initial = monitor.load_state(state_file)
        assert initial["selected"] is None

        test_state = {"selected": "xbox", "last_check": "2026-11-22T00:00:00Z", "providers": {}}
        monitor.save_state(test_state, state_file)

        loaded = monitor.load_state(state_file)
        assert loaded["selected"] == "xbox"


def test_update_singbox_smartdns_upstream(monkeypatch):
    """Verify Sing-box config generation with hybrid SmartDNS + WARP rules."""
    initial_cfg = {
        "dns": {
            "servers": [
                {"tag": "dns-direct", "type": "local"},
                {"tag": "dns-adguard", "type": "udp", "server": "127.0.0.1", "server_port": 53}
            ]
        },
        "route": {
            "rules": [
                {"domain": ["gemini.google.com"], "outbound": "warp-failover"}
            ]
        }
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = os.path.join(tmpdir, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(initial_cfg, f, indent=2)

        # Mock docker kill
        monkeypatch.setattr(monitor.subprocess, "run", lambda *args, **kwargs: None)

        provider = {
            "id": "xbox",
            "name": "Xbox DNS",
            "server": "xbox-dns.ru",
            "path": "/dns-query"
        }

        # Apply provider
        updated = monitor.update_singbox_smartdns_upstream(provider, cfg_path)
        assert updated is True

        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        smart_srv = next((s for s in cfg["dns"]["servers"] if s.get("tag") == "dns-smart-ai"), None)
        assert smart_srv is not None
        assert smart_srv["type"] == "https"
        assert smart_srv["server"] == "xbox-dns.ru"
        assert smart_srv["domain_resolver"] == "dns-direct"

        # Check route rule switched to direct
        rule = next((r for r in cfg["route"]["rules"] if "gemini.google.com" in r.get("domain", [])), None)
        assert rule is not None
        assert rule["outbound"] == "direct"

        # Now test fallback when provider is None (all down)
        updated_fallback = monitor.update_singbox_smartdns_upstream(None, cfg_path)
        assert updated_fallback is True

        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg_fallback = json.load(f)

        assert not any(s.get("tag") == "dns-smart-ai" for s in cfg_fallback["dns"]["servers"])
        rule_fallback = next((r for r in cfg_fallback["route"]["rules"] if "gemini.google.com" in r.get("domain", [])), None)
        assert rule_fallback["outbound"] == "warp-failover"


def test_build_shadowrocket_conf():
    """Verify build_shadowrocket_conf generates valid Shadowrocket config with SmartDNS + WARP failover."""
    sub_server = importlib.import_module("sub-server")
    manifest = {
        "server": {"domain": "vpn.example.com", "ipv4": "1.2.3.4"},
        "nodes": [
            {
                "name": "Node-1",
                "ip": "1.2.3.4",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "public_key": "pub1", "sni": "gateway.icloud.com", "short_id": "sid1"},
                    "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs1", "sni": "gateway.icloud.com"},
                    "tuic": {"enabled": True, "port": 8443, "sni": "gateway.icloud.com"}
                }
            },
            {
                "name": "Node-2",
                "ip": "5.6.7.8",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "public_key": "pub2", "sni": "gateway.icloud.com", "short_id": "sid2"}
                }
            }
        ]
    }
    user = {
        "name": "alice",
        "sub_token": "tok123",
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "secretpassword"
    }

    conf = sub_server.build_shadowrocket_conf(manifest, user, base_url="https://vpn.example.com/sub/tok123")

    assert "[General]" in conf
    assert "quic://dns11.quad9.net, tls://common.dot.dns.yandex.net" in conf
    assert "update-url = https://vpn.example.com/sub/shadowrocket/tok123" in conf
    assert "[Proxy]" in conf
    assert "Reality_Node-1 = vless, 1.2.3.4, 443, password=00000000-0000-0000-0000-000000000001, pbk=pub1" in conf
    assert "Hy2_Node-1 = hysteria2, 1.2.3.4, 443, password=secretpassword" in conf
    assert "TUIC_Node-1 = tuic, 1.2.3.4, 8443, token=00000000-0000-0000-0000-000000000001" in conf
    assert "Reality_Node-2 = vless, 5.6.7.8, 443, password=00000000-0000-0000-0000-000000000001, pbk=pub2" in conf

    assert "[Proxy Group]" in conf
    assert "Auto-Fastest = url-test" in conf
    assert "PROXY = select, Auto-Fastest, Fallback" in conf

    assert "[Rule]" in conf
    assert "RULE-SET,https://raw.githubusercontent.com/zeklop/shadowrocket-configs/main/GOOGLE.list,DIRECT" in conf
    assert "FINAL,PROXY" in conf

    assert "[Script]" in conf
    assert "GEMINI-AUTO-DNS = type=dns" in conf
    assert "GEMINI-AUTO-CHECK = type=cron" in conf

    assert "[Host]" in conf
    assert "gemini.google = script:GEMINI-AUTO-DNS" in conf
    assert "deepmind.com = script:GEMINI-AUTO-DNS" in conf


def test_sub_server_shadowrocket_live_endpoint():
    """Verify live HTTP endpoints for Shadowrocket profile, scripts, and dashboard."""
    import threading
    import urllib.request
    from http.server import HTTPServer

    sub_server = importlib.import_module("sub-server")

    with tempfile.TemporaryDirectory() as tmpdir:
        users_data = {
            "users": [
                {
                    "name": "bob",
                    "sub_token": "testtok999",
                    "status": "active",
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "password": "bobsecret"
                }
            ]
        }
        with open(os.path.join(tmpdir, "users.json"), "w", encoding="utf-8") as f:
            json.dump(users_data, f)

        manifest_data = {
            "server": {"domain": "sub.test.internal", "ipv4": "127.0.0.1"},
            "nodes": [
                {
                    "name": "Node-Canary",
                    "ip": "127.0.0.1",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k1", "sni": "gateway.icloud.com", "short_id": "s1"}
                    }
                }
            ]
        }
        with open(os.path.join(tmpdir, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest_data, f)

        server = sub_server.SubServer(("127.0.0.1", 0), sub_server.SubscriptionHandler, tmpdir)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        try:
            # 1. Static gemini-auto.js
            req_js = urllib.request.Request(f"http://127.0.0.1:{port}/sub/scripts/gemini-auto.js")
            with urllib.request.urlopen(req_js) as resp:
                assert resp.status == 200
                assert "application/javascript" in resp.headers.get("Content-Type")
                js_content = resp.read().decode("utf-8")
                assert "PROVIDERS" in js_content

            # 2. Shadowrocket path /sub/shadowrocket/<token>
            req_sr1 = urllib.request.Request(f"http://127.0.0.1:{port}/sub/shadowrocket/testtok999")
            with urllib.request.urlopen(req_sr1) as resp:
                assert resp.status == 200
                body1 = resp.read().decode("utf-8")
                assert "[General]" in body1
                assert "Reality = vless" in body1
                assert "gemini.google = script:GEMINI-AUTO-DNS" in body1

            # 3. Shadowrocket path /sub/<token>/shadowrocket
            req_sr2 = urllib.request.Request(f"http://127.0.0.1:{port}/sub/testtok999/shadowrocket")
            with urllib.request.urlopen(req_sr2) as resp:
                assert resp.status == 200
                body2 = resp.read().decode("utf-8")
                assert body2 == body1

            # 4. Shadowrocket format query /sub/<token>?format=shadowrocket
            req_sr3 = urllib.request.Request(f"http://127.0.0.1:{port}/sub/testtok999?format=shadowrocket")
            with urllib.request.urlopen(req_sr3) as resp:
                assert resp.status == 200
                body3 = resp.read().decode("utf-8")
                assert body3 == body1

            # 5. Dashboard HTML 1-click button
            req_html = urllib.request.Request(f"http://127.0.0.1:{port}/sub/testtok999?format=html")
            with urllib.request.urlopen(req_html) as resp:
                assert resp.status == 200
                html_body = resp.read().decode("utf-8")
                assert f"shadowrocket://config/add/https://127.0.0.1:{port}/sub/shadowrocket/testtok999" in html_body
                assert "1-Click Конфиг (Gemini)" in html_body
        finally:
            server.shutdown()
            server.server_close()
