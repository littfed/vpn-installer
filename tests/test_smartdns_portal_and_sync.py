import importlib.util
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))


def _load_sub_server():
    sub_path = REPO_ROOT / "scripts" / "sub-server.py"
    spec = importlib.util.spec_from_file_location("sub_server", sub_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_portal_vpn_dir(tmp_path: Path):
    (tmp_path / "users.json").write_text(
        json.dumps(
            {
                "users": [
                    {
                        "name": "alice",
                        "status": "active",
                        "uuid": "abcdef01-2345-6789-abcd-ef0123456789",
                        "password": "pass",
                        "sub_token": "tok_valid_abc",
                    },
                    {
                        "name": "bob",
                        "status": "suspended",
                        "sub_token": "tok_suspended_xyz",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "server": {"domain": "zzz.littfed.ru", "ipv4": "82.146.63.67"},
                "protocols": {
                    "vless_reality": {"enabled": True, "public_key": "pk1", "short_id": "1a"},
                    "hysteria2": {"enabled": True, "obfs_password": "obfs"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "smartdns-state.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-12-11T13:00:00+00:00",
                "providers": {
                    "pereval-free-doh": {"healthy": True, "latency_ms": 42.0, "resolved_ips": ["162.35.51.215"]}
                },
                "categories": {
                    "gemini": {"active_ip": "162.35.51.215", "detected_country": "US", "status": "healthy", "latency_ms": 110.0}
                },
            }
        ),
        encoding="utf-8",
    )


def _http_get(url: str, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def test_mobileconfig_and_dashboard_smartdns_card(tmp_path):
    sub = _load_sub_server()
    _seed_portal_vpn_dir(tmp_path)

    server = ThreadingHTTPServer(("127.0.0.1", 0), sub.SubscriptionHandler)
    server.vpn_dir = str(tmp_path)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        # Valid token -> valid .mobileconfig plist XML
        st, hdrs, body = _http_get(
            f"http://127.0.0.1:{port}/sub/tok_valid_abc/dns.mobileconfig",
            headers={"Host": "zzz.littfed.ru"},
        )
        assert st == 200
        ctype = hdrs.get("Content-Type", "")
        assert "application/x-apple-aspen-config" in ctype

        xml_root = ET.fromstring(body.decode("utf-8"))
        assert xml_root.tag == "plist"
        body_text = body.decode("utf-8")
        assert "com.apple.dnsSettings.managed" in body_text
        assert "<string>HTTPS</string>" in body_text
        assert "https://zzz.littfed.ru/dns-query/tok_valid_abc" in body_text

        # Invalid or suspended tokens -> 404
        for bad in ("nonexistent", "tok_suspended_xyz"):
            st_bad, _, _ = _http_get(
                f"http://127.0.0.1:{port}/sub/{bad}/dns.mobileconfig",
                headers={"Host": "zzz.littfed.ru"},
            )
            assert st_bad == 404

        # HTML portal contains SmartDNS без VPN card
        st_html, _, html_body = _http_get(
            f"http://127.0.0.1:{port}/sub/tok_valid_abc?format=html",
            headers={"Host": "zzz.littfed.ru"},
        )
        assert st_html == 200
        html_text = html_body.decode("utf-8")
        assert "SmartDNS без VPN" in html_text
        assert "https://zzz.littfed.ru/dns-query/tok_valid_abc" in html_text
        assert "zzz.littfed.ru" in html_text
        assert "82.146.63.67" in html_text
        assert "/sub/tok_valid_abc/dns.mobileconfig" in html_text
    finally:
        server.shutdown()
        server.server_close()


def test_vpn_cli_smartdns_help_and_status(tmp_path):
    _seed_portal_vpn_dir(tmp_path)

    res_help = subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "vpn"), "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "smartdns" in res_help.stdout

    res_status = subprocess.run(
        ["bash", str(REPO_ROOT / "bin" / "vpn"), "smartdns", "status"],
        env={"VPN_DIR": str(tmp_path), "PATH": "/usr/local/bin:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert "162.35.51.215" in res_status.stdout
    assert "pereval-free-doh" in res_status.stdout


def test_systemd_smartdns_templates():
    svc = (REPO_ROOT / "templates" / "vpn-smartdns.service").read_text(encoding="utf-8")
    assert "smartdns-server.py" in svc
    assert "--dns-host 82.146.63.67" in svc
    assert "--doh-host 127.0.0.1" in svc
    assert "--doh-port 8053" in svc
    assert "--dot-port 853" in svc

    val_svc = (REPO_ROOT / "templates" / "vpn-smartdns-validator.service").read_text(encoding="utf-8")
    assert "smartdns-validator.py" in val_svc
    assert "--vpn-dir /opt/vpn-installer" in val_svc
    assert "--check" in val_svc

    val_timer = (REPO_ROOT / "templates" / "vpn-smartdns-validator.timer").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=10min" in val_timer
