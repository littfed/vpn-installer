import http.client
import importlib.util
import json
import os
import re
import socket
import threading
import time
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SUB_SERVER_PATH = REPO_ROOT / "scripts" / "sub-server.py"

spec = importlib.util.spec_from_file_location("sub_server", str(SUB_SERVER_PATH))
sub_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sub_server)


@pytest.fixture
def test_fleet_env(tmp_path):
    vpn_dir = tmp_path / "vpn"
    vpn_dir.mkdir()

    manifest = {
        "server": {"domain": "vpn.example.com", "ipv4": "103.54.16.241"},
        "protocols": {
            "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "vless_pk", "short_id": "0123456789abcdef"},
            "hysteria2": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "obfs_password": "obfs_pass"},
            "mtproto": {"enabled": True, "port": 8443, "domain": "gateway.icloud.com", "secret": "ee11111111111111111111111111111111"}
        }
    }

    nodes_data = {
        "nodes": [
            {
                "name": "Node-1",
                "ip": "103.54.16.241",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pk1", "short_id": "sid1"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee11111111111111111111111111111111"}
                }
            },
            {
                "name": "Node-2",
                "ip": "45.81.243.59",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pk2", "short_id": "sid2"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee22222222222222222222222222222222"}
                }
            },
            {
                "name": "Node-3",
                "ip": "93.177.116.42",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pk3", "short_id": "sid3"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee33333333333333333333333333333333"}
                }
            },
            {
                "name": "Node-4",
                "ip": "88.218.93.209",
                "protocols": {
                    "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pk4", "short_id": "sid4"},
                    "mtproto": {"enabled": False, "port": 8443}
                }
            }
        ]
    }

    users_data = {
        "users": [
            {
                "name": "alice",
                "status": "active",
                "sub_token": "token_alice_123",
                "uuid": "uuid-alice-0000-0000",
                "password": "pass-alice",
                "tg_secret": "ee99999999999999999999999999999999"
            }
        ]
    }

    (vpn_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (vpn_dir / "nodes.json").write_text(json.dumps(nodes_data), encoding="utf-8")
    (vpn_dir / "users.json").write_text(json.dumps(users_data), encoding="utf-8")

    return vpn_dir, manifest, users_data["users"][0]


def test_build_telegram_portal_html_multi_node_and_no_anchors(test_fleet_env):
    vpn_dir, manifest, user = test_fleet_env
    base_url = "https://vpn.example.com/sub/token_alice_123"

    html_content = sub_server.build_telegram_portal_html(manifest, user, vpn_dir=str(vpn_dir), base_url=base_url)

    # 1. Contains title, nodes count and unlock button (bot protection: no proxy data in initial HTML)
    assert "Telegram MTProto Прокси" in html_content
    assert "Узлов доступно: 3" in html_content
    assert "Показать" in html_content
    assert "Защита от автоматического сканирования" in html_content
    assert "tg://proxy" not in html_content, "Initial HTML must not contain tg:// links"
    assert "Скопировать все прокси" not in html_content
    assert "Перейти в полный VPN кабинет" not in html_content
    assert "Пользователь:" not in html_content
    assert "Доступные прокси-серверы" not in html_content
    assert "Совет по использованию" not in html_content
    assert "VPN Installer • Официальный MTProto шлюз" not in html_content

    # 2. Test dynamic cards generation via build_telegram_cards_html
    cards_html, count = sub_server.build_telegram_cards_html(manifest, user, vpn_dir=str(vpn_dir))
    assert count == 3
    assert "Node-1" in cards_html and "103.54.16.241" in cards_html
    assert "Node-2" in cards_html and "45.81.243.59" in cards_html
    assert "Node-3" in cards_html and "93.177.116.42" in cards_html
    assert "Node-4" not in cards_html, "Node-4 has mtproto.enabled=False, so must not appear"
    assert "Подключить" in cards_html
    assert "Подключить в Telegram" not in cards_html
    assert "Маскировка" not in cards_html
    assert "Задержка" not in cards_html
    assert "Наведите камеру смартфона" not in cards_html
    assert "btn-copy" in cards_html
    assert "qr-preview-box" in cards_html
    assert "<svg" in cards_html

    # Check tg:// links have no '#' fragment
    tg_links = re.findall(r'tg://proxy\?[^\s"\'<>]+', cards_html)
    assert len(tg_links) >= 3, f"Expected at least 3 tg://proxy links, found: {tg_links}"
    for link in tg_links:
        assert "#" not in link, f"Telegram link MUST NOT contain fragment '#': {link}"
        assert "server=" in link
        assert "port=8443" in link
        assert "secret=ee" in link

    tme_links = re.findall(r'https://t\.me/proxy\?[^\s"\'<>]+', cards_html)
    assert len(tme_links) >= 3, f"Expected at least 3 t.me links, found: {tme_links}"
    for link in tme_links:
        assert "#" not in link, f"Telegram web link MUST NOT contain fragment '#': {link}"


def test_main_dashboard_mtproto_has_no_anchors_and_links_to_tg_portal(test_fleet_env):
    vpn_dir, manifest, user = test_fleet_env
    base_url = "https://vpn.example.com/sub/token_alice_123"

    html_content = sub_server.build_dashboard_html(manifest, user, vpn_dir=str(vpn_dir), base_url=base_url)

    # 1. Dashboard links to Telegram Portal
    assert f"{base_url}?format=tg" in html_content

    # 2. Any tg://proxy link rendered in main dashboard must NOT contain '#'
    tg_links = re.findall(r'tg://proxy\?[^\s"\'<>]+', html_content)
    assert len(tg_links) >= 3, f"Expected at least 3 tg://proxy links in dashboard, found: {tg_links}"
    for link in tg_links:
        assert "#" not in link, f"Dashboard MTProto link MUST NOT contain fragment '#': {link}"


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_telegram_portal_http_routes(test_fleet_env):
    vpn_dir, manifest, user = test_fleet_env
    port = get_free_port()

    server = sub_server.SubServer(("127.0.0.1", port), sub_server.SubscriptionHandler, str(vpn_dir))
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(0.1)

    try:
        # Route 1: /sub/<token>?format=tg (initial protected shell)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/sub/token_alice_123?format=tg")
        res = conn.getresponse()
        assert res.status == 200
        assert "text/html" in res.getheader("Content-Type")
        body = res.read().decode("utf-8")
        assert "Telegram MTProto Прокси" in body
        assert "Показать" in body
        assert "Защита от автоматического сканирования" in body
        assert "Node-1" not in body

        # Route 1b: /sub/<token>?format=tg_data (dynamic cards fetch)
        conn.request("GET", "/sub/token_alice_123?format=tg_data")
        res_data = conn.getresponse()
        assert res_data.status == 200
        assert "application/json" in res_data.getheader("Content-Type")
        import json
        jdata = json.loads(res_data.read().decode("utf-8"))
        assert "cards_html" in jdata
        assert "Node-1" in jdata["cards_html"]
        assert "Подключить" in jdata["cards_html"]
        assert "Подключить в Telegram" not in jdata["cards_html"]

        # Route 2: /sub/<token>?format=telegram
        conn.request("GET", "/sub/token_alice_123?format=telegram")
        res2 = conn.getresponse()
        assert res2.status == 200
        body2 = res2.read().decode("utf-8")
        assert "Telegram MTProto Прокси" in body2

        # Route 3: /sub/<token>/tg
        conn.request("GET", "/sub/token_alice_123/tg")
        res3 = conn.getresponse()
        assert res3.status == 200
        body3 = res3.read().decode("utf-8")
        assert "Telegram MTProto Прокси" in body3

        # Route 4: /tg/<token>
        conn.request("GET", "/tg/token_alice_123")
        res4 = conn.getresponse()
        assert res4.status == 200
        body4 = res4.read().decode("utf-8")
        assert "Telegram MTProto Прокси" in body4

    finally:
        server.shutdown()
        server.server_close()


def test_bin_vpn_user_tg_command(test_fleet_env):
    import shutil
    import subprocess
    import sys

    vpn_dir, manifest, user = test_fleet_env
    vpn_bin = REPO_ROOT / "bin" / "vpn"

    bash_exe = "bash"
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.exists():
            bash_exe = str(git_bash)
        else:
            found = shutil.which("bash")
            if found:
                bash_exe = found

    env = os.environ.copy()
    env["VPN_DIR"] = str(vpn_dir).replace("\\", "/")
    env["MANIFEST_FILE"] = str(vpn_dir / "manifest.json").replace("\\", "/")
    env["SERVER_IP"] = "103.54.16.241"

    # Test 'vpn user tg alice'
    res = subprocess.run(
        [bash_exe, str(vpn_bin).replace("\\", "/"), "user", "tg", "alice"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert res.returncode == 0, f"Command failed: {res.stdout}\n{res.stderr}"
    stdout = res.stdout

    assert "Telegram MTProto Proxies • alice" in stdout
    assert "https://vpn.example.com/sub/token_alice_123?format=tg" in stdout
    assert "Node-1" in stdout
    assert "Node-2" in stdout
    assert "Node-3" in stdout

    tg_lines = [l.strip() for l in stdout.splitlines() if "tg://proxy?" in l]
    assert len(tg_lines) >= 3, f"Expected at least 3 tg:// links in vpn user tg output: {stdout}"
    for tl in tg_lines:
        assert "#" not in tl, f"tg:// link must NOT contain '#' fragment: {tl}"

    # Test top-level shortcut 'vpn tg alice'
    res_short = subprocess.run(
        [bash_exe, str(vpn_bin).replace("\\", "/"), "tg", "alice"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert res_short.returncode == 0, f"Shortcut command failed: {res_short.stdout}\n{res_short.stderr}"
    assert "Telegram MTProto Proxies • alice" in res_short.stdout
