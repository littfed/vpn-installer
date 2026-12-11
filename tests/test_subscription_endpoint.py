import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_bash():
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.exists():
            return str(git_bash)
    bash = shutil.which("bash")
    if bash:
        return bash
    return "bash"


BASH_EXE = find_bash()


def run_bash_cmd(cmd_args, env=None, cwd=None, input_text=None):
    base_env = os.environ.copy()
    base_env["SERVER_IP"] = "127.0.0.1"
    if env:
        base_env.update(env)
    res = subprocess.run(
        [BASH_EXE, "-c", " ".join(cmd_args)],
        cwd=cwd or str(REPO_ROOT),
        env=base_env,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return res


@pytest.fixture
def installed_env(tmp_path):
    os_release = tmp_path / "os-release"
    os_release.write_text('ID="ubuntu"\nVERSION_ID="24.04"\n')

    vpn_dir = tmp_path / "opt" / "vpn-installer"
    bin_dir = tmp_path / "usr" / "bin"

    env = {
        "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
        "SKIP_ROOT_CHECK": "1",
        "SKIP_DOCKER_INSTALL": "1",
        "SKIP_CONTAINER_START": "1",
        "VPN_DIR": str(vpn_dir).replace("\\", "/"),
        "BIN_DIR": str(bin_dir).replace("\\", "/"),
        "VPN_DOMAIN": "vpn.example.com",
    }
    install_res = run_bash_cmd(["scripts/install.sh"], env=env)
    assert install_res.returncode == 0, f"Setup install failed: {install_res.stderr} {install_res.stdout}"

    vpn_bin = str(vpn_dir / "bin" / "vpn").replace("\\", "/")
    return {
        "vpn_dir": vpn_dir,
        "bin_dir": bin_dir,
        "env": env,
        "vpn_bin": vpn_bin,
    }


class TestSubscriptionEndpoint:
    """Automated tests for Ticket 07: Adaptive Subscription Endpoint (/sub/<token>)."""

    def test_caddyfile_and_compose_templates(self):
        caddyfile = REPO_ROOT / "templates" / "Caddyfile"
        assert caddyfile.exists(), "templates/Caddyfile must exist"
        content = caddyfile.read_text(encoding="utf-8")
        assert "reverse_proxy /sub/* 127.0.0.1:8088" in content, (
            "templates/Caddyfile must reverse proxy /sub/* to 127.0.0.1:8088"
        )

        compose_file = REPO_ROOT / "templates" / "docker-compose.yml"
        assert compose_file.exists(), "templates/docker-compose.yml must exist"
        compose_content = compose_file.read_text(encoding="utf-8")
        assert "sub-server" in compose_content, (
            "templates/docker-compose.yml must define a sub-server service"
        )

    def test_enable_sub_command_generates_tokens_and_updates_manifest(self, installed_env):
        vpn_bin = installed_env["vpn_bin"]
        env = installed_env["env"]
        vpn_dir = installed_env["vpn_dir"]

        # Create two users first
        res1 = run_bash_cmd([f'"{vpn_bin}"', "user", "add", "alice"], env=env)
        assert res1.returncode == 0, f"Add user alice failed: {res1.stderr}"
        res2 = run_bash_cmd([f'"{vpn_bin}"', "user", "add", "bob"], env=env)
        assert res2.returncode == 0, f"Add user bob failed: {res2.stderr}"

        # Run vpn system enable-sub
        sub_enable = run_bash_cmd([f'"{vpn_bin}"', "system", "enable-sub"], env=env)
        assert sub_enable.returncode == 0, f"vpn system enable-sub failed: {sub_enable.stderr} {sub_enable.stdout}"

        # Verify users.json tokens
        users_file = vpn_dir / "users.json"
        data = json.loads(users_file.read_text(encoding="utf-8"))
        for u in data.get("users", []):
            token = u.get("sub_token", "")
            assert len(token) == 64, f"User {u['name']} sub_token must be 32 bytes hex (64 chars), got {len(token)}"
            int(token, 16)  # must be valid hex

        # Verify manifest.json
        manifest_file = vpn_dir / "manifest.json"
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert manifest.get("subscription", {}).get("enabled") is True

        # Test vpn user show includes subscription URL
        show_res = run_bash_cmd([f'"{vpn_bin}"', "user", "show", "alice"], env=env)
        assert show_res.returncode == 0
        alice_token = next(u["sub_token"] for u in data["users"] if u["name"] == "alice")
        assert f"/sub/{alice_token}" in show_res.stdout
        assert "Subscription:" in show_res.stdout or "Subscription URL" in show_res.stdout or "sub/" in show_res.stdout

        # Test vpn system disable-sub
        sub_disable = run_bash_cmd([f'"{vpn_bin}"', "system", "disable-sub"], env=env)
        assert sub_disable.returncode == 0
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert manifest.get("subscription", {}).get("enabled") is False

    def test_install_script_with_enable_sub_web_flag(self, tmp_path):
        os_release = tmp_path / "os-release"
        os_release.write_text('ID="ubuntu"\nVERSION_ID="24.04"\n')

        vpn_dir = tmp_path / "opt" / "vpn-installer"
        bin_dir = tmp_path / "usr" / "bin"

        env = {
            "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
            "SKIP_ROOT_CHECK": "1",
            "SKIP_DOCKER_INSTALL": "1",
            "SKIP_CONTAINER_START": "1",
            "VPN_DIR": str(vpn_dir).replace("\\", "/"),
            "BIN_DIR": str(bin_dir).replace("\\", "/"),
        }
        res = run_bash_cmd(["scripts/install.sh", "--enable-sub-web"], env=env)
        assert res.returncode == 0, f"Install failed: {res.stderr}"

        manifest_file = vpn_dir / "manifest.json"
        assert manifest_file.exists()
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert manifest.get("subscription", {}).get("enabled") is True
        assert (vpn_dir / "scripts" / "sub-server.py").exists()

    def test_sub_server_responder_routing(self, tmp_path):
        """Test scripts/sub-server.py HTTP responses directly for different User-Agents and query params."""
        sub_server_script = REPO_ROOT / "scripts" / "sub-server.py"
        assert sub_server_script.exists(), "scripts/sub-server.py must exist"

        vpn_dir = tmp_path / "vpn"
        vpn_dir.mkdir(parents=True)
        manifest_file = vpn_dir / "manifest.json"
        users_file = vpn_dir / "users.json"

        manifest_data = {
            "server": {
                "ipv4": "198.51.100.1",
                "domain": "vpn.example.com"
            },
            "protocols": {
                "vless_reality": {
                    "port": 443,
                    "sni": "gateway.icloud.com",
                    "public_key": "test_reality_public_key_1234567890=",
                    "short_id": "0123456789abcdef"
                },
                "hysteria2": {
                    "port": 443,
                    "obfs_password": "test_obfs_password"
                }
            },
            "subscription": {
                "enabled": True,
                "port": 8088
            }
        }
        manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        active_token = "a" * 64
        inactive_token = "b" * 64
        users_data = {
            "users": [
                {
                    "name": "alice",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "password": "alice_hy2_password",
                    "sub_token": active_token,
                    "status": "active"
                },
                {
                    "name": "bob_suspended",
                    "uuid": "66666666-7777-8888-9999-000000000000",
                    "password": "bob_hy2_password",
                    "sub_token": inactive_token,
                    "status": "suspended"
                }
            ]
        }
        users_file.write_text(json.dumps(users_data, indent=2), encoding="utf-8")

        # Pick a free port
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        # Launch sub-server.py in subprocess
        proc = subprocess.Popen(
            [sys.executable, str(sub_server_script), "--host", "127.0.0.1", "--port", str(port), "--vpn-dir", str(vpn_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        try:
            # Wait for server to start
            time.sleep(1.0)
            base_url = f"http://127.0.0.1:{port}"

            def fetch(path, ua=None):
                req = urllib.request.Request(f"{base_url}{path}")
                if ua:
                    req.add_header("User-Agent", ua)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, resp.headers, resp.read().decode("utf-8")
                except urllib.error.HTTPError as e:
                    return e.code, e.headers, e.read().decode("utf-8")

            # 1. Unknown or invalid token -> 404
            status, _, _ = fetch("/sub/nonexistenttoken")
            assert status == 404, f"Expected 404 for unknown token, got {status}"

            # 2. Suspended user -> 404
            status, _, _ = fetch(f"/sub/{inactive_token}")
            assert status == 404, f"Expected 404 for suspended user, got {status}"

            # 3. Clash.Meta / clash-verge / ClashX / Karing UA -> Clash YAML
            for clash_ua in ["Clash.Meta/v1.18.0", "clash-verge/1.3.8", "ClashX/1.9.0", "Karing/1.0"]:
                status, headers, body = fetch(f"/sub/{active_token}", ua=clash_ua)
                assert status == 200, f"Expected 200 for UA '{clash_ua}', got {status}"
                expected_title = "base64:" + base64.b64encode(b"VPN - alice").decode("ascii")
                assert headers.get("Profile-Title") == expected_title, (
                    f"Expected Profile-Title '{expected_title}', got '{headers.get('Profile-Title')}'"
                )
                assert "proxies:" in body, f"YAML missing 'proxies:' for {clash_ua}"
                assert "proxy-groups:" in body, f"YAML missing 'proxy-groups:' for {clash_ua}"
                assert "url-test" in body, f"YAML missing 'url-test' for {clash_ua}"
                assert "fallback" in body, f"YAML missing 'fallback' for {clash_ua}"
                assert "select" in body, f"YAML missing 'select' for {clash_ua}"
                assert "geox-url:" in body, f"YAML missing 'geox-url:' for {clash_ua}"
                assert "rule-providers:" in body, f"YAML missing 'rule-providers:' for {clash_ua}"
                assert "11111111-2222-3333-4444-555555555555" in body
                assert "alice_hy2_password" in body

            # 4. sing-box UA -> Sing-box JSON with split DNS and split routing
            status, headers, body = fetch(f"/sub/{active_token}", ua="sing-box/1.9.0")
            assert status == 200
            singbox_cfg = json.loads(body)
            assert "experimental" in singbox_cfg
            assert singbox_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"
            assert singbox_cfg["experimental"]["clash_api"]["external_ui"] == "metacubexd"
            assert "metacubexd" in singbox_cfg["experimental"]["clash_api"]["external_ui_download_url"]
            assert len(singbox_cfg["experimental"]["clash_api"]["secret"]) == 16
            assert singbox_cfg["experimental"]["clash_api"]["default_mode"] == "rule"

            # LAN & Custom port via query parameters
            status, _, lan_body = fetch(f"/sub/{active_token}?format=singbox&lan=1&api_port=9095")
            assert status == 200
            lan_cfg = json.loads(lan_body)
            assert lan_cfg["experimental"]["clash_api"]["external_controller"] == "0.0.0.0:9095"

            # SFI (iOS) UA -> memory-safe iOS profile without clash_api by default
            status, _, sfi_body = fetch(f"/sub/{active_token}", ua="SFI/1.11.0 (iPhone; iOS 18.2)")
            assert status == 200
            sfi_cfg = json.loads(sfi_body)
            assert sfi_cfg["log"]["level"] == "warn"
            sfi_tun = [ib for ib in sfi_cfg["inbounds"] if ib.get("type") == "tun"][0]
            assert "interface_name" not in sfi_tun
            assert sfi_tun["stack"] == "system"
            assert sfi_tun["mtu"] == 4064
            assert sfi_tun["strict_route"] is True
            assert sfi_tun["platform"]["http_proxy"] == {"enabled": True, "server": "127.0.0.1", "server_port": 20808}
            assert sfi_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}
            assert "clash_api" not in sfi_cfg["experimental"]

            # SFI with ?api=1 -> includes clash_api
            status, _, sfi_api_body = fetch(f"/sub/{active_token}?api=1", ua="SFI/1.11.0 (iPhone; iOS 18.2)")
            assert status == 200
            sfi_api_cfg = json.loads(sfi_api_body)
            assert sfi_api_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"

            # SFM (macOS) UA -> macOS profile with clash_api and cache_file
            status, _, sfm_body = fetch(f"/sub/{active_token}", ua="SFM/1.11.0 (macOS 15.2)")
            assert status == 200
            sfm_cfg = json.loads(sfm_body)
            assert sfm_cfg["log"]["level"] == "warn"
            sfm_tun = [ib for ib in sfm_cfg["inbounds"] if ib.get("type") == "tun"][0]
            assert "interface_name" not in sfm_tun
            assert sfm_tun["stack"] == "system"
            assert sfm_tun["mtu"] == 4064
            assert sfm_tun["strict_route"] is True
            assert sfm_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}
            assert sfm_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"

            # HTML dashboard contains Clash API / Web Dashboard info
            status, _, html_body = fetch(f"/sub/{active_token}?format=html")
            assert status == 200
            assert "http://127.0.0.1:9090/ui" in html_body
            assert singbox_cfg["experimental"]["clash_api"]["secret"] in html_body

            assert "inbounds" in singbox_cfg
            tun_inbounds = [ib for ib in singbox_cfg["inbounds"] if ib.get("type") == "tun"]
            assert len(tun_inbounds) > 0, "Must configure TUN inbound"
            assert tun_inbounds[0].get("address") == ["172.19.0.1/30"], "TUN inbound must configure modern address array"
            assert "dns" in singbox_cfg
            # Split DNS: Yandex DNS for RU
            dns_servers = singbox_cfg["dns"]["servers"]
            assert any(s.get("server") == "77.88.8.8" and s.get("type") in ("udp", "https") for s in dns_servers), "Split DNS must include Yandex DNS (77.88.8.8)"
            assert any(s.get("server") == "1.1.1.1" and s.get("type") == "https" for s in dns_servers), "Split DNS must include remote DoH (1.1.1.1)"
            direct_dns = [s for s in dns_servers if s.get("tag") == "dns-direct"][0]
            assert "detour" not in direct_dns, "dns-direct must not specify redundant detour to empty direct outbound"
            assert tun_inbounds[0].get("strict_route") is False, "TUN must use strict_route: false to prevent Windows WFP socket deadlocks"
            assert any(ib.get("type") == "mixed" for ib in singbox_cfg["inbounds"]), "Must provide mixed inbound for system proxy"
            assert singbox_cfg.get("route", {}).get("default_domain_resolver") == "dns-direct"
            assert singbox_cfg.get("route", {}).get("default_http_client") == "direct-client"
            assert any(hc.get("tag") == "direct-client" for hc in singbox_cfg.get("http_clients", []))
            assert not any("download_detour" in rs for rs in singbox_cfg.get("route", {}).get("rule_set", [])), (
                "download_detour is deprecated in 1.14 and removed in 1.16; must use http_clients"
            )
            geosite_ru = [rs for rs in singbox_cfg.get("route", {}).get("rule_set", []) if rs.get("tag") == "geosite-ru"][0]
            assert "category-ru.srs" in geosite_ru.get("url", ""), "geosite-ru must use valid category-ru.srs rule-set URL"
            # Split routing: geosite-ru and geoip-ru -> direct
            route = singbox_cfg.get("route", {})
            rules = route.get("rules", [])
            has_ru_direct = False
            for r in rules:
                rule_set = r.get("rule_set", [])
                if isinstance(rule_set, str):
                    rule_set = [rule_set]
                if ("geosite-ru" in rule_set or "geoip-ru" in rule_set) and r.get("outbound") == "direct":
                    has_ru_direct = True
                    break
            assert has_ru_direct, "Sing-box route must direct geosite-ru / geoip-ru to direct"
            dns_force_domains = singbox_cfg["dns"]["rules"][0].get("domain_suffix", [])
            assert "seasonvar.ru" in dns_force_domains
            ru_idx = next(
                i for i, r in enumerate(rules)
                if "geosite-ru" in (r.get("rule_set") or []) and r.get("outbound") == "direct"
            )
            sv_idx = next(
                i for i, r in enumerate(rules)
                if "seasonvar.ru" in (r.get("domain_suffix") or [])
            )
            assert sv_idx < ru_idx, "seasonvar.ru must be proxied before geosite-ru/geoip-ru direct rule"

            # 5. Generic UA (curl, Streisand, v2rayNG, browser) -> Base64 URI list
            for gen_ua in ["curl/8.5.0", "Streisand/1.2", "v2rayNG/1.8.5", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"]:
                status, headers, body = fetch(f"/sub/{active_token}", ua=gen_ua)
                assert status == 200
                decoded = base64.b64decode(body.strip()).decode("utf-8")
                assert "vless://" in decoded, f"Decoded URIs missing vless:// for {gen_ua}"
                assert "hysteria2://" in decoded, f"Decoded URIs missing hysteria2:// for {gen_ua}"
                assert "11111111-2222-3333-4444-555555555555" in decoded

            # 6. Query overrides
            # Override to clash with curl UA
            status, _, body = fetch(f"/sub/{active_token}?format=clash", ua="curl/8.5.0")
            assert status == 200
            assert "proxy-groups:" in body

            # Override to singbox with Clash UA
            status, _, body = fetch(f"/sub/{active_token}?format=singbox", ua="Clash.Meta/v1.18.0")
            assert status == 200
            parsed = json.loads(body)
            assert "dns" in parsed

            # Override to base64 with sing-box UA
            status, _, body = fetch(f"/sub/{active_token}?format=base64", ua="sing-box/1.9.0")
            assert status == 200
            decoded = base64.b64decode(body.strip()).decode("utf-8")
            assert "vless://" in decoded

        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_sub_server_multi_node_support(self, tmp_path):
        """Ticket 07 / Multi-node: test nodes.json pooling across Clash, Sing-box, and Base64."""
        vpn_dir = tmp_path / "opt" / "vpn-installer"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        sub_server_script = REPO_ROOT / "scripts" / "sub-server.py"

        token = "multinodetoken123"
        users_file = vpn_dir / "users.json"
        users_file.write_text(
            json.dumps({
                "users": [{
                    "name": "tester",
                    "uuid": "00000000-1111-2222-3333-444444444444",
                    "password": "tester_hy2_pass",
                    "sub_token": token,
                    "status": "active"
                }]
            }),
            encoding="utf-8"
        )

        nodes_file = vpn_dir / "nodes.json"
        nodes_file.write_text(
            json.dumps({
                "nodes": [
                    {
                        "name": "NL-Exit-1",
                        "server": "198.51.100.1",
                        "protocols": {
                            "vless_reality": {
                                "enabled": True,
                                "port": 443,
                                "sni": "gateway.icloud.com",
                                "public_key": "NL_PBK_KEY_1",
                                "short_id": "NL_SID_1"
                            },
                            "hysteria2": {
                                "enabled": True,
                                "port": 443,
                                "obfs_password": "nl_obfs_password_1",
                                "pin_sha256": "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000"
                            }
                        }
                    },
                    {
                        "name": "DE-Exit-2",
                        "server": "203.0.113.2",
                        "protocols": {
                            "vless_reality": {
                                "enabled": True,
                                "port": 8443,
                                "sni": "gateway.icloud.com",
                                "public_key": "DE_PBK_KEY_2",
                                "short_id": "DE_SID_2"
                            },
                            "hysteria2": {
                                "enabled": True,
                                "port": 8443,
                                "obfs_password": "de_obfs_password_2",
                                "pin_sha256": "22223333444455556666777788889999aaaabbbbccccddddeeeeffff00001111"
                            }
                        }
                    }
                ]
            }),
            encoding="utf-8"
        )

        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        proc = subprocess.Popen(
            [sys.executable, str(sub_server_script), "--host", "127.0.0.1", "--port", str(port), "--vpn-dir", str(vpn_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        try:
            time.sleep(1.0)
            base_url = f"http://127.0.0.1:{port}"

            def fetch(path):
                req = urllib.request.Request(f"{base_url}{path}")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, resp.read().decode("utf-8")

            # 1. Clash Multi-Node
            status, clash_body = fetch(f"/sub/{token}?format=clash")
            assert status == 200
            assert "NL-Exit-1 - Reality" in clash_body
            assert "DE-Exit-2 - Reality" in clash_body
            assert "NL-Exit-1 - Hysteria2" in clash_body
            assert "DE-Exit-2 - Hysteria2" in clash_body
            assert "198.51.100.1" in clash_body
            assert "203.0.113.2" in clash_body
            assert 'fingerprint: "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000"' in clash_body

            # 2. Sing-box Multi-Node
            status, singbox_body = fetch(f"/sub/{token}?format=singbox")
            assert status == 200
            sb_cfg = json.loads(singbox_body)
            tags = [ob.get("tag") for ob in sb_cfg["outbounds"]]
            assert "NL-Exit-1-Reality" in tags
            assert "DE-Exit-2-Reality" in tags
            assert "NL-Exit-1-Hy2" in tags
            assert "DE-Exit-2-Hy2" in tags
            assert "proxy-auto" in tags
            assert "proxy" in tags
            assert sb_cfg["route"]["final"] == "proxy"

            urltest_ob = [ob for ob in sb_cfg["outbounds"] if ob.get("tag") == "proxy-auto"][0]
            assert urltest_ob["type"] == "urltest"
            assert "NL-Exit-1-Reality" in urltest_ob["outbounds"]
            assert "DE-Exit-2-Reality" in urltest_ob["outbounds"]

            selector_ob = [ob for ob in sb_cfg["outbounds"] if ob.get("tag") == "proxy"][0]
            assert selector_ob["type"] == "selector"
            assert "proxy-auto" in selector_ob["outbounds"]

            doh_server = [s for s in sb_cfg["dns"]["servers"] if s.get("server") == "1.1.1.1"][0]
            assert doh_server["detour"] == "proxy-auto"

            # 3. Base64 Multi-Node
            status, b64_body = fetch(f"/sub/{token}?format=base64")
            assert status == 200
            raw_uris = base64.b64decode(b64_body.strip()).decode("utf-8")
            assert "#tester-Reality-NL-Exit-1" in raw_uris
            assert "#tester-Reality-DE-Exit-2" in raw_uris
            assert "#tester-Hy2-NL-Exit-1" in raw_uris
            assert "#tester-Hy2-DE-Exit-2" in raw_uris
            assert "198.51.100.1:443" in raw_uris
            assert "203.0.113.2:8443" in raw_uris
            assert "pinSHA256=111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000" in raw_uris
            assert "pinnedPeerCertSha256=111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000" in raw_uris
            assert "insecure=1" not in raw_uris

        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_singbox_clash_api_unit_and_deterministic_secret(self):
        """Ticket 01, 02, 04: Test deterministic secret generation and Clash API options."""
        import importlib.util
        import hashlib
        sub_server_path = REPO_ROOT / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        user = {
            "name": "tester",
            "uuid": "abcdef01-2345-6789-abcd-ef0123456789",
            "password": "secretpassword",
            "sub_token": "token123"
        }
        manifest = {
            "server": {"domain": "vpn.example.com", "ipv4": "198.51.100.1"},
            "protocols": {
                "vless_reality": {"enabled": True, "public_key": "abc", "short_id": "def"},
                "hysteria2": {"enabled": True}
            }
        }

        # 1. Deterministic secret
        secret1 = sub_server.get_clash_api_secret(user)
        secret2 = sub_server.get_clash_api_secret(user)
        assert secret1 == secret2
        assert len(secret1) == 16
        expected_secret = hashlib.sha256(f"singbox-api:{user['uuid']}".encode("utf-8")).hexdigest()[:16]
        assert secret1 == expected_secret

        # 2. Default controller (127.0.0.1:9090)
        cfg1_str = sub_server.build_singbox_json(manifest, user)
        cfg1 = json.loads(cfg1_str)
        assert "experimental" in cfg1
        api1 = cfg1["experimental"]["clash_api"]
        assert api1["external_controller"] == "127.0.0.1:9090"
        assert api1["external_ui"] == "metacubexd"
        assert "metacubexd" in api1["external_ui_download_url"]
        assert api1["secret"] == expected_secret
        assert api1["default_mode"] == "rule"

        # 3. LAN access (0.0.0.0:9090)
        cfg2 = json.loads(sub_server.build_singbox_json(manifest, user, lan_access=True))
        assert cfg2["experimental"]["clash_api"]["external_controller"] == "0.0.0.0:9090"

        # 4. Custom port
        cfg3 = json.loads(sub_server.build_singbox_json(manifest, user, lan_access=True, api_port=9095))
        assert cfg3["experimental"]["clash_api"]["external_controller"] == "0.0.0.0:9095"

        # 5. Invalid port fallback
        cfg4 = json.loads(sub_server.build_singbox_json(manifest, user, api_port="invalid"))
        assert cfg4["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"

    def test_happ_client_excludes_tuic_and_shadowtls(self):
        """HAPP client (Xray-based) must only receive VLESS Reality and Hysteria 2, without TUIC or ShadowTLS."""
        import base64
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "nodes": [
                {
                    "name": "Node-Test",
                    "ip": "198.51.100.1",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "pub1", "short_id": "sid1", "sni": "gateway.icloud.com"},
                        "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs", "sni": "gateway.icloud.com"},
                        "tuic": {"enabled": True, "port": 8443},
                        "shadowtls": {"enabled": True, "port": 2083, "password": "pwd", "ss_key": "key", "decoy_sni": "gateway.icloud.com"}
                    }
                }
            ]
        }
        user = {
            "name": "happuser",
            "uuid": "abcdef01-2345-6789-abcd-ef0123456789",
            "password": "secretpassword",
            "sub_token": "token123"
        }

        # Standard client: receives all 4 protocols
        b64_standard = sub_server.build_base64_uris(manifest, user, is_happ=False)
        lines_std = [line for line in base64.b64decode(b64_standard).decode("utf-8").splitlines() if line.strip()]
        assert any(l.startswith("vless://") for l in lines_std)
        assert any(l.startswith("hysteria2://") for l in lines_std)
        assert any(l.startswith("tuic://") for l in lines_std)
        assert any(l.startswith("ss://") for l in lines_std)
        assert len(lines_std) == 4

        # HAPP client: receives ONLY vless:// and hysteria2:// with fp=firefox for DPI avoidance
        b64_happ = sub_server.build_base64_uris(manifest, user, is_happ=True)
        lines_happ = [line for line in base64.b64decode(b64_happ).decode("utf-8").splitlines() if line.strip()]
        assert any(l.startswith("vless://") and "fp=firefox" in l for l in lines_happ)
        assert any(l.startswith("hysteria2://") for l in lines_happ)
        assert not any(l.startswith("tuic://") for l in lines_happ)
        assert not any(l.startswith("ss://") for l in lines_happ)
        assert len(lines_happ) == 2

    def test_happ_routing_schema_and_deeplink(self):
        """HAPP routing profile must follow the official Happ schema and generate a valid onadd deeplink."""
        import base64
        import json
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        r_json = sub_server.build_happ_routing_json()
        assert r_json["Name"] == "Bypass-Russia"
        assert r_json["GlobalProxy"] == "true"
        assert r_json["RouteOrder"] == "block-proxy-direct"
        assert "domain:ru" in r_json["DirectSites"]
        assert "geoip:ru" in r_json["DirectIp"]
        assert "geosite:ru" not in r_json["DirectSites"]
        assert r_json["UseChunkFiles"] == "false"
        assert r_json["BlockSites"] == []
        assert "domain:googletagmanager.com" in r_json["ProxySites"]
        assert "domain:google.com" in r_json["ProxySites"]
        assert "domain:seasonvar.ru" in r_json["ProxySites"]

        link = sub_server.get_happ_routing_link()
        assert link.startswith("happ://routing/onadd/")
        b64_payload = link.replace("happ://routing/onadd/", "")
        decoded = json.loads(base64.b64decode(b64_payload).decode("utf-8"))
        assert decoded["Name"] == "Bypass-Russia"
        assert decoded["RouteOrder"] == "block-proxy-direct"

    def test_user_node_filtering_and_tiered_subscriptions(self, tmp_path):
        """User with restricted allowed_nodes or prod tier gets only allowed/unblocked nodes; tester gets all."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        nodes_data = {
            "nodes": [
                {
                    "name": "Node-1",
                    "ip": "1.1.1.1",
                    "tier": "prod",
                    "status": "active",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k1", "short_id": "s1"}
                    }
                },
                {
                    "name": "Node-2",
                    "ip": "2.2.2.2",
                    "tier": "prod",
                    "status": "active",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k2", "short_id": "s2"}
                    }
                },
                {
                    "name": "Node-5",
                    "ip": "5.5.5.5",
                    "tier": "test",
                    "status": "blocked",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k5", "short_id": "s5"}
                    }
                }
            ]
        }
        nodes_file = tmp_path / "nodes.json"
        nodes_file.write_text(json.dumps(nodes_data), encoding="utf-8")

        manifest = {"server": {"domain": "test.vpn"}, "protocols": {}}

        # User 1: Regular prod user (no allowed_nodes specified)
        user_prod = {"name": "alice", "uuid": "uuid-1", "tier": "prod"}
        prod_nodes = sub_server.get_nodes(manifest, vpn_dir=str(tmp_path), user=user_prod)
        assert [n["name"] for n in prod_nodes] == ["Node-1", "Node-2"]

        # User 2: User with explicit allowed_nodes
        user_explicit = {"name": "bob", "uuid": "uuid-2", "allowed_nodes": ["Node-1"]}
        bob_nodes = sub_server.get_nodes(manifest, vpn_dir=str(tmp_path), user=user_explicit)
        assert [n["name"] for n in bob_nodes] == ["Node-1"]

        # User 3: Tester user with tier: test
        user_tester = {"name": "tester", "uuid": "uuid-3", "tier": "test"}
        tester_nodes = sub_server.get_nodes(manifest, vpn_dir=str(tmp_path), user=user_tester)
        assert [n["name"] for n in tester_nodes] == ["Node-1", "Node-2", "Node-5"]

        # Test Sing-box config generation respects filtering
        sb_prod = json.loads(sub_server.build_singbox_json(manifest, user_prod, vpn_dir=str(tmp_path)))
        sb_prod_tags = [o["tag"] for o in sb_prod["outbounds"] if o["type"] == "vless"]
        assert sb_prod_tags == ["Node-1-Reality", "Node-2-Reality"]

        sb_test = json.loads(sub_server.build_singbox_json(manifest, user_tester, vpn_dir=str(tmp_path)))
        sb_test_tags = [o["tag"] for o in sb_test["outbounds"] if o["type"] == "vless"]
        assert sb_test_tags == ["Node-1-Reality", "Node-2-Reality", "Node-5-Reality"]

        # Test Happ Base64 URIs respect filtering
        happ_prod = base64.b64decode(sub_server.build_base64_uris(manifest, user_prod, vpn_dir=str(tmp_path), is_happ=True)).decode()
        assert "1.1.1.1" in happ_prod
        assert "2.2.2.2" in happ_prod
        assert "5.5.5.5" not in happ_prod

        happ_test = base64.b64decode(sub_server.build_base64_uris(manifest, user_tester, vpn_dir=str(tmp_path), is_happ=True)).decode()
        assert "5.5.5.5" in happ_test

    def test_custom_node_display_names_and_protocol_localization(self, tmp_path):
        """Test user-friendly node names with country flags and localized protocol names."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "1.1.1.1"},
            "protocols": {"warp": {"enabled": False}}
        }
        nodes_data = {
            "nodes": [
                {
                    "name": "Node-1",
                    "display_name": "Асгард",
                    "country_flag": "🇳🇱",
                    "server": "103.54.16.241",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k1", "short_id": "s1"},
                        "hysteria2": {"enabled": True, "port": 443, "password": "p1"},
                        "shadowtls": {"enabled": True, "port": 2083, "password": "pwd", "ss_key": "k"}
                    }
                },
                {
                    "name": "Node-2",
                    "display_name": "Готэм",
                    "country_code": "FR",
                    "server": "45.81.243.59",
                    "protocols": {
                        "vless_reality": {"enabled": True, "port": 443, "public_key": "k2", "short_id": "s2"},
                        "tuic": {"enabled": True, "port": 8443}
                    }
                }
            ]
        }
        (tmp_path / "nodes.json").write_text(json.dumps(nodes_data), encoding="utf-8")
        user = {"name": "tester", "uuid": "u-1", "password": "p-1"}

        # 1. Sing-box JSON Tags
        sb_cfg = json.loads(sub_server.build_singbox_json(manifest, user, vpn_dir=str(tmp_path)))
        sb_tags = [o["tag"] for o in sb_cfg["outbounds"]]
        assert "🇳🇱 Асгард — Реальность" in sb_tags
        assert "🇳🇱 Асгард — Истерия" in sb_tags
        assert "🇳🇱 Асгард — Сумрак" in sb_tags
        assert "🇫🇷 Готэм — Реальность" in sb_tags
        assert "🇫🇷 Готэм — Твикс" in sb_tags

        # 2. Base64 URIs
        b64_raw = sub_server.build_base64_uris(manifest, user, vpn_dir=str(tmp_path))
        uris = base64.b64decode(b64_raw).decode("utf-8")
        assert "#🇳🇱 Асгард — Реальность" in uris
        assert "#🇳🇱 Асгард — Истерия" in uris
        assert "#🇳🇱 Асгард — Сумрак" in uris
        assert "#🇫🇷 Готэм — Реальность" in uris
        assert "#🇫🇷 Готэм — Твикс" in uris

        # 3. Clash YAML Proxies
        clash_yaml = sub_server.build_clash_yaml(manifest, user, vpn_dir=str(tmp_path))
        assert 'name: "🇳🇱 Асгард — Реальность"' in clash_yaml
        assert 'name: "🇳🇱 Асгард — Истерия"' in clash_yaml
        assert 'name: "🇳🇱 Асгард — Сумрак"' in clash_yaml
        assert 'name: "🇫🇷 Готэм — Реальность"' in clash_yaml
        assert 'name: "🇫🇷 Готэм — Твикс"' in clash_yaml

    def test_resolve_client_profile_apple_user_agents_and_formats(self):
        """Test resolve_client_profile maps Apple UAs and ?format= overrides accurately."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        # Apple sing-box native clients
        res_sfi = sub_server.resolve_client_profile("SFI/1.11.0 (iPhone; iOS 18.2)", "", {}, {})
        assert res_sfi == {"selected_format": "singbox", "singbox_profile": "ios", "is_happ": False}

        res_sfm = sub_server.resolve_client_profile("SFM/1.11.0 (macOS 15.2)", "", {}, {})
        assert res_sfm == {"selected_format": "singbox", "singbox_profile": "macos", "is_happ": False}

        res_sb = sub_server.resolve_client_profile("sing-box/1.11.4", "", {}, {})
        assert res_sb == {"selected_format": "singbox", "singbox_profile": "default", "is_happ": False}

        # Karing, Stash, Clash Mi -> clash YAML
        for ua in ["Karing/1.0.35", "Stash/2.6.3", "ClashMi/1.0.5", "FlClash/0.8.0"]:
            res = sub_server.resolve_client_profile(ua, "", {}, {})
            assert res == {"selected_format": "clash", "singbox_profile": "default", "is_happ": False}, f"Failed for {ua}"

        # Happ -> base64 with is_happ=True
        res_happ = sub_server.resolve_client_profile("Happ/2.3.1/ios", "", {}, {})
        assert res_happ == {"selected_format": "base64", "singbox_profile": "default", "is_happ": True}

        # Streisand, V2Box, v2RayTun, FoXray -> base64
        for ua in ["Streisand/1.2", "V2Box/2.9", "v2RayTun/3.10", "FoXray/1.0"]:
            res = sub_server.resolve_client_profile(ua, "", {}, {})
            assert res == {"selected_format": "base64", "singbox_profile": "default", "is_happ": False}, f"Failed for {ua}"

        # Explicit format overrides
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["sfi"]}, {}) == {
            "selected_format": "singbox", "singbox_profile": "ios", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["sfm"]}, {}) == {
            "selected_format": "singbox", "singbox_profile": "macos", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["karing"]}, {}) == {
            "selected_format": "clash", "singbox_profile": "default", "is_happ": False
        }

        # Browser without client UA -> html
        assert sub_server.resolve_client_profile("Mozilla/5.0", "text/html,application/xhtml+xml", {}, {}) == {
            "selected_format": "html", "singbox_profile": "default", "is_happ": False
        }

        # Edge cases: empty query lists, unknown format fallback, ?happ=1, and ?format=clash overriding Happ UA
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": [], "happ": []}, {}) == {
            "selected_format": "base64", "singbox_profile": "default", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"format": ["unknown"]}, {}) == {
            "selected_format": "base64", "singbox_profile": "default", "is_happ": False
        }
        assert sub_server.resolve_client_profile("curl/8.0", "", {"happ": ["1"]}, {}) == {
            "selected_format": "base64", "singbox_profile": "default", "is_happ": True
        }
        assert sub_server.resolve_client_profile("Happ/2.0", "", {"format": ["clash"]}, {}) == {
            "selected_format": "clash", "singbox_profile": "default", "is_happ": False
        }

    def test_singbox_apple_ios_and_macos_profiles(self):
        """Test memory-safe ios (SFI) and macos (SFM) profiles in build_singbox_json()."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        user = {
            "name": "apple_tester",
            "uuid": "abcdef01-2345-6789-abcd-ef0123456789",
            "password": "secretpassword",
            "sub_token": "token123",
        }
        manifest = {
            "server": {"domain": "vpn.example.com", "ipv4": "198.51.100.1"},
            "protocols": {
                "vless_reality": {"enabled": True, "public_key": "abc", "short_id": "def"},
                "hysteria2": {"enabled": True},
            },
        }

        # 1. iOS (SFI) profile
        ios_cfg = json.loads(sub_server.build_singbox_json(manifest, user, profile="ios"))
        assert ios_cfg["log"]["level"] == "warn"
        ios_tun = [ib for ib in ios_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert "interface_name" not in ios_tun
        assert ios_tun["stack"] == "system"
        assert ios_tun["mtu"] == 4064
        assert ios_tun["strict_route"] is True
        assert ios_tun["platform"]["http_proxy"] == {
            "enabled": True,
            "server": "127.0.0.1",
            "server_port": 20808,
        }
        assert ios_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}
        assert "clash_api" not in ios_cfg["experimental"]

        assert any(
            r.get("outbound") == "direct"
            and "captive.apple.com" in r.get("domain", [])
            and "push.apple.com" in r.get("domain_suffix", [])
            for r in ios_cfg["route"]["rules"]
        )
        assert any(
            r.get("server") == "dns-direct"
            and "captive.apple.com" in r.get("domain", [])
            and "push.apple.com" in r.get("domain_suffix", [])
            for r in ios_cfg["dns"]["rules"]
        )

        # 2. iOS profile with lan_access=True, api_port=9095 DOES include clash_api on 0.0.0.0:9095
        ios_lan_cfg = json.loads(
            sub_server.build_singbox_json(manifest, user, lan_access=True, api_port=9095, profile="ios")
        )
        assert ios_lan_cfg["experimental"]["clash_api"]["external_controller"] == "0.0.0.0:9095"
        assert ios_lan_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}

        # 3. macOS (SFM) profile
        mac_cfg = json.loads(sub_server.build_singbox_json(manifest, user, profile="macos"))
        assert mac_cfg["log"]["level"] == "warn"
        mac_tun = [ib for ib in mac_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert "interface_name" not in mac_tun
        assert mac_tun["stack"] == "system"
        assert mac_tun["mtu"] == 4064
        assert mac_tun["strict_route"] is True
        assert mac_tun["platform"]["http_proxy"] == {
            "enabled": True,
            "server": "127.0.0.1",
            "server_port": 20808,
        }
        assert mac_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"
        assert mac_cfg["experimental"]["cache_file"] == {"enabled": True, "store_rdrc": True}

        # 4. Default profile unchanged
        def_cfg = json.loads(sub_server.build_singbox_json(manifest, user))
        assert def_cfg["log"]["level"] == "info"
        def_tun = [ib for ib in def_cfg["inbounds"] if ib.get("type") == "tun"][0]
        assert def_tun["interface_name"] == "sing-tun"
        assert def_tun["strict_route"] is False
        assert "platform" not in def_tun
        assert def_cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"
        assert "cache_file" not in def_cfg["experimental"]

    def test_clash_yaml_geox_mrs_dns_and_apple_bypass(self):
        """Test Clash/Mihomo YAML includes geox-url, .mrs rule-providers, split DNS, and Apple bypass."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "vpn.example.com"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pbk1", "short_id": "01"},
                "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs"},
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd"}

        yaml_cdn = sub_server.build_clash_yaml(manifest, user)
        assert "geodata-mode: true" in yaml_cdn
        assert "geox-url:" in yaml_cdn
        assert "geoip:" in yaml_cdn and "geosite:" in yaml_cdn and "mmdb:" in yaml_cdn
        assert "rule-providers:" in yaml_cdn
        assert "format: mrs" in yaml_cdn
        assert "geosite-ru:" in yaml_cdn
        assert "geoip-ru:" in yaml_cdn
        assert "RULE-SET,geosite-ru,DIRECT" in yaml_cdn
        assert "RULE-SET,geoip-ru,DIRECT" in yaml_cdn
        assert "DOMAIN,captive.apple.com,DIRECT" in yaml_cdn
        assert "DOMAIN-SUFFIX,push.apple.com,DIRECT" in yaml_cdn
        assert "nameserver-policy:" in yaml_cdn
        assert "https://dns.yandex.ru/dns-query" in yaml_cdn
        assert "AUTO-FASTEST" in yaml_cdn and "FALLBACK" in yaml_cdn and "PROXY" in yaml_cdn

        # Public base_url switches geo/rule-provider URLs to self-hosted /sub/geo/...
        yaml_self = sub_server.build_clash_yaml(manifest, user, base_url="https://sub.example.com/sub/tok123")
        assert "https://sub.example.com/sub/geo/geoip-lite.dat" in yaml_self
        assert "https://sub.example.com/sub/geo/geosite.dat" in yaml_self
        assert "https://sub.example.com/sub/geo/country-lite.mmdb" in yaml_self
        assert "https://sub.example.com/sub/geo/geosite-ru.mrs" in yaml_self
        assert "https://sub.example.com/sub/geo/geoip-ru.mrs" in yaml_self

        # Shadowrocket & Happ include Apple bypasses and RU fallback
        sr_conf = sub_server.build_shadowrocket_conf(manifest, user, base_url="https://sub.example.com/sub/tok123")
        assert "push.apple.com" in sr_conf
        assert "GEOIP,RU,DIRECT" in sr_conf

        happ_routing = sub_server.build_happ_routing_json()
        assert "domain:captive.apple.com" in happ_routing["DirectSites"]
        assert "domain:push.apple.com" in happ_routing["DirectSites"]

    def test_geo_asset_endpoint_and_singbox_base_url(self, tmp_path, monkeypatch):
        """Test /sub/geo/<filename> cache/fetch/stale/HEAD/302-fallback and sing-box base_url wiring."""
        import http.client
        import importlib.util
        import socket
        from http.server import BaseHTTPRequestHandler, HTTPServer

        sub_server_path = REPO_ROOT / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        vpn_dir = tmp_path / "vpn"
        geo_cache = vpn_dir / "geo-cache"
        geo_cache.mkdir(parents=True)
        seeded_bytes = b"\x00MRS_TEST_BYTES_1234\xff"
        (geo_cache / "geosite-ru.mrs").write_bytes(seeded_bytes)

        # Find an unused local port to simulate unreachable upstream CDN
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]

        unreachable_url = f"http://127.0.0.1:{dead_port}/geoip-ru.srs"
        monkeypatch.setitem(sub_server.GEO_ASSET_SOURCES, "geoip-ru.srs", unreachable_url)

        # Stale cache (> ttl_seconds) with unreachable upstream -> serves stale bytes (200)
        stale_bytes = b"\x01STALE_MRS_BYTES_999\xfe"
        stale_file = geo_cache / "geoip-ru.mrs"
        stale_file.write_bytes(stale_bytes)
        old_ts = time.time() - 100000
        os.utime(stale_file, (old_ts, old_ts))
        unreachable_mrs_url = f"http://127.0.0.1:{dead_port}/geoip-ru.mrs"
        monkeypatch.setitem(sub_server.GEO_ASSET_SOURCES, "geoip-ru.mrs", unreachable_mrs_url)

        # Local upstream HTTP server to test successful 200 fetch + atomic cache write
        upstream_bytes = b"SRS_UPSTREAM_PAYLOAD_999"
        upstream_hits = []

        class _FakeCDNHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                upstream_hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", str(len(upstream_bytes)))
                self.end_headers()
                self.wfile.write(upstream_bytes)

        upstream_srv = HTTPServer(("127.0.0.1", 0), _FakeCDNHandler)
        upstream_port = upstream_srv.server_address[1]
        upstream_thread = threading.Thread(target=upstream_srv.serve_forever, daemon=True)
        upstream_thread.start()
        monkeypatch.setitem(
            sub_server.GEO_ASSET_SOURCES,
            "geosite-category-ru.srs",
            f"http://127.0.0.1:{upstream_port}/category-ru.srs",
        )

        httpd = sub_server.SubServer(("127.0.0.1", 0), sub_server.SubscriptionHandler, str(vpn_dir))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        def raw_head(req_path):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(f"HEAD {req_path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii"))
                chunks = []
                while True:
                    buf = sock.recv(4096)
                    if not buf:
                        break
                    chunks.append(buf)
                raw = b"".join(chunks)
            head_raw, _, body_raw = raw.partition(b"\r\n\r\n")
            lines = head_raw.decode("latin-1").split("\r\n")
            status_code = int(lines[0].split()[1])
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            return status_code, hdrs, body_raw

        try:
            # 1. Pre-seeded cache hit -> 200 OK, Cache-Control, exact bytes
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/sub/geo/geosite-ru.mrs")
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200
            assert resp.getheader("Cache-Control") == "public, max-age=3600"
            assert body == seeded_bytes
            conn.close()

            # 2. Unknown / traversal paths -> 404 (with Content-Length: 10 on /sub/geo/<unknown>)
            for bad_path in ("/sub/geo/../etc/passwd", "/sub/geo/evil.exe", "/sub/geo/unknown.mrs"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", bad_path)
                resp = conn.getresponse()
                err_body = resp.read()
                assert resp.status == 404, f"Expected 404 for {bad_path}, got {resp.status}"
                if ".." not in bad_path:
                    assert resp.getheader("Content-Length") == str(len(err_body)) == "10"
                conn.close()

            # 3. Unit get_or_fetch_geo_asset() offline fallback & HTTP 302 redirect on cache miss
            data, fallback_url = sub_server.get_or_fetch_geo_asset(str(vpn_dir), "geoip-ru.srs")
            assert data is None
            assert fallback_url == unreachable_url

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/sub/geo/geoip-ru.srs")
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 302
            assert resp.getheader("Location") == unreachable_url
            conn.close()

            # 4. Successful upstream 200 fetch -> atomic cache populate & served from cache after upstream stops
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/sub/geo/geosite-category-ru.srs")
            resp = conn.getresponse()
            fetched_body = resp.read()
            assert resp.status == 200
            assert resp.getheader("Cache-Control") == "public, max-age=3600"
            assert fetched_body == upstream_bytes
            conn.close()
            assert len(upstream_hits) == 1
            assert (geo_cache / "geosite-category-ru.srs").read_bytes() == upstream_bytes
            assert list(geo_cache.glob("*.tmp")) == []

            upstream_srv.shutdown()
            upstream_srv.server_close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/sub/geo/geosite-category-ru.srs")
            resp = conn.getresponse()
            cached_body = resp.read()
            assert resp.status == 200
            assert cached_body == upstream_bytes
            conn.close()
            assert len(upstream_hits) == 1

            # 5. Stale cache fallback when upstream is unreachable -> returns stale bytes (200)
            unit_stale, unit_fb = sub_server.get_or_fetch_geo_asset(str(vpn_dir), "geoip-ru.mrs")
            assert unit_stale == stale_bytes
            assert unit_fb == unreachable_mrs_url

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/sub/geo/geoip-ru.mrs")
            resp = conn.getresponse()
            stale_http_body = resp.read()
            assert resp.status == 200
            assert stale_http_body == stale_bytes
            conn.close()

            # 6. HEAD /sub/geo/<filename> on 200, 302, 404 returns headers with empty body
            h_status, h_hdrs, h_body = raw_head("/sub/geo/geosite-ru.mrs")
            assert h_status == 200
            assert h_hdrs.get("content-length") == str(len(seeded_bytes))
            assert h_hdrs.get("cache-control") == "public, max-age=3600"
            assert h_body == b""

            h_status, h_hdrs, h_body = raw_head("/sub/geo/geoip-ru.srs")
            assert h_status == 302
            assert h_hdrs.get("location") == unreachable_url
            assert h_body == b""

            h_status, h_hdrs, h_body = raw_head("/sub/geo/unknown.mrs")
            assert h_status == 404
            assert h_hdrs.get("content-length") == "10"
            assert h_body == b""
        finally:
            try:
                upstream_srv.shutdown()
                upstream_srv.server_close()
            except Exception:
                pass
            httpd.shutdown()
            httpd.server_close()

        # 7. build_singbox_json rule_set URL wiring
        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "vpn.example.com"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443, "sni": "gateway.icloud.com", "public_key": "pbk1", "short_id": "01"},
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd"}

        ios_cfg = json.loads(
            sub_server.build_singbox_json(manifest, user, profile="ios", base_url="https://sub.example.com/sub/tok")
        )
        ios_rs = {rs["tag"]: rs["url"] for rs in ios_cfg["route"]["rule_set"]}
        assert ios_rs["geosite-ru"] == "https://sub.example.com/sub/geo/geosite-category-ru.srs"
        assert ios_rs["geoip-ru"] == "https://sub.example.com/sub/geo/geoip-ru.srs"

        def_cfg = json.loads(sub_server.build_singbox_json(manifest, user))
        def_rs = {rs["tag"]: rs["url"] for rs in def_cfg["route"]["rule_set"]}
        assert "raw.githubusercontent.com" in def_rs["geosite-ru"]
        assert "raw.githubusercontent.com" in def_rs["geoip-ru"]

    def test_dashboard_html_apple_ru_tiers_and_deeplinks(self):
        """Test dashboard organizes clients into RU App Store/TestFlight, Foreign Apple ID, and macOS tiers."""
        import importlib.util
        from pathlib import Path

        sub_server_path = Path(__file__).resolve().parent.parent / "scripts" / "sub-server.py"
        spec = importlib.util.spec_from_file_location("sub_server", sub_server_path)
        sub_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_server)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "sub.example.com"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443, "public_key": "k", "short_id": "1"},
                "hysteria2": {"enabled": True, "port": 443, "obfs_password": "obfs"},
            },
        }
        user = {"name": "alice", "uuid": "11111111-2222-3333-4444-555555555555", "password": "pwd", "sub_token": "tok123"}
        html_out = sub_server.build_dashboard_html(manifest, user, base_url="https://sub.example.com/sub/tok123")

        # RU App Store / TestFlight section
        assert "Karing" in html_out
        assert "karing://install-config?url=" in html_out
        assert "Clash Mi" in html_out
        assert "TestFlight" in html_out

        # Foreign Apple ID section & instructions
        assert "Shadowrocket" in html_out
        assert "shadowrocket://config/add/" in html_out
        assert "Happ" in html_out
        assert "happ://add/" in html_out
        assert "sing-box (SFI)" in html_out or "SFI" in html_out
        assert "format%3Dsfi" in html_out or "format=sfi" in html_out

        # macOS section
        assert "Clash Verge Rev" in html_out
        assert "Mihomo Party" in html_out
        assert "format%3Dsfm" in html_out or "format=sfm" in html_out

        # Legacy AmneziaWG warning + preserved Web Dashboard block
        assert "legacy" in html_out.lower() or "устарев" in html_out.lower()
        assert "http://127.0.0.1:9090/ui" in html_out
