import json
import os
import shutil
import subprocess
import sys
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


def run_bash_cmd(cmd_args, env=None, cwd=None):
    base_env = os.environ.copy()
    base_env["SERVER_IP"] = "127.0.0.1"
    if env:
        base_env.update(env)
    return subprocess.run(
        [BASH_EXE, "-c", " ".join(cmd_args)],
        cwd=cwd or str(REPO_ROOT),
        env=base_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class TestSmartWarpAndFailover:
    """Automated tests for Smart WARP egress, failover, redundant split-DNS, and BitTorrent policy."""

    def test_warp_profile_ai_default(self, tmp_path):
        """Verify WARP_PROFILE=ai routes AI to warp-failover, connectivity checks to direct, and final to direct."""
        os_release = tmp_path / "os-release"
        os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

        vpn_dir = tmp_path / "opt" / "vpn-installer"
        bin_dir = tmp_path / "usr" / "local" / "bin"
        vpn_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)

        env = {
            "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
            "VPN_DIR": str(vpn_dir).replace("\\", "/"),
            "BIN_DIR": str(bin_dir).replace("\\", "/"),
            "SKIP_ROOT_CHECK": "1",
            "SKIP_OS_CHECK": "1",
            "SKIP_DOCKER_INSTALL": "1",
            "SKIP_CONTAINER_START": "1",
            "SKIP_FIREWALL": "1",
            "SKIP_BASELINE": "1",
            "VPN_DOMAIN": "node4.example.com",
            "SERVER_IP": "198.51.100.4",
            "WARP_PROFILE": "ai",
        }

        install_sh = (REPO_ROOT / "scripts" / "install.sh").as_posix()
        res = run_bash_cmd([f'bash "{install_sh}"'], env=env)
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        # 1. Verify Manifest JSON
        manifest_file = vpn_dir / "manifest.json"
        assert manifest_file.exists()
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)

        assert mf["protocols"]["warp"]["enabled"] is True
        assert mf["protocols"]["warp"]["profile"] == "ai"
        assert mf["security"]["block_torrents"] is True

        # 2. Verify config.json structure
        cfg_file = vpn_dir / "config.json"
        assert cfg_file.exists()
        with open(cfg_file, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        # Endpoints & Outbounds
        assert any(ep.get("tag") == "warp-out" for ep in cfg.get("endpoints", []))
        failover_ob = next((ob for ob in cfg.get("outbounds", []) if ob.get("tag") == "warp-failover"), None)
        assert failover_ob is not None
        assert failover_ob.get("type") == "urltest"
        assert failover_ob.get("outbounds") == ["warp-out", "direct"]
        assert "openai.com" in failover_ob.get("url", "")

        rules = cfg.get("route", {}).get("rules", [])
        # Check connectivity checks map to direct
        conn_rule = next((r for r in rules if "connectivitycheck.gstatic.com" in r.get("domain", [])), None)
        assert conn_rule is not None
        assert conn_rule.get("outbound") == "direct"

        # Check AI rules map to warp-failover
        ai_rule = next((r for r in rules if "geosite-openai" in r.get("rule_set", [])), None)
        assert ai_rule is not None
        assert ai_rule.get("outbound") == "warp-failover"

        # Check Google general map to direct
        google_rule = next((r for r in rules if r.get("rule_set") == ["geosite-google"]), None)
        assert google_rule is not None
        assert google_rule.get("outbound") == "direct"

        # Check final route is direct
        assert cfg.get("route", {}).get("final") == "direct"

        # Check BitTorrent is blocked
        bt_rule = next((r for r in rules if r.get("protocol") == "bittorrent"), None)
        assert bt_rule is not None
        assert bt_rule.get("outbound") == "block"

    def test_warp_profile_full(self, tmp_path):
        """Verify WARP_PROFILE=full routes final traffic to warp-failover while keeping connectivity checks on direct."""
        os_release = tmp_path / "os-release"
        os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

        vpn_dir = tmp_path / "opt" / "vpn-installer"
        bin_dir = tmp_path / "usr" / "local" / "bin"
        vpn_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)

        env = {
            "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
            "VPN_DIR": str(vpn_dir).replace("\\", "/"),
            "BIN_DIR": str(bin_dir).replace("\\", "/"),
            "SKIP_ROOT_CHECK": "1",
            "SKIP_OS_CHECK": "1",
            "SKIP_DOCKER_INSTALL": "1",
            "SKIP_CONTAINER_START": "1",
            "SKIP_FIREWALL": "1",
            "SKIP_BASELINE": "1",
            "VPN_DOMAIN": "node4.example.com",
            "SERVER_IP": "198.51.100.4",
            "WARP_PROFILE": "full",
        }

        install_sh = REPO_ROOT / "scripts" / "install.sh"
        res = run_bash_cmd([f'"{str(install_sh).replace(chr(92), "/")}"', "--warp-profile", "full"], env=env)
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        manifest_file = vpn_dir / "manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)
        assert mf["protocols"]["warp"]["profile"] == "full"

        cfg_file = vpn_dir / "config.json"
        with open(cfg_file, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        assert cfg.get("route", {}).get("final") == "warp-failover"
        rules = cfg.get("route", {}).get("rules", [])
        conn_rule = next((r for r in rules if "connectivitycheck.gstatic.com" in r.get("domain", [])), None)
        assert conn_rule is not None
        assert conn_rule.get("outbound") == "direct"

    def test_warp_profile_disabled(self, tmp_path):
        """Verify WARP_PROFILE=disabled completely removes warp-out and warp-failover."""
        os_release = tmp_path / "os-release"
        os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

        vpn_dir = tmp_path / "opt" / "vpn-installer"
        bin_dir = tmp_path / "usr" / "local" / "bin"
        vpn_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)

        env = {
            "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
            "VPN_DIR": str(vpn_dir).replace("\\", "/"),
            "BIN_DIR": str(bin_dir).replace("\\", "/"),
            "SKIP_ROOT_CHECK": "1",
            "SKIP_OS_CHECK": "1",
            "SKIP_DOCKER_INSTALL": "1",
            "SKIP_CONTAINER_START": "1",
            "SKIP_FIREWALL": "1",
            "SKIP_BASELINE": "1",
            "VPN_DOMAIN": "node4.example.com",
            "SERVER_IP": "198.51.100.4",
        }

        install_sh = REPO_ROOT / "scripts" / "install.sh"
        res = run_bash_cmd([f'"{str(install_sh).replace(chr(92), "/")}"', "--without-warp"], env=env)
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        manifest_file = vpn_dir / "manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)
        assert mf["protocols"]["warp"]["enabled"] is False

        cfg_file = vpn_dir / "config.json"
        with open(cfg_file, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        assert not any(ep.get("tag") == "warp-out" for ep in cfg.get("endpoints", []))
        assert not any(ob.get("tag") == "warp-failover" for ob in cfg.get("outbounds", []))
        assert cfg.get("route", {}).get("final") == "direct"
        # No rules should map to warp-failover
        assert not any(r.get("outbound") == "warp-failover" for r in cfg.get("route", {}).get("rules", []))

    def test_bittorrent_cli_toggle(self, tmp_path):
        """Verify bin/vpn torrent allow and block update manifest, config.json, and enforce direct egress."""
        vpn_dir = tmp_path / "vpn_bt"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "protocols": {"warp": {"profile": "ai", "enabled": True}},
            "security": {"block_torrents": True},
        }
        (vpn_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        config = {
            "route": {
                "rules": [
                    {"protocol": "bittorrent", "outbound": "block"}
                ],
                "final": "direct"
            }
        }
        (vpn_dir / "config.json").write_text(json.dumps(config), encoding="utf-8")

        env = {"VPN_DIR": str(vpn_dir).replace("\\", "/")}

        # 1. Check initial status
        res = run_bash_cmd(["bin/vpn", "torrent", "status"], env=env)
        assert "Blocked" in res.stdout

        # 2. Allow torrents
        res = run_bash_cmd(["bin/vpn", "torrent", "allow"], env=env)
        assert res.returncode == 0
        assert "BitTorrent allowed" in res.stdout

        with open(vpn_dir / "manifest.json", "r", encoding="utf-8") as f:
            mf = json.load(f)
        assert mf["security"]["block_torrents"] is False

        with open(vpn_dir / "config.json", "r", encoding="utf-8") as f:
            cfg = json.load(f)
        bt_rule = next((r for r in cfg["route"]["rules"] if r.get("protocol") == "bittorrent"), None)
        assert bt_rule is not None
        # Must be direct, never warp!
        assert bt_rule["outbound"] == "direct"

        # 3. Block torrents
        res = run_bash_cmd(["bin/vpn", "torrent", "block"], env=env)
        assert res.returncode == 0
        assert "BitTorrent traffic is now blocked" in res.stdout

        with open(vpn_dir / "manifest.json", "r", encoding="utf-8") as f:
            mf = json.load(f)
        assert mf["security"]["block_torrents"] is True

        with open(vpn_dir / "config.json", "r", encoding="utf-8") as f:
            cfg = json.load(f)
        bt_rule = next((r for r in cfg["route"]["rules"] if r.get("protocol") == "bittorrent"), None)
        assert bt_rule is not None
        assert bt_rule["outbound"] == "block"

    def test_sub_server_fallback_doh(self):
        """Verify client subscription generator generates redundant fallback DoH and prefer_ipv4."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("sub_server", REPO_ROOT / "scripts" / "sub-server.py")
        sub_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sub_module)

        manifest = {
            "server": {"ipv4": "198.51.100.1", "domain": "node1.example.com"},
            "adguard": {"enabled": True},
            "protocols": {
                "vless_reality": {"enabled": True, "sni": "node1.example.com", "port": 443, "short_id": "1234"},
                "hysteria2": {"enabled": True, "port": 443},
            },
        }
        user_obj = {
            "name": "user1",
            "uuid": "11111111-1111-1111-1111-111111111111",
            "password": "pwd",
            "status": "active",
        }

        cfg_str = sub_module.build_singbox_json(manifest, user_obj)
        cfg = json.loads(cfg_str)

        dns_servers = cfg.get("dns", {}).get("servers", [])
        tags = [s.get("tag") for s in dns_servers]
        assert "dns-remote" in tags
        assert "dns-fallback" in tags
        assert "dns-direct" in tags

        fallback_srv = next(s for s in dns_servers if s.get("tag") == "dns-fallback")
        assert "dns9.quad9.net" in fallback_srv.get("server", "")

        assert cfg.get("dns", {}).get("strategy") == "prefer_ipv4"

    def test_doctor_warp_and_security_reporting(self, tmp_path):
        """Verify scripts/doctor.py inspects WARP egress and BitTorrent security policy."""
        vpn_dir = tmp_path / "vpn_doc_warp"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "protocols": {
                "vless_reality": {"enabled": True},
                "warp": {
                    "enabled": True,
                    "profile": "ai",
                    "server": "162.159.192.1",
                    "server_port": 2408,
                },
            },
            "security": {
                "block_torrents": True,
            },
        }
        (vpn_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        doctor_script = REPO_ROOT / "scripts" / "doctor.py"
        res = subprocess.run(
            [sys.executable, str(doctor_script), "--vpn-dir", str(vpn_dir), "--json"],
            capture_output=True,
            text=True,
        )
        assert res.returncode in (0, 1)
        data = json.loads(res.stdout)
        checks = {c["name"]: c for c in data["checks"]}
        assert "Cloudflare WARP" in checks
        assert "BitTorrent Policy" in checks
        assert "Blocked" in checks["BitTorrent Policy"]["message"]

    def test_warp_watchdog_rotation(self, tmp_path, monkeypatch):
        """Verify warp-watchdog rotates unresponsive endpoint to responsive candidate and updates config & manifest."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("warp_watchdog", REPO_ROOT / "scripts" / "warp-watchdog.py")
        watchdog_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(watchdog_mod)

        cfg_file = tmp_path / "config.json"
        manifest_file = tmp_path / "manifest.json"

        initial_config = {
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "warp-out",
                    "peers": [
                        {"address": "162.159.192.1", "port": 2408}
                    ]
                }
            ]
        }
        cfg_file.write_text(json.dumps(initial_config, indent=2), encoding="utf-8")

        initial_manifest = {
            "protocols": {
                "warp": {
                    "enabled": True,
                    "server": "162.159.192.1",
                    "server_port": 2408,
                }
            }
        }
        manifest_file.write_text(json.dumps(initial_manifest, indent=2), encoding="utf-8")

        monkeypatch.setattr(watchdog_mod, "CONFIG_PATH", str(cfg_file))
        monkeypatch.setattr(watchdog_mod, "MANIFEST_PATH", str(manifest_file))
        monkeypatch.setattr(watchdog_mod, "check_local_inbound_warp", lambda timeout=4: False)

        def mock_reachability(ip, port, timeout=1.0):
            # Only 162.159.193.1:2408 responds
            return (ip == "162.159.193.1" and port == 2408)

        monkeypatch.setattr(watchdog_mod, "check_udp_reachability", mock_reachability)

        # Mock docker subprocess
        monkeypatch.setattr(
            watchdog_mod.subprocess,
            "run",
            lambda cmd, capture_output=True: subprocess.CompletedProcess(cmd, 0, stdout="restarted", stderr=""),
        )

        with pytest.raises(SystemExit) as exc:
            watchdog_mod.main()
        assert exc.value.code == 0

        # Verify config was updated
        with open(cfg_file, "r", encoding="utf-8") as f:
            updated_cfg = json.load(f)
        peer = updated_cfg["endpoints"][0]["peers"][0]
        assert peer["address"] == "162.159.193.1"
        assert peer["port"] == 2408

        # Verify manifest was updated
        with open(manifest_file, "r", encoding="utf-8") as f:
            updated_mf = json.load(f)
        assert updated_mf["protocols"]["warp"]["server"] == "162.159.193.1"
        assert updated_mf["protocols"]["warp"]["server_port"] == 2408
