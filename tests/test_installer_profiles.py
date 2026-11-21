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

class TestInstallerProfiles:
    """Automated tests for modular installer profiles (singbox-adguard, full, singbox-only)."""

    def test_docker_compose_profiles_structure(self):
        compose_path = REPO_ROOT / "templates" / "docker-compose.yml"
        assert compose_path.exists()
        content = compose_path.read_text(encoding="utf-8")

        # Core services have no profile restrictor
        assert "container_name: sing-box-vpn" in content
        assert "container_name: caddy-decoy" in content
        assert "container_name: vpn-sub-server" in content

        # AmneziaWG has amnezia / full profile
        assert "amneziawg:" in content
        assert "amnezia" in content

        # MTProto has mtproto / full profile
        assert "mtproto:" in content
        assert "mtproto" in content

        # AdGuard Home has adguard / singbox-adguard profile
        assert "adguardhome:" in content
        assert "adguard" in content
        assert "singbox-adguard" in content

    def test_profile_singbox_adguard_installation(self, tmp_path):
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
        res = run_bash_cmd(
            [f'"{str(install_sh).replace(chr(92), "/")}"', "--profile", "singbox-adguard"],
            env=env,
        )
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        # 1. Verify Manifest JSON
        manifest_file = vpn_dir / "manifest.json"
        assert manifest_file.exists()
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)

        assert mf["protocols"]["amneziawg"]["enabled"] is False
        assert mf["protocols"]["mtproto"]["enabled"] is False
        assert mf["protocols"]["vless_reality"]["enabled"] is True
        assert mf["protocols"]["hysteria2"]["enabled"] is True
        assert mf["protocols"]["tuic"]["enabled"] is True
        assert mf["protocols"]["shadowtls"]["enabled"] is True
        assert mf["adguard"]["enabled"] is True
        assert mf["dns"]["engine"] == "adguard"

        # 2. Verify AmneziaWG config was NOT generated
        awg_conf = vpn_dir / "awg" / "awg0.conf"
        assert not awg_conf.exists()

        # 3. Verify AdGuard Home configuration was generated
        adguard_conf = vpn_dir / "adguard" / "conf" / "AdGuardHome.yaml"
        assert adguard_conf.exists()
        adg_content = adguard_conf.read_text(encoding="utf-8")
        assert "77.88.8.8" in adg_content
        assert "10.8.0.1" not in adg_content

        # 4. Verify sing-box config points to AdGuard DNS upstream
        sb_cfg_file = vpn_dir / "config.json"
        assert sb_cfg_file.exists()
        with open(sb_cfg_file, "r", encoding="utf-8") as f:
            sb_cfg = json.load(f)

        dns_servers = sb_cfg.get("dns", {}).get("servers", [])
        adg_server = next((s for s in dns_servers if s.get("tag") == "dns-adguard"), None)
        assert adg_server is not None
        assert adg_server.get("server") == "127.0.0.1"
        assert adg_server.get("server_port") == 53
        assert sb_cfg.get("dns", {}).get("final") == "dns-adguard"

        # 5. Verify COMPOSE_PROFILES in .env
        env_file = vpn_dir / ".env"
        assert env_file.exists()
        env_text = env_file.read_text(encoding="utf-8")
        assert "COMPOSE_PROFILES=" in env_text
        assert "adguard" in env_text
        assert "amnezia" not in env_text
        assert "mtproto" not in env_text

    def test_profile_singbox_only_installation(self, tmp_path):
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
            "VPN_DOMAIN": "node5.example.com",
            "SERVER_IP": "198.51.100.5",
        }

        install_sh = REPO_ROOT / "scripts" / "install.sh"
        res = run_bash_cmd(
            [f'"{str(install_sh).replace(chr(92), "/")}"', "--profile", "singbox-only"],
            env=env,
        )
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        manifest_file = vpn_dir / "manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)

        assert mf["protocols"]["amneziawg"]["enabled"] is False
        assert mf["protocols"]["mtproto"]["enabled"] is False
        assert mf["adguard"]["enabled"] is False
        assert mf["dns"]["engine"] == "singbox"

        awg_conf = vpn_dir / "awg" / "awg0.conf"
        assert not awg_conf.exists()

        adguard_conf = vpn_dir / "adguard" / "conf" / "AdGuardHome.yaml"
        assert not adguard_conf.exists()

    def test_fine_grained_without_flags(self, tmp_path):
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
            "SERVER_IP": "198.51.100.6",
        }

        install_sh = REPO_ROOT / "scripts" / "install.sh"
        res = run_bash_cmd(
            [f'"{str(install_sh).replace(chr(92), "/")}"', "--without-amnezia", "--without-mtproto", "--enable-adguard"],
            env=env,
        )
        assert res.returncode == 0, f"Install failed:\n{res.stdout}\n{res.stderr}"

        manifest_file = vpn_dir / "manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            mf = json.load(f)

        assert mf["protocols"]["amneziawg"]["enabled"] is False
        assert mf["protocols"]["mtproto"]["enabled"] is False
        assert mf["adguard"]["enabled"] is True

    def test_doctor_dynamic_checks_for_singbox_adguard(self, tmp_path, monkeypatch):
        # Prepare a mock environment with singbox-adguard manifest
        vpn_dir = tmp_path / "opt" / "vpn-installer"
        vpn_dir.mkdir(parents=True)
        certs_dir = vpn_dir / "certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "fullchain.pem").write_text("dummy cert")
        (certs_dir / "privkey.pem").write_text("dummy key")

        manifest = {
            "version": "1.0.0",
            "node_uuid": "test-uuid-singbox",
            "server": {"ipv4": "1.2.3.4", "domain": "vpn.test"},
            "protocols": {
                "vless_reality": {"enabled": True, "port": 443},
                "hysteria2": {"enabled": True, "port": 443},
                "tuic": {"enabled": True, "port": 8443},
                "shadowtls": {"enabled": True, "port": 2083},
                "mtproto": {"enabled": False, "port": 8443},
                "amneziawg": {"enabled": False, "port": 48291}
            },
            "dns": {"engine": "adguard", "filtering": True},
            "adguard": {"enabled": True, "doh_url": "https://vpn.test/dns-query"}
        }
        (vpn_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
        (vpn_dir / "config.json").write_text(json.dumps({"inbounds": [{"type": "vless"}]}))

        import importlib.util
        doctor_path = REPO_ROOT / "scripts" / "doctor.py"
        spec = importlib.util.spec_from_file_location("doctor", str(doctor_path))
        doc_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(doc_mod)

        # Mock run_cmd to simulate sing-box-vpn, caddy-decoy, adguardhome running
        def mock_run_cmd(cmd):
            if "docker ps" in cmd:
                return 0, "'sing-box-vpn|Up 10m'\n'caddy-decoy|Up 10m'\n'adguardhome|Up 10m'", ""
            if "ss -tulpn" in cmd:
                return 0, "tcp :80 \ntcp :443 \nudp :443 \nudp :8443 \ntcp :2083 \nudp :53 \ntcp :53 \ntcp :853 ", ""
            if "sysctl" in cmd:
                return 0, "1", ""
            if "iptables" in cmd:
                return 0, "20000:30000", ""
            return 0, "", ""

        monkeypatch.setattr(doc_mod, "run_cmd", mock_run_cmd)

        res = doc_mod.check_doctor(vpn_dir=str(vpn_dir))
        assert res["status"] == "HEALTHY", f"Expected HEALTHY, got: {res}"

        # Ensure no FAIL results
        failures = [c for c in res["checks"] if c["status"] == "FAIL"]
        assert len(failures) == 0, f"Unexpected failures: {failures}"

        # Verify amneziawg and mtproto-proxy were not required containers
        container_names = [c["name"] for c in res["checks"] if c["category"] == "Containers"]
        assert "Container sing-box-vpn" in container_names
        assert "Container caddy-decoy" in container_names
        assert "Container adguardhome" in container_names
        assert "Container amneziawg" not in container_names
        assert "Container mtproto-proxy" not in container_names
