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
    base_env["SKIP_ROOT_CHECK"] = "1"
    base_env["SKIP_DOCKER_INSTALL"] = "1"
    base_env["SKIP_CONTAINER_START"] = "1"
    base_env["SKIP_ASSERTIONS"] = "1"
    if env:
        base_env.update(env)
    res = subprocess.run(
        [BASH_EXE, "-c", " ".join(cmd_args)],
        cwd=cwd or str(REPO_ROOT),
        env=base_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return res


def test_adguard_home_template_structure():
    template_path = REPO_ROOT / "templates" / "AdGuardHome.yaml.template"
    assert template_path.exists(), "AdGuardHome.yaml.template must exist in templates/"
    content = template_path.read_text(encoding="utf-8")

    assert "bind_port: 3000" in content
    assert "port: 53" in content
    assert "127.0.0.1" in content
    assert "10.8.0.1" in content or "10.16.0.1" in content
    assert "[/ru/]77.88.8.8" in content
    assert "[/su/]77.88.8.8" in content
    assert "[/xn--p1ai/]77.88.8.8" in content
    assert "tls://dns9.quad9.net" in content
    assert "https://1.1.1.1/dns-query" in content
    assert "edns_client_subnet:" in content
    assert "cache_optimistic: true" in content
    assert "dnssec: true" in content
    assert "__ADGUARD_PASSWORD_HASH__" in content


def test_docker_compose_and_caddy_doh():
    compose_path = REPO_ROOT / "templates" / "docker-compose.yml"
    caddy_path = REPO_ROOT / "templates" / "Caddyfile"
    assert compose_path.exists()
    assert caddy_path.exists()

    compose_text = compose_path.read_text(encoding="utf-8")
    assert "adguardhome:" in compose_text
    assert "image: adguard/adguardhome:latest" in compose_text
    assert "adguard" in compose_text

    caddy_text = caddy_path.read_text(encoding="utf-8")
    assert ("reverse_proxy /dns-query* host.docker.internal:3000" in caddy_text or "reverse_proxy /dns-query* 127.0.0.1:3000" in caddy_text)
    assert ("reverse_proxy /adguard/* host.docker.internal:3000" in caddy_text or "reverse_proxy /adguard/* 127.0.0.1:3000" in caddy_text)


def test_install_script_with_enable_adguard(tmp_path):
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

    vpn_dir = tmp_path / "vpn"
    bin_dir = tmp_path / "bin"

    env = {
        "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
        "VPN_DIR": str(vpn_dir).replace("\\", "/"),
        "BIN_DIR": str(bin_dir).replace("\\", "/"),
        "SERVER_IP": "82.146.63.67",
        "VPN_DOMAIN": "vpn.example.com",
    }

    res = run_bash_cmd(["scripts/install.sh", "--enable-adguard"], env=env)
    assert res.returncode == 0, f"Installer failed with output: {res.stdout}\n{res.stderr}"

    manifest_path = vpn_dir / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert "adguard" in manifest
    adguard = manifest["adguard"]
    assert adguard["enabled"] is True
    assert adguard["username"] == "admin"
    assert len(adguard["password"]) > 6
    assert "dns-query" in adguard["doh_url"]

    adguard_conf = vpn_dir / "adguard" / "conf" / "AdGuardHome.yaml"
    assert adguard_conf.exists()
    conf_text = adguard_conf.read_text(encoding="utf-8")
    assert "__ADGUARD_PASSWORD_HASH__" not in conf_text
    assert "$2" in conf_text


def test_sub_server_adguard_integration(tmp_path):
    sub_script = REPO_ROOT / "scripts" / "sub-server.py"
    vpn_dir = tmp_path / "vpn_sub"
    vpn_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "node_uuid": "11111111-2222-3333-4444-555555555555",
        "server": {"ipv4": "82.146.63.67", "domain": "vpn.example.com"},
        "protocols": {
            "vless_reality": {
                "enabled": True,
                "port": 443,
                "sni": "vpn.example.com",
                "public_key": "pub123",
                "short_id": "short123",
            },
            "amneziawg": {
                "enabled": True,
                "port": 48291,
                "public_key": "awg_server_pub",
                "jc": 4,
                "jmin": 40,
                "jmax": 70,
                "s1": 20,
                "s2": 40,
                "h1": 100,
                "h2": 200,
                "h3": 300,
                "h4": 400,
            },
        },
        "adguard": {
            "enabled": True,
            "doh_url": "https://vpn.example.com/dns-query",
            "tunnel_url": "http://10.8.0.1:3000",
        },
    }
    (vpn_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    user_obj = {
        "id": "u-1",
        "name": "alice",
        "status": "active",
        "token": "tok123",
        "devices": {
            "device-1": {
                "ip": "10.8.1.2",
                "private_key": "client_priv",
                "public_key": "client_pub",
            }
        },
    }
    (vpn_dir / "users.json").write_text(json.dumps([user_obj]), encoding="utf-8")

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import importlib.util

    spec = importlib.util.spec_from_file_location("sub_server", str(sub_script))
    sub_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sub_module)

    # 1. Test Sing-box JSON output
    sb_json_raw = sub_module.build_singbox_json(
        manifest, user_obj, vpn_dir=str(vpn_dir)
    )
    sb_cfg = json.loads(sb_json_raw)
    remote_dns = [
        s for s in sb_cfg.get("dns", {}).get("servers", []) if s.get("tag") == "dns-remote"
    ]
    assert len(remote_dns) > 0
    assert remote_dns[0]["server"] == "vpn.example.com"
    assert remote_dns[0]["path"] == "/dns-query"

    # 2. Test Amnezia WireGuard conf output
    awg_conf = sub_module.build_awg_conf(manifest, user_obj, vpn_dir=str(vpn_dir), target_device="device-1")
    assert "DNS = 10.8.0.1, 77.88.8.8" in awg_conf


def test_vpn_adguard_cli_dispatch(tmp_path):
    vpn_dir = tmp_path / "vpn_cli"
    vpn_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "server": {"ipv4": "82.146.63.67", "domain": "vpn.example.com"},
        "adguard": {
            "enabled": True,
            "web_url": "http://127.0.0.1:3000",
            "tunnel_url": "http://10.8.0.1:3000",
            "doh_url": "https://vpn.example.com/dns-query",
            "username": "admin",
            "password": "secret_password_123",
        },
    }
    (vpn_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    env = {"VPN_DIR": str(vpn_dir).replace("\\", "/")}
    res = run_bash_cmd(["bin/vpn", "adguard"], env=env)
    assert res.returncode == 0
    assert "AdGuard Home" in res.stdout
    assert "secret_password_123" in res.stdout
    assert "http://10.8.0.1:3000" in res.stdout
    assert "https://vpn.example.com/dns-query" in res.stdout


def test_doctor_adguard_checks(tmp_path):
    vpn_dir = tmp_path / "vpn_doc"
    vpn_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "protocols": {
            "vless_reality": {"enabled": True},
            "hysteria2": {"enabled": True},
        },
        "adguard": {
            "enabled": True,
            "doh_url": "https://vpn.example.com/dns-query",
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
    assert "AdGuard Home Service" in checks


def test_adguard_filtering_toggle_cli(tmp_path):
    vpn_dir = tmp_path / "vpn_filt_cli"
    conf_dir = vpn_dir / "adguard" / "conf"
    conf_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "server": {"ipv4": "82.146.63.67", "domain": "vpn.example.com"},
        "dns": {"engine": "adguard", "filtering": True},
        "adguard": {
            "enabled": True,
            "filtering": True,
            "web_url": "http://127.0.0.1:3000",
            "tunnel_url": "http://10.8.0.1:3000",
            "doh_url": "https://vpn.example.com/dns-query",
            "username": "admin",
            "password": "pwd",
        },
    }
    manifest_path = vpn_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    adg_conf = conf_dir / "AdGuardHome.yaml"
    adg_conf.write_text("filtering:\n  protection_enabled: true\n", encoding="utf-8")

    env = {"VPN_DIR": str(vpn_dir).replace("\\", "/")}

    # 1. Disable filtering
    res_off = run_bash_cmd(["bin/vpn", "adguard", "filtering", "off"], env=env)
    assert res_off.returncode == 0
    assert "disabled" in res_off.stdout.lower()

    conf_text = adg_conf.read_text(encoding="utf-8")
    assert "protection_enabled: false" in conf_text
    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert m_data["adguard"]["filtering"] is False
    assert m_data["dns"]["filtering"] is False

    # 2. Enable filtering
    res_on = run_bash_cmd(["bin/vpn", "adguard", "filtering", "on"], env=env)
    assert res_on.returncode == 0
    assert "enabled" in res_on.stdout.lower()

    conf_text = adg_conf.read_text(encoding="utf-8")
    assert "protection_enabled: true" in conf_text
    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert m_data["adguard"]["filtering"] is True
    assert m_data["dns"]["filtering"] is True


def test_installer_with_no_filter_flag(tmp_path):
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

    vpn_dir = tmp_path / "vpn_no_filt"
    bin_dir = tmp_path / "bin_no_filt"

    env = {
        "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
        "VPN_DIR": str(vpn_dir).replace("\\", "/"),
        "BIN_DIR": str(bin_dir).replace("\\", "/"),
        "SERVER_IP": "82.146.63.67",
        "VPN_DOMAIN": "vpn.example.com",
    }

    res = run_bash_cmd(["scripts/install.sh", "--enable-adguard", "--no-filter"], env=env)
    assert res.returncode == 0, f"Output: {res.stdout}\n{res.stderr}"

    manifest_path = vpn_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["adguard"]["filtering"] is False
    assert manifest["dns"]["filtering"] is False

    adg_conf = vpn_dir / "adguard" / "conf" / "AdGuardHome.yaml"
    conf_text = adg_conf.read_text(encoding="utf-8")
    assert "protection_enabled: false" in conf_text


def test_singbox_native_dns_engine(tmp_path):
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=ubuntu\nVERSION_ID=22.04\n")

    vpn_dir = tmp_path / "vpn_sb_dns"
    bin_dir = tmp_path / "bin_sb_dns"

    env = {
        "OS_RELEASE_FILE": str(os_release).replace("\\", "/"),
        "VPN_DIR": str(vpn_dir).replace("\\", "/"),
        "BIN_DIR": str(bin_dir).replace("\\", "/"),
        "SERVER_IP": "82.146.63.67",
        "VPN_DOMAIN": "vpn.example.com",
    }

    # Run default install without --enable-adguard
    res = run_bash_cmd(["scripts/install.sh"], env=env)
    assert res.returncode == 0, f"Output: {res.stdout}\n{res.stderr}"

    manifest_path = vpn_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest.get("dns", {}).get("engine") == "singbox"
    assert manifest.get("adguard", {}).get("enabled") is False

    # Check sing-box config.json has dns-in
    config_path = vpn_dir / "config.json"
    assert config_path.exists()
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    dns_in = [i for i in cfg.get("inbounds", []) if i.get("type") == "dns"]
    assert len(dns_in) > 0
    assert dns_in[0]["listen_port"] == 53

    # Check doctor output
    doctor_script = REPO_ROOT / "scripts" / "doctor.py"
    res_doc = subprocess.run(
        [sys.executable, str(doctor_script), "--vpn-dir", str(vpn_dir), "--json"],
        capture_output=True,
        text=True,
    )
    assert res_doc.returncode in (0, 1)
    doc_data = json.loads(res_doc.stdout)
    checks = {c["name"]: c for c in doc_data["checks"]}
    assert "Sing-Box DNS Engine" in checks
    assert checks["Sing-Box DNS Engine"]["status"] == "OK"
