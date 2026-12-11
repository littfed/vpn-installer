import os
import sys
import json
import subprocess
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import importlib.util

spec = importlib.util.spec_from_file_location("image_check", REPO_ROOT / "scripts" / "image-check.py")
image_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image_check)


def test_extract_digest():
    raw_sha = "sha256:0788ffbddab2c68a99a2dd4780bbc50902f159af6f589df3ee74a8389d278279"
    repo_digest = f"ghcr.io/sagernet/sing-box@{raw_sha}"
    assert image_check.extract_digest(repo_digest) == raw_sha
    assert image_check.extract_digest(raw_sha) == raw_sha
    assert image_check.extract_digest("SHA256:" + "A" * 64) == "sha256:" + "a" * 64
    assert image_check.extract_digest("") == ""
    assert image_check.extract_digest(None) == ""
    assert image_check.extract_digest("sha256:short") == ""


def test_known_services_definition():
    services = {item["service"]: item for item in image_check.KNOWN_SERVICES}
    expected = ["sing-box", "mtproto", "caddy", "adguard", "amneziawg", "sub-server"]
    for s in expected:
        assert s in services
        item = services[s]
        assert "container" in item
        assert "image" in item
        assert "ver_cmd" in item
        assert callable(item["ver_parser"])


def test_version_parsers():
    services = {item["service"]: item for item in image_check.KNOWN_SERVICES}

    # sing-box
    sb_out = "sing-box version 1.14.4\nGo version go1.24.1"
    assert "1.14.4" in services["sing-box"]["ver_parser"](sb_out)

    # mtproto
    telemt_out = "telemt 3.5.17\ncommit abc"
    assert "3.5.17" in services["mtproto"]["ver_parser"](telemt_out)
    assert services["mtproto"]["ver_parser"]("") == "telemt"

    # caddy
    caddy_out = "v2.11.9 h1:12345\nother"
    assert services["caddy"]["ver_parser"](caddy_out) == "v2.11.9 h1:12345"

    # adguard
    adg_out = "AdGuard Home, version v0.107.80, channel release\n"
    assert "v0.107.80" in services["adguard"]["ver_parser"](adg_out)

    # amneziawg
    awg_out = "amneziawg-tools v3.1\n"
    assert "v3.1" in services["amneziawg"]["ver_parser"](awg_out)

    # sub-server
    py_out = "Python 3.11.18\n"
    assert services["sub-server"]["ver_parser"](py_out) == "Python 3.11.18"


def test_cli_help():
    script = REPO_ROOT / "scripts" / "image-check.py"
    res = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "Read-only Docker image version and update audit" in res.stdout
    assert "--fleet" in res.stdout
    assert "--json" in res.stdout
    assert "--inventory" in res.stdout


def test_cli_json_local(monkeypatch, tmp_path):
    # Test local json output format
    script = REPO_ROOT / "scripts" / "image-check.py"
    res = subprocess.run([sys.executable, str(script), "--vpn-dir", str(tmp_path), "--json"], capture_output=True, text=True)
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert isinstance(data, list)
    assert len(data) >= 6
    for item in data:
        assert "service" in item
        assert "container" in item
        assert "image" in item
        assert "running" in item
        assert "installed_version" in item
        assert "local_digest" in item
        assert "remote_digest" in item
        assert "status" in item
        assert item["status"] in ("UP-TO-DATE", "OUTDATED", "STOPPED", "LOCAL-ONLY", "UNKNOWN")


def test_bin_vpn_integration():
    vpn_bin = REPO_ROOT / "bin" / "vpn"
    assert vpn_bin.exists()
    content = vpn_bin.read_text(encoding="utf-8")

    # Check help mentions
    assert "system check-updates" in content
    assert "image [action]" in content
    assert "node check-images" in content

    # Check cmd_image and cmd_image_check definitions
    assert "cmd_image_check()" in content
    assert "cmd_image()" in content
    assert "check-updates|images|check-images)" in content
    assert "images|check-images)" in content
    assert "image)" in content
