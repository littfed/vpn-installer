import base64
import json
import importlib.util
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

sub_server = _load_module("sub_server", str(SCRIPTS_DIR / "sub-server.py"))
build_clash_yaml = sub_server.build_clash_yaml
build_singbox_json = sub_server.build_singbox_json
build_base64_uris = sub_server.build_base64_uris


def test_shadowtls_config_template_structure():
    """Step 3: Verify templates/config.json.template contains valid shadowtls and ss-2022 inbounds."""
    tpl_path = REPO_ROOT / "templates" / "config.json.template"
    assert tpl_path.exists()
    content = tpl_path.read_text(encoding="utf-8")

    assert '"type": "shadowtls"' in content
    assert '"tag": "shadowtls-in"' in content
    assert '"listen_port": 2083' in content
    assert '"version": 3' in content
    assert '"detour": "ss-in"' in content
    assert '"type": "shadowsocks"' in content
    assert '"tag": "ss-in"' in content
    assert '"2022-blake3-aes-128-gcm"' in content


def test_shadowtls_subscription_formats(tmp_path):
    """Step 3: Verify ShadowTLS v3 generation in Clash.Meta, Sing-box, and URI formats."""
    vpn_dir = tmp_path / "opt" / "vpn-installer"
    vpn_dir.mkdir(parents=True, exist_ok=True)

    manifest_data = {
        "server": {"domain": "exit.example.com", "ipv4": "198.51.100.1"},
        "protocols": {
            "vless_reality": {"enabled": True, "port": 443, "public_key": "PK_REALITY", "short_id": "sid"},
            "shadowtls": {
                "enabled": True,
                "port": 2083,
                "version": 3,
                "decoy_sni": "gateway.icloud.com",
                "password": "stls_test_password",
                "ss_method": "2022-blake3-aes-128-gcm",
                "ss_key": "AAAAAAAAAAAAAAAAAAAAAA=="
            }
        }
    }
    (vpn_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    user = {
        "name": "tester",
        "uuid": "00000000-0000-0000-0000-000000000000",
        "password": "pwd"
    }

    # 1. Clash.Meta YAML
    clash_yaml = build_clash_yaml(manifest_data, user, str(vpn_dir))
    assert "type: ss" in clash_yaml
    assert "cipher: 2022-blake3-aes-128-gcm" in clash_yaml
    assert "plugin: shadow-tls" in clash_yaml
    assert "password: \"stls_test_password\"" in clash_yaml
    assert "host: \"gateway.icloud.com\"" in clash_yaml
    assert "version: 3" in clash_yaml

    # 2. Sing-box JSON
    singbox_json_str = build_singbox_json(manifest_data, user, str(vpn_dir))
    sb_cfg = json.loads(singbox_json_str)
    ob_tags = [ob.get("tag") for ob in sb_cfg["outbounds"]]
    assert "shadowtls-proxy" in ob_tags
    assert "shadowtls-proxy-transport" in ob_tags

    stls_ob = [ob for ob in sb_cfg["outbounds"] if ob.get("tag") == "shadowtls-proxy"][0]
    assert stls_ob["type"] == "shadowsocks"
    assert stls_ob["method"] == "2022-blake3-aes-128-gcm"
    assert stls_ob["detour"] == "shadowtls-proxy-transport"

    # 3. Base64 URI (SIP002)
    b64_str = build_base64_uris(manifest_data, user, str(vpn_dir))
    decoded_uris = base64.b64decode(b64_str.strip()).decode("utf-8")
    assert "ss://" in decoded_uris
    assert "shadow-tls" in decoded_uris
    assert "tester-ShadowTLS" in decoded_uris
