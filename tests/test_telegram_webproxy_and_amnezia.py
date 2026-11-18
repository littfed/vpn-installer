import base64
import json
import os
import sys
from pathlib import Path
import pytest

import importlib.util

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

sub_server = _load_module("sub_server", str(SCRIPTS_DIR / "sub-server.py"))


def test_build_amnezia_config_last_config_structure():
    manifest = {
        "server": {"ipv4": "198.51.100.1"},
        "protocols": {
            "amneziawg": {
                "enabled": True,
                "version": "3.1",
                "port": 48291,
                "public_key": "SERVER_PUB_KEY",
                "header_protection_key": "HPK_TEST_KEY_BASE64_32BYTES_LEN==",
                "preshared_key": "PSK_TEST_KEY_BASE64_32BYTES_LEN==",
                "s1": 15, "s2": 16, "s3": 17, "s4": 18,
                "h1": 1, "h2": 2, "h3": 3, "h4": 4
            }
        }
    }
    user = {
        "name": "alice",
        "devices": {
            "device-1": {
                "private_key": "CLIENT_PRIV_KEY",
                "public_key": "CLIENT_PUB_KEY",
                "ip": "10.8.0.2/32"
            }
        }
    }

    cfg, vpn_uri = sub_server.build_amnezia_config(manifest, user)

    # Validate official client requirements
    assert cfg["defaultContainer"] == "amnezia-awg"
    c0 = cfg["containers"][0]
    assert c0["container"] == "amnezia-awg"
    assert "awg" in c0
    assert "last_config" in c0["awg"]
    assert c0["awg"].get("isThirdPartyConfig") is True
    assert c0["awg2"].get("isThirdPartyConfig") is True

    # Validate last_config payload
    last_cfg = json.loads(c0["awg"]["last_config"])
    assert "config" in last_cfg
    assert last_cfg.get("isThirdPartyConfig") is True
    conf_text = last_cfg["config"]
    assert "[Interface]" in conf_text
    assert "HeaderProtectionKey = HPK_TEST_KEY_BASE64_32BYTES_LEN==" in conf_text
    assert "[Peer]" in conf_text
    assert "Endpoint = 198.51.100.1:48291" in conf_text

    # Validate that directives triggering ErrorCode 1000 are not in last_config INI
    assert "RekeyAfterTime" not in conf_text
    assert "RandomTrailers" not in conf_text
    assert "DisableCookies" not in conf_text
    assert "I1 =" not in conf_text

    # Validate vpn:// encoding format (Qt qCompress + Base64URL without padding to prevent ErrorCode: 900)
    assert vpn_uri.startswith("vpn://AAA")
    decompressed_bytes = sub_server.quncompress_amnezia(vpn_uri)
    parsed_json = json.loads(decompressed_bytes.decode("utf-8"))
    assert parsed_json["defaultContainer"] == "amnezia-awg"
    assert len(parsed_json["containers"]) == 1

    # Validate Qt length header
    pad = (4 - len(vpn_uri.replace("vpn://", "")) % 4) % 4
    raw_b64_bytes = base64.urlsafe_b64decode(vpn_uri.replace("vpn://", "") + ("=" * pad))
    uncompressed_len = int.from_bytes(raw_b64_bytes[:4], byteorder="big")
    assert uncompressed_len == len(decompressed_bytes)


def test_multi_node_mtproto_and_webproxy_distinct_secrets(tmp_path):
    manifest = {
        "server": {"ipv4": "103.54.16.241"},
        "protocols": {
            "vless_reality": {"enabled": True, "public_key": "VLESS_PUB", "sni": "gateway.icloud.com"},
            "mtproto": {"enabled": True, "port": 8443, "secret": "ee11111111111111111111111111111111676174657761792e69636c6f75642e636f6d"}
        }
    }
    nodes_data = {
        "nodes": [
            {
                "name": "Node-1",
                "ip": "103.54.16.241",
                "protocols": {
                    "vless_reality": {"enabled": True, "public_key": "VLESS_PUB", "sni": "gateway.icloud.com"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee11111111111111111111111111111111676174657761792e69636c6f75642e636f6d"}
                }
            },
            {
                "name": "Node-2",
                "ip": "45.81.243.59",
                "protocols": {
                    "vless_reality": {"enabled": True, "public_key": "VLESS_PUB", "sni": "gateway.icloud.com"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee22222222222222222222222222222222676174657761792e69636c6f75642e636f6d"}
                }
            },
            {
                "name": "Node-3",
                "ip": "93.177.116.42",
                "protocols": {
                    "vless_reality": {"enabled": True, "public_key": "VLESS_PUB", "sni": "gateway.icloud.com"},
                    "mtproto": {"enabled": True, "port": 8443, "secret": "ee33333333333333333333333333333333676174657761792e69636c6f75642e636f6d"}
                }
            }
        ]
    }
    (tmp_path / "nodes.json").write_text(json.dumps(nodes_data), encoding="utf-8")

    user = {
        "name": "testuser",
        "uuid": "b25fc059-fe81-4c31-a95b-7c0dba2ce375",
        "password": "testpassword12345",
        "sub_token": "token123",
        "tg_secret": "ee99999999999999999999999999999999676174657761792e69636c6f75642e636f6d",
        "devices": {
            "device-1": {"private_key": "K1", "public_key": "P1", "ip": "10.8.0.2/32"}
        }
    }

    html = sub_server.build_dashboard_html(manifest, user, vpn_dir=str(tmp_path), base_url="http://127.0.0.1:8088/sub/token123")

    # 1. Verify MTProto links use individual node secrets (NOT user global secret ee999...)
    assert "tg://proxy?server=103.54.16.241&amp;port=8443&amp;secret=ee11111111111111111111111111111111" in html or "server=103.54.16.241&port=8443&secret=ee11111111111111111111111111111111" in html
    assert "server=45.81.243.59" in html and "ee22222222222222222222222222222222" in html
    assert "server=93.177.116.42" in html and "ee33333333333333333333333333333333" in html

    # 2. Verify Telegram WebProxy cards are rendered for all nodes
    assert "Telegram WebProxy (Node-1)" in html
    assert "Telegram WebProxy (Node-2)" in html
    assert "Telegram WebProxy (Node-3)" in html
    assert "tg://webproxy?server=103.54.16.241" in html
    assert "https://t.me/webproxy?server=103.54.16.241" in html
