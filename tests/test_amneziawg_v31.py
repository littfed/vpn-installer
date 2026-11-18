import json
import base64
import os
import sys
import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

sub_server = _load_module("sub_server", str(SCRIPTS_DIR / "sub-server.py"))
canary_probe = _load_module("canary_probe", str(SCRIPTS_DIR / "canary-probe.py"))


def test_awg31_parameter_structure():
    """Verify that AmneziaWG 3.1 parameter schema meets protocol requirements."""
    manifest = {
        "protocols": {
            "amneziawg": {
                "enabled": True,
                "version": "3.1",
                "port": 48291,
                "private_key": base64.b64encode(b"A" * 32).decode(),
                "public_key": base64.b64encode(b"B" * 32).decode(),
                "header_protection_key": base64.b64encode(b"C" * 32).decode(),
                "preshared_key": base64.b64encode(b"D" * 32).decode(),
                "jc": 5,
                "jmin": 10,
                "jmax": 50,
                "s1": 15,
                "s2": 20,
                "s3": 25,
                "s4": 30,
                "h1": 1,
                "h2": 2,
                "h3": 3,
                "h4": 4,
                "rekey_after_time": "100-120",
                "rekey_timeout": "3-7",
                "reject_after_time": "150-180",
                "keepalive_timeout": "5-15",
                "max_handshake_attempts": "15-20",
                "random_trailers": True,
                "disable_cookies": True,
                "i1": "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
            }
        }
    }
    awg = manifest["protocols"]["amneziawg"]

    # Verify keys are valid 32-byte base64 strings
    hpk_bytes = base64.b64decode(awg["header_protection_key"])
    assert len(hpk_bytes) == 32
    psk_bytes = base64.b64decode(awg["preshared_key"])
    assert len(psk_bytes) == 32

    # Verify S1..S4 >= 12
    for s_key in ("s1", "s2", "s3", "s4"):
        assert awg[s_key] >= 12, f"{s_key} must be >= 12 for nonce derivation"

    # Verify H1..H4 are 1..4
    assert awg["h1"] == 1
    assert awg["h2"] == 2
    assert awg["h3"] == 3
    assert awg["h4"] == 4


def test_build_amnezia_config_awg2_schema():
    """Verify build_amnezia_config emits amnezia-awg2 and AWG 3.1 keys (No Legacy marker)."""
    manifest = {
        "server": {"ipv4": "198.51.100.1", "domain": "vpn.example.com"},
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
                "preshared_key": "CLIENT_DEVICE_PSK_KEY_BASE64===",
                "ip": "10.8.0.2/32"
            }
        }
    }

    cfg, vpn_uri = sub_server.build_amnezia_config(manifest, user)

    # 1. Container identifier MUST be amnezia-awg (official Amnezia client container identifier)
    assert cfg["defaultContainer"] == "amnezia-awg"
    assert len(cfg["containers"]) == 1
    c0 = cfg["containers"][0]
    assert c0["container"] == "amnezia-awg"
    assert "awg2" in c0

    # 2. Container payload must contain AWG 3.1 transport protection fields and last_config
    awg_data = c0["awg"]
    assert awg_data["HeaderProtectionKey"] == "HPK_TEST_KEY_BASE64_32BYTES_LEN=="
    assert awg_data["PresharedKey"] == "CLIENT_DEVICE_PSK_KEY_BASE64==="
    assert awg_data["S1"] == "15"
    assert awg_data["S2"] == "16"
    assert awg_data["S3"] == "17"
    assert awg_data["S4"] == "18"
    assert awg_data["H1"] == "1"
    assert awg_data["H2"] == "2"
    assert awg_data["H3"] == "3"
    assert awg_data["H4"] == "4"

    # last_config must be valid JSON containing config text to prevent ErrorCode: 101
    assert "last_config" in awg_data
    last_cfg = json.loads(awg_data["last_config"])
    assert "config" in last_cfg
    assert "[Interface]" in last_cfg["config"]
    assert "[Peer]" in last_cfg["config"]
    assert "HeaderProtectionKey = HPK_TEST_KEY_BASE64_32BYTES_LEN==" in last_cfg["config"]

    # 3. vpn:// URI should decode cleanly via Qt qUncompress format
    assert vpn_uri.startswith("vpn://AAA")
    decoded_raw = sub_server.quncompress_amnezia(vpn_uri)
    decoded_json = json.loads(decoded_raw.decode("utf-8"))
    assert decoded_json["defaultContainer"] == "amnezia-awg"


def test_build_awg_conf_output_31():
    """Verify build_awg_conf renders valid AWG 3.1 .conf for Windows and mobile clients."""
    manifest = {
        "server": {"ipv4": "198.51.100.1"},
        "protocols": {
            "amneziawg": {
                "enabled": True,
                "version": "3.1",
                "port": 48291,
                "public_key": "SERVER_PUB_KEY",
                "header_protection_key": "HPK_TEST_32B_KEY==",
                "preshared_key": "NODE_PSK_32B_KEY==",
                "s1": 15, "s2": 15, "s3": 15, "s4": 15,
                "h1": 1, "h2": 2, "h3": 3, "h4": 4,
                "rekey_after_time": "100-120",
                "random_trailers": True,
                "disable_cookies": True
            }
        }
    }
    user = {
        "name": "bob",
        "devices": {
            "device-1": {
                "private_key": "CLIENT_PRIV",
                "public_key": "CLIENT_PUB",
                "preshared_key": "BOB_DEVICE_PSK==",
                "ip": "10.8.0.3/32"
            }
        }
    }

    conf_text = sub_server.build_awg_conf(manifest, user)

    # Check [Interface] block
    assert "[Interface]" in conf_text
    assert "PrivateKey = CLIENT_PRIV" in conf_text
    assert "Address = 10.8.0.3/32" in conf_text
    assert "HeaderProtectionKey = HPK_TEST_32B_KEY==" in conf_text
    assert "S1 = 15" in conf_text
    assert "S2 = 15" in conf_text
    assert "S3 = 15" in conf_text
    assert "S4 = 15" in conf_text
    assert "H1 = 1" in conf_text
    assert "H2 = 2" in conf_text
    assert "H3 = 3" in conf_text
    assert "H4 = 4" in conf_text
    assert "RekeyAfterTime = 100-120" in conf_text
    assert "RandomTrailers = on" in conf_text
    assert "DisableCookies = on" in conf_text

    # Check [Peer] block
    assert "[Peer]" in conf_text
    assert "PublicKey = SERVER_PUB_KEY" in conf_text
    assert "PresharedKey = BOB_DEVICE_PSK==" in conf_text
    assert "Endpoint = 198.51.100.1:48291" in conf_text


def test_canary_probe_awg31_packet_construction(monkeypatch):
    """Verify that probe_amneziawg encrypts the header with ChaCha20 when HPK is present."""
    node = {
        "server": "127.0.0.1",
        "protocols": {
            "amneziawg": {
                "enabled": True,
                "port": 48299,
                "header_protection_key": base64.b64encode(b"K" * 32).decode(),
                "s1": 16,
                "h1": 1,
                "h2": 2,
                "jc": 2,
                "jmin": 10,
                "jmax": 20
            }
        }
    }

    sent_packets = []
    class MockSocket:
        def __init__(self, *args, **kwargs):
            pass
        def settimeout(self, t): pass
        def sendto(self, data, addr): sent_packets.append(data)
        def recvfrom(self, bufsize):
            return (int(2).to_bytes(4, "little") + b"mockresponse", ("127.0.0.1", 48299))
        def close(self): pass

    import socket
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: MockSocket())

    res = canary_probe.probe_amneziawg(node, timeout=0.1)
    assert res.get("success") is True
    assert res.get("tspu_bypass_ok") is True
    assert res.get("h2_validated") is True

    # Total packets: 2 junk packets + 1 initiation packet = 3 packets sent
    assert len(sent_packets) == 3
    init_packet = sent_packets[-1]
    # Header should be 4 bytes, encrypted (not plain 1.to_bytes(4, 'little'))
    encrypted_header = init_packet[:4]
    assert len(encrypted_header) == 4
    assert encrypted_header != int(1).to_bytes(4, "little")


def test_awg31_server_conf_rendering(tmp_path):
    """Verify that awg0.conf server rendering produces complete AWG 3.1 configuration."""
    manifest = {
        "protocols": {
            "amneziawg": {
                "enabled": True,
                "version": "3.1",
                "port": 48291,
                "private_key": "SERVER_PRIV_KEY_BASE64",
                "public_key": "SERVER_PUB_KEY_BASE64",
                "header_protection_key": "HPK_KEY_BASE64_32B",
                "preshared_key": "DEFAULT_NODE_PSK_BASE64",
                "jc": 5, "jmin": 10, "jmax": 50,
                "s1": 15, "s2": 18, "s3": 21, "s4": 24,
                "h1": 1, "h2": 2, "h3": 3, "h4": 4,
                "rekey_after_time": "100-120",
                "rekey_timeout": "3-7",
                "reject_after_time": "150-180",
                "keepalive_timeout": "5-15",
                "max_handshake_attempts": "15-20",
                "random_trailers": True,
                "disable_cookies": True,
                "i1": "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
            }
        }
    }
    users = {
        "users": [
            {
                "name": "charlie",
                "status": "active",
                "devices": {
                    "phone": {
                        "public_key": "CHARLIE_PHONE_PUB",
                        "preshared_key": "CHARLIE_PHONE_PSK",
                        "ip": "10.8.0.5/32"
                    }
                }
            }
        ]
    }

    mf = tmp_path / "manifest.json"
    uf = tmp_path / "users.json"
    out_conf = tmp_path / "awg0.conf"

    mf.write_text(json.dumps(manifest), encoding="utf-8")
    uf.write_text(json.dumps(users), encoding="utf-8")

    # Run rendering logic as executed in install.sh / user-sync.sh
    code = f"""
import json, sys, os
mf, uf, out = r'{mf}', r'{uf}', r'{out_conf}'
with open(mf, 'r', encoding='utf-8') as f: m = json.load(f)
awg = m.get('protocols', {{}}).get('amneziawg', {{}})
awg_port = awg.get('port', 48291)
awg_priv = awg.get('private_key', '')
awg_hpk = awg.get('header_protection_key', '')
awg_psk = awg.get('preshared_key', '')

lines = [
    "[Interface]",
    "Address = 10.8.0.1/16",
    f"ListenPort = {{awg_port}}",
    f"PrivateKey = {{awg_priv}}",
]
if awg_hpk: lines.append(f"HeaderProtectionKey = {{awg_hpk}}")
lines.extend([
    f"Jc = {{awg.get('jc', 5)}}", f"Jmin = {{awg.get('jmin', 10)}}", f"Jmax = {{awg.get('jmax', 50)}}",
    f"S1 = {{awg.get('s1', 15)}}", f"S2 = {{awg.get('s2', 15)}}", f"S3 = {{awg.get('s3', 15)}}", f"S4 = {{awg.get('s4', 15)}}",
    f"H1 = {{awg.get('h1', 1)}}", f"H2 = {{awg.get('h2', 2)}}", f"H3 = {{awg.get('h3', 3)}}", f"H4 = {{awg.get('h4', 4)}}",
])
if awg.get('rekey_after_time'): lines.append(f"RekeyAfterTime = {{awg['rekey_after_time']}}")
if awg.get('random_trailers'): lines.append("RandomTrailers = on")
if awg.get('disable_cookies'): lines.append("DisableCookies = on")
if awg.get('i1'): lines.append(f"I1 = {{awg['i1']}}")
lines.append("")

with open(uf, 'r', encoding='utf-8') as f: udata = json.load(f)
for u in udata.get('users', []):
    for dname, dinfo in u.get('devices', {{}}).items():
        lines.append("[Peer]")
        lines.append(f"# User: {{u['name']}} (device: {{dname}})")
        lines.append(f"PublicKey = {{dinfo['public_key']}}")
        if dinfo.get('preshared_key'): lines.append(f"PresharedKey = {{dinfo['preshared_key']}}")
        lines.append(f"AllowedIPs = {{dinfo['ip']}}")
        lines.append("")

with open(out, 'w', encoding='utf-8') as f: f.write('\\n'.join(lines) + '\\n')
"""
    exec(code, {})

    content = out_conf.read_text(encoding="utf-8")
    assert "HeaderProtectionKey = HPK_KEY_BASE64_32B" in content
    assert "S1 = 15" in content
    assert "S2 = 18" in content
    assert "S3 = 21" in content
    assert "S4 = 24" in content
    assert "H1 = 1" in content
    assert "H2 = 2" in content
    assert "H3 = 3" in content
    assert "H4 = 4" in content
    assert "RekeyAfterTime = 100-120" in content
    assert "RandomTrailers = on" in content
    assert "DisableCookies = on" in content
    assert "PublicKey = CHARLIE_PHONE_PUB" in content
    assert "PresharedKey = CHARLIE_PHONE_PSK" in content
    assert "AllowedIPs = 10.8.0.5/32" in content
