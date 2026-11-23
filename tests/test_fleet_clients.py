import pytest
import json
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import importlib
fm = importlib.import_module("fleet-manager")

def test_find_node_cred():
    inv = {
        "exit_node": {"ip": "103.54.16.241", "user": "root"},
        "exit_node_4": {"ip": "88.218.93.209", "user": "root", "password": "pwd"}
    }
    # Match by server IP
    c1 = fm.find_node_cred({"name": "Node-4", "server": "88.218.93.209"}, inv)
    assert c1 is not None
    assert c1["password"] == "pwd"

    # Match by name convention exit_node_4
    c2 = fm.find_node_cred({"name": "Node-4", "server": "1.2.3.4"}, inv)
    assert c2 is not None
    assert c2["ip"] == "88.218.93.209"

    # Match by Node-1 -> exit_node
    c3 = fm.find_node_cred({"name": "Node-1", "server": "1.2.3.4"}, inv)
    assert c3 is not None
    assert c3["ip"] == "103.54.16.241"

def test_collector_snippet_regex():
    log_text = """
+0000 2026-11-23 12:45:35 INFO [3513027646 0ms] inbound/vless[vless-reality-in]: inbound connection from 178.46.212.85:4460
+0000 2026-11-23 12:45:35 INFO [3513027646 233ms] inbound/vless[vless-reality-in]: [tester] inbound connection to www.gstatic.com:443
+0000 2026-11-23 13:24:15 INFO [2121945500 0ms] inbound/hysteria2[hysteria2-in]: inbound connection from 31.163.172.77:62323
+0000 2026-11-23 13:24:15 INFO [2121945500 0ms] inbound/hysteria2[hysteria2-in]: [testalice] inbound connection to www.gstatic.com:443
+0000 2026-11-23 13:26:47 INFO [3943533387 0ms] inbound/shadowtls[shadowtls-in]: inbound connection from 82.146.63.67:49226
+0000 2026-11-23 13:26:47 INFO [3480503521 72ms] inbound/shadowtls[shadowtls-in]: [default-admin] inbound connection to :0
"""
    conn_ips = {}
    last_seen_ip = {}
    re_from = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+INFO\s+\[(\d+)\s+[^\]]+\]\s+inbound/([^\[]+)\[([^\]]+)\]:\s+inbound connection from\s+([0-9a-fA-F\.\:]+):(\d+)")
    re_user = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+INFO\s+\[(\d+)\s+[^\]]+\]\s+inbound/([^\[]+)\[([^\]]+)\]:\s+\[([^\]]+)\]\s+inbound connection to\s+(.*)")

    results = []
    for line in log_text.strip().splitlines():
        m_from = re_from.search(line)
        if m_from:
            ts, cid, proto_raw, in_tag, ip, port = m_from.groups()
            conn_ips[cid] = (ip, ts, in_tag)
            last_seen_ip[in_tag] = ip
            continue
        m_usr = re_user.search(line)
        if m_usr:
            ts, cid, proto_raw, in_tag, uname, dest = m_usr.groups()
            ip = "-"
            if cid in conn_ips:
                ip, orig_ts, orig_tag = conn_ips[cid]
            elif in_tag in last_seen_ip:
                ip = last_seen_ip[in_tag]
            results.append({"user": uname, "in_tag": in_tag, "ip": ip})

    assert len(results) == 3
    assert results[0] == {"user": "tester", "in_tag": "vless-reality-in", "ip": "178.46.212.85"}
    assert results[1] == {"user": "testalice", "in_tag": "hysteria2-in", "ip": "31.163.172.77"}
    assert results[2] == {"user": "default-admin", "in_tag": "shadowtls-in", "ip": "82.146.63.67"}

def test_node_clients_json_output(tmp_path, capsys):
    nodes_file = tmp_path / "nodes.json"
    nodes_file.write_text(json.dumps({
        "nodes": [
            {"name": "Node-4", "server": "88.218.93.209", "display_name": "Спарта", "country_flag": "🇬🇧"}
        ]
    }), encoding="utf-8")

    inv_file = tmp_path / "inventory.json"
    inv_file.write_text(json.dumps({
        "servers": {
            "exit_node_4": {"ip": "88.218.93.209", "user": "root", "password": "pwd"}
        }
    }), encoding="utf-8")

    users_file = tmp_path / "users.json"
    users_file.write_text(json.dumps({
        "users": [
            {"name": "tester", "uuid": "u1"},
            {"name": "alice", "awg": {"ip": "10.8.0.2/32"}}
        ]
    }), encoding="utf-8")

    mock_client = MagicMock()
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = json.dumps({
        "active_ips": ["178.46.212.85"],
        "sessions": [
            {
                "user": "tester",
                "protocol": "Reality",
                "client_ip": "178.46.212.85",
                "last_seen": "12:45:35",
                "target": "www.gstatic.com:443"
            },
            {
                "user": "awg-10.8.0.2",
                "protocol": "AmneziaWG",
                "client_ip": "178.46.212.85",
                "last_seen": "10s ago",
                "status": "Online"
            }
        ]
    }).encode("utf-8")
    mock_client.exec_command.return_value = (MagicMock(), mock_stdout, MagicMock())

    with patch.object(fm, "connect_node_ssh", return_value=mock_client):
        rc = fm.node_clients(str(tmp_path), as_json=True, quiet=True)
        assert rc == 0
        captured = capsys.readouterr()
        res = json.loads(captured.out)
        assert len(res) == 2
        assert res[0]["user"] == "tester"
        assert res[0]["status"] == "Online"
        assert "Спарта" in res[0]["node"]
        assert res[1]["user"] == "alice"  # Mapped from awg-10.8.0.2

def test_node_clients_table_and_filtering(tmp_path, capsys):
    nodes_file = tmp_path / "nodes.json"
    nodes_file.write_text(json.dumps({
        "nodes": [
            {"name": "Node-1", "server": "1.1.1.1", "display_name": "Асгард", "country_flag": "🇸🇬"},
            {"name": "Node-4", "server": "88.218.93.209", "display_name": "Спарта", "country_flag": "🇬🇧"}
        ]
    }), encoding="utf-8")

    mock_client = MagicMock()
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = json.dumps({
        "active_ips": [],
        "sessions": [
            {"user": "tester", "protocol": "Reality", "client_ip": "178.46.212.85", "last_seen": "12:45:35"},
            {"user": "user", "protocol": "Reality", "client_ip": "85.140.1.1", "last_seen": "13:00:00"}
        ]
    }).encode("utf-8")
    mock_client.exec_command.return_value = (MagicMock(), mock_stdout, MagicMock())

    with patch.object(fm, "connect_node_ssh", return_value=mock_client):
        # Filter by user tester
        rc = fm.node_clients(str(tmp_path), target_user="tester", as_json=False, quiet=True)
        assert rc == 0
        out = capsys.readouterr().out
        assert "tester" in out
        assert "user" not in out
        assert "Active VPN Clients & Fleet Sessions" in out
