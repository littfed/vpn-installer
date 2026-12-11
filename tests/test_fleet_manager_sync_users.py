import os
import sys
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent

def test_fleet_sync_users_no_users_file(tmp_path):
    vpn_dir = tmp_path / "vpn_inst"
    vpn_dir.mkdir()
    script = REPO_ROOT / "scripts" / "fleet-manager.py"
    
    res = subprocess.run([sys.executable, str(script), "--vpn-dir", str(vpn_dir), "sync-users"], capture_output=True, text=True)
    assert res.returncode == 1
    assert "users.json not found" in res.stderr

def test_fleet_sync_users_no_nodes(tmp_path):
    vpn_dir = tmp_path / "vpn_inst"
    vpn_dir.mkdir()
    users_file = vpn_dir / "users.json"
    users_file.write_text(json.dumps({"users": [{"name": "alice"}]}), encoding="utf-8")
    
    script = REPO_ROOT / "scripts" / "fleet-manager.py"
    res = subprocess.run([sys.executable, str(script), "--vpn-dir", str(vpn_dir), "sync-users"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "No registered fleet nodes" in res.stdout

def test_fleet_sync_users_no_inventory(tmp_path):
    vpn_dir = tmp_path / "vpn_inst"
    vpn_dir.mkdir()
    users_file = vpn_dir / "users.json"
    users_file.write_text(json.dumps({"users": [{"name": "alice"}]}), encoding="utf-8")
    nodes_file = vpn_dir / "nodes.json"
    nodes_file.write_text(json.dumps({"nodes": [{"name": "Node-1", "server": "1.2.3.4"}]}), encoding="utf-8")
    
    script = REPO_ROOT / "scripts" / "fleet-manager.py"
    # To avoid picking up repo test-servers.local.json, we run in a clean env or isolated python invocation
    # where inventory is tested
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import importlib
    fm = importlib.import_module("fleet-manager")
    
    # Test with mock inventory
    mock_ssh = MagicMock()
    mock_sftp = MagicMock()
    mock_ssh.open_sftp.return_value = mock_sftp
    mock_stdout = MagicMock()
    mock_stdout.channel.recv_exit_status.return_value = 0
    mock_ssh.exec_command.return_value = (MagicMock(), mock_stdout, MagicMock())
    
    with patch("paramiko.SSHClient", return_value=mock_ssh):
        # Create inventory.json
        inv_file = vpn_dir / "inventory.json"
        inv_file.write_text(json.dumps({"servers": {"exit_node": {"ip": "1.2.3.4", "user": "root", "password": "pwd"}}}), encoding="utf-8")
        
        ret = fm.node_sync_users(str(vpn_dir))
        assert ret == 0
        mock_ssh.connect.assert_called()
        mock_sftp.file.assert_called_with('/opt/vpn-installer/users.json', 'w')
        assert mock_ssh.exec_command.called

def test_cli_dispatch_node_sync_users(tmp_path):
    vpn_dir = tmp_path / "vpn_inst"
    vpn_dir.mkdir()
    
    cli = (REPO_ROOT / "bin" / "vpn").as_posix()
    vpn_dir_posix = vpn_dir.as_posix()
    
    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    bash = str(git_bash) if git_bash.exists() else "bash"
    
    # Test vpn node sync-users help/usage when no nodes
    res = subprocess.run([bash, cli, "node", "sync-users"], capture_output=True, text=True, env={**os.environ, "VPN_DIR": vpn_dir_posix})
    # Should run fleet-manager.py sync-users and fail because users.json not found
    assert res.returncode == 1
    assert "users.json not found" in res.stderr
