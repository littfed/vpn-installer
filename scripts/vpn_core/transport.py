"""NodeTransport seam and adapters (SSH/SFTP and in-memory fake for testing)."""

from typing import Protocol, Tuple


class NodeTransport(Protocol):
    def exec_cmd(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]: ...
    def put_bytes_atomic(self, content: bytes, remote_path: str, mode: int = 0o600) -> None: ...
    def close(self) -> None: ...


class ParamikoNodeTransport:
    """SSH/SFTP adapter wrapping an open paramiko.SSHClient."""

    def __init__(self, client):
        self._client = client

    def exec_cmd(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        _, stdout, stderr = self._client.exec_command(cmd, timeout=timeout)
        rc = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        return rc, out, err

    def put_bytes_atomic(self, content: bytes, remote_path: str, mode: int = 0o600) -> None:
        sftp = self._client.open_sftp()
        try:
            tmp_path = f"{remote_path}.tmp"
            with sftp.file(tmp_path, "w") as f:
                f.write(content.decode("utf-8") if isinstance(content, (bytes, bytearray)) else content)
            sftp.chmod(tmp_path, mode)
            sftp.posix_rename(tmp_path, remote_path)
        finally:
            sftp.close()

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


class InMemoryNodeTransport:
    """In-memory fake adapter for testing fleet operations without SSH."""

    def __init__(self, cmd_results=None):
        self.files = {}
        self.modes = {}
        self.commands = []
        self._cmd_results = cmd_results or {}
        self.closed = False

    def exec_cmd(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        self.commands.append(cmd)
        if cmd in self._cmd_results:
            return self._cmd_results[cmd]
        return 0, "", ""

    def put_bytes_atomic(self, content: bytes, remote_path: str, mode: int = 0o600) -> None:
        self.files[remote_path] = content if isinstance(content, bytes) else content.encode("utf-8")
        self.modes[remote_path] = mode

    def close(self) -> None:
        self.closed = True
