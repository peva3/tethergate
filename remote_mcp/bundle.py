"""Build the stdlib-only agent bundle served to enrolled nodes."""

from __future__ import annotations

import hashlib
import io
import tarfile
from pathlib import Path

_AGENT_FILES = (
    "__init__.py",
    "agent.py",
    "backup.py",
    "containers.py",
    "policy.py",
    "protocol.py",
)


def build_agent_bundle() -> bytes:
    package_dir = Path(__file__).resolve().parent
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=9) as archive:
        for name in _AGENT_FILES:
            path = package_dir / name
            data = path.read_bytes()
            info = tarfile.TarInfo(f"remote_mcp/{name}")
            info.size = len(data)
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
        service = package_dir / "templates" / "remote-mcp-agent.service"
        data = service.read_bytes()
        info = tarfile.TarInfo("remote-mcp-agent.service")
        info.size = len(data)
        info.mode = 0o644
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = 0
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def bundle_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
