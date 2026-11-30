"""Build the stdlib-only agent bundle served to enrolled nodes."""

from __future__ import annotations

import gzip
import hashlib
import io
import re
import tarfile
from pathlib import Path
from typing import Any

_AGENT_FILES = (
    "__init__.py",
    "agent.py",
    "policy.py",
    "protocol.py",
    "tripwire.py",
)
AGENT_BUNDLE_FILES = frozenset(
    {f"tethergate/{name}" for name in _AGENT_FILES} | {"tethergate-agent.service"}
)
MAX_BUNDLE_BYTES = 1_400_000
MAX_MEMBER_BYTES = 1_500_000


def build_agent_bundle() -> bytes:
    package_dir = Path(__file__).resolve().parent
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name in _AGENT_FILES:
            path = package_dir / name
            data = path.read_bytes()
            info = tarfile.TarInfo(f"tethergate/{name}")
            info.size = len(data)
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
        service = package_dir / "templates" / "tethergate-agent.service"
        data = service.read_bytes()
        info = tarfile.TarInfo("tethergate-agent.service")
        info.size = len(data)
        info.mode = 0o644
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = 0
        archive.addfile(info, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(
        fileobj=compressed, mode="wb", compresslevel=9, mtime=0
    ) as stream:
        stream.write(raw.getvalue())
    return compressed.getvalue()


def bundle_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def preflight_agent_bundle(
    data: bytes,
    version: str,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Check an agent bundle before the server offers it to any node.

    This is the local safety gate for automatic rollouts. It intentionally
    duplicates the agent's extraction checks, because a bundle that is unsafe
    to install must be rejected before the first node is touched.
    """
    errors: list[str] = []
    sha256 = bundle_sha256(data)
    files: list[str] = []
    if len(data) > MAX_BUNDLE_BYTES:
        errors.append(f"bundle is larger than {MAX_BUNDLE_BYTES} bytes")
    if expected_sha256 and sha256 != expected_sha256:
        errors.append("bundle checksum does not match the running server")
    if not re.match(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$", version):
        errors.append("server version is not a safe release name")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            files = sorted(names)
            if len(members) != len(AGENT_BUNDLE_FILES) or set(names) != AGENT_BUNDLE_FILES:
                errors.append("bundle file set does not match the agent release")
            for member in members:
                if not member.isfile():
                    errors.append(f"{member.name} is not a regular file")
                    continue
                if member.size > MAX_MEMBER_BYTES:
                    errors.append(f"{member.name} is too large")
                    continue
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    errors.append(f"{member.name} escapes the release directory")
                    continue
                source = archive.extractfile(member)
                if source is None:
                    errors.append(f"{member.name} is unreadable")
                    continue
                content = source.read()
                if member.name.endswith(".py"):
                    try:
                        compile(content, member.name, "exec")
                    except (SyntaxError, ValueError) as exc:
                        errors.append(f"{member.name} does not compile: {exc}")
                if member.name == "tethergate/__init__.py":
                    match = re.search(
                        rb'__version__\s*=\s*"([^"]+)"', content
                    )
                    found = match.group(1).decode("ascii", "replace") if match else ""
                    if found != version:
                        errors.append(
                            "bundle version does not match the running server"
                        )
                if member.name == "tethergate-agent.service":
                    text = content.decode("utf-8", "replace")
                    if "ExecStart=" not in text:
                        errors.append("service unit has no ExecStart")
                    if "WorkingDirectory=/opt/tethergate-agent/current" not in text:
                        errors.append("service unit does not use the current release")
    except (tarfile.TarError, OSError, EOFError) as exc:
        errors.append(f"bundle is not a readable tar.gz archive: {exc}")
    return {
        "ok": not errors,
        "errors": errors,
        "version": version,
        "sha256": sha256,
        "size": len(data),
        "files": files,
    }
