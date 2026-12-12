"""Per-architecture Rust agent artifacts and chunked control-channel delivery.

The control channel caps a single JSON line at 2 MiB, so a static agent binary
cannot travel in one message. Chunks stay well under that cap and the agent
verifies the whole-file SHA-256 before it replaces anything.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterator
from pathlib import Path

MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
CHUNK_BYTES = 512 * 1024

_ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "armv7l": "armv7",
    "armv7": "armv7",
    "armv6l": "armv7",
}


class ArtifactError(Exception):
    """Raised when an artifact cannot be located or read safely."""


def normalize_arch(value: str) -> str:
    arch = _ARCH_ALIASES.get((value or "").strip().lower())
    if arch is None:
        raise ArtifactError(f"unsupported node architecture {value!r} for Rust updates")
    return arch


def normalize_os(value: str) -> str:
    """Map a node's reported OS to the artifact naming family.

    Older agents report no OS at all; they are Linux. Only an explicitly
    Windows-looking value selects the Windows binary, so a missing or unusual
    Linux distribution name can never accidentally pull a `.exe`.
    """

    name = (value or "").strip().lower()
    if name in ("windows", "win", "win32", "win64", "windows_nt"):
        return "windows"
    return "linux"


def artifact_name(version: str, arch: str, os_name: str = "linux") -> str:
    normalized = normalize_arch(arch)
    suffix = ".exe" if normalize_os(os_name) == "windows" else ""
    return f"tethergate-agent-{version}-{normalized}{suffix}"


def artifact_for(
    directory: Path, version: str, arch: str, os_name: str = "linux"
) -> Path:
    """Return the binary for ``version``/``arch``/``os`` or raise a clear error."""
    if not version or "/" in version or version in (".", ".."):
        raise ArtifactError("invalid agent version")
    name = artifact_name(version, arch, os_name)
    path = Path(directory) / name
    if not path.is_file():
        raise ArtifactError(
            f"no Rust agent artifact for {normalize_os(os_name)}/{normalize_arch(arch)} "
            f"version {version}; expected {path.name} in {directory}"
        )
    size = path.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_BYTES:
        raise ArtifactError(f"agent artifact size {size} is outside the allowed range")
    return path


def artifact_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK_BYTES), b""):
            digest.update(block)
    return digest.hexdigest()


def signature_for(path: Path) -> bytes | None:
    """Return the detached Ed25519 signature for an artifact, if one exists."""
    signature_path = path.with_name(path.name + ".sig")
    if not signature_path.is_file():
        return None
    raw = signature_path.read_bytes().strip()
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (ValueError, base64.binascii.Error):
        decoded = raw
    if len(decoded) != 64:
        raise ArtifactError(
            f"signature for {path.name} must be 64 bytes of Ed25519 data"
        )
    return decoded


def iter_update_messages(
    request_id: str,
    version: str,
    path: Path,
    *,
    chunk_bytes: int = CHUNK_BYTES,
    signature: bytes | None = None,
) -> Iterator[dict[str, object]]:
    """Yield ``update_begin``, ``update_chunk``, and ``update_end`` messages."""
    if chunk_bytes <= 0 or chunk_bytes * 4 // 3 + 1024 > 2 * 1024 * 1024:
        raise ArtifactError("chunk size must leave room for a 2 MiB protocol line")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    total = len(data)
    if total <= 0 or total > MAX_ARTIFACT_BYTES:
        raise ArtifactError(f"agent artifact size {total} is outside the allowed range")
    begin: dict[str, object] = {
        "type": "update_begin",
        "request_id": request_id,
        "version": version,
        "sha256": digest,
        "size": total,
        "chunks": (total + chunk_bytes - 1) // chunk_bytes,
    }
    if signature is not None:
        begin["signature"] = base64.b64encode(signature).decode("ascii")
    yield begin
    for seq in range(0, total, chunk_bytes):
        yield {
            "type": "update_chunk",
            "request_id": request_id,
            "seq": seq // chunk_bytes,
            "data": base64.b64encode(data[seq : seq + chunk_bytes]).decode("ascii"),
        }
    yield {"type": "update_end", "request_id": request_id}
