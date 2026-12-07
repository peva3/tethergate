import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tethergate import __version__

from tethergate.agent_artifacts import (
    ArtifactError,
    artifact_for,
    iter_update_messages,
    normalize_arch,
    signature_for,
)
from tethergate.server import ServerError, TethergateServer


def _write_artifact(directory: Path, payload: bytes, version=__version__, arch="armv7") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"tethergate-agent-{version}-{arch}"
    path.write_bytes(payload)
    return path


def test_normalize_arch_maps_raspberry_and_router_names():
    assert normalize_arch("x86_64") == "x86_64"
    assert normalize_arch("AMD64") == "x86_64"
    assert normalize_arch("aarch64") == "aarch64"
    assert normalize_arch("arm64") == "aarch64"
    assert normalize_arch("armv7l") == "armv7"
    with pytest.raises(ArtifactError, match="unsupported node architecture"):
        normalize_arch("mips")


def test_artifact_for_requires_an_exact_version_and_arch(tmp_path):
    path = _write_artifact(tmp_path / "artifacts", b"\x7fELF" + b"\0" * 2048)
    assert artifact_for(tmp_path / "artifacts", __version__, "armv7l") == path
    with pytest.raises(ArtifactError, match="no Rust agent artifact"):
        artifact_for(tmp_path / "artifacts", __version__, "x86_64")
    with pytest.raises(ArtifactError, match="invalid agent version"):
        artifact_for(tmp_path / "artifacts", "../" + __version__, "armv7")


def test_iter_update_messages_chunks_within_the_protocol_line_cap(tmp_path):
    payload = bytes(range(256)) * 5000  # 1.28 MB, more than one chunk
    path = _write_artifact(tmp_path, payload)
    messages = list(iter_update_messages("req-9", __version__, path))

    assert messages[0]["type"] == "update_begin"
    assert messages[0]["version"] == __version__
    assert messages[0]["size"] == len(payload)
    assert messages[0]["chunks"] == 3
    assert messages[-1] == {"type": "update_end", "request_id": "req-9"}

    chunks = messages[1:-1]
    assert [chunk["seq"] for chunk in chunks] == [0, 1, 2]
    rebuilt = b"".join(
        base64.b64decode(chunk["data"]) for chunk in chunks
    )
    assert rebuilt == payload
    assert hashlib.sha256(rebuilt).hexdigest() == messages[0]["sha256"]
    for message in messages:
        wire = json.dumps(message, separators=(",", ":")).encode("utf-8")
        assert len(wire) < 2 * 1024 * 1024


def test_signature_is_detected_and_forwarded(tmp_path):
    payload = b"\x7fELF" + b"\2" * 4096
    path = _write_artifact(tmp_path, payload)
    signature = bytes(range(64))
    assert signature_for(path) is None
    path.with_name(path.name + ".sig").write_bytes(
        base64.b64encode(signature)
    )
    assert signature_for(path) == signature
    begin = next(iter(iter_update_messages("req-s", __version__, path, signature=signature)))
    assert base64.b64decode(begin["signature"]) == signature
    path.with_name(path.name + ".sig").write_bytes(b"short")
    with pytest.raises(ArtifactError, match="must be 64 bytes"):
        signature_for(path)


def test_rust_update_sends_chunks_for_the_node_architecture(tmp_path):
    payload = b"\x7fELF" + b"\1" * 3000
    _write_artifact(tmp_path, payload, arch="armv7")
    sent: list[dict] = []
    server = SimpleNamespace(config=SimpleNamespace(agent_artifacts=tmp_path))

    TethergateServer._send_rust_update(
        server,
        SimpleNamespace(send=sent.append),
        "req-1",
        {"facts": {"arch": "armv7l"}},
    )

    assert [message["type"] for message in sent] == [
        "update_begin",
        "update_chunk",
        "update_end",
    ]
    assert sent[0]["size"] == len(payload)
    assert base64.b64decode(sent[1]["data"]) == payload


def test_rust_update_reports_missing_artifacts_and_config(tmp_path):
    server = SimpleNamespace(config=SimpleNamespace(agent_artifacts=None))
    with pytest.raises(ServerError, match="TETHER_AGENT_ARTIFACTS is not set"):
        TethergateServer._send_rust_update(
            server, SimpleNamespace(send=lambda _: None), "req", {"facts": {}}
        )

    server = SimpleNamespace(config=SimpleNamespace(agent_artifacts=tmp_path))
    with pytest.raises(ServerError, match="unsupported node architecture"):
        TethergateServer._send_rust_update(
            server, SimpleNamespace(send=lambda _: None), "req", {"facts": {}}
        )
