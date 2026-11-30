"""Tests for the local agent-bundle preflight used by auto-update."""

from __future__ import annotations

import io
import tarfile

from tethergate import __version__
from tethergate.bundle import (
    build_agent_bundle,
    bundle_sha256,
    preflight_agent_bundle,
)


def _bundle(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _files(**overrides):
    files = {
        "tethergate/__init__.py": f'__version__ = "{__version__}"\n',
        "tethergate/agent.py": "def main():\n    return 0\n",
        "tethergate/policy.py": "SAFE_PATH = ()\n",
        "tethergate/protocol.py": "PROTOCOL_VERSION = 1\n",
        "tethergate/tripwire.py": "def detect_tripwire(value):\n    return None\n",
        "tethergate-agent.service": (
            "[Service]\n"
            "WorkingDirectory=/opt/tethergate-agent/current\n"
            "ExecStart=/usr/bin/python3 -m tethergate.agent\n"
        ),
    }
    files.update(overrides)
    return files


def test_real_bundle_passes_preflight():
    bundle = build_agent_bundle()
    result = preflight_agent_bundle(bundle, __version__, bundle_sha256(bundle))
    assert result["ok"] is True
    assert result["errors"] == []
    assert "tethergate/agent.py" in result["files"]


def test_preflight_rejects_checksum_mismatch():
    bundle = build_agent_bundle()
    result = preflight_agent_bundle(bundle, __version__, "0" * 64)
    assert result["ok"] is False
    assert any("checksum" in error for error in result["errors"])


def test_preflight_rejects_extra_members_and_bad_version():
    extra = _bundle(_files(**{"tethergate/extra.py": "x = 1\n"}))
    result = preflight_agent_bundle(extra, __version__)
    assert result["ok"] is False
    assert any("file set" in error for error in result["errors"])

    wrong = _bundle(_files(**{"tethergate/__init__.py": '__version__ = "9.9.9"\n'}))
    result = preflight_agent_bundle(wrong, __version__)
    assert result["ok"] is False
    assert any("version" in error for error in result["errors"])


def test_preflight_rejects_syntax_errors_and_unsafe_service_unit():
    broken = _bundle(_files(**{"tethergate/agent.py": "def broken(:\n"}))
    result = preflight_agent_bundle(broken, __version__)
    assert result["ok"] is False
    assert any("does not compile" in error for error in result["errors"])

    service = _bundle(
        _files(
            **{
                "tethergate-agent.service": (
                    "[Service]\nExecStart=/usr/bin/python3 -m tethergate.agent\n"
                )
            }
        )
    )
    result = preflight_agent_bundle(service, __version__)
    assert result["ok"] is False
    assert any("current release" in error for error in result["errors"])
