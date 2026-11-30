import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

from tethergate.agent import MAX_OUTPUT_BYTES, Agent, _install_update, _rollback_update
from tethergate.protocol import MAX_LINE_BYTES, encode


def test_result_is_shrunk_to_fit_protocol_line():
    agent = Agent({"heartbeat_seconds": 5})
    sent = {}
    agent._send = lambda message: sent.update(message)  # type: ignore[method-assign]
    result = {
        "type": "result",
        "request_id": "r1",
        "allowed": True,
        "exit_code": 0,
        "stdout": "a" * MAX_OUTPUT_BYTES,
        "stderr": "b" * MAX_OUTPUT_BYTES,
        "duration_ms": 1,
        "timed_out": False,
        "truncated": False,
    }
    agent._send_result(result)
    assert len(encode(sent)) <= MAX_LINE_BYTES
    assert sent["truncated"] is True
    assert len(sent["stdout"]) < MAX_OUTPUT_BYTES
    assert len(sent["stderr"]) < MAX_OUTPUT_BYTES


def _bundle(version: str) -> bytes:
    files = {
        "tethergate/__init__.py": f'__version__ = "{version}"\n',
        "tethergate/agent.py": "# agent\n",
        "tethergate/policy.py": "# policy\n",
        "tethergate/protocol.py": "# protocol\n",
        "tethergate/tripwire.py": "# tripwire\n",
        "tethergate-agent.service": "[Service]\n",
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _layout(tmp_path):
    home = tmp_path / "agent"
    old = home / "releases" / "0.1.0"
    old.mkdir(parents=True)
    os.symlink(str(old), home / "current")
    return home, old


def test_agent_update_installs_and_rolls_back(tmp_path):
    home, old = _layout(tmp_path)
    bundle = _bundle("0.4.0")
    service = tmp_path / "service"
    assert (
        _install_update(
            bundle,
            hashlib.sha256(bundle).hexdigest(),
            "0.4.0",
            home=home,
            service_target=service,
        )
        == "0.4.0"
    )
    assert os.readlink(home / "current").startswith(
        str(home / "releases" / "0.4.0-")
    )
    assert os.readlink(home / "previous") == str(old)
    current = Path(os.readlink(home / "current"))
    assert (current / "tethergate" / "agent.py").is_file()
    assert service.is_file()
    assert _rollback_update(home=home) == "0.1.0"
    assert os.readlink(home / "current") == str(old)


def test_agent_update_rejects_bad_checksum_and_paths(tmp_path):
    home, _ = _layout(tmp_path)
    bundle = _bundle("0.4.0")
    with pytest.raises(ValueError, match="checksum"):
        _install_update(bundle, "0" * 64, "0.4.0", home=home, service_target=tmp_path / "s")
    with pytest.raises(ValueError, match="version"):
        _install_update(
            bundle,
            hashlib.sha256(bundle).hexdigest(),
            "../escape",
            home=home,
            service_target=tmp_path / "s",
        )
