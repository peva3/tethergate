import datetime as dt
import hashlib
import io
import os
import stat
import tarfile
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import tethergate.agent as agent_module
from tethergate.agent import (
    MAX_OUTPUT_BYTES,
    Agent,
    _credentials_match,
    _current_bundle_sha,
    _install_renewed_credentials,
    _install_update,
    _restore_credential_backup,
    _rollback_update,
)
from tethergate.protocol import MAX_LINE_BYTES, ProtocolError, encode


def _certificate_pair() -> tuple[bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "node")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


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
    assert _current_bundle_sha(home) == hashlib.sha256(bundle).hexdigest()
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


def test_renewed_credentials_install_as_a_matching_recoverable_pair(tmp_path):
    old_key, old_cert = _certificate_pair()
    new_key, new_cert = _certificate_pair()
    cert_path = tmp_path / "client.crt"
    key_path = tmp_path / "client.key"
    cert_path.write_text(old_cert)
    key_path.write_bytes(old_key)
    key_path.chmod(0o600)
    source_key = tmp_path / "new.key"
    source_key.write_bytes(new_key)
    source_key.chmod(0o600)

    _install_renewed_credentials(cert_path, key_path, source_key, new_cert)

    assert _credentials_match(cert_path, key_path)
    assert cert_path.read_text() == new_cert.strip() + "\n"
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert cert_path.with_name(cert_path.name + ".prev").is_file()
    assert key_path.with_name(key_path.name + ".prev").is_file()

    # A crash that leaves a mismatched active key is recoverable at startup.
    key_path.write_bytes(old_key)
    assert not _credentials_match(cert_path, key_path)
    assert _restore_credential_backup(cert_path, key_path)
    assert _credentials_match(cert_path, key_path)


def test_renewed_credentials_reject_a_mismatched_key(tmp_path):
    old_key, old_cert = _certificate_pair()
    _, other_cert = _certificate_pair()
    cert_path = tmp_path / "client.crt"
    key_path = tmp_path / "client.key"
    cert_path.write_text(old_cert)
    key_path.write_bytes(old_key)
    source_key = tmp_path / "new.key"
    source_key.write_bytes(old_key)

    with pytest.raises(ProtocolError, match="does not match"):
        _install_renewed_credentials(cert_path, key_path, source_key, other_cert)

    assert cert_path.read_text() == old_cert
    assert key_path.read_bytes() == old_key


def test_file_transfer_round_trip_and_denials(tmp_path):
    import base64

    from tethergate.agent import _read_file, _safe_transfer_path, _write_file

    target = tmp_path / "sample.txt"
    data = b"hello tethergate"
    result = _write_file(
        str(target),
        base64.b64encode(data).decode(),
        hashlib.sha256(data).hexdigest(),
        0o600,
    )
    assert result["size"] == len(data)
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    read = _read_file(str(target))
    assert base64.b64decode(read["content"]) == data
    assert read["sha256"] == hashlib.sha256(data).hexdigest()
    with pytest.raises(ValueError, match="checksum"):
        _write_file(str(target), base64.b64encode(b"x").decode(), "0" * 64, 0o600)
    with pytest.raises(ValueError, match="absolute"):
        _safe_transfer_path("relative/path")
    with pytest.raises(ValueError, match="allowlist"):
        _safe_transfer_path("/dev/sda")
    with pytest.raises(ValueError, match="credential"):
        _safe_transfer_path("/home/user/.ssh/config")
    with pytest.raises(ValueError, match="credential"):
        _safe_transfer_path("/home/user/server.key")


def test_facts_are_bounded_and_useful():
    from tethergate.agent import _facts

    facts = _facts()
    assert facts["cpu_count"] >= 1
    assert facts["arch"]
    assert facts["os"]
    assert facts["kernel"]
    assert all(isinstance(key, str) for key in facts)


def test_execute_command_preserves_applet_name_for_multicall(monkeypatch):
    from tethergate import agent as agent_module

    calls: dict[str, object] = {}

    class FakeProcess:
        pid = 4242
        returncode = 0

        def __init__(self) -> None:
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")

        def wait(self, timeout=None) -> int:
            return 0

    def fake_resolve(name: str):
        assert name == "rm"
        return "/usr/bin/coreutils", None

    def fake_popen(argv, **kwargs):
        calls["argv"] = list(argv)
        calls["executable"] = kwargs.get("executable")
        return FakeProcess()

    monkeypatch.setattr(agent_module, "resolve_trusted_executable", fake_resolve)
    monkeypatch.setattr(agent_module.subprocess, "Popen", fake_popen)

    result = agent_module.execute_command("rm -f /tmp/tethergate-multicall", 5)

    assert result["allowed"] is True
    assert calls["argv"][0] == "rm"
    assert calls["executable"] == "/usr/bin/coreutils"


def test_agent_home_detects_release_layout(monkeypatch, tmp_path):
    import tethergate.agent as agent_module

    home = tmp_path / "home"
    release = home / "releases" / "1.0" / "tethergate" / "agent.py"
    release.parent.mkdir(parents=True)
    release.write_text("")
    monkeypatch.delenv("TETHER_AGENT_HOME", raising=False)
    monkeypatch.setattr(agent_module, "__file__", str(release))
    assert agent_module._agent_home() == home
    monkeypatch.setenv("TETHER_AGENT_HOME", str(tmp_path / "override"))
    assert agent_module._agent_home() == tmp_path / "override"


def test_busybox_uninstall_removes_hook_and_home(tmp_path, monkeypatch):
    home = tmp_path / "tethergate"
    sent = []

    agent = object.__new__(agent_module.Agent)
    agent.exec_thread = None
    agent.stop = threading.Event()
    agent._send = sent.append

    monkeypatch.setattr(agent_module, "_is_systemd", lambda: False)
    monkeypatch.setattr(agent_module, "_agent_home", lambda: home)

    captured = {}

    class FakePopen:
        def __init__(self, args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs

    monkeypatch.setattr(agent_module.subprocess, "Popen", FakePopen)

    agent._handle_uninstall({"request_id": "req-1"})

    assert captured["args"][0] == "/bin/sh"
    assert captured["args"][1] == "-c"
    script = captured["args"][2]
    assert "/etc/kvmd/user/scripts/S99tethergate" in script
    assert str(home) in script
    assert script.count("kill ") >= 2
    assert "systemctl" not in script
    assert captured["kwargs"]["start_new_session"] is True
    assert sent == [
        {
            "type": "uninstall_result",
            "request_id": "req-1",
            "uninstall_ok": True,
        }
    ]
    assert agent.stop.is_set()


def test_file_writes_are_confined_and_backup_accounts_denied(tmp_path):
    import base64

    from tethergate.agent import _read_file, _write_file

    payload = base64.b64encode(b"x").decode()
    digest = hashlib.sha256(b"x").hexdigest()
    with pytest.raises(ValueError, match="path is protected"):
        _write_file("/etc/pam.d/common-auth", payload, digest, 0o600)
    for denied_write in (
        "/root/.bashrc",
        "/home/someone/.bashrc",
        "/home/someone/.profile",
        "/etc/kvmd/user/scripts/S99tethergate",
        "/etc/ld.so.conf.d/tethergate.conf",
        "/etc/dropbear/authorized_keys",
    ):
        with pytest.raises(ValueError, match="file-write allowlist|path is protected|shell startup"):
            _write_file(denied_write, payload, digest, 0o600)
    allowed = tmp_path / "allowed.txt"
    _write_file(str(allowed), payload, digest, 0o600)
    assert allowed.read_bytes() == b"x"
    for denied in ("/etc/shadow-", "/etc/security/opasswd"):
        with pytest.raises(ValueError, match="path is protected"):
            _read_file(denied)


def test_chunked_binary_update_installs_the_static_agent(tmp_path, monkeypatch):
    import base64
    import threading

    import tethergate.agent as agent_module

    payload = b"\x7fELF" + b"\0" * 4096
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(agent_module, "_agent_home", lambda: tmp_path)
    seen = {}
    monkeypatch.setattr(
        agent_module,
        "_write_runtime_service",
        lambda home, config: seen.update(home=home, config=config),
    )

    agent = object.__new__(agent_module.Agent)
    agent.stop = threading.Event()
    agent.exec_thread = None
    agent.binary_update = None
    sent = []
    agent._send = sent.append

    agent._handle_binary_update(
        {
            "type": "update_begin",
            "request_id": "req-1",
            "version": "9.9.9",
            "sha256": digest,
            "size": len(payload),
            "chunks": 2,
        }
    )
    half = len(payload) // 2
    for seq, part in enumerate((payload[:half], payload[half:])):
        agent._handle_binary_update(
            {
                "type": "update_chunk",
                "request_id": "req-1",
                "seq": seq,
                "data": base64.b64encode(part).decode(),
            }
        )
    agent._handle_binary_update(
        {"type": "update_end", "request_id": "req-1"}
    )

    installed = tmp_path / "bin" / "tethergate-agent"
    assert installed.read_bytes() == payload
    assert installed.stat().st_mode & 0o777 == 0o755
    assert sent[-1]["update_ok"] is True
    assert sent[-1]["version"] == "9.9.9"
    assert seen["home"] == tmp_path
    assert agent.stop.is_set()
    assert not list((tmp_path / "staging").glob(".binary-*"))


def test_chunked_binary_update_rejects_a_bad_digest(tmp_path, monkeypatch):
    import base64
    import threading

    import tethergate.agent as agent_module

    monkeypatch.setattr(agent_module, "_agent_home", lambda: tmp_path)
    agent = object.__new__(agent_module.Agent)
    agent.stop = threading.Event()
    agent.exec_thread = None
    agent.binary_update = None
    sent = []
    agent._send = sent.append
    payload = b"\0" * 2048

    agent._handle_binary_update(
        {
            "type": "update_begin",
            "request_id": "req-2",
            "version": "9.9.9",
            "sha256": "0" * 64,
            "size": len(payload),
            "chunks": 1,
        }
    )
    agent._handle_binary_update(
        {
            "type": "update_chunk",
            "request_id": "req-2",
            "seq": 0,
            "data": base64.b64encode(payload).decode(),
        }
    )
    agent._handle_binary_update({"type": "update_end", "request_id": "req-2"})

    assert sent[-1]["update_ok"] is False
    assert "checksum" in sent[-1]["error"]
    assert not (tmp_path / "bin" / "tethergate-agent").exists()
    assert agent.binary_update is None
