import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tethergate.client import ControlError, control_data
from tethergate.server import TethergateServer, ServerConfig, _redact_path
from tethergate.store import StoreError
from tethergate import crypto

REPO_ROOT = Path(__file__).resolve().parents[1]


def _csr_and_key(tmp_path: Path):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "test")])
        )
        .sign(key, hashes.SHA256())
    )
    key_path = tmp_path / "client.key"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key_path


def _post_json(url: str, body: dict, ca: Path) -> dict:
    context = ssl.create_default_context(cafile=str(ca))
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, context=context, timeout=10) as response:
        return json.load(response)


@pytest.fixture
def running_server(tmp_path, monkeypatch):
    monkeypatch.delenv("TETHER_MASTER_KEY", raising=False)
    monkeypatch.setenv("TETHER_ALLOW_LOCAL_KEY", "1")
    config = ServerConfig(
        data_dir=tmp_path / "data",
        bind="127.0.0.1",
        http_port=0,
        control_port=0,
        socket_path=tmp_path / "data" / "control.sock",
        mcp_socket_path=tmp_path / "data" / "mcp.sock",
        public_host="127.0.0.1",
        sans=("127.0.0.1", "localhost"),
    )
    server = TethergateServer(config)
    server.start()
    yield server
    server.stop()


def test_existing_local_master_key_loads_without_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("TETHER_MASTER_KEY", raising=False)
    monkeypatch.delenv("REMOTE_MCP_MASTER_KEY", raising=False)
    monkeypatch.delenv("TETHER_ALLOW_LOCAL_KEY", raising=False)
    secrets_dir = tmp_path / "data" / "secrets"
    secrets_dir.mkdir(parents=True)
    key_path = secrets_dir / "master.key"
    key_path.write_text(base64.urlsafe_b64encode(b"A" * 32).decode() + "\n")
    key_path.chmod(0o600)
    config = ServerConfig(
        data_dir=tmp_path / "data",
        bind="127.0.0.1",
        http_port=0,
        control_port=0,
        socket_path=tmp_path / "data" / "control.sock",
        mcp_socket_path=tmp_path / "data" / "mcp.sock",
        public_host="127.0.0.1",
        sans=("127.0.0.1",),
    )
    server = TethergateServer(config)
    try:
        assert len(server.master_key) == 32
    finally:
        server.stop()


def _enroll(server: TethergateServer, tmp_path: Path, name="node-e2e"):
    info = server.add_node(name, 900)
    token = info["token"]
    csr_pem, key_path = _csr_and_key(tmp_path)
    node_id = str(uuid.uuid4())
    url = f"https://127.0.0.1:{server.http_port}/enroll/{token}"
    payload = _post_json(
        url,
        {
            "node_id": node_id,
            "hostname": "test-host",
            "agent_version": "0.1.0",
            "csr_pem": csr_pem,
        },
        server.ca_path,
    )
    cert_path = tmp_path / "client.crt"
    cert_path.write_text(payload["certificate"])
    cert_path.chmod(0o644)
    config_path = tmp_path / "agent.json"
    config_path.write_text(
        json.dumps(
            {
                "server_host": "127.0.0.1",
                "server_port": server.control_port,
                "server_name": "127.0.0.1",
                "node_id": node_id,
                "node_name": payload["node_name"],
                "cert_file": str(cert_path),
                "key_file": str(key_path),
                "ca_file": str(server.ca_path),
                "heartbeat_seconds": 5,
            }
        )
    )
    config_path.chmod(0o600)
    return token, config_path


def _start_agent(config_path: Path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.Popen(
        [sys.executable, "-m", "tethergate.agent", "--config", str(config_path)],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


def _wait_online(server: TethergateServer, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        nodes = server.list_nodes()
        if nodes and nodes[0]["online"]:
            return nodes[0]
        time.sleep(0.1)
    raise AssertionError("agent did not come online")


def _cli(server: TethergateServer, *args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["TETHER_SOCKET"] = str(server.config.socket_path)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "tethergate", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_cli_json_contract_used_by_opencode_plugin(running_server, tmp_path):
    server = running_server
    _enroll(server, tmp_path)
    session_id = "ses_cli-contract"
    granted = _cli(
        server,
        "session",
        "grant",
        session_id,
        "--node",
        "node-e2e",
    )
    assert granted.returncode == 0, granted.stderr
    sessions = json.loads(
        _cli(server, "session", "list", "--json").stdout
    )
    assert sessions[0]["session_id"] == session_id
    assert sessions[0]["node_names"] == ["node-e2e"]
    access = json.loads(_cli(server, "access", "show", "--json").stdout)
    assert access["default"] == "deny"
    assert access["session_grants"][0]["session_id"] == session_id
    nodes = json.loads(_cli(server, "node", "list", "--json").stdout)
    assert nodes[0]["name"] == "node-e2e"
    created = json.loads(
        _cli(server, "node", "add", "new-node", "--json").stdout
    )
    assert created["name"] == "new-node"
    assert created["token"]
    assert created["command"].startswith("curl ")
    fleet = json.loads(_cli(server, "fleet", "add", "--json").stdout)
    assert fleet["id"].startswith("flt_")
    assert "/fleet/install/" in fleet["command"]
    revoked = _cli(server, "session", "revoke", session_id)
    assert revoked.returncode == 0, revoked.stderr
    assert json.loads(_cli(server, "session", "list", "--json").stdout) == []


def test_fleet_installer_uses_public_host_not_lan_bind():
    server = SimpleNamespace(
        config=SimpleNamespace(public_host="100.64.0.10"),
        http_port=8787,
        pin="test-pin",
    )
    command = TethergateServer.fleet_install_command(server, "token")
    assert "https://100.64.0.10:8787/fleet/install/token" in command
    assert "192.168.1.10" not in command


def test_fleet_installer_enrolls_multiple_hostnames(running_server, tmp_path):
    server = running_server
    fleet = server.add_fleet("test-fleet", 900, 5)
    token = fleet["token"]
    assert "/fleet/install/" in fleet["command"]
    url = f"https://127.0.0.1:{server.http_port}/fleet/install/{token}"
    context = ssl.create_default_context(cafile=str(server.ca_path))
    with urllib.request.urlopen(url, context=context, timeout=10) as response:
        script = response.read().decode()
    assert "/fleet/enroll/" in script
    assert "download/" in script

    names = []
    for _ in range(2):
        csr_pem, _key = _csr_and_key(tmp_path)
        payload = _post_json(
            f"https://127.0.0.1:{server.http_port}/fleet/enroll/{token}",
            {
                "node_id": str(uuid.uuid4()),
                "hostname": "fleet-host",
                "agent_version": "0.3.0",
                "csr_pem": csr_pem,
            },
            server.ca_path,
        )
        names.append(payload["node_name"])
    assert names[0] == "fleet-host"
    assert names[1] != names[0]
    assert {node["name"] for node in server.list_nodes()} == set(names)


def test_installer_script_is_fully_rendered_and_pinned(running_server):
    server = running_server
    info = server.add_node("installer-node", 900)
    script = server.installer_script(info["token"])
    assert script is not None
    assert "@@" not in script
    assert "--pinnedpubkey" in script
    assert "--proto-redir '=https'" in script
    assert "tethergate/tripwire.py" in script
    assert "systemctl enable tethergate-agent.service >/dev/null 2>&1 \\" in script
    assert "failed to enable tethergate-agent.service" in script
    assert script.count(info["token"]) >= 2


def test_full_enrollment_exec_policy_and_revocation(running_server, tmp_path):
    server = running_server
    token, config_path = _enroll(server, tmp_path)
    agent = _start_agent(config_path)
    try:
        _wait_online(server)
        session_id = "ses_test-session"
        server.grant_session_control(session_id, all_nodes=True)
        ok = server.execute_node(
            "node-e2e", "echo e2e-ok", 10, session_id=session_id
        )
        assert ok["allowed"] is True
        assert ok["exit_code"] == 0
        assert "e2e-ok" in ok["stdout"]

        denied = server.execute_node(
            "node-e2e", "rm -rf /", 10, session_id=session_id
        )
        assert denied["allowed"] is False
        assert denied["rule"] == "protected-path"
        assert Path("/").exists()

        evil = tmp_path / "evil"
        shutil.copy2("/bin/true", evil)
        evil.chmod(0o755)
        untrusted = server.execute_node(
            "node-e2e", str(evil), 10, session_id=session_id
        )
        assert untrusted["allowed"] is False
        assert untrusted["rule"] == "untrusted-executable"

        assert server.store.verify_audit_chain()["valid"] is True

        # MCP stdio bridge against the same daemon.
        env = os.environ.copy()
        env["TETHER_SOCKET"] = str(server.config.socket_path)
        env["TETHER_MCP_SOCKET"] = str(server.config.mcp_socket_path)
        env["PYTHONPATH"] = str(REPO_ROOT)
        requests = "\n".join(
            json.dumps(message)
            for message in (
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"},
                },
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "remote_node_exec",
                        "arguments": {"node": "node-e2e", "command": "echo via-mcp"},
                        "_meta": {"ai.opencode/sessionID": session_id},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "remote_list_nodes", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "remote_list_nodes",
                        "arguments": {},
                        "_meta": {"ai.opencode/sessionID": session_id},
                    },
                },
            )
        )
        bridge = subprocess.run(
            [sys.executable, "-m", "tethergate.mcp"],
            input=requests + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        responses = [json.loads(line) for line in bridge.stdout.splitlines() if line]
        assert responses[0]["result"]["serverInfo"]["name"] == "tethergate"
        tools = responses[1]["result"]["tools"]
        assert len(tools) == 8
        assert {tool["name"] for tool in tools} == {
            "remote_list_nodes",
            "remote_node_exec",
            "remote_bulk_exec",
            "remote_get_file",
            "remote_put_file",
            "remote_policy_check",
            "remote_audit_tail",
            "remote_audit_search",
        }
        for tool in tools:
            annotations = tool["annotations"]
            assert annotations["title"]
            assert isinstance(annotations["readOnlyHint"], bool)
            assert isinstance(annotations["destructiveHint"], bool)
            assert isinstance(annotations["idempotentHint"], bool)
            assert isinstance(annotations["openWorldHint"], bool)
        assert "via-mcp" in responses[2]["result"]["content"][0]["text"]
        assert responses[3]["result"]["isError"] is True
        assert "session" in responses[3]["result"]["content"][0]["text"]
        assert responses[4]["result"]["isError"] is False
        assert "node-e2e" in responses[4]["result"]["content"][0]["text"]

        # A session with no grant is denied before it can even list nodes.
        with pytest.raises(StoreError):
            server.list_nodes("ses_ungranted", gated=True)
        with pytest.raises(StoreError):
            server.execute_node(
                "node-e2e", "echo nope", 10, session_id="ses_ungranted"
            )

        # A named subset is enough for the matching node and is visible.
        server.grant_session_control("ses_subset", nodes=["node-e2e"])
        visible = server.list_nodes("ses_subset", gated=True)
        assert [node["name"] for node in visible] == ["node-e2e"]
        subset = server.execute_node(
            "node-e2e", "echo subset", 10, session_id="ses_subset"
        )
        assert subset["allowed"] is True
        assert "subset" in subset["stdout"]

        # Default-all is an explicit opt-in and applies to a new session id.
        with pytest.raises(StoreError):
            server.set_default_access_control("all", confirm=False)
        server.set_default_access_control("all", confirm=True)
        assert [node["name"] for node in server.list_nodes(
            "ses_new_default", gated=True
        )] == ["node-e2e"]
        server.set_default_access_control("deny", confirm=False)

        # Token replay is rejected.
        with pytest.raises(urllib.error.HTTPError) as exc:
            _post_json(
                f"https://127.0.0.1:{server.http_port}/enroll/{token}",
                {
                    "node_id": str(uuid.uuid4()),
                    "hostname": "replay",
                    "agent_version": "0.1.0",
                    "csr_pem": _csr_and_key(tmp_path)[0],
                },
                server.ca_path,
            )
        assert exc.value.code == 403

        # The server precheck denies obvious payloads without quarantining.
        precheck = server.execute_node(
            "node-e2e", "bash -c 'rm -rf /'", 10, session_id=session_id
        )
        assert precheck["allowed"] is False
        assert precheck["rule"] == "tripwire"
        assert server.store.get_node("node-e2e")["status"] == "active"

        # A payload hidden in a script file is invisible to the server
        # precheck; the node agent reads it, trips, and quarantines.
        evil = tmp_path / "evil.sh"
        evil.write_text("rm -rf /etc\n", encoding="utf-8")
        tripwire = server.execute_node(
            "node-e2e", f"bash {evil}", 10, session_id=session_id
        )
        assert tripwire["tripwire"] is True
        assert tripwire["allowed"] is False
        assert tripwire["timed_out"] is False
        assert server.store.get_node("node-e2e")["status"] == "quarantined"
        with pytest.raises(StoreError):
            server.execute_node(
                "node-e2e", "echo blocked", 10, session_id=session_id
            )
        assert server.reactivate_node("node-e2e")["status"] == "active"

        # mTLS without a client certificate is rejected during handshake.
        context = ssl.create_default_context(cafile=str(server.ca_path))
        raw = socket.create_connection(("127.0.0.1", server.control_port), timeout=5)
        wrapped = context.wrap_socket(raw, server_hostname="127.0.0.1")
        try:
            wrapped.sendall(b'{"type":"hello"}\n')
            response = wrapped.recv(1)
        except (ssl.SSLError, ConnectionError, socket.timeout, OSError):
            response = b""
        assert response == b""
        wrapped.close()

        server.revoke_node("node-e2e")
        time.sleep(0.5)
        assert not any(node["online"] for node in server.list_nodes())
    finally:
        agent.terminate()
        try:
            agent.wait(timeout=5)
        except subprocess.TimeoutExpired:
            agent.kill()
            agent.wait(timeout=5)
        if agent.stderr is not None:
            agent.stderr.close()


def test_fleet_and_install_tokens_are_redacted_from_http_logs():
    assert _redact_path("/fleet/install/abc/def") == "/fleet/install/<redacted>"
    assert _redact_path("//fleet/install/abc") == "/fleet/install/<redacted>"
    assert _redact_path("https://example.test/install/secret") == "/install/<redacted>"
    assert _redact_path("/download/token/agent.tar.gz") == "/download/<redacted>"


def test_stalled_tls_handshake_does_not_block_health(running_server):
    server = running_server
    stalled = socket.create_connection(("127.0.0.1", server.http_port), timeout=3)
    try:
        context = ssl.create_default_context(cafile=str(server.ca_path))
        with urllib.request.urlopen(
            f"https://127.0.0.1:{server.http_port}/healthz",
            context=context,
            timeout=5,
        ) as response:
            body = json.load(response)
        assert body["ok"] is True
    finally:
        stalled.close()


def test_control_capability_blocks_unapproved_mutations(tmp_path, monkeypatch):
    monkeypatch.setenv("TETHER_ALLOW_LOCAL_KEY", "1")
    config = ServerConfig(
        data_dir=tmp_path / "data",
        bind="127.0.0.1",
        http_port=0,
        control_port=0,
        socket_path=tmp_path / "data" / "control.sock",
        mcp_socket_path=tmp_path / "data" / "mcp.sock",
        public_host="127.0.0.1",
        sans=("127.0.0.1", "localhost"),
        control_capability="cap-" + "a" * 32,
    )
    server = TethergateServer(config)
    server.start()
    try:
        monkeypatch.delenv("TETHER_CONTROL_CAPABILITY", raising=False)
        with pytest.raises(ControlError):
            control_data({"cmd": "nodes.list"}, socket_path=config.socket_path)
        with pytest.raises(ControlError):
            control_data(
                {"cmd": "sessions.grant", "session_id": "ses_capability1", "all_nodes": True},
                socket_path=config.socket_path,
            )
        with pytest.raises(ControlError):
            control_data(
                {"cmd": "exec", "node": "x", "command": "id"},
                socket_path=config.socket_path,
            )
        monkeypatch.setenv("TETHER_CONTROL_CAPABILITY", config.control_capability or "")
        granted = control_data(
            {"cmd": "sessions.grant", "session_id": "ses_capability1", "all_nodes": True},
            socket_path=config.socket_path,
        )
        assert granted["all_nodes"] is True
    finally:
        server.stop()


def test_audit_failure_blocks_control_mutations(running_server, monkeypatch):
    def fail_audit(**kwargs):
        raise StoreError("audit log unavailable")

    monkeypatch.setattr(running_server.store, "append_audit", fail_audit)

    with pytest.raises(StoreError):
        running_server.add_node("audit-blocked")
    assert running_server.store.get_node("audit-blocked") is None

    with pytest.raises(StoreError):
        running_server.set_default_access_control("all", confirm=True)
    assert running_server.store.get_default_access() == "deny"


def test_expiring_node_certificate_is_renewed_over_mtls(
    running_server, tmp_path, monkeypatch
):
    server = running_server
    monkeypatch.setattr(crypto, "CLIENT_VALIDITY_DAYS", 10)
    _, config_path = _enroll(server, tmp_path, name="renew-e2e")
    config = json.loads(config_path.read_text())
    cert_path = Path(config["cert_file"])
    key_path = Path(config["key_file"])
    before = cert_path.read_text()
    key_before = key_path.read_text()
    agent = _start_agent(config_path)
    try:
        node = _wait_online(server)
        deadline = time.time() + 5
        after = before
        while time.time() < deadline and after == before:
            after = cert_path.read_text()
            time.sleep(0.1)
        assert after != before
        assert key_path.read_text() != key_before
        assert node["cert_days_left"] <= 10
        actions = [entry["action"] for entry in server.store.audit_tail(20)]
        assert "cert_renew" in actions
    finally:
        agent.terminate()
        agent.wait(timeout=10)


def test_auto_update_status_and_operator_controls(running_server):
    server = running_server
    status = server.handle_control({"cmd": "auto_update.status"})["data"]
    assert status["enabled"] is True
    assert status["preflight"]["ok"] is True
    assert status["pending_nodes"] == []

    paused = server.handle_control(
        {"cmd": "auto_update.pause", "reason": "test pause"}
    )["data"]
    assert paused["paused"] is True
    assert paused["state"] == "paused"

    resumed = server.handle_control({"cmd": "auto_update.resume"})["data"]
    assert resumed["paused"] is False
    assert resumed["state"] == "waiting"

    with pytest.raises(StoreError, match="confirm"):
        server.handle_control({"cmd": "auto_update.run"})
    started = server.handle_control(
        {"cmd": "auto_update.run", "confirm": True}
    )["data"]
    assert started["state"] == "waiting"
    assert started["eligible_in_seconds"] == 0


def test_list_nodes_reports_the_agent_bundle(running_server, tmp_path):
    server = running_server
    _enroll(server, tmp_path, name="bundle-visible")
    node = server.store.get_node("bundle-visible")
    server.store.touch_node(node["id"], "host", "0.4.0", "c" * 64)
    listed = server.list_nodes()
    assert listed[0]["agent_bundle"] == "c" * 64


def test_auto_update_cli_contract(running_server):
    server = running_server
    status = json.loads(_cli(server, "auto", "status", "--json").stdout)
    assert status["enabled"] is True
    assert status["preflight"]["ok"] is True

    paused = _cli(server, "auto", "pause", "--reason", "cli test")
    assert paused.returncode == 0, paused.stderr
    assert "paused" in paused.stdout.lower()

    resumed = _cli(server, "auto", "resume")
    assert resumed.returncode == 0, resumed.stderr
    assert "waiting" in resumed.stdout.lower()

    refused = _cli(server, "auto", "run")
    assert refused.returncode == 2
    assert "--yes" in refused.stderr


def test_auto_update_config_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("TETHER_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("TETHER_BIND", "127.0.0.1")
    monkeypatch.setenv("TETHER_PUBLIC_HOST", "127.0.0.1")
    monkeypatch.setenv("TETHER_AUTO_UPDATE", "off")
    monkeypatch.setenv("TETHER_AUTO_UPDATE_DELAY_SECONDS", "42")
    monkeypatch.setenv("TETHER_AUTO_UPDATE_STAGGER_SECONDS", "7")
    config = ServerConfig.from_env()
    assert config.auto_update is False
    assert config.auto_update_delay_seconds == 42
    assert config.auto_update_stagger_seconds == 7


def test_mcp_socket_role_cannot_mutate_access(running_server):
    server = running_server
    with pytest.raises(StoreError, match="admin socket"):
        server.handle_control({"cmd": "nodes.add", "name": "blocked"}, role="mcp")
    with pytest.raises(StoreError, match="admin socket"):
        server.handle_control(
            {"cmd": "sessions.grant", "session_id": "ses_test-one", "all_nodes": True},
            role="mcp",
        )
    with pytest.raises(StoreError, match="CLI-origin"):
        server.handle_control(
            {"cmd": "exec", "actor": "cli", "node": "x", "command": "id"},
            role="mcp",
        )
    with pytest.raises(StoreError, match="CLI-origin"):
        server.handle_control(
            {"cmd": "bulk.exec", "actor": "cli", "nodes": ["x"], "command": "id"},
            role="mcp",
        )
    with pytest.raises(StoreError, match="CLI-origin"):
        server.handle_control(
            {"cmd": "file.get", "actor": "cli", "node": "x", "path": "/tmp/x"},
            role="mcp",
        )
    with pytest.raises(StoreError, match="session"):
        server.handle_control({"cmd": "nodes.list"}, role="mcp")
    with pytest.raises(StoreError, match="session"):
        server.handle_control({"cmd": "audit.tail", "limit": 5}, role="mcp")
    with pytest.raises(StoreError, match="session"):
        server.handle_control(
            {"cmd": "file.get", "actor": "mcp", "node": "x", "path": "/tmp/x"},
            role="mcp",
        )
    assert server.store.get_node("blocked") is None


def test_metrics_endpoint_is_disabled_without_a_token(running_server):
    server = running_server
    context = ssl.create_default_context(cafile=str(server.ca_path))
    url = f"https://127.0.0.1:{server.http_port}/metrics"
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(url, context=context, timeout=5)
    assert error.value.code == 404


def test_freeze_set_requires_explicit_state(running_server):
    from tethergate.client import control_data

    with pytest.raises(ControlError, match="frozen is required"):
        control_data(
            {"cmd": "freeze.set", "reason": "missing state"},
            socket_path=running_server.config.socket_path,
        )
    assert running_server.store.get_freeze()["frozen"] is False


def test_node_labels_require_a_label_map(running_server):
    from tethergate.client import control_data

    node = running_server.add_node("labels-node", 900)
    assert node["command"].startswith("curl ")
    with pytest.raises(ControlError, match="labels is required"):
        control_data(
            {"cmd": "nodes.labels", "node": "labels-node"},
            socket_path=running_server.config.socket_path,
        )


def test_audit_sink_url_rejects_embedded_credentials(tmp_path, monkeypatch):
    from tethergate.server import ServerError

    monkeypatch.setenv("TETHER_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("TETHER_BIND", "127.0.0.1")
    monkeypatch.setenv("TETHER_PUBLIC_HOST", "127.0.0.1")
    monkeypatch.setenv("TETHER_AUDIT_SINK_URL", "https://user:pass@sink.example/audit")
    with pytest.raises(ServerError, match="must not contain credentials"):
        ServerConfig.from_env()


def test_file_transfer_requires_per_node_permission(running_server, tmp_path):
    server = running_server
    token, config_path = _enroll(server, tmp_path)
    agent = _start_agent(config_path)
    try:
        _wait_online(server)
        target = tmp_path / "note.txt"
        target.write_text("tethergate file gate\n", encoding="utf-8")

        grant = server.grant_session_control("ses_file-gate", nodes=["node-e2e"])
        assert grant["file_node_names"] == []
        with pytest.raises(StoreError, match="not enabled"):
            server.get_file(
                "node-e2e",
                str(target),
                actor="mcp",
                session_id="ses_file-gate",
            )
        denied = [
            entry
            for entry in server.store.audit_tail(20)
            if entry["action"] == "file_get"
            and entry["outcome"] == "denied"
            and entry["payload"].get("rule") == "file-access"
        ]
        assert denied

        grant = server.grant_session_control(
            "ses_file-gate", nodes=["node-e2e"], file_nodes=["node-e2e"]
        )
        assert grant["file_node_names"] == ["node-e2e"]
        result = server.get_file(
            "node-e2e",
            str(target),
            actor="mcp",
            session_id="ses_file-gate",
        )
        assert base64.b64decode(result["content"]).decode() == (
            "tethergate file gate\n"
        )

        # Upload follows the same permission.
        put = server.put_file(
            "node-e2e",
            str(tmp_path / "upload.txt"),
            base64.b64encode(b"uploaded").decode(),
            __import__("hashlib").sha256(b"uploaded").hexdigest(),
            0o600,
            actor="mcp",
            session_id="ses_file-gate",
        )
        assert put["size"] == 8
        assert (tmp_path / "upload.txt").read_bytes() == b"uploaded"

        # Clearing the file list denies transfer immediately.
        server.grant_session_control(
            "ses_file-gate", nodes=["node-e2e"], file_nodes=[]
        )
        with pytest.raises(StoreError, match="not enabled"):
            server.get_file(
                "node-e2e",
                str(target),
                actor="mcp",
                session_id="ses_file-gate",
            )

        # CLI-origin transfers are operator actions and are not gated.
        assert server.get_file("node-e2e", str(target), actor="cli")["size"] > 0
    finally:
        agent.terminate()
        agent.wait(timeout=10)


def test_request_drain_tracks_in_flight_handlers(running_server):
    server = running_server
    assert server._drain_requests(0.01) == 0
    server._request_started()
    assert server._drain_requests(0.01) == 1
    server._request_finished()
    assert server._drain_requests(0.01) == 0


def test_web_ui_requires_insecure_opt_in_off_loopback(tmp_path, monkeypatch):
    from tethergate.server import ServerConfig, ServerError

    monkeypatch.setenv("TETHER_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("TETHER_BIND", "127.0.0.1")
    monkeypatch.setenv("TETHER_PUBLIC_HOST", "127.0.0.1")
    monkeypatch.setenv("TETHER_WEB_BIND", "100.64.0.5")
    monkeypatch.setenv("TETHER_WEB_PORT", "8789")
    monkeypatch.setenv("TETHER_WEB_TOKEN", "token-value")
    monkeypatch.delenv("TETHER_WEB_ALLOW_INSECURE", raising=False)
    with pytest.raises(ServerError, match="unencrypted"):
        ServerConfig.from_env()
    monkeypatch.setenv("TETHER_WEB_ALLOW_INSECURE", "1")
    config = ServerConfig.from_env()
    assert config.web_allow_insecure is True
    assert config.web_bind == "100.64.0.5"


def test_unauthenticated_control_socket_rejects_open_permissions(running_server):
    import dataclasses
    from types import SimpleNamespace

    from tethergate.server import ServerError, TethergateServer

    config = dataclasses.replace(running_server.config, control_capability=None)
    fake = SimpleNamespace(config=config)
    TethergateServer._check_control_socket_permissions(fake)
    os.chmod(config.socket_path, 0o666)
    try:
        with pytest.raises(ServerError, match="accessible to other users"):
            TethergateServer._check_control_socket_permissions(fake)
    finally:
        os.chmod(config.socket_path, 0o600)
