from __future__ import annotations

import io
import tarfile
from pathlib import Path

from tethergate.bundle import build_agent_bundle, bundle_sha256

EXPECTED = {
    "tethergate/__init__.py",
    "tethergate/agent.py",
    "tethergate/policy.py",
    "tethergate/protocol.py",
    "tethergate/tripwire.py",
    "tethergate-agent.service",
}


def test_bundle_is_deterministic_and_contains_only_agent_files():
    first = build_agent_bundle()
    second = build_agent_bundle()
    assert first[4:8] == b"\x00\x00\x00\x00"
    assert first == second
    assert bundle_sha256(first) == bundle_sha256(second)
    assert len(bundle_sha256(first)) == 64

    with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as archive:
        members = archive.getmembers()
        assert {member.name for member in members} == EXPECTED
        for member in members:
            assert member.isfile()
            assert member.uid == 0 and member.gid == 0
            assert member.mtime == 0
            assert member.mode == 0o644
            assert archive.extractfile(member).read()
        service = archive.extractfile("tethergate-agent.service").read().decode()
        assert "LimitCORE=0" in service
        assert "LimitFSIZE=256M" in service
        assert "LimitNOFILE=1024" in service
        agent = archive.extractfile("tethergate/agent.py").read().decode()
        assert "preexec_fn=" not in agent
        assert "_apply_resource_limits()" in agent


def test_fresh_installer_records_the_bundle_marker():
    installer = (
        Path(__file__).resolve().parents[1]
        / "tethergate"
        / "templates"
        / "install.sh"
    ).read_text()
    marker = '> "$RELEASE/.tethergate-bundle"'
    assert marker in installer
    assert installer.index(marker) < installer.index('ln -sfn "$RELEASE" "$CURRENT"')


def test_installer_supports_busybox_router_nodes():
    installer = (
        Path(__file__).resolve().parents[1]
        / "tethergate"
        / "templates"
        / "install.sh"
    ).read_text()
    assert "INIT=busybox" in installer
    assert "/userdata/tethergate" in installer
    assert "/etc/kvmd/user/scripts" in installer
    assert "S99tethergate" in installer
    assert "armv7l" in installer
    assert 'ln -sfn "$AGENT_HOME/run.sh" "$SERVICE"' in installer
    assert "/etc/systemd/system/tethergate-agent.service" in installer
    assert "TETHER_INSTALL_DRY_RUN" in installer
    assert "TETHER_INSTALL_UPGRADE" in installer
    assert "/proc/[0-9]*" in installer


def test_installer_defaults_to_the_rust_agent():
    installer = (
        Path(__file__).resolve().parents[1]
        / "tethergate"
        / "templates"
        / "install.sh"
    ).read_text()
    assert 'RUNTIME=${TETHER_INSTALL_RUNTIME:-@@AGENT_RUNTIME@@}' in installer
    assert "agent-$RUST_ARCH.sha256" in installer
    assert "tethergate-agent.prev" in installer
    assert "update.pub" in installer
    assert 'ExecStart=$AGENT_HOME/bin/tethergate-agent run --config $CONFIG' in installer
    assert '"$AGENT_HOME/bin/tethergate-agent"' in installer or \
        "$AGENT_HOME/bin/tethergate-agent" in installer
    assert "TETHER_INSTALL_RUNTIME=python" in installer
    assert "RUNTIME=python" in installer or "TETHER_INSTALL_RUNTIME" in installer
