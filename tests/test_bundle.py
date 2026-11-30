from __future__ import annotations

import io
import tarfile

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
