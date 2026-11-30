import os
import subprocess

import pytest

import remote_mcp.containers as containers


def _container(tmp_path, **overrides):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx\n")
    data = {
        "name": "web",
        "image": "nginx:latest",
        "state": "running",
        "compose": {
            "managed": True,
            "project": "demo",
            "service": "web",
            "working_dir": str(tmp_path),
            "config_files": [str(compose)],
        },
    }
    data.update(overrides)
    return data


def _trust_all(monkeypatch):
    monkeypatch.setattr(containers, "is_protected_path", lambda *a, **k: True)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root-owned test files")
def test_compose_project_validation(tmp_path, monkeypatch):
    _trust_all(monkeypatch)
    info = containers.validate_compose_project(_container(tmp_path))
    assert info["project"] == "demo"
    assert info["service"] == "web"
    assert info["config_files"] == [str(tmp_path / "docker-compose.yml")]


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root-owned test files")
def test_compose_project_rejects_writable_workdir(tmp_path, monkeypatch):
    _trust_all(monkeypatch)
    os.chmod(tmp_path, 0o777)
    with pytest.raises(containers.DockerError, match="group/world writable"):
        containers.validate_compose_project(_container(tmp_path))


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root-owned test files")
def test_compose_project_rejects_config_outside_workdir(tmp_path, monkeypatch):
    _trust_all(monkeypatch)
    outside = tmp_path.parent / "outside-compose.yml"
    outside.write_text("services: {}\n")
    container = _container(tmp_path)
    container["compose"]["config_files"] = [str(outside)]
    with pytest.raises(containers.DockerError, match="escapes project"):
        containers.validate_compose_project(container)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root-owned test files")
def test_compose_project_outside_protected_trees_rejected(tmp_path):
    with pytest.raises(containers.DockerError, match="outside protected"):
        containers.validate_compose_project(_container(tmp_path))


def test_one_invalid_project_does_not_block_valid_project(tmp_path, monkeypatch):
    _trust_all(monkeypatch)
    valid = _container(tmp_path)
    invalid = _container(tmp_path)
    invalid["name"] = "bad"
    invalid["compose"]["project"] = "bad project"
    errors = []
    projects = containers.compose_projects([valid, invalid], errors)
    assert list(projects) == ["demo"]
    assert errors and errors[0]["container"] == "bad"


def test_dry_run_and_update_commands(tmp_path, monkeypatch):
    _trust_all(monkeypatch)
    monkeypatch.setattr(
        containers, "list_containers", lambda: {"containers": [_container(tmp_path)]}
    )
    calls = []

    def fake_run(args, *, timeout=60, input_data=None):
        calls.append((args, timeout))
        return subprocess.CompletedProcess(["docker", *args], 0, b"ok\n", b"")

    monkeypatch.setattr(containers, "_run", fake_run)
    plan = containers.update_containers(dry_run=True)
    assert plan["projects"][0]["project"] == "demo"
    assert plan["projects"][0]["services"] == ["web"]
    assert calls == []

    result = containers.update_containers(dry_run=False)
    assert result["projects"][0]["updated"] is True
    assert len(calls) == 2
    assert calls[0][0][0:2] == ["compose", "--ansi"]
    assert calls[0][0][-1] == "pull"
    assert calls[1][0][-3:] == ["up", "-d", "--no-build"]
