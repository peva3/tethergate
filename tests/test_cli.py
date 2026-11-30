"""Tests for CLI result handling."""

from __future__ import annotations

from argparse import Namespace

from tethergate import cli


def test_node_uninstall_reports_server_failure(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "control_data",
        lambda *args, **kwargs: {"node": "node-a", "ok": False, "error": "timed out"},
    )
    code = cli._cmd_node_uninstall(Namespace(node="node-a", socket=None))
    assert code == 1
    assert "uninstall failed on node-a: timed out" in capsys.readouterr().err


def test_node_uninstall_reports_success(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "control_data",
        lambda *args, **kwargs: {"node": "node-a", "ok": True, "error": ""},
    )
    code = cli._cmd_node_uninstall(Namespace(node="node-a", socket=None))
    assert code == 0
    assert "Uninstalled the agent on node-a." in capsys.readouterr().out
