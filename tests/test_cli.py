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


def test_audit_export_formats_csv_locally(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "control_data",
        lambda *args, **kwargs: {
            "entries": [
                {
                    "id": 1,
                    "ts": 100,
                    "actor": "mcp",
                    "node_id": "node-1",
                    "session_id": "ses_x",
                    "action": "exec",
                    "outcome": "ok",
                    "payload": {"command": "uptime"},
                }
            ]
        },
    )
    args = Namespace(
        format="csv",
        limit=10,
        node=None,
        session_id=None,
        actor=None,
        action=None,
        outcome=None,
        since=None,
        until=None,
        socket=None,
    )
    assert cli._cmd_audit_export(args) == 0
    output = capsys.readouterr().out
    assert "id,ts,actor,node_id,session_id,action,outcome,payload" in output
    assert "node-1" in output
    assert '""command"": ""uptime""' in output


def test_session_grant_label_selector_is_sent(monkeypatch, capsys):
    seen = {}

    def control(payload, **_kwargs):
        seen.update(payload)
        return {
            "session_id": payload["session_id"],
            "all_nodes": False,
            "node_names": ["node-a"],
        }

    monkeypatch.setattr(cli, "control_data", control)
    args = Namespace(
        session="ses_label-test",
        all_nodes=False,
        node=[],
        label_selector=["role=web", "site=lab"],
        ttl=0,
        label=None,
        socket=None,
    )
    assert cli._cmd_session_grant(args) == 0
    assert seen["labels"] == {"role": "web", "site": "lab"}
    assert "node-a" in capsys.readouterr().out


def test_session_grant_sends_file_nodes_only_when_requested(monkeypatch, capsys):
    seen = []

    def control(payload, **_kwargs):
        seen.append(payload)
        return {
            "session_id": payload["session_id"],
            "all_nodes": False,
            "node_names": ["node-a"],
            "file_node_names": payload.get("file_nodes") or [],
        }

    monkeypatch.setattr(cli, "control_data", control)
    base = dict(
        session="ses_file-cli",
        all_nodes=False,
        node=["node-a"],
        label_selector=[],
        ttl=0,
        label=None,
        socket=None,
    )

    assert cli._cmd_session_grant(Namespace(**base)) == 0
    assert "file_nodes" not in seen[-1]
    assert "File transfer: none" in capsys.readouterr().out

    assert cli._cmd_session_grant(Namespace(**base, file_node=["node-a"])) == 0
    assert seen[-1]["file_nodes"] == ["node-a"]
    assert "File transfer: node-a" in capsys.readouterr().out

    assert (
        cli._cmd_session_grant(
            Namespace(**base, file_node=["node-a"], no_file_transfer=True)
        )
        == 2
    )
    assert "choose --file-node or --no-file-transfer" in capsys.readouterr().err

    assert cli._cmd_session_grant(Namespace(**base, no_file_transfer=True)) == 0
    assert seen[-1]["file_nodes"] == []


def test_audit_export_sorts_across_pages(monkeypatch, capsys):
    def entry(ident):
        return {
            "id": ident,
            "ts": ident,
            "actor": "mcp",
            "node_id": "n",
            "session_id": "",
            "action": "exec",
            "outcome": "ok",
            "payload": {},
        }

    pages = [
        [entry(value) for value in range(2000, 1800, -1)],
        [entry(1800), entry(1799), entry(1798)],
    ]
    calls = []

    def control(payload, **_kwargs):
        calls.append(payload["offset"])
        page = pages[len(calls) - 1] if len(calls) <= len(pages) else []
        return {"entries": page}

    monkeypatch.setattr(cli, "control_data", control)
    args = Namespace(
        format="json",
        limit=400,
        node=None,
        session_id=None,
        actor=None,
        action=None,
        outcome=None,
        since=None,
        until=None,
        socket=None,
    )
    assert cli._cmd_audit_export(args) == 0
    out = capsys.readouterr().out
    assert out.index('"id": 1798') < out.index('"id": 1800') < out.index('"id": 1801')
    assert calls == [0, 200]


def test_node_update_sends_the_requested_runtime(monkeypatch, capsys):
    seen = {}

    def control(payload, **_kwargs):
        seen.update(payload)
        return {"ok": True, "node": payload["node"], "version": "9.9.9"}

    monkeypatch.setattr(cli, "control_data", control)
    args = Namespace(node="node-a", rollback=False, runtime="rust", socket=None)
    assert cli._cmd_node_update(args) == 0
    assert seen["cmd"] == "nodes.update"
    assert seen["runtime"] == "rust"

    seen.clear()
    args = Namespace(node="node-a", rollback=False, runtime=None, socket=None)
    assert cli._cmd_node_update(args) == 0
    assert "runtime" not in seen
