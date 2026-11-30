"""Tests for the delayed, canary-first automatic agent rollout."""

from __future__ import annotations

import copy
import time

from tethergate.auto_update import AutoUpdateManager
from tethergate import __version__


class FakeStore:
    def __init__(self):
        self.state = {}

    def get_auto_update_state(self):
        return copy.deepcopy(self.state)

    def set_auto_update_state(self, state):
        self.state = copy.deepcopy(state)

    def verify_audit_chain(self):
        return {"valid": True, "entries": 0}


class FakeApp:
    def __init__(self, names=("node-a", "node-b")):
        self.bundle = b"bundle"
        self.bundle_sha = "a" * 64
        self.store = FakeStore()
        self.nodes = [
            {
                "id": f"id-{name}",
                "name": name,
                "status": "active",
                "online": True,
                "agent_version": "0.0.1",
            }
            for name in names
        ]
        self.updates = []
        self.audits = []
        self.fail = False
        self.during_update = None

    def list_nodes(self):
        return copy.deepcopy(self.nodes)

    def update_agent(self, name):
        self.updates.append(name)
        if self.fail:
            return {"node": name, "ok": False, "error": "boom"}
        if self.during_update is not None:
            self.during_update(name)
        for node in self.nodes:
            if node["name"] == name:
                node["agent_version"] = __version__
                node["agent_bundle"] = self.bundle_sha
        return {"node": name, "ok": True, "version": __version__}

    def audit(self, **kwargs):
        self.audits.append(kwargs)
        return True


def manager(app, **overrides):
    options = {
        "enabled": True,
        "delay_seconds": 3600,
        "stagger_seconds": 0,
        "canary_wait_seconds": 10,
        "preflight": lambda *args: {"ok": True, "errors": []},
    }
    options.update(overrides)
    return AutoUpdateManager(app, **options)


def test_rollout_waits_for_delay_and_updates_a_canary_first():
    app = FakeApp()
    auto = manager(app)

    auto.tick(now=1000)
    state = app.store.get_auto_update_state()
    assert state["eligible_at"] == 4600
    assert state["state"] == "waiting"
    assert app.updates == []

    auto.tick(now=4599)
    assert app.updates == []

    auto.tick(now=4600)
    assert app.updates == ["node-a"]
    assert app.store.get_auto_update_state()["state"] == "canary-wait"

    auto.tick(now=4610)
    assert app.store.get_auto_update_state()["state"] == "rolling"

    auto.tick(now=4610)
    assert app.updates == ["node-a", "node-b"]
    assert app.store.get_auto_update_state()["state"] == "rolling"

    auto.tick(now=4611)
    assert app.store.get_auto_update_state()["state"] == "complete"


def test_bundle_change_triggers_an_update_without_a_version_change():
    app = FakeApp()
    for node in app.nodes:
        node["agent_version"] = __version__
        node["agent_bundle"] = "b" * 64
    auto = manager(app, delay_seconds=0)

    auto.tick(now=1000)

    assert app.updates == ["node-a"]
    assert app.nodes[0]["agent_bundle"] == app.bundle_sha


def test_preflight_failure_blocks_every_node():
    app = FakeApp()
    auto = manager(
        app,
        delay_seconds=0,
        preflight=lambda *args: {
            "ok": False,
            "errors": ["tethergate/agent.py does not compile"],
        },
    )

    auto.tick(now=1000)

    state = app.store.get_auto_update_state()
    assert state["state"] == "blocked"
    assert "does not compile" in state["last_error"]
    assert app.updates == []


def test_pause_survives_a_later_tick():
    app = FakeApp()
    auto = manager(app, delay_seconds=0)

    auto.pause("maintenance")
    auto.tick(now=1000)

    state = app.store.get_auto_update_state()
    assert state["state"] == "paused"
    assert state["paused"] is True
    assert app.updates == []


def test_failed_canary_stops_the_rollout():
    app = FakeApp()
    app.fail = True
    auto = manager(app, delay_seconds=0)

    auto.tick(now=1000)

    state = app.store.get_auto_update_state()
    assert state["state"] == "failed"
    assert "boom" in state["last_error"]
    assert app.updates == ["node-a"]


def test_failed_canary_does_not_continue_on_the_next_tick():
    app = FakeApp()
    app.fail = True
    auto = manager(app, delay_seconds=0)

    auto.tick(now=1000)
    auto.tick(now=1001)
    auto.tick(now=1002)

    assert app.updates == ["node-a"]
    assert app.store.get_auto_update_state()["state"] == "failed"


def test_offline_canary_is_not_treated_as_a_completed_rollout():
    app = FakeApp()
    auto = manager(app, delay_seconds=0, canary_wait_seconds=10)
    auto.tick(now=1000)
    assert app.store.get_auto_update_state()["state"] == "canary-wait"

    for node in app.nodes:
        node["online"] = False
    auto.tick(now=1001)
    assert app.store.get_auto_update_state()["state"] == "canary-wait"

    app.nodes[0]["online"] = True
    app.nodes[0]["agent_version"] = __version__
    app.nodes[0]["agent_bundle"] = app.bundle_sha
    auto.tick(now=1002)
    assert app.store.get_auto_update_state()["state"] == "rolling"


def test_canary_wait_survives_a_manager_restart():
    app = FakeApp()
    auto = manager(app, delay_seconds=0, canary_wait_seconds=30)
    auto.tick(now=1000)
    for node in app.nodes:
        node["online"] = False

    restarted = manager(app, delay_seconds=0, canary_wait_seconds=30)
    restarted.tick(now=1001)
    assert app.updates == ["node-a"]
    assert app.store.get_auto_update_state()["state"] == "canary-wait"


def test_pause_during_an_update_is_not_overwritten():
    app = FakeApp()
    auto = manager(app, delay_seconds=0)
    app.during_update = lambda name: auto.pause("emergency rollback")

    auto.tick(now=1000)

    state = app.store.get_auto_update_state()
    assert state["paused"] is True
    assert state["state"] == "paused"
    assert app.updates == ["node-a"]


def test_pause_survives_a_bundle_target_change():
    app = FakeApp()
    auto = manager(app, delay_seconds=0)
    auto.pause("freeze")
    app.bundle_sha = "c" * 64

    auto.tick(now=1000)

    state = app.store.get_auto_update_state()
    assert state["paused"] is True
    assert state["state"] == "paused"
    assert app.updates == []


def test_run_now_retries_after_a_failed_canary():
    app = FakeApp()
    app.fail = True
    auto = manager(app, delay_seconds=0)
    auto.tick(now=1000)
    assert app.store.get_auto_update_state()["state"] == "failed"

    app.fail = False
    auto.run_now()
    auto.tick(now=int(time.time()) + 1)

    assert app.updates == ["node-a", "node-a"]
    assert app.store.get_auto_update_state()["state"] == "canary-wait"


def test_canary_must_reconnect_with_the_new_version():
    app = FakeApp()
    auto = manager(app, delay_seconds=0, canary_wait_seconds=10)

    auto.tick(now=1000)
    for node in app.nodes:
        node["agent_version"] = "0.0.1"
    auto.tick(now=1009)
    assert app.store.get_auto_update_state()["state"] == "canary-wait"
    auto.tick(now=1010)

    state = app.store.get_auto_update_state()
    assert state["state"] == "failed"
    assert "did not reconnect" in state["last_error"]
    assert app.updates == ["node-a"]


def test_run_now_clears_the_delay_and_a_previous_pause():
    app = FakeApp()
    auto = manager(app, delay_seconds=3600)

    auto.pause("wait")
    auto.run_now()
    auto.tick(now=int(time.time()))

    assert app.updates == ["node-a"]
    assert app.store.get_auto_update_state()["paused"] is False


def test_status_reports_pending_and_preflight():
    app = FakeApp()
    auto = manager(app)

    status = auto.status(now=1000)

    assert status["state"] == "waiting"
    assert status["pending_nodes"] == ["node-a", "node-b"]
    assert status["preflight"]["ok"] is True
    assert status["enabled"] is True
