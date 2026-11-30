"""Canary-first automatic agent rollouts.

The daemon only offers an agent update after a local preflight and a configurable
delay. One node is updated first; the rest are held until that node reconnects
and reports the new version. Any failure stops the rollout instead of continuing
through the fleet.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable

from . import __version__
from .bundle import preflight_agent_bundle

LOG = logging.getLogger("tethergate.auto_update")
TICK_SECONDS = 30
CANARY_WAIT_SECONDS = 180


class AutoUpdateManager:
    def __init__(
        self,
        app: Any,
        *,
        enabled: bool,
        delay_seconds: int,
        stagger_seconds: int,
        canary_wait_seconds: int = CANARY_WAIT_SECONDS,
        preflight: Callable[[bytes, str, str], dict[str, Any]] | None = None,
    ) -> None:
        self.app = app
        self.enabled = bool(enabled)
        self.delay_seconds = max(0, int(delay_seconds))
        self.stagger_seconds = max(0, int(stagger_seconds))
        self.canary_wait_seconds = max(10, int(canary_wait_seconds))
        self._preflight = preflight or preflight_agent_bundle
        self._preflight_cache: dict[str, Any] | None = None
        self._preflight_target: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()

    @property
    def target(self) -> str:
        return f"{__version__}:{self.app.bundle_sha[:16]}"

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="tethergate-auto-update",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - keep the watchdog alive
                LOG.exception("automatic agent update check failed")
            self._stop.wait(TICK_SECONDS)

    def _check_preflight(self) -> dict[str, Any]:
        target = self.target
        if self._preflight_target == target and self._preflight_cache is not None:
            return self._preflight_cache
        try:
            result = self._preflight(
                self.app.bundle,
                __version__,
                self.app.bundle_sha,
            )
        except Exception as exc:  # noqa: BLE001 - preflight must never crash startup
            LOG.exception("agent bundle preflight failed")
            result = {
                "ok": False,
                "errors": [f"preflight crashed: {exc}"],
                "version": __version__,
                "sha256": self.app.bundle_sha,
                "size": len(self.app.bundle),
                "files": [],
            }
        self._preflight_target = target
        self._preflight_cache = result
        return result

    def _save(
        self, state: dict[str, Any], *, preserve_control: bool = True
    ) -> None:
        if preserve_control:
            current = self.app.store.get_auto_update_state()
            if isinstance(current, dict) and current.get("target") == state.get(
                "target"
            ):
                for key in ("paused", "paused_reason", "paused_at", "paused_state"):
                    if key in current:
                        state[key] = current[key]
                if current.get("paused"):
                    state["state"] = "paused"
        state["updated_at"] = int(time.time())
        self.app.store.set_auto_update_state(state)

    def _audit(self, outcome: str, payload: dict[str, Any]) -> None:
        try:
            self.app.audit(
                actor="system:auto-update",
                node_id=None,
                action="agent_auto_update",
                outcome=outcome,
                payload=payload,
            )
        except Exception:  # noqa: BLE001 - the caller already has a safe state
            LOG.exception("could not write automatic update audit entry")

    def _new_state(self, now: int) -> dict[str, Any]:
        return {
            "target": self.target,
            "version": __version__,
            "sha256": self.app.bundle_sha,
            "eligible_at": now + self.delay_seconds,
            "state": "waiting",
            "paused": False,
            "paused_reason": "",
            "paused_at": None,
            "paused_state": None,
            "canary_node_id": None,
            "canary_name": "",
            "canary_wait_until": 0,
            "next_at": 0,
            "last_error": "",
            "attempts": {},
            "created_at": now,
            "updated_at": now,
        }

    def _state(self, now: int) -> dict[str, Any]:
        state = self.app.store.get_auto_update_state()
        if not isinstance(state, dict) or state.get("target") != self.target:
            previous = state if isinstance(state, dict) else None
            previous_target = previous.get("target") if previous else None
            state = self._new_state(now)
            if previous:
                for key in (
                    "paused",
                    "paused_reason",
                    "paused_at",
                    "paused_state",
                ):
                    if key in previous:
                        state[key] = previous[key]
            self._save(state)
            self._audit(
                "scheduled",
                {
                    "target": self.target,
                    "previous_target": previous_target,
                    "eligible_at": state["eligible_at"],
                    "delay_seconds": self.delay_seconds,
                },
            )
        return state

    def _fail(self, state: dict[str, Any], message: str) -> None:
        state["state"] = "failed"
        state["last_error"] = message[:500]
        self._save(state)
        self._audit(
            "failed",
            {
                "target": self.target,
                "canary": state.get("canary_name", ""),
                "error": state["last_error"],
            },
        )

    def _record_attempt(
        self,
        state: dict[str, Any],
        node: dict[str, Any],
        status: str,
        error: str = "",
    ) -> None:
        attempts = state.setdefault("attempts", {})
        key = str(node["id"])
        previous = attempts.get(key) if isinstance(attempts, dict) else {}
        count = int(previous.get("attempts", 0)) + 1 if isinstance(previous, dict) else 1
        attempts[key] = {
            "name": node["name"],
            "status": status,
            "attempts": count,
            "error": error[:500],
            "updated_at": int(time.time()),
        }
        self._save(state)

    def _needs_update(self, node: dict[str, Any]) -> bool:
        return node.get("status") == "active" and (
            node.get("agent_version") != __version__
            or (
                node.get("agent_bundle")
                and node.get("agent_bundle") != self.app.bundle_sha
            )
        )

    def _pending(self, nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(
            (
                node
                for node in nodes
                if node.get("online") and self._needs_update(node)
            ),
            key=lambda node: str(node.get("name", "")),
        )

    def tick(self, now: int | None = None) -> None:
        if not self.enabled:
            return
        with self._lock:
            self._tick(now)

    def _tick(self, now: int | None = None) -> None:
        now = int(time.time()) if now is None else int(now)
        state = self._state(now)
        if state.get("paused"):
            if state.get("state") != "paused":
                state["paused_state"] = state.get("state")
                state["state"] = "paused"
                self._save(state)
            return
        if state.get("state") in ("failed", "blocked"):
            return
        if now < int(state.get("eligible_at", 0)):
            if state.get("state") != "waiting":
                state["state"] = "waiting"
                self._save(state)
            return

        preflight = self._check_preflight()
        if not preflight.get("ok"):
            errors = preflight.get("errors") or ["agent bundle preflight failed"]
            message = "; ".join(str(error) for error in errors)
            if state.get("state") != "blocked" or state.get("last_error") != message:
                state["state"] = "blocked"
                state["last_error"] = message[:500]
                self._save(state)
                self._audit(
                    "blocked",
                    {"target": self.target, "errors": errors[:10]},
                )
            return

        try:
            chain = self.app.store.verify_audit_chain()
        except Exception as exc:  # noqa: BLE001 - fail closed
            chain = {"valid": False, "reason": str(exc)}
        if not chain.get("valid"):
            message = "audit chain is not valid; automatic updates are blocked"
            if state.get("state") != "blocked" or state.get("last_error") != message:
                state["state"] = "blocked"
                state["last_error"] = message
                self._save(state)
                self._audit("blocked", {"target": self.target, "error": message})
            return

        nodes = self.app.list_nodes()
        pending = self._pending(nodes)
        canary_id = state.get("canary_node_id")

        if canary_id and state.get("state") in ("canary", "canary-wait"):
            canary = next(
                (node for node in nodes if str(node.get("id")) == str(canary_id)),
                None,
            )
            if (
                canary is not None
                and canary.get("online")
                and canary.get("agent_version") == __version__
                and (
                    not canary.get("agent_bundle")
                    or canary.get("agent_bundle") == self.app.bundle_sha
                )
            ):
                state["state"] = "rolling"
                state["next_at"] = now + self.stagger_seconds
                state["last_error"] = ""
                self._save(state)
                self._audit(
                    "canary-ok",
                    {"target": self.target, "node": canary.get("name", "")},
                )
                return
            if now < int(state.get("canary_wait_until", 0)):
                return
            self._fail(
                state,
                f"canary {state.get('canary_name', canary_id)} did not reconnect "
                f"with version {__version__}",
            )
            return

        if not any(self._needs_update(node) for node in nodes):
            if state.get("state") != "complete":
                state["state"] = "complete"
                state["last_error"] = ""
                self._save(state)
                self._audit("complete", {"target": self.target})
            return

        if not pending:
            if state.get("state") != "waiting":
                state["state"] = "waiting"
                self._save(state)
            return

        if not canary_id:
            canary = pending[0]
            state["state"] = "canary"
            state["canary_node_id"] = canary["id"]
            state["canary_name"] = canary["name"]
            state["last_error"] = ""
            state["canary_wait_until"] = now + self.canary_wait_seconds
            self._save(state)
            self._audit(
                "requested",
                {"target": self.target, "node": canary["name"], "canary": True},
            )
            try:
                result = self.app.update_agent(canary["name"])
            except Exception as exc:  # noqa: BLE001 - a failed node must stop the rollout
                result = {"ok": False, "error": str(exc)}
            if not result.get("ok"):
                error = str(result.get("error") or "update failed")
                self._record_attempt(state, canary, "failed", error)
                self._fail(state, f"canary {canary['name']} failed: {error}")
                return
            state["state"] = "canary-wait"
            state["canary_wait_until"] = now + self.canary_wait_seconds
            state["next_at"] = 0
            self._record_attempt(state, canary, "updated")
            self._audit(
                "updated",
                {"target": self.target, "node": canary["name"], "canary": True},
            )
            return

        if now < int(state.get("next_at", 0)):
            return

        attempts = state.get("attempts") or {}
        candidates = [
            node
            for node in pending
            if not (
                isinstance(attempts.get(str(node["id"])), dict)
                and attempts[str(node["id"])].get("status") in ("failed", "updated")
            )
        ]
        if not candidates:
            self._fail(state, "no remaining nodes can be updated in this rollout")
            return

        node = candidates[0]
        state["state"] = "rolling"
        state["next_at"] = now + self.stagger_seconds
        self._save(state)
        self._audit(
            "requested",
            {"target": self.target, "node": node["name"], "canary": False},
        )
        try:
            result = self.app.update_agent(node["name"])
        except Exception as exc:  # noqa: BLE001 - a failed node must stop the rollout
            result = {"ok": False, "error": str(exc)}
        if not result.get("ok"):
            error = str(result.get("error") or "update failed")
            self._record_attempt(state, node, "failed", error)
            self._fail(state, f"node {node['name']} failed: {error}")
            return
        self._record_attempt(state, node, "updated")
        self._audit(
            "updated",
            {"target": self.target, "node": node["name"], "canary": False},
        )

    def status(self, now: int | None = None) -> dict[str, Any]:
        now = int(time.time()) if now is None else int(now)
        state = self.app.store.get_auto_update_state()
        if not isinstance(state, dict) or state.get("target") != self.target:
            state = {}
        nodes = self.app.list_nodes()
        pending = self._pending(nodes)
        preflight = self._check_preflight() if self.enabled else {"ok": None, "errors": []}
        return {
            "enabled": self.enabled,
            "state": (
                "disabled"
                if not self.enabled
                else (
                    "paused"
                    if state.get("paused")
                    else str(state.get("state") or "waiting")
                )
            ),
            "paused": bool(state.get("paused")),
            "paused_reason": str(state.get("paused_reason") or ""),
            "target": self.target,
            "version": __version__,
            "sha256": self.app.bundle_sha,
            "eligible_at": int(state.get("eligible_at") or 0),
            "eligible_in_seconds": max(
                0, int(state.get("eligible_at") or 0) - now
            ),
            "next_at": int(state.get("next_at") or 0),
            "canary_node_id": state.get("canary_node_id"),
            "canary_name": str(state.get("canary_name") or ""),
            "last_error": str(state.get("last_error") or ""),
            "pending_nodes": [str(node["name"]) for node in pending],
            "attempts": state.get("attempts") or {},
            "preflight": preflight,
        }

    def pause(self, reason: str = "paused by operator") -> dict[str, Any]:
        now = int(time.time())
        with self._lock:
            state = self._state(now)
            if state.get("state") != "paused":
                state["paused_state"] = state.get("state")
            state["paused"] = True
            state["paused_at"] = now
            state["paused_reason"] = reason[:200]
            state["state"] = "paused"
            self._save(state, preserve_control=False)
            self._audit("paused", {"target": self.target, "reason": reason[:200]})
        return self.status(now)

    def resume(self) -> dict[str, Any]:
        now = int(time.time())
        self._preflight_cache = None
        self._preflight_target = None
        with self._lock:
            state = self._state(now)
            state["paused"] = False
            state["paused_reason"] = ""
            state["paused_at"] = None
            resumed_state = state.get("paused_state")
            state["paused_state"] = None
            if state.get("state") == "paused":
                state["state"] = resumed_state or "waiting"
            if state.get("state") in ("failed", "blocked"):
                state["state"] = "waiting"
                state["last_error"] = ""
                state["canary_node_id"] = None
                state["canary_name"] = ""
                state["canary_wait_until"] = 0
                state["next_at"] = 0
                state["attempts"] = {}
            self._save(state, preserve_control=False)
            self._audit("resumed", {"target": self.target})
        return self.status(now)

    def run_now(self) -> dict[str, Any]:
        now = int(time.time())
        self._preflight_cache = None
        self._preflight_target = None
        with self._lock:
            state = self._state(now)
            state["eligible_at"] = now
            state["paused"] = False
            state["paused_reason"] = ""
            state["paused_at"] = None
            state["paused_state"] = None
            state["state"] = "waiting"
            state["last_error"] = ""
            state["canary_node_id"] = None
            state["canary_name"] = ""
            state["canary_wait_until"] = 0
            state["next_at"] = 0
            state["attempts"] = {}
            self._save(state, preserve_control=False)
            self._audit("run_now", {"target": self.target})
        return self.status(now)
