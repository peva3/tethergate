"""Node agent.

Runs as root under systemd. Connects outbound to the server over mutual TLS,
sends heartbeats, and executes commands only after the local hard-floor policy
allows them. Commands are executed as an argv vector, without a shell.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import resource
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION, __version__
from .policy import SAFE_PATH, evaluate, resolve_trusted_executable
from .tripwire import detect_tripwire
from .protocol import (
    MAX_LINE_BYTES,
    ConnectionClosed,
    LineBuffer,
    ProtocolError,
    recv_message,
    send_message,
)

LOG = logging.getLogger("tethergate.agent")
MAX_OUTPUT_BYTES = 1024 * 1024
EXEC_TIMEOUT_MAX = 300
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_PROCESSES = 512
MAX_OPEN_FILES = 1024


def _apply_resource_limits() -> None:
    """Bound accidental or malicious resource exhaustion for this process tree.

    The agent applies these once at startup. Every command child inherits the
    limits, so no ``preexec_fn`` is needed in the threaded agent.
    """
    for kind, value in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, MAX_FILE_BYTES),
        (resource.RLIMIT_NOFILE, MAX_OPEN_FILES),
    ):
        try:
            resource.setrlimit(kind, (value, value))
        except (OSError, ValueError):
            pass
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (MAX_PROCESSES, MAX_PROCESSES))
    except (OSError, ValueError, AttributeError):
        pass


def _is_mountpoint(path: str) -> bool:
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) > 4 and fields[4] == path:
                    return True
    except OSError:
        pass
    return os.path.ismount(path)


class ConfigError(RuntimeError):
    pass


def _load_config(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("agent config must be a JSON object")
    required = (
        "server_host",
        "server_port",
        "server_name",
        "node_id",
        "node_name",
        "cert_file",
        "key_file",
        "ca_file",
    )
    missing = [key for key in required if not data.get(key)]
    if missing:
        raise ConfigError(f"agent config is missing {', '.join(missing)}")
    for key in ("cert_file", "key_file", "ca_file"):
        if not Path(str(data[key])).is_file():
            raise ConfigError(f"{key} does not exist: {data[key]}")
    key_mode = stat.S_IMODE(os.stat(str(data["key_file"])).st_mode)
    if key_mode & 0o077:
        raise ConfigError("client private key must not be group/world accessible")
    config_mode = stat.S_IMODE(path.stat().st_mode)
    if config_mode & 0o077:
        raise ConfigError("agent config must not be group/world accessible")
    data["server_port"] = int(data["server_port"])
    data["heartbeat_seconds"] = max(5, min(int(data.get("heartbeat_seconds", 15)), 60))
    return data


def _tls_context(config: dict[str, Any]) -> ssl.SSLContext:
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH, cafile=str(config["ca_file"])
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.load_cert_chain(
        certfile=str(config["cert_file"]), keyfile=str(config["key_file"])
    )
    return context


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


class Agent:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.stop = threading.Event()
        self.send_lock = threading.Lock()
        self.sock: ssl.SSLSocket | None = None
        self.exec_thread: threading.Thread | None = None
        self.current_request: str | None = None

    def _send(self, message: dict[str, Any]) -> None:
        sock = self.sock
        if sock is None:
            raise ConnectionClosed("not connected")
        with self.send_lock:
            previous = sock.gettimeout()
            try:
                sock.settimeout(30.0)
                send_message(sock, message)
            finally:
                try:
                    sock.settimeout(previous)
                except OSError:
                    pass

    def _session(self) -> None:
        context = _tls_context(self.config)
        host = str(self.config["server_host"])
        port = int(self.config["server_port"])
        LOG.info("connecting to %s:%s", host, port)
        raw = socket.create_connection((host, port), timeout=15)
        sock = context.wrap_socket(raw, server_hostname=str(self.config["server_name"]))
        sock.settimeout(1.0)
        self.sock = sock
        try:
            LOG.debug("sending hello for node %s", self.config["node_name"])
            self._send(
                {
                    "type": "hello",
                    "protocol_version": PROTOCOL_VERSION,
                    "node_id": self.config["node_id"],
                    "node_name": self.config["node_name"],
                    "hostname": socket.gethostname(),
                    "agent_version": __version__,
                }
            )
            buffer = LineBuffer()
            LOG.debug("waiting for hello_ack")
            ack = recv_message(sock, buffer, 20)
            if ack.get("type") != "hello_ack":
                raise ProtocolError(f"unexpected handshake response: {ack.get('type')}")
            if ack.get("node_id") != self.config["node_id"]:
                raise ProtocolError("server acknowledged a different node id")
            LOG.info("connected to server %s", ack.get("server_version", "?"))
            sock.settimeout(1.0)
            self._loop(sock, buffer)
        finally:
            self.sock = None
            try:
                sock.close()
            except OSError:
                pass

    def _loop(self, sock: ssl.SSLSocket, buffer: LineBuffer) -> None:
        heartbeat = float(self.config["heartbeat_seconds"])
        next_heartbeat = time.monotonic() + heartbeat
        while not self.stop.is_set():
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if time.monotonic() >= next_heartbeat:
                    self._send({"type": "heartbeat", "ts": int(time.time())})
                    next_heartbeat = time.monotonic() + heartbeat
                continue
            if not chunk:
                raise ConnectionClosed("server closed the connection")
            buffer.feed(chunk)
            for message in buffer.pop_all():
                self._handle(message)
            if time.monotonic() >= next_heartbeat:
                self._send({"type": "heartbeat", "ts": int(time.time())})
                next_heartbeat = time.monotonic() + heartbeat

    def _handle(self, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "ping":
            self._send({"type": "pong", "ts": int(time.time())})
            return
        if kind != "exec":
            LOG.debug("ignoring message type %s", kind)
            return
        request_id = str(message.get("request_id", ""))
        command = str(message.get("command", ""))
        try:
            requested_timeout = int(message.get("timeout", 30))
        except (TypeError, ValueError, OverflowError):
            requested_timeout = 30
        timeout = max(1, min(requested_timeout, EXEC_TIMEOUT_MAX))
        if not request_id:
            return
        if self.exec_thread is not None and self.exec_thread.is_alive():
            self._send(
                {
                    "type": "result",
                    "request_id": request_id,
                    "allowed": False,
                    "exit_code": None,
                    "stdout": "",
                    "stderr": "node is busy with another command",
                    "duration_ms": 0,
                    "timed_out": False,
                    "truncated": False,
                }
            )
            return
        self.current_request = request_id
        self.exec_thread = threading.Thread(
            target=self._run_exec,
            args=(request_id, command, timeout),
            name=f"exec-{request_id[:8]}",
            daemon=True,
        )
        self.exec_thread.start()

    def _run_exec(self, request_id: str, command: str, timeout: int) -> None:
        try:
            result = execute_command(command, timeout)
        except Exception as exc:  # noqa: BLE001 - report, never kill the agent
            LOG.exception("command execution failed")
            result = {
                "allowed": False,
                "exit_code": None,
                "stdout": "",
                "stderr": f"agent execution error: {exc}",
                "duration_ms": 0,
                "timed_out": False,
                "truncated": False,
            }
        result.update({"type": "result", "request_id": request_id})
        try:
            self._send_result(result)
        except (OSError, ConnectionClosed, ProtocolError) as exc:
            LOG.warning("could not send result for %s: %s", request_id, exc)
        finally:
            if self.current_request == request_id:
                self.current_request = None

    def _send_result(self, result: dict[str, Any]) -> None:
        """Send a result, shrinking output if the JSON line is too large."""
        candidate = dict(result)
        while (
            len(
                json.dumps(
                    candidate, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
            )
            + 1
            > MAX_LINE_BYTES
        ):
            stdout = str(candidate.get("stdout", ""))
            stderr = str(candidate.get("stderr", ""))
            if not stdout and not stderr:
                break
            candidate["stdout"] = stdout[: max(0, len(stdout) // 2)]
            candidate["stderr"] = stderr[: max(0, len(stderr) // 2)]
            candidate["truncated"] = True
        self._send(candidate)

    def run(self) -> None:
        backoff = 1.0
        while not self.stop.is_set():
            try:
                self._session()
                backoff = 1.0
            except (OSError, ssl.SSLError, ProtocolError, TimeoutError) as exc:
                LOG.warning("connection failed: %s", exc)
            except Exception:
                LOG.exception("unexpected agent failure")
            if self.stop.is_set():
                break
            delay = min(backoff, 60.0) * (0.75 + random.random() * 0.5)
            LOG.info("reconnecting in %.1fs", delay)
            self.stop.wait(delay)
            backoff = min(backoff * 2, 60.0)


def _read_capped(pipe, sink: bytearray, total: list[int]) -> None:
    while True:
        chunk = pipe.read(65536)
        if not chunk:
            break
        total[0] += len(chunk)
        room = MAX_OUTPUT_BYTES - len(sink)
        if room > 0:
            sink.extend(chunk[:room])


def _descendants(pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            try:
                stat = Path(entry.path, "stat").read_text(encoding="utf-8")
            except OSError:
                continue
            close = stat.rfind(")")
            if close < 0:
                continue
            fields = stat[close + 2 :].split()
            if len(fields) < 2:
                continue
            try:
                parent = int(fields[1])
                child = int(entry.name)
            except ValueError:
                continue
            children.setdefault(parent, []).append(child)
    except OSError:
        return []
    found: list[int] = []
    pending = list(children.get(pid, []))
    while pending:
        child = pending.pop()
        if child in found:
            continue
        found.append(child)
        pending.extend(children.get(child, []))
    return found


def _kill_descendants(pid: int) -> None:
    for child in reversed(_descendants(pid)):
        try:
            os.kill(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            pass


def execute_command(command: str, timeout_seconds: int = 30) -> dict[str, Any]:
    started = time.monotonic()
    decision = evaluate(command, resolve_paths=True, enforce_exec=True)
    if not decision.allowed:
        return {
            "allowed": False,
            "reason": decision.reason,
            "rule": decision.rule,
            "exit_code": None,
            "stdout": "",
            "stderr": decision.reason,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }
    tripwire = detect_tripwire(command, read_files=True)
    if tripwire:
        return {
            "allowed": True,
            "tripwire": True,
            "reason": tripwire,
            "rule": "tripwire",
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        return {
            "allowed": False,
            "reason": f"cannot parse command: {exc}",
            "rule": "parse",
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }

    executable, exec_error = resolve_trusted_executable(argv[0])
    if exec_error:
        return {
            "allowed": False,
            "reason": exec_error,
            "rule": "untrusted-executable",
            "exit_code": None,
            "stdout": "",
            "stderr": exec_error,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }
    argv[0] = executable

    cwd = tempfile.mkdtemp(prefix="tethergate-exec-")
    os.chmod(cwd, 0o700)
    env = {
        "PATH": SAFE_PATH,
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
    }
    process: subprocess.Popen | None = None
    timed_out = False
    truncated = False
    stdout = bytearray()
    stderr = bytearray()
    stdout_total = [0]
    stderr_total = [0]
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            close_fds=True,
        )
        out_thread = threading.Thread(
            target=_read_capped,
            args=(process.stdout, stdout, stdout_total),
            daemon=True,
        )
        err_thread = threading.Thread(
            target=_read_capped,
            args=(process.stderr, stderr, stderr_total),
            daemon=True,
        )
        out_thread.start()
        err_thread.start()
        try:
            process.wait(timeout=max(1, min(int(timeout_seconds), EXEC_TIMEOUT_MAX)))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _kill_descendants(process.pid)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                LOG.warning("process group %s did not exit after SIGKILL", process.pid)
        out_thread.join(timeout=5)
        err_thread.join(timeout=5)
        truncated = (
            stdout_total[0] > MAX_OUTPUT_BYTES or stderr_total[0] > MAX_OUTPUT_BYTES
        )
        exit_code = process.returncode
        return {
            "allowed": True,
            "exit_code": exit_code,
            "stdout": bytes(stdout).decode("utf-8", errors="replace"),
            "stderr": bytes(stderr).decode("utf-8", errors="replace"),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": timed_out,
            "truncated": truncated,
        }
    except FileNotFoundError:
        return {
            "allowed": True,
            "exit_code": 127,
            "stdout": "",
            "stderr": f"command not found: {argv[0]}",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }
    except OSError as exc:
        return {
            "allowed": True,
            "exit_code": 126,
            "stdout": "",
            "stderr": f"could not execute command: {exc}",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": False,
            "truncated": False,
        }
    finally:
        if _is_mountpoint(cwd):
            LOG.warning(
                "command left a mount over its working directory %s; "
                "refusing recursive cleanup",
                cwd,
            )
        else:
            try:
                shutil.rmtree(cwd, ignore_errors=True)
            except OSError:
                LOG.warning("could not remove temporary command directory %s", cwd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tethergate-agent")
    parser.add_argument("--config", default="/etc/tethergate-agent/agent.json")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    _apply_resource_limits()
    try:
        config = _load_config(Path(args.config))
    except ConfigError as exc:
        LOG.error("%s", exc)
        return 2
    agent = Agent(config)

    def _stop(_signum, _frame) -> None:
        LOG.info("shutting down")
        agent.stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    LOG.info(
        "tethergate-agent %s starting for node %s", __version__, config["node_name"]
    )
    agent.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
