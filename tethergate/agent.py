"""Node agent.

Runs as root under systemd or a BusyBox supervisor. Connects outbound to the
server over mutual TLS,
sends heartbeats, and executes commands only after the local hard-floor policy
allows them. Commands are executed as an argv vector, without a shell.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import logging
import os
import platform
import random
import re
import resource
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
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
MAX_UPDATE_BYTES = 1_500_000
CERT_RENEWAL_SECONDS = 30 * 86400
CERT_CHECK_INTERVAL = 6 * 3600
CERT_RENEWAL_TIMEOUT = 30.0
TRANSFER_MAX_BYTES = 512 * 1024
FILE_ROOTS = (
    "/tmp",
    "/var/log",
    "/home",
    "/root",
    "/srv",
    "/opt",
    "/etc",
)
# Writes are narrower than reads: system configuration, application binaries,
# root dotfiles, and logs are never writable through file transfer.
FILE_WRITE_ROOTS = (
    "/tmp",
    "/var/tmp",
    "/home",
    "/srv",
)
FILE_DENY_PREFIXES = (
    "/etc/tethergate-agent",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/passwd",
    "/etc/passwd-",
    "/etc/group",
    "/etc/group-",
    "/etc/security",
    "/etc/pam.d",
    "/etc/apt/auth.conf",
    "/etc/apt/auth.conf.d",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/pki",
    "/etc/letsencrypt",
    "/etc/systemd",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.cache",
    "/etc/kvmd",
    "/etc/dropbear",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/crontab",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/rc.local",
    "/etc/init.d",
    "/etc/update-motd.d",
    "/etc/rc0.d",
    "/etc/rc1.d",
    "/etc/rc2.d",
    "/etc/rc3.d",
    "/etc/rc4.d",
    "/etc/rc5.d",
    "/etc/rc6.d",
    "/etc/rcS.d",
    "/root/.ssh",
    "/root/.gnupg",
)
# Shell startup files are executed by the next login; writes are refused even
# inside an allowed write root.
SHELL_STARTUP_FILES = (
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
)
UPDATE_MEMBERS = {
    "tethergate/__init__.py",
    "tethergate/agent.py",
    "tethergate/policy.py",
    "tethergate/protocol.py",
    "tethergate/tripwire.py",
    "tethergate-agent.service",
}
BUNDLE_MARKER = ".tethergate-bundle"


def _facts() -> dict[str, Any]:
    facts: dict[str, Any] = {
        "arch": platform.machine()[:120],
    }
    try:
        release = platform.freedesktop_os_release()
        facts["os"] = (
            release.get("PRETTY_NAME") or release.get("NAME") or platform.system()
        )[:120]
    except (OSError, AttributeError):
        facts["os"] = platform.system()[:120]
    facts["kernel"] = platform.release()[:120]
    try:
        with open("/proc/uptime", encoding="ascii") as handle:
            facts["uptime_seconds"] = int(float(handle.read().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    facts["cpu_count"] = os.cpu_count() or 1
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    facts["memory_total_bytes"] = int(line.split()[1]) * 1024
                    break
    except (OSError, ValueError, IndexError):
        pass
    try:
        usage = shutil.disk_usage("/")
        facts["disk_total_bytes"] = usage.total
        facts["disk_free_bytes"] = usage.free
    except OSError:
        pass
    return facts


def _safe_transfer_path(raw: str, *, write: bool = False) -> Path:
    if not raw or "\x00" in raw:
        raise ValueError("invalid path")
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError("path must be absolute")
    resolved = path.resolve(strict=False)
    text = str(resolved)
    if not any(text == root or text.startswith(root + "/") for root in FILE_ROOTS):
        raise ValueError("path is outside the file-transfer allowlist")
    if any(text == prefix or text.startswith(prefix + "/") for prefix in FILE_DENY_PREFIXES):
        raise ValueError("path is protected")
    if write and not any(
        text == root or text.startswith(root + "/") for root in FILE_WRITE_ROOTS
    ):
        raise ValueError("path is outside the file-write allowlist")
    if write and resolved.name in SHELL_STARTUP_FILES:
        raise ValueError("path is a shell startup file")
    secret_dirs = {
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".password-store",
        ".netrc",
        ".pgpass",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
    }
    if any(part in secret_dirs for part in resolved.parts):
        raise ValueError("path contains credential material")
    if "/.config/gcloud" in text:
        raise ValueError("path contains credential material")
    if resolved.name in ("authorized_keys", "known_hosts") or resolved.name.startswith(
        "id_"
    ):
        raise ValueError("path contains credential material")
    if resolved.suffix.lower() in (".key", ".p12", ".pfx"):
        raise ValueError("path contains credential material")
    return resolved


def _read_file(path_text: str) -> dict[str, Any]:
    path = _safe_transfer_path(path_text)
    if not path.is_file() or path.is_symlink():
        raise ValueError("path is not a regular file")
    size = path.stat().st_size
    if size > TRANSFER_MAX_BYTES:
        raise ValueError("file is larger than the transfer limit")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(TRANSFER_MAX_BYTES + 1)
    if len(data) > TRANSFER_MAX_BYTES:
        raise ValueError("file is larger than the transfer limit")
    return {
        "ok": True,
        "path": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "content": base64.b64encode(data).decode("ascii"),
    }


def _write_file(
    path_text: str, content_b64: str, sha256: str, mode: int
) -> dict[str, Any]:
    path = _safe_transfer_path(path_text, write=True)
    if path.is_symlink():
        raise ValueError("refusing to write through a symlink")
    try:
        data = base64.b64decode(content_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid file content") from exc
    if len(data) > TRANSFER_MAX_BYTES:
        raise ValueError("file is larger than the transfer limit")
    digest = hashlib.sha256(data).hexdigest()
    if not sha256 or not hmac_compare(digest, sha256):
        raise ValueError("content checksum does not match")
    mode = int(mode)
    if mode < 0o600 or mode > 0o644:
        raise ValueError("mode must be between 0600 and 0644")
    if not path.parent.is_dir():
        raise ValueError("destination directory does not exist")
    fd, temp = tempfile.mkstemp(prefix=".tethergate-", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    return {"ok": True, "path": str(path), "size": len(data), "sha256": digest}


def hmac_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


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
    cert_path = Path(str(data["cert_file"]))
    key_path = Path(str(data["key_file"]))
    if not _credentials_match(cert_path, key_path):
        if _restore_credential_backup(cert_path, key_path):
            LOG.warning("restored the previous certificate and key pair")
        else:
            raise ConfigError("client certificate and private key do not match")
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


def _save_certificate(path: Path, pem: str) -> None:
    body = pem.strip()
    if not body.startswith("-----BEGIN CERTIFICATE-----") or not body.endswith(
        "-----END CERTIFICATE-----"
    ):
        raise ProtocolError("server sent an invalid certificate")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, temp_name = tempfile.mkstemp(prefix=".cert-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(body + "\n")
        os.chmod(temp_name, 0o644)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _credentials_match(cert_path: Path, key_path: Path) -> bool:
    """Check that a certificate and private key belong together."""
    try:
        cert_public = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-pubkey", "-noout"],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
        key_public = subprocess.run(
            ["openssl", "pkey", "-in", str(key_path), "-pubout"],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return cert_public.strip() == key_public.strip()


def _restore_credential_backup(cert_path: Path, key_path: Path) -> bool:
    cert_backup = cert_path.with_name(cert_path.name + ".prev")
    key_backup = key_path.with_name(key_path.name + ".prev")
    if not (cert_backup.is_file() and key_backup.is_file()):
        return False
    if not _credentials_match(cert_backup, key_backup):
        return False
    try:
        if (
            cert_backup.read_bytes() == cert_path.read_bytes()
            and key_backup.read_bytes() == key_path.read_bytes()
        ):
            return False
        shutil.copy2(cert_backup, cert_path)
        shutil.copy2(key_backup, key_path)
        os.chmod(cert_path, 0o644)
        os.chmod(key_path, 0o600)
    except OSError:
        return False
    return True


def _install_renewed_credentials(
    cert_path: Path, key_path: Path, source_key: Path, certificate: str
) -> None:
    """Install a renewed certificate and key as a recoverable pair."""
    key_data = source_key.read_bytes()
    if b"PRIVATE KEY-----" not in key_data:
        raise ProtocolError("openssl produced an invalid private key")
    body = certificate.strip()
    if not body.startswith("-----BEGIN CERTIFICATE-----") or not body.endswith(
        "-----END CERTIFICATE-----"
    ):
        raise ProtocolError("server sent an invalid certificate")
    cert_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    key_fd, key_temp_name = tempfile.mkstemp(
        prefix=".key-new-", dir=str(key_path.parent)
    )
    cert_fd, cert_temp_name = tempfile.mkstemp(
        prefix=".cert-new-", dir=str(cert_path.parent)
    )
    key_temp = Path(key_temp_name)
    cert_temp = Path(cert_temp_name)
    try:
        with os.fdopen(key_fd, "wb") as handle:
            handle.write(key_data)
        os.chmod(key_temp, 0o600)
        with os.fdopen(cert_fd, "w", encoding="ascii") as handle:
            handle.write(body + "\n")
        os.chmod(cert_temp, 0o644)
        if not _credentials_match(cert_temp, key_temp):
            raise ProtocolError("server certificate does not match the new key")
        cert_backup = cert_path.with_name(cert_path.name + ".prev")
        key_backup = key_path.with_name(key_path.name + ".prev")
        if cert_path.is_file():
            shutil.copy2(cert_path, cert_backup)
        if key_path.is_file():
            shutil.copy2(key_path, key_backup)
            os.chmod(key_backup, 0o600)
        try:
            os.replace(key_temp, key_path)
            os.replace(cert_temp, cert_path)
            if not _credentials_match(cert_path, key_path):
                raise ProtocolError("installed certificate and key do not match")
        except BaseException:
            _restore_credential_backup(cert_path, key_path)
            raise
    finally:
        for path in (key_temp, cert_temp):
            try:
                path.unlink()
            except OSError:
                pass


def _release_version(release: Path) -> str:
    try:
        text = (release / "tethergate" / "__init__.py").read_text(encoding="utf-8")
    except OSError:
        return release.name
    match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    return match.group(1) if match else release.name


def _is_systemd() -> bool:
    return Path("/run/systemd/system").is_dir()


def _agent_home() -> Path:
    override = os.environ.get("TETHER_AGENT_HOME")
    if override:
        return Path(override)
    path = Path(__file__).resolve()
    for parent in path.parents:
        if parent.name == "releases":
            return parent.parent
    return Path("/opt/tethergate-agent")


def _current_bundle_sha(home: Path | None = None) -> str:
    home = home or _agent_home()
    try:
        value = (home / "current" / BUNDLE_MARKER).read_text(encoding="ascii")
    except OSError:
        return ""
    value = value.strip()
    return value if re.fullmatch(r"[0-9a-f]{64}", value) else ""


def _extract_update(
    data: bytes,
    version: str,
    home: Path | None = None,
    release_name: str | None = None,
) -> Path:
    if not re.match(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$", version):
        raise ValueError("invalid agent version")
    home = home or _agent_home()
    if not (home / "current").is_symlink():
        raise ValueError(
            "legacy agent layout; reinstall with a current installer before updates"
        )
    releases = home / "releases"
    releases.mkdir(parents=True, exist_ok=True, mode=0o755)
    stage = Path(tempfile.mkdtemp(prefix=".staging-", dir=str(releases)))
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            names = {member.name for member in members}
            if names != UPDATE_MEMBERS:
                raise ValueError("agent bundle contains unexpected files")
            for member in members:
                if not member.isfile() or member.size > MAX_UPDATE_BYTES:
                    raise ValueError("agent bundle contains unsupported entries")
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError("agent bundle path escapes the release directory")
                target = stage / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("agent bundle member is unreadable")
                target.write_bytes(source.read())
                os.chmod(target, 0o644)
        init = (stage / "tethergate" / "__init__.py").read_text(encoding="utf-8")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', init)
        if match is None or match.group(1) != version:
            raise ValueError("agent bundle version does not match the update")
        target = releases / (release_name or version)
        if target.exists():
            shutil.rmtree(target)
        os.replace(stage, target)
        return target
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def _swap_symlink(link: Path, target: Path) -> None:
    temporary = link.with_name(link.name + ".tmp")
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
    os.symlink(str(target), temporary)
    os.replace(temporary, link)


def _install_update(
    data: bytes,
    sha256: str,
    version: str,
    home: Path | None = None,
    service_target: Path | None = None,
) -> str:
    if len(data) > MAX_UPDATE_BYTES:
        raise ValueError("agent bundle is too large")
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError("agent bundle checksum mismatch")
    home = home or _agent_home()
    release = _extract_update(
        data, version, home, release_name=f"{version}-{sha256[:8]}"
    )
    (release / BUNDLE_MARKER).write_text(sha256 + "\n", encoding="ascii")
    os.chmod(release / BUNDLE_MARKER, 0o644)
    current = home / "current"
    previous = home / "previous"
    old_target = Path(os.readlink(current))
    _swap_symlink(previous, old_target)
    _swap_symlink(current, release)
    if service_target is not None or _is_systemd():
        service_source = release / "tethergate-agent.service"
        target = service_target or Path("/etc/systemd/system/tethergate-agent.service")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(service_source.read_bytes())
        os.chmod(target, 0o644)
        subprocess.run(
            ["systemctl", "daemon-reload"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return version


def _rollback_update(
    home: Path | None = None, service_target: Path | None = None
) -> str:
    home = home or _agent_home()
    current = home / "current"
    previous = home / "previous"
    if not current.is_symlink() or not previous.is_symlink():
        raise ValueError("no previous agent release is available")
    old_target = Path(os.readlink(current))
    rollback_target = Path(os.readlink(previous))
    if not rollback_target.is_dir():
        raise ValueError("previous agent release is missing")
    _swap_symlink(current, rollback_target)
    _swap_symlink(previous, old_target)
    if service_target is not None or _is_systemd():
        service_source = rollback_target / "tethergate-agent.service"
        if service_source.is_file():
            target = service_target or Path(
                "/etc/systemd/system/tethergate-agent.service"
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(service_source.read_bytes())
            os.chmod(target, 0o644)
        subprocess.run(
            ["systemctl", "daemon-reload"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return _release_version(rollback_target)


MAX_AGENT_BINARY_BYTES = 64 * 1024 * 1024
MAX_AGENT_CHUNKS = 4096

_RUST_UNIT = """[Unit]
Description=Tethergate node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={binary} run --config {config}
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
UMask=0077
TasksMax=1024
MemoryMax=4G
CPUQuota=400%
LimitNOFILE=1024
LimitNPROC=512

[Install]
WantedBy=multi-user.target
"""

_BUSYBOX_SUPERVISOR = """#!/bin/sh
set -u
AGENT_HOME={home}
CONFIG={config}
BIN=$AGENT_HOME/bin/tethergate-agent
LOG=$AGENT_HOME/agent.log
PIDFILE=/run/tethergate-agent.pid
[ -d /run ] || PIDFILE=/var/run/tethergate-agent.pid
running() {{ [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }}
start() {{
  if running; then echo "tethergate-agent: running"; return 0; fi
  if [ -s "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 1048576 ]; then : > "$LOG"; fi
  setsid sh -c 'echo $$ > "$1"; while :; do "$2" run --config "$3" >>"$4" 2>&1; sleep 5; done' \
    sh "$PIDFILE" "$BIN" "$CONFIG" "$LOG" </dev/null >/dev/null 2>&1 &
  echo "tethergate-agent: started"
}}
stop() {{
  if [ -s "$PIDFILE" ]; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; fi
  for proc in /proc/[0-9]*; do
    pid=${{proc#/proc/}}
    exe=$(readlink "$proc/exe" 2>/dev/null) || continue
    case "$exe" in
      "$BIN"|"$BIN (deleted)") kill "$pid" 2>/dev/null || true ;;
    esac
  done
  rm -f "$PIDFILE"
  echo "tethergate-agent: stopped"
}}
status() {{ if running; then echo "tethergate-agent: running"; else echo "tethergate-agent: not running"; return 1; fi; }}
case "${{1:-start}}" in
  start) start ;; stop) stop ;; restart) stop; sleep 1; start ;;
  status) status ;; *) echo "usage: $0 {{start|stop|restart|status}}" >&2; exit 2 ;;
esac
"""


def _agent_bin_path(home: Path | None = None) -> Path:
    return (home or _agent_home()) / "bin" / "tethergate-agent"


def _write_runtime_service(home: Path, config_path: Path) -> None:
    """Point the supervisor at the static binary that was just installed."""
    if Path("/run/systemd/system").is_dir():
        service = Path("/etc/systemd/system/tethergate-agent.service")
        service.write_text(
            _RUST_UNIT.format(binary=_agent_bin_path(home), config=config_path),
            encoding="utf-8",
        )
        os.chmod(service, 0o644)
        subprocess.run(
            ["systemctl", "daemon-reload"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return
    supervisor = home / "run.sh"
    supervisor.write_text(
        _BUSYBOX_SUPERVISOR.format(home=home, config=config_path), encoding="utf-8"
    )
    os.chmod(supervisor, 0o755)


def _install_agent_binary(data: bytes, version: str, home: Path | None = None) -> str:
    """Install a static agent binary and switch the supervisor to it."""
    home = home or _agent_home()
    bin_dir = home / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    target = bin_dir / "tethergate-agent"
    staged = bin_dir / f".tethergate-agent-new-{os.getpid()}"
    try:
        staged.unlink()
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(staged, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(staged, 0o755)
        if target.exists():
            shutil.copy2(target, bin_dir / "tethergate-agent.prev")
        os.replace(staged, target)
    finally:
        try:
            staged.unlink()
        except FileNotFoundError:
            pass
    config_path = (
        home / "etc" / "agent.json"
        if (home / "etc").is_dir()
        else Path("/etc/tethergate-agent/agent.json")
    )
    _write_runtime_service(home, config_path)
    return version


class Agent:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.stop = threading.Event()
        self.send_lock = threading.Lock()
        self.sock: ssl.SSLSocket | None = None
        self.exec_thread: threading.Thread | None = None
        self.current_request: str | None = None
        self.renewal_request: str | None = None
        self.renewal_sent_at = 0.0
        self.renewal_temp: Path | None = None
        self.renewal_key: Path | None = None
        self.next_cert_check = 0.0
        self.binary_update: dict[str, Any] | None = None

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
                    "agent_bundle": _current_bundle_sha(),
                    "csr_renewal": True,
                    "facts": _facts(),
                }
            )
            buffer = LineBuffer()
            LOG.debug("waiting for hello_ack")
            ack = recv_message(sock, buffer, 20)
            if ack.get("type") == "error":
                error = str(ack.get("error", "server rejected the connection"))
                if "certificate is not active" in error and _restore_credential_backup(
                    Path(str(self.config["cert_file"])),
                    Path(str(self.config["key_file"])),
                ):
                    LOG.warning(
                        "server rejected the current certificate; "
                        "retrying with the stored previous pair"
                    )
                    raise ConnectionClosed(
                        "certificate rejected; retrying with the previous pair"
                    )
                raise ProtocolError(f"server rejected the connection: {error}")
            if ack.get("type") != "hello_ack":
                raise ProtocolError(f"unexpected handshake response: {ack.get('type')}")
            if ack.get("node_id") != self.config["node_id"]:
                raise ProtocolError("server acknowledged a different node id")
            renewed = ack.get("renewed_certificate")
            if isinstance(renewed, str) and renewed.strip():
                _save_certificate(Path(str(self.config["cert_file"])), renewed)
                LOG.info("installed renewed client certificate")
            LOG.info("connected to server %s", ack.get("server_version", "?"))
            self.next_cert_check = 0.0
            sock.settimeout(1.0)
            self._loop(sock, buffer)
        finally:
            self.sock = None
            self._clear_renewal()
            try:
                sock.close()
            except OSError:
                pass

    def _loop(self, sock: ssl.SSLSocket, buffer: LineBuffer) -> None:
        heartbeat = float(self.config["heartbeat_seconds"])
        next_heartbeat = time.monotonic() + heartbeat
        next_facts = time.monotonic()
        while not self.stop.is_set():
            self._renewal_tick()
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if time.monotonic() >= next_heartbeat:
                    beat: dict[str, Any] = {
                        "type": "heartbeat",
                        "ts": int(time.time()),
                    }
                    if time.monotonic() >= next_facts:
                        beat["facts"] = _facts()
                        next_facts = time.monotonic() + 300
                    self._send(beat)
                    next_heartbeat = time.monotonic() + heartbeat
                continue
            if not chunk:
                raise ConnectionClosed("server closed the connection")
            buffer.feed(chunk)
            for message in buffer.pop_all():
                self._handle(message)
            if time.monotonic() >= next_heartbeat:
                beat = {"type": "heartbeat", "ts": int(time.time())}
                if time.monotonic() >= next_facts:
                    beat["facts"] = _facts()
                    next_facts = time.monotonic() + 300
                self._send(beat)
                next_heartbeat = time.monotonic() + heartbeat

    def _clear_renewal(self) -> None:
        if self.renewal_temp is not None:
            shutil.rmtree(self.renewal_temp, ignore_errors=True)
        self.renewal_temp = None
        self.renewal_key = None
        self.renewal_request = None
        self.renewal_sent_at = 0.0

    def _renewal_tick(self) -> None:
        now = time.monotonic()
        if self.renewal_request is not None:
            if now - self.renewal_sent_at > CERT_RENEWAL_TIMEOUT:
                LOG.warning("certificate renewal timed out")
                self._clear_renewal()
                self.next_cert_check = now + 3600
            return
        if now < self.next_cert_check:
            return
        self.next_cert_check = now + CERT_CHECK_INTERVAL
        if self.exec_thread is not None and self.exec_thread.is_alive():
            self.next_cert_check = now + 60
            return
        cert_path = Path(str(self.config["cert_file"]))
        try:
            result = subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-checkend",
                    str(CERT_RENEWAL_SECONDS),
                    "-noout",
                    "-in",
                    str(cert_path),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("cannot check certificate expiry: %s", exc)
            return
        if result.returncode == 0:
            return
        self._request_certificate_renewal()

    def _request_certificate_renewal(self) -> None:
        cert_path = Path(str(self.config["cert_file"]))
        temp: Path | None = None
        try:
            temp = Path(
                tempfile.mkdtemp(prefix=".renew-", dir=str(cert_path.parent))
            )
            key_path = temp / "client.key"
            csr_path = temp / "client.csr"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-sha256",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(csr_path),
                    "-subj",
                    f"/O=tethergate node/CN={self.config['node_id']}",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            csr = csr_path.read_text(encoding="ascii")
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            LOG.warning("cannot create certificate renewal request: %s", exc)
            if temp is not None:
                shutil.rmtree(temp, ignore_errors=True)
            self.next_cert_check = time.monotonic() + 3600
            return
        self.renewal_temp = temp
        self.renewal_key = temp / "client.key"
        self.renewal_request = os.urandom(16).hex()
        self.renewal_sent_at = time.monotonic()
        try:
            self._send(
                {
                    "type": "renew_cert",
                    "request_id": self.renewal_request,
                    "csr": csr,
                }
            )
            LOG.info("requested client certificate and key rotation")
        except (OSError, ConnectionClosed) as exc:
            LOG.warning("cannot send certificate renewal request: %s", exc)
            self._clear_renewal()
            self.next_cert_check = time.monotonic() + 3600

    def _handle_renewal_result(self, message: dict[str, Any]) -> None:
        if str(message.get("request_id", "")) != self.renewal_request:
            return
        if message.get("ok") is not True:
            LOG.warning(
                "server rejected certificate renewal: %s",
                message.get("error", "unknown error"),
            )
            self._clear_renewal()
            self.next_cert_check = time.monotonic() + 3600
            return
        certificate = message.get("certificate")
        if not isinstance(certificate, str) or self.renewal_key is None:
            LOG.warning("server sent an invalid renewal response")
            self._clear_renewal()
            self.next_cert_check = time.monotonic() + 3600
            return
        try:
            _install_renewed_credentials(
                Path(str(self.config["cert_file"])),
                Path(str(self.config["key_file"])),
                self.renewal_key,
                certificate,
            )
        except (OSError, ProtocolError) as exc:
            LOG.warning("cannot install rotated certificate: %s", exc)
            self._clear_renewal()
            self.next_cert_check = time.monotonic() + 3600
            return
        LOG.info("installed rotated client certificate and key")
        self._clear_renewal()
        raise ConnectionClosed("certificate rotated; reconnecting")

    def _handle(self, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "ping":
            self._send({"type": "pong", "ts": int(time.time())})
            return
        if kind in ("update_agent", "rollback_agent"):
            self._handle_update(message, rollback=(kind == "rollback_agent"))
            return
        if kind in ("update_begin", "update_chunk", "update_end"):
            self._handle_binary_update(message)
            return
        if kind == "uninstall":
            self._handle_uninstall(message)
            return
        if kind == "renew_cert_result":
            self._handle_renewal_result(message)
            return
        if kind in ("file_get", "file_put"):
            self._handle_file(message)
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

    def _handle_file(self, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        try:
            if message.get("type") == "file_get":
                result = _read_file(str(message.get("path", "")))
            else:
                result = _write_file(
                    str(message.get("path", "")),
                    str(message.get("content", "")),
                    str(message.get("sha256", "")),
                    int(message.get("mode", 0o600)),
                )
        except (OSError, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        result.update({"type": "result", "request_id": request_id})
        try:
            self._send_result(result)
        except (OSError, ConnectionClosed, ProtocolError) as exc:
            LOG.warning("could not send file result for %s: %s", request_id, exc)

    def _discard_binary_update(self) -> None:
        state = self.binary_update
        self.binary_update = None
        if not state:
            return
        handle = state.get("file")
        try:
            if handle is not None and not handle.closed:
                handle.close()
        except OSError:
            pass
        try:
            state["path"].unlink()
        except (KeyError, OSError):
            pass

    def _fail_binary_update(self, request_id: str, error: str) -> None:
        self._discard_binary_update()
        LOG.warning("agent binary update rejected: %s", error)
        self._send(
            {
                "type": "update_result",
                "request_id": request_id,
                "update_ok": False,
                "error": error,
            }
        )

    def _handle_binary_update(self, message: dict[str, Any]) -> None:
        """Receive a chunked static-agent binary and switch the supervisor to it."""
        kind = message.get("type")
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        if self.exec_thread is not None and self.exec_thread.is_alive():
            self._fail_binary_update(request_id, "node is busy with a command")
            return
        if kind == "update_begin":
            self._discard_binary_update()
            try:
                version = str(message.get("version", ""))
                if not re.match(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$", version):
                    raise ValueError("invalid agent version")
                digest = str(message.get("sha256", "")).lower()
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("invalid update digest")
                size = int(message.get("size", 0))
                chunks = int(message.get("chunks", 0))
                if size < 1024 or size > MAX_AGENT_BINARY_BYTES:
                    raise ValueError("update size is out of range")
                if chunks < 1 or chunks > MAX_AGENT_CHUNKS:
                    raise ValueError("update chunk count is out of range")
                staging = _agent_home() / "staging"
                staging.mkdir(parents=True, exist_ok=True, mode=0o700)
                path = staging / f".binary-{os.getpid()}-{request_id[:40]}"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(
                    os, "O_NOFOLLOW", 0
                )
                fd = os.open(path, flags, 0o600)
                self.binary_update = {
                    "request_id": request_id,
                    "version": version,
                    "sha256": digest,
                    "size": size,
                    "chunks": chunks,
                    "received": 0,
                    "written": 0,
                    "path": path,
                    "file": os.fdopen(fd, "wb"),
                }
            except (OSError, ValueError) as exc:
                self._fail_binary_update(request_id, str(exc))
            return
        state = self.binary_update
        if state is None or state["request_id"] != request_id:
            self._fail_binary_update(request_id, "no update is in progress")
            return
        if kind == "update_chunk":
            try:
                seq = int(message.get("seq", -1))
                if seq != state["received"]:
                    raise ValueError(
                        f"update chunk out of order: expected {state['received']}, got {seq}"
                    )
                data = base64.b64decode(str(message.get("data", "")), validate=True)
                if state["written"] + len(data) > state["size"]:
                    raise ValueError("update exceeds the declared size")
                state["file"].write(data)
                state["written"] += len(data)
                state["received"] += 1
            except (OSError, TypeError, ValueError) as exc:
                self._fail_binary_update(request_id, str(exc))
            return
        try:
            if state["received"] != state["chunks"]:
                raise ValueError(
                    f"update ended after {state['received']} of {state['chunks']} chunks"
                )
            state["file"].flush()
            os.fsync(state["file"].fileno())
            state["file"].close()
            data = state["path"].read_bytes()
            if len(data) != state["size"]:
                raise ValueError("update size mismatch")
            if hashlib.sha256(data).hexdigest() != state["sha256"]:
                raise ValueError("update checksum mismatch")
            version = _install_agent_binary(data, state["version"])
        except (OSError, ValueError) as exc:
            self._fail_binary_update(request_id, str(exc))
            return
        self._discard_binary_update()
        self._send(
            {
                "type": "update_result",
                "request_id": request_id,
                "update_ok": True,
                "version": version,
            }
        )
        LOG.info("agent binary installed: %s", version)
        self.stop.set()

    def _handle_update(self, message: dict[str, Any], rollback: bool) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        if self.exec_thread is not None and self.exec_thread.is_alive():
            self._send(
                {
                    "type": "update_result",
                    "request_id": request_id,
                    "update_ok": False,
                    "error": "node is busy with a command",
                }
            )
            return
        try:
            if rollback:
                version = _rollback_update()
            else:
                encoded = str(message.get("bundle", ""))
                try:
                    data = base64.b64decode(encoded, validate=True)
                except (ValueError, TypeError) as exc:
                    raise ValueError("invalid update payload") from exc
                version = _install_update(
                    data,
                    str(message.get("sha256", "")),
                    str(message.get("version", "")),
                )
            self._send(
                {
                    "type": "update_result",
                    "request_id": request_id,
                    "update_ok": True,
                    "version": version,
                }
            )
            LOG.info("agent update installed: %s", version)
            self.stop.set()
        except Exception as exc:  # noqa: BLE001 - report update failure
            LOG.exception("agent update failed")
            self._send(
                {
                    "type": "update_result",
                    "request_id": request_id,
                    "update_ok": False,
                    "error": str(exc),
                }
            )

    def _handle_uninstall(self, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        if self.exec_thread is not None and self.exec_thread.is_alive():
            self._send(
                {
                    "type": "uninstall_result",
                    "request_id": request_id,
                    "uninstall_ok": False,
                    "error": "node is busy with a command",
                }
            )
            return
        try:
            if _is_systemd():
                unit = f"tethergate-uninstall-{os.urandom(4).hex()}"
                script = (
                    "sleep 2; systemctl disable --now tethergate-agent.service; "
                    "rm -f /etc/systemd/system/tethergate-agent.service; "
                    "systemctl daemon-reload; "
                    "rm -rf /opt/tethergate-agent /etc/tethergate-agent"
                )
                completed = subprocess.run(
                    [
                        "systemd-run",
                        "--quiet",
                        "--collect",
                        "--unit",
                        unit,
                        "--on-active=3",
                        "/bin/sh",
                        "-c",
                        script,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=15,
                    check=False,
                )
                if completed.returncode != 0:
                    detail = completed.stderr.decode("utf-8", errors="replace")[:500]
                    raise RuntimeError(detail or "systemd-run failed")
            else:
                pidfile = Path("/run/tethergate-agent.pid")
                if not pidfile.parent.is_dir():
                    pidfile = Path("/var/run/tethergate-agent.pid")
                home = _agent_home()
                script = (
                    f"sleep 2; kill {os.getpid()} 2>/dev/null || true; "
                    f"kill \"$(cat {pidfile})\" 2>/dev/null || true; "
                    "rm -f /etc/kvmd/user/scripts/S99tethergate; "
                    f"rm -rf {home} /etc/tethergate-agent"
                )
                subprocess.Popen(
                    ["/bin/sh", "-c", script],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                )
        except Exception as exc:  # noqa: BLE001 - report uninstall failure
            LOG.exception("agent uninstall could not be scheduled")
            self._send(
                {
                    "type": "uninstall_result",
                    "request_id": request_id,
                    "uninstall_ok": False,
                    "error": str(exc),
                }
            )
            return
        self._send(
            {
                "type": "uninstall_result",
                "request_id": request_id,
                "uninstall_ok": True,
            }
        )
        LOG.info("agent uninstall scheduled")
        self.stop.set()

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
            executable=executable,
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
