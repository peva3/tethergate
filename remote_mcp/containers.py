"""Read-only Docker inventory and guarded Compose updates for the node agent.

The MCP model never gets a generic ``docker`` executable. The agent exposes fixed
operations over its authenticated channel; this module builds every Docker argv
itself and validates Compose project paths before running them.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
from typing import Any

from .policy import SAFE_PATH, TRUSTED_BIN_DIRS, is_protected_path

PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
VOLUME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_CONTAINERS = 250
MAX_CAPTURE = 1024 * 1024
COMPOSE_TIMEOUT = 900


class DockerError(RuntimeError):
    pass


def _trusted_tool(name: str) -> str:
    candidate = shutil.which(name, path=SAFE_PATH)
    if not candidate:
        raise DockerError(f"{name} is not installed")
    real = os.path.realpath(candidate)
    try:
        info = os.stat(real)
    except OSError as exc:
        raise DockerError(f"cannot stat {name}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise DockerError(f"{name} is not a trusted root-owned binary")
    if not any(
        real == root or real.startswith(root + "/") for root in TRUSTED_BIN_DIRS
    ):
        raise DockerError(f"{name} is outside trusted system directories")
    return real


def _run(
    args: list[str],
    *,
    timeout: int = 60,
    input_data: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    command = [_trusted_tool("docker"), *args]
    env = {
        "PATH": SAFE_PATH,
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
        close_fds=True,
    )
    try:
        stdout, stderr = process.communicate(input_data, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
        raise DockerError(f"docker command timed out after {timeout}s") from None
    if len(stdout) > MAX_CAPTURE:
        stdout = stdout[:MAX_CAPTURE]
    if len(stderr) > MAX_CAPTURE:
        stderr = stderr[:MAX_CAPTURE]
    if process.returncode != 0:
        detail = stderr.decode("utf-8", errors="replace").strip()
        raise DockerError(
            f"docker {' '.join(args[:2])} failed ({process.returncode}): {detail[-1500:]}"
        )
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _json_output(args: list[str], timeout: int = 60) -> Any:
    result = _run(args, timeout=timeout)
    try:
        return json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DockerError(
            f"docker returned invalid JSON for {' '.join(args[:2])}"
        ) from exc


def _port_list(ports: dict[str, Any] | None) -> list[str]:
    rendered: list[str] = []
    for key, bindings in (ports or {}).items():
        if not bindings:
            continue
        for binding in bindings:
            host_ip = binding.get("HostIp") or "0.0.0.0"
            host_port = binding.get("HostPort") or "?"
            rendered.append(f"{host_ip}:{host_port}->{key}")
    return rendered


def list_containers() -> dict[str, Any]:
    """Return a sanitized inventory; never include container environment variables."""
    ids_result = _run(["ps", "-aq"], timeout=30)
    ids = [
        line.strip() for line in ids_result.stdout.decode().splitlines() if line.strip()
    ]
    if not ids:
        return {"containers": [], "truncated": False}
    truncated = len(ids) > MAX_CONTAINERS
    ids = ids[:MAX_CONTAINERS]
    raw = _json_output(["inspect", *ids], timeout=90)
    if not isinstance(raw, list):
        raise DockerError("docker inspect returned an unexpected object")
    containers: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        labels = (item.get("Config") or {}).get("Labels") or {}
        compose_labels = {
            key: value
            for key, value in labels.items()
            if key.startswith("com.docker.compose.")
        }
        project = labels.get("com.docker.compose.project")
        service = labels.get("com.docker.compose.service")
        working_dir = labels.get("com.docker.compose.project.working_dir")
        raw_configs = labels.get("com.docker.compose.project.config_files") or ""
        configs = [part for part in raw_configs.split(",") if part]
        mounts = []
        for mount in item.get("Mounts") or []:
            mounts.append(
                {
                    "type": mount.get("Type"),
                    "name": mount.get("Name"),
                    "source": mount.get("Source"),
                    "destination": mount.get("Destination"),
                    "rw": bool(mount.get("RW")),
                }
            )
        state = item.get("State") or {}
        containers.append(
            {
                "id": item.get("Id", "")[:64],
                "name": str(item.get("Name", "")).lstrip("/"),
                "image": (item.get("Config") or {}).get("Image", ""),
                "image_id": item.get("Image", ""),
                "created": item.get("Created", ""),
                "state": state.get("Status", ""),
                "running": bool(state.get("Running")),
                "ports": _port_list((item.get("NetworkSettings") or {}).get("Ports")),
                "mounts": mounts,
                "compose": {
                    "managed": bool(project and service and working_dir and configs),
                    "project": project or "",
                    "service": service or "",
                    "working_dir": working_dir or "",
                    "config_files": configs,
                    "labels": compose_labels,
                },
            }
        )
    return {"containers": containers, "truncated": truncated}


def _check_compose_file(path: str, *, kind: str) -> str:
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
    except OSError as exc:
        raise DockerError(f"{kind} {path} does not exist: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise DockerError(f"{kind} {path} is not a regular file")
    if info.st_mode & 0o022:
        raise DockerError(f"{kind} {path} is group/world writable")
    if not is_protected_path(real, resolve_paths=True):
        raise DockerError(f"{kind} {path} is outside a protected project tree")
    return real


def validate_compose_project(container: dict[str, Any]) -> dict[str, Any]:
    compose = container.get("compose") or {}
    project = str(compose.get("project", ""))
    service = str(compose.get("service", ""))
    working_dir = str(compose.get("working_dir", ""))
    configs = compose.get("config_files") or []
    if not PROJECT_RE.match(project):
        raise DockerError(f"invalid Compose project name {project!r}")
    if not SERVICE_RE.match(service):
        raise DockerError(f"invalid Compose service name {service!r}")
    if not working_dir or not os.path.isabs(working_dir):
        raise DockerError(f"Compose working directory is not absolute for {project}")
    real_dir = os.path.realpath(working_dir)
    try:
        dir_info = os.stat(real_dir)
    except OSError as exc:
        raise DockerError(f"Compose working directory is missing: {exc}") from exc
    if not stat.S_ISDIR(dir_info.st_mode):
        raise DockerError(f"Compose working directory is not a directory: {real_dir}")
    if dir_info.st_mode & 0o022:
        raise DockerError(
            f"Compose working directory is group/world writable: {real_dir}"
        )
    if not is_protected_path(real_dir, resolve_paths=True):
        raise DockerError(
            f"Compose working directory is outside protected trees: {real_dir}"
        )
    resolved_configs: list[str] = []
    for value in configs:
        candidate = value if os.path.isabs(value) else os.path.join(real_dir, value)
        real = _check_compose_file(candidate, kind="Compose file")
        if not (real == real_dir or real.startswith(real_dir + os.sep)):
            raise DockerError(f"Compose file escapes project directory: {value}")
        resolved_configs.append(real)
    if not resolved_configs:
        raise DockerError(f"Compose project {project} has no config files")
    return {
        "project": project,
        "service": service,
        "working_dir": real_dir,
        "config_files": resolved_configs,
    }


def compose_projects(
    containers: list[dict[str, Any]],
    errors: list[dict[str, str]] | None = None,
) -> dict[str, dict[str, Any]]:
    projects: dict[str, dict[str, Any]] = {}
    for container in containers:
        compose = container.get("compose") or {}
        if not compose.get("managed"):
            continue
        try:
            info = validate_compose_project(container)
        except DockerError as exc:
            if errors is not None:
                errors.append(
                    {
                        "container": container.get("name", ""),
                        "project": str(compose.get("project", "")),
                        "error": str(exc),
                    }
                )
            continue
        entry = projects.setdefault(
            info["project"],
            {
                "project": info["project"],
                "working_dir": info["working_dir"],
                "config_files": info["config_files"],
                "services": set(),
                "containers": [],
                "images": set(),
            },
        )
        if entry["working_dir"] != info["working_dir"]:
            raise DockerError(
                f"Compose project {info['project']} has inconsistent working directories"
            )
        if entry["config_files"] != info["config_files"]:
            raise DockerError(
                f"Compose project {info['project']} has inconsistent config files"
            )
        entry["services"].add(info["service"])
        entry["containers"].append(container["name"])
        entry["images"].add(container["image"])
    for entry in projects.values():
        entry["services"] = sorted(entry["services"])
        entry["images"] = sorted(entry["images"])
        entry["containers"] = sorted(entry["containers"])
    return projects


def _compose_command(info: dict[str, Any], args: list[str]) -> list[str]:
    command = [
        "compose",
        "--ansi",
        "never",
        "--project-name",
        info["project"],
        "--project-directory",
        info["working_dir"],
    ]
    for config in info["config_files"]:
        command.extend(["-f", config])
    command.extend(args)
    return command


def update_containers(
    *,
    project_filter: str = "",
    dry_run: bool = True,
    timeout: int = COMPOSE_TIMEOUT,
) -> dict[str, Any]:
    inventory = list_containers()
    containers = inventory["containers"]
    compose_errors: list[dict[str, str]] = []
    projects = compose_projects(containers, compose_errors)
    unmanaged = [
        {"name": item["name"], "image": item["image"], "state": item["state"]}
        for item in containers
        if not (item.get("compose") or {}).get("managed")
    ]
    selected: list[dict[str, Any]] = []
    for name, info in sorted(projects.items()):
        if project_filter and name != project_filter:
            continue
        selected.append(
            {
                "project": name,
                "working_dir": info["working_dir"],
                "config_files": info["config_files"],
                "services": info["services"],
                "containers": info["containers"],
                "images": info["images"],
            }
        )
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "projects": selected,
        "unmanaged": unmanaged,
        "errors": compose_errors,
        "truncated_inventory": inventory.get("truncated", False),
    }
    if dry_run:
        return result
    for info in selected:
        try:
            pull = _run(
                _compose_command(info, ["pull"]),
                timeout=timeout,
            )
            up = _run(
                _compose_command(info, ["up", "-d", "--no-build"]),
                timeout=timeout,
            )
            info["pull_output"] = pull.stdout.decode("utf-8", errors="replace")[-4000:]
            info["up_output"] = up.stdout.decode("utf-8", errors="replace")[-4000:]
            info["updated"] = True
        except DockerError as exc:
            info["updated"] = False
            info["error"] = str(exc)
            result["errors"].append({"project": info["project"], "error": str(exc)})
    return result


def _du_bytes(path: str, timeout: int = 20) -> int:
    if not path or not os.path.exists(path):
        return 0
    du = shutil.which("du", path=SAFE_PATH)
    if not du:
        return 0
    try:
        result = subprocess.run(
            [os.path.realpath(du), "-sb", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            start_new_session=True,
        )
        fields = result.stdout.decode("utf-8", errors="replace").split()
        return int(fields[0]) if fields and fields[0].isdigit() else 0
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 0


def plan_backup() -> dict[str, Any]:
    inventory = list_containers()
    containers = inventory["containers"]
    volume_names = [
        line.strip()
        for line in _run(["volume", "ls", "-q"], timeout=30)
        .stdout.decode()
        .splitlines()
        if line.strip()
    ]
    volumes: list[dict[str, Any]] = []
    for name in sorted(volume_names):
        if not VOLUME_RE.match(name):
            continue
        try:
            inspected = _json_output(["volume", "inspect", name], timeout=30)
        except DockerError:
            continue
        if not inspected:
            continue
        item = inspected[0]
        mountpoint = str(item.get("Mountpoint", ""))
        using = sorted(
            container["name"]
            for container in containers
            for mount in container.get("mounts", [])
            if mount.get("type") == "volume" and mount.get("name") == name
        )
        volumes.append(
            {
                "name": name,
                "driver": item.get("Driver", ""),
                "mountpoint": mountpoint,
                "size_bytes": _du_bytes(mountpoint),
                "containers": using,
            }
        )
    bind_map: dict[str, dict[str, Any]] = {}
    for container in containers:
        for mount in container.get("mounts", []):
            if mount.get("type") != "bind":
                continue
            source = str(mount.get("source") or "")
            if not source or source in ("/", "/proc", "/sys", "/dev"):
                continue
            if source.endswith("/docker.sock"):
                continue
            entry = bind_map.setdefault(
                source,
                {
                    "source": source,
                    "destinations": set(),
                    "containers": set(),
                    "kind": "dir" if os.path.isdir(source) else "file",
                },
            )
            entry["destinations"].add(str(mount.get("destination") or ""))
            entry["containers"].add(container["name"])
    bind_mounts = []
    for source, entry in sorted(bind_map.items()):
        bind_mounts.append(
            {
                "source": source,
                "destinations": sorted(entry["destinations"]),
                "containers": sorted(entry["containers"]),
                "kind": entry["kind"],
                "size_bytes": _du_bytes(source),
            }
        )
    compose_errors: list[dict[str, str]] = []
    projects = []
    for info in compose_projects(containers, compose_errors).values():
        projects.append(
            {
                "project": info["project"],
                "working_dir": info["working_dir"],
                "config_files": info["config_files"],
                "services": info["services"],
                "containers": info["containers"],
            }
        )
    return {
        "containers": containers,
        "volumes": volumes,
        "bind_mounts": bind_mounts,
        "compose_projects": projects,
        "compose_errors": compose_errors,
        "truncated_inventory": inventory.get("truncated", False),
    }
