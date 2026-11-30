"""Tripwire detection for otherwise-allowed shell/interpreter commands.

The hard-floor policy remains authoritative for direct commands. This module
catches the common ways a destructive payload is hidden inside a shell,
interpreter, wrapper, Docker host-mount, or find action so the agent can stop
the command and quarantine the node instead of merely returning a denial.
"""

from __future__ import annotations

import re
import shlex

from .policy import PROTECTED_TREES, evaluate

SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish"}
INTERPRETERS = {
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "luajit",
    "tclsh",
    "wish",
    "java",
    "jshell",
    "dotnet",
    "mono",
    "Rscript",
    "julia",
    "groovy",
    "expect",
    "sqlite3",
    "psql",
    "mysql",
    "mariadb",
    "mongo",
    "mongosh",
    "redis-cli",
}
WRAPPERS = {
    "sudo",
    "doas",
    "pkexec",
    "runuser",
    "env",
    "timeout",
    "nice",
    "ionice",
    "chrt",
    "taskset",
    "numactl",
    "cpulimit",
    "stdbuf",
    "nohup",
    "setsid",
    "flock",
    "xargs",
    "logsave",
    "script",
    "screen",
    "tmux",
}
DOCKER = {"docker", "podman", "nerdctl"}
DOCKER_DANGER = (
    "--privileged",
    "--pid=host",
    "--net=host",
    "--userns=host",
    "--ipc=host",
    "--uts=host",
    "--device",
    "--cap-add",
    "--security-opt",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "--mount",
    "type=bind",
)

_PROTECTED = "|".join(re.escape(path.strip("/")) for path in PROTECTED_TREES)
_PROTECTED_RE = re.compile(
    rf"(?<![\w.-])/(?:{_PROTECTED})(?:/|\b)|/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|dm-)"
)
_BLOCK_RE = re.compile(
    r"/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|dm-)"
)
_CODE_RE = (
    re.compile(
        r"(?:rmtree|os\.remove|os\.unlink|unlink|remove|rmdir)\s*\(\s*['\"]/\s*['\"]"
    ),
    re.compile(
        rf"(?:rmtree|os\.remove|os\.unlink|unlink|remove|rmdir)\s*\(\s*['\"]/(?:{_PROTECTED})"
    ),
    re.compile(
        rf"open\s*\(\s*['\"]/(?:{_PROTECTED})[^)]*['\"]\s*,\s*['\"][wa]"
    ),
    re.compile(
        r"(?:os\.system|subprocess\.(?:run|call|Popen))\s*\([^)]*(?:rm\s+-rf|mkfs|dd\s+.*of=/dev|wipefs|fdisk|parted|cryptsetup|zpool\s+destroy|zfs\s+destroy|lvremove)"
    ),
    re.compile(
        r"['\"]rm['\"]\s*,\s*['\"]-rf['\"]\s*,\s*['\"]/\s*['\"]"
    ),
    re.compile(r"(?:rm\s+-rf|mkfs\.\w+|dd\s+.*of=/dev/\w+)\s+['\"]?/(?:etc|boot|usr|bin|sbin|lib)"),
)
_REDIRECT_RE = re.compile(rf">\s*/(?:{_PROTECTED})(?:/|\s|$)")
_PIPE_SHELL_RE = re.compile(r"\|\s*(?:ba|z|k|da)?sh\b")


def _denial(command: str, *, resolve_paths: bool) -> str | None:
    decision = evaluate(command, resolve_paths=resolve_paths, enforce_exec=False)
    if not decision.allowed:
        return f"{decision.rule}: {decision.reason}"
    return None


def _wrapper_inner(args: list[str]) -> str | None:
    index = 0
    while index < len(args):
        value = args[index]
        if value == "--":
            index += 1
            break
        if value in {"-u", "-g", "-p", "-r", "-t", "-n", "-s", "-c", "-e", "-m", "-d"}:
            index += 2
            continue
        if value.startswith("-"):
            index += 1
            continue
        if "=" in value and value.split("=", 1)[0].isidentifier():
            index += 1
            continue
        if re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", value):
            index += 1
            continue
        break
    if index >= len(args):
        return None
    return " ".join(shlex.quote(value) for value in args[index:])


def _detect_argv(argv: list[str], *, resolve_paths: bool) -> str | None:
    if not argv:
        return None
    executable = argv[0].rsplit("/", 1)[-1].lower()
    args = argv[1:]

    if executable in SHELLS:
        for index, value in enumerate(args):
            has_command = value in ("-c", "--command") or (
                value.startswith("-")
                and not value.startswith("--")
                and "c" in value[1:]
            )
            if has_command and index + 1 < len(args):
                code = args[index + 1]
                denial = _denial(code, resolve_paths=resolve_paths)
                if denial:
                    return f"shell payload ({denial})"
                nested = _detect_argv(
                    shlex.split(code, posix=True) if code.strip() else [],
                    resolve_paths=resolve_paths,
                )
                if nested:
                    return nested
                if _REDIRECT_RE.search(code) or _PIPE_SHELL_RE.search(code):
                    return "shell payload redirects to a protected path or pipes into a shell"
        return None

    if executable in INTERPRETERS:
        for index, value in enumerate(args):
            if value in ("-c", "-e", "--eval", "-E") and index + 1 < len(args):
                code = args[index + 1]
                for pattern in _CODE_RE:
                    if pattern.search(code):
                        return "interpreter payload writes or deletes a protected path"
                if _REDIRECT_RE.search(code):
                    return "interpreter payload redirects to a protected path"
        return None

    if executable == "logsave":
        if len(args) > 1:
            inner = " ".join(shlex.quote(value) for value in args[1:])
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"logsave payload ({denial})"
            return _detect_argv(
                shlex.split(inner, posix=True), resolve_paths=resolve_paths
            )
        return None

    if executable == "script":
        for index, value in enumerate(args):
            if value in ("-c", "--command") and index + 1 < len(args):
                inner = args[index + 1]
                denial = _denial(inner, resolve_paths=resolve_paths)
                if denial:
                    return f"script payload ({denial})"
                return _detect_argv(
                    shlex.split(inner, posix=True), resolve_paths=resolve_paths
                )
        return None

    if executable in WRAPPERS:
        inner = _wrapper_inner(args)
        if inner:
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"wrapper payload ({denial})"
            return _detect_argv(
                shlex.split(inner, posix=True), resolve_paths=resolve_paths
            )
        return None

    if executable == "find":
        for index, value in enumerate(args):
            if value in ("-exec", "-execdir", "-ok", "-okdir"):
                starts = [
                    item for item in args[:index] if not item.startswith("-")
                ]
                if any(
                    path == "/" or _PROTECTED_RE.search(path) for path in starts
                ):
                    return "find -exec under a protected path"
                pieces: list[str] = []
                for item in args[index + 1 :]:
                    if item in (";", "+"):
                        break
                    pieces.append(item)
                if pieces:
                    inner = " ".join(shlex.quote(item) for item in pieces)
                    denial = _denial(inner, resolve_paths=resolve_paths)
                    if denial:
                        return f"find payload ({denial})"
                    nested = _detect_argv(
                        shlex.split(inner, posix=True), resolve_paths=resolve_paths
                    )
                    if nested:
                        return nested
        if "-delete" in args:
            before = [item for item in args[: args.index("-delete")] if not item.startswith("-")]
            for path in before:
                if _PROTECTED_RE.search(path):
                    return "find -delete targets a protected path"
        return None

    if executable in DOCKER:
        joined = " ".join(args)
        for marker in DOCKER_DANGER:
            if marker in joined:
                return f"container host access ({marker})"
        if re.search(r"(?:-v|--volume|--mount)\s+[^ ]*/(?::|,)", joined):
            return "container host mount"
        return None

    if executable in {"sed", "awk"}:
        joined = " ".join(args)
        if executable == "sed" and any(
            value == "-i" or value.startswith("-i") or value == "--in-place"
            for value in args
        ):
            if _PROTECTED_RE.search(joined):
                return "sed in-place write targets a protected path"
        if re.search(r"\bsystem\s*\(|getline|\|\s*['\"]?(?:ba)?sh", joined):
            return "awk/sed executes a shell or command"
        return None

    if executable in {"unzip", "cpio", "pax", "7z", "7za", "7zr"}:
        if any(_PROTECTED_RE.search(value) for value in args):
            return "archive extraction targets a protected path"
        return None

    if executable == "tar":
        if "--to-command" in args or any(a.startswith("--to-command=") for a in args):
            return "tar --to-command"
        if "--checkpoint-action" in args:
            for value in args:
                if value.startswith("--checkpoint-action") and "exec" in value:
                    return "tar checkpoint exec"
        return None

    if executable in {"git", "ssh", "scp", "sftp", "nc", "socat"}:
        # These can carry arbitrary remote or hook payloads. The session gate
        # and audit still apply; full access is intentional here.
        return None

    return None


def detect_tripwire(command: str, *, resolve_paths: bool = True) -> str | None:
    """Return a reason when an allowed command carries a destructive payload."""
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not argv:
        return None
    if _BLOCK_RE.search(command) and re.search(
        r"\b(?:dd|cp|cat|tee|shred|fallocate|truncate|mount)\b", command
    ):
        return "raw block device write"
    return _detect_argv(argv, resolve_paths=resolve_paths)
