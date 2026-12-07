"""Tripwire detection for otherwise-allowed shell/interpreter commands.

The hard-floor policy remains authoritative for direct commands. This module
catches the common ways a destructive payload is hidden inside a shell,
interpreter, wrapper, Docker host-mount, or find action so the agent can stop
the command and quarantine the node instead of merely returning a denial.
"""

from __future__ import annotations

import re
import shlex

from .policy import PROTECTED_TREES, evaluate, is_protected_path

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
    "rscript",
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
    "setarch",
    "linux32",
    "linux64",
    "time",
    "unbuffer",
    "dbus-run-session",
    "script",
    "screen",
    "tmux",
}
AWK = {"awk", "gawk", "mawk", "nawk"}
ARCHIVE_EXTRACT = {"unzip", "cpio", "pax", "bsdtar", "7z", "7za", "7zr"}
USER_TOOLS = {"useradd", "usermod", "adduser", "gpasswd", "chpasswd"}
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
    re.compile(
        rf"(?:writeFileSync|writeFile|appendFile|createWriteStream|openSync)\s*\([^)]*['\"]/(?:{_PROTECTED})"
    ),
    re.compile(
        rf"(?:unlinkSync|rmSync|rmdirSync|removeSync)\s*\([^)]*['\"]/(?:{_PROTECTED})"
    ),
)
_REDIRECT_RE = re.compile(
    rf"(?:>>?|&>|>\|)\s*['\"]?/(?:{_PROTECTED})(?:/|\b|['\"]|\s|$)"
)
_PIPE_SHELL_RE = re.compile(r"\|\s*(?:ba|z|k|da)?sh\b")
_DANGEROUS_ENV = re.compile(
    r"^(?:LD_|PYTHON|PERL5|RUBY|NODE_|BASH_ENV$|ENV$|GIT_|SSH_|SHELLOPTS$|"
    r"IFS$|PATH$|CDPATH$|GLOBIGNORE$|BASH_FUNC_|JAVA_TOOL_OPTIONS$|"
    r"_JAVA_OPTIONS$|CLASSPATH$|DOTNET_|GEM_|BUNDLE_|PHP_)",
    re.IGNORECASE,
)


def _has_shell_control(code: str) -> bool:
    """True when the line has shell operators outside quotes/comments."""
    quote: str | None = None
    escaped = False
    for char in code:
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote != "'":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char in ";|&`\n$()":
            return True
        if char == "#":
            break
    return False


def _split_segments(code: str) -> list[str]:
    """Split on unquoted shell control operators, preserving quoted payloads."""
    segments: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(code):
        char = code[index]
        if escaped:
            current.append(char)
            escaped = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            current.append(char)
            escaped = True
            index += 1
            continue
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
            index += 1
            continue
        if char == "#" and not current:
            break
        if code.startswith("&&", index) or code.startswith("||", index):
            segments.append("".join(current))
            current = []
            index += 2
            continue
        if char in ";|\n()":
            segments.append("".join(current))
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    segments.append("".join(current))
    return segments


def _denial(command: str, *, resolve_paths: bool) -> str | None:
    decision = evaluate(command, resolve_paths=resolve_paths, enforce_exec=True)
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


SHELL_KEYWORDS = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "function",
    "{",
    "}",
    "!",
}


SCRIPT_READ_LIMIT = 2 * 1024 * 1024


def _read_script(path: str) -> str | None:
    try:
        if not path.startswith("/"):
            return None
        with open(path, "rb") as handle:
            data = handle.read(SCRIPT_READ_LIMIT + 1)
    except OSError:
        return None
    if len(data) > SCRIPT_READ_LIMIT:
        # Never scan a prefix of a script: the destructive tail would execute.
        return "\x00SCRIPT_TOO_LARGE"
    return data.decode("utf-8", errors="replace")


def _scan_shell_code(
    code: str, *, resolve_paths: bool, read_files: bool
) -> str | None:
    if _REDIRECT_RE.search(code) or _PIPE_SHELL_RE.search(code):
        return "shell payload redirects to a protected path or pipes into a shell"

    assignments = {
        match.group(1): match.group(2)
        for match in re.finditer(
            r"(?:^|[;\s])([A-Za-z_][A-Za-z0-9_]*)=([^\s;|&]+)", code
        )
    }
    for name in assignments:
        if _DANGEROUS_ENV.match(name):
            return f"environment assignment {name} can inject code"
    for name, value in assignments.items():
        code = re.sub(rf"\${{\s*{re.escape(name)}\s*}}|\${re.escape(name)}\b", value, code)

    for match in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", code):
        inner = match.group(1) or match.group(2) or ""
        nested = _scan_shell_code(
            inner, resolve_paths=resolve_paths, read_files=read_files
        )
        if nested:
            return f"command substitution ({nested})"

    for raw_segment in _split_segments(code):
        segment = raw_segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            return "unparseable shell payload"
        while tokens and tokens[0] in SHELL_KEYWORDS:
            tokens = tokens[1:]
        if not tokens:
            continue
        if tokens[0] in {".", "source"}:
            if len(tokens) > 1 and read_files:
                script = _read_script(tokens[1])
                if script is None:
                    return "shell source file cannot be inspected"
                nested = _scan_shell_code(
                    script, resolve_paths=resolve_paths, read_files=read_files
                )
                if nested:
                    return f"sourced script ({nested})"
            continue
        if tokens[0] in {"eval", "exec", "command", "builtin"}:
            inner = " ".join(tokens[1:])
            if not inner:
                continue
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"shell builtin payload ({denial})"
            nested = _scan_shell_code(
                inner, resolve_paths=resolve_paths, read_files=read_files
            )
            if nested:
                return nested
            continue
        joined = " ".join(shlex.quote(item) for item in tokens)
        denial = _denial(joined, resolve_paths=resolve_paths)
        if denial:
            return f"shell segment ({denial})"
        nested = _detect_argv(
            tokens, resolve_paths=resolve_paths, read_files=read_files
        )
        if nested:
            return nested
        if any("$" in token for token in tokens) and re.search(
            r"\b(rm|mkfs|wipefs|dd|fdisk|parted|cryptsetup|zpool|zfs|lvremove)\b",
            joined,
        ):
            return "unresolved shell expansion around a destructive command"
    return None


def _detect_argv(
    argv: list[str], *, resolve_paths: bool, read_files: bool = False
) -> str | None:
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
                return _scan_shell_code(
                    args[index + 1],
                    resolve_paths=resolve_paths,
                    read_files=read_files,
                )
        script = next(
            (value for value in args if not value.startswith("-")), None
        )
        if script and read_files:
            contents = _read_script(script)
            if contents is None:
                return "shell script cannot be inspected"
            return _scan_shell_code(
                contents, resolve_paths=resolve_paths, read_files=read_files
            )
        return None

    if executable in INTERPRETERS:
        in_place = any(
            value == "--in-place"
            or value.startswith("--in-place=")
            or (
                value.startswith("-")
                and not value.startswith("--")
                and "i" in value[1:]
            )
            for value in args
        )
        if in_place:
            for value in args:
                if value.startswith("-") or value == "inplace":
                    continue
                if is_protected_path(value, resolve_paths=resolve_paths):
                    return "interpreter edits a protected path in place"
        for index, value in enumerate(args):
            attached = None
            for flag in ("-c", "-e", "-E", "-r"):
                if value.startswith(flag) and len(value) > len(flag):
                    attached = value[len(flag) :]
                    break
            if attached is not None:
                code = attached
            elif value in ("-c", "-e", "--eval", "-E", "-r") and index + 1 < len(args):
                code = args[index + 1]
            else:
                code = None
            if code is not None:
                for pattern in _CODE_RE:
                    if pattern.search(code):
                        return "interpreter payload writes or deletes a protected path"
                if _REDIRECT_RE.search(code):
                    return "interpreter payload redirects to a protected path"
                # Interpreter code is not shell code. The _CODE_RE patterns
                # above cover process/file APIs; scanning it as shell creates
                # false positives such as python3 -c 'print(1)'.
                return None
            if value == "-m" and index + 1 < len(args):
                return "interpreter module execution cannot be inspected"
            if executable == "sqlite3" and value in {".shell", ".system", ".import"}:
                return "sqlite3 shell command"
        script = next(
            (value for value in args if not value.startswith("-")), None
        )
        if script and read_files:
            contents = _read_script(script)
            if contents is None:
                return "interpreter script cannot be inspected"
            if contents == "\x00SCRIPT_TOO_LARGE":
                return "interpreter script exceeds the inspection limit"
            for pattern in _CODE_RE:
                if pattern.search(contents):
                    return "interpreter script writes or deletes a protected path"
        return None

    if executable == "logsave":
        if len(args) > 1:
            inner = " ".join(shlex.quote(value) for value in args[1:])
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"logsave payload ({denial})"
            return _detect_argv(
                shlex.split(inner, posix=True),
                resolve_paths=resolve_paths,
                read_files=read_files,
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
                    shlex.split(inner, posix=True),
                    resolve_paths=resolve_paths,
                    read_files=read_files,
                )
        return None

    if executable == "setarch":
        parts = [value for value in args if not value.startswith("-")]
        if len(parts) > 1:
            inner = " ".join(shlex.quote(value) for value in parts[1:])
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"wrapper payload ({denial})"
            return _detect_argv(
                shlex.split(inner, posix=True),
                resolve_paths=resolve_paths,
                read_files=read_files,
            )
        return None

    if executable in WRAPPERS:
        inner = _wrapper_inner(args)
        if inner:
            denial = _denial(inner, resolve_paths=resolve_paths)
            if denial:
                return f"wrapper payload ({denial})"
            return _detect_argv(
                shlex.split(inner, posix=True),
                resolve_paths=resolve_paths,
                read_files=read_files,
            )
        return None

    if executable == "find":
        for index, value in enumerate(args):
            if value in ("-exec", "-execdir", "-ok", "-okdir"):
                starts = [
                    item for item in args[:index] if not item.startswith("-")
                ]
                if any(
                    path == "/"
                    or is_protected_path(path, resolve_paths=resolve_paths)
                    for path in starts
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
                        shlex.split(inner, posix=True),
                        resolve_paths=resolve_paths,
                        read_files=read_files,
                    )
                    if nested:
                        return nested
        if "-delete" in args:
            before = [
                item for item in args[: args.index("-delete")]
                if not item.startswith("-")
            ]
            for path in before:
                if is_protected_path(path, resolve_paths=resolve_paths):
                    return "find -delete targets a protected path"
        return None

    if executable in DOCKER:
        joined = " ".join(args)
        for marker in DOCKER_DANGER:
            if marker in joined:
                return f"container host access ({marker})"
        for index, value in enumerate(args):
            if value in ("--pid", "--net", "--userns", "--ipc", "--uts"):
                if index + 1 < len(args) and args[index + 1] == "host":
                    return f"container host namespace ({value})"
            if value.startswith(
                ("--pid=", "--net=", "--userns=", "--ipc=", "--uts=")
            ) and value.split("=", 1)[1] == "host":
                return f"container host namespace ({value})"
            source = None
            if value in ("-v", "--volume", "--mount") and index + 1 < len(args):
                source = args[index + 1]
            elif value.startswith("--volume="):
                source = value.split("=", 1)[1]
            elif value.startswith("--mount="):
                source = value.split("=", 1)[1]
            elif value.startswith("-v") and len(value) > 2:
                source = value[2:]
            if source:
                if source.startswith("type=") or "source=" in source:
                    match = re.search(r"(?:^|,)source=([^,]+)", source)
                    source = match.group(1) if match else ""
                else:
                    source = source.split(":", 1)[0]
                if source and (
                    source == "/"
                    or is_protected_path(source, resolve_paths=resolve_paths)
                ):
                    return "container host mount of a protected path"
        return None

    if executable in AWK:
        if any(
            value == "--in-place"
            or (value.startswith("-") and not value.startswith("--") and "i" in value[1:])
            for value in args
        ) and any(
            is_protected_path(value, resolve_paths=resolve_paths)
            for value in args
            if not value.startswith("-")
        ):
            return "awk in-place write targets a protected path"
        joined = " ".join(args)
        if re.search(
            r"\bsystem\s*\(|getline|\|\s*['\"]?(?:ba|z|k|da)?sh|@(?:load|include|namespace)\b|(?:^|[;{}])\s*[\"]",
            joined,
        ):
            return "awk/sed executes a shell, command, or external module"
        if ">" in joined and any(
            is_protected_path(value, resolve_paths=resolve_paths) for value in args
        ):
            return "awk redirection writes a protected path"
        return None

    if executable == "sed":
        joined = " ".join(args)
        if re.search(r"\bsystem\s*\(|getline|\|\s*['\"]?(?:ba|z|k|da)?sh", joined):
            return "awk/sed executes a shell or command"
        if any(
            value == "-i"
            or value.startswith("-i")
            or value == "--in-place"
            or value.startswith("--in-place=")
            for value in args
        ):
            if any(
                is_protected_path(value, resolve_paths=resolve_paths)
                for value in args
            ):
                return "sed in-place write targets a protected path"
        if any(
            re.search(rf"\bw\s+/(?:{_PROTECTED})", value) for value in args
        ):
            return "sed write command targets a protected path"
        return None

    if executable in ARCHIVE_EXTRACT:
        if any(_PROTECTED_RE.search(value) for value in args):
            return "archive extraction targets a protected path"
        for value in args:
            for prefix in ("-d", "-o", "-D", "-C"):
                if value.startswith(prefix) and len(value) > len(prefix):
                    target = value[len(prefix) :]
                    if is_protected_path(target, resolve_paths=resolve_paths):
                        return "archive extraction targets a protected path"
            for prefix in ("--directory=", "--output="):
                if value.startswith(prefix) and is_protected_path(
                    value.split("=", 1)[1], resolve_paths=resolve_paths
                ):
                    return "archive extraction targets a protected path"
        if executable == "bsdtar" and (
            "--remove-files" in args
            or any(value.startswith("--remove-files") for value in args)
        ):
            return "archive extraction removes the source files"
        return None

    if executable == "tar":
        if "--to-command" in args or any(a.startswith("--to-command=") for a in args):
            return "tar --to-command"
        if "--remove-files" in args:
            return "tar --remove-files deletes the archived sources"
        if "--checkpoint-action" in args:
            for value in args:
                if value.startswith("--checkpoint-action") and "exec" in value:
                    return "tar checkpoint exec"
        for index, value in enumerate(args):
            if value in ("-C", "--directory") and index + 1 < len(args):
                if is_protected_path(args[index + 1], resolve_paths=resolve_paths):
                    return "tar extraction targets a protected path"
            elif value.startswith("--directory="):
                if is_protected_path(
                    value.split("=", 1)[1], resolve_paths=resolve_paths
                ):
                    return "tar extraction targets a protected path"
        return None

    if executable == "zip":
        if "-m" in args or "--move" in args:
            return "zip --move deletes the archived sources"
        return None

    if executable in USER_TOOLS:
        if executable == "chpasswd":
            return "chpasswd can change account passwords"
        for index, value in enumerate(args):
            if value in ("-p", "--password"):
                return "user tool can set an account password"
            if value.startswith("--password=") or (
                value.startswith("-p") and len(value) > 2 and not value.startswith("--")
            ):
                return "user tool can set an account password"
            if value in ("-G", "--groups", "-aG") or value.startswith("--groups="):
                if value.startswith("--groups="):
                    groups = value.split("=", 1)[1]
                elif index + 1 < len(args):
                    groups = args[index + 1]
                else:
                    continue
                privileged = {"root", "sudo", "wheel", "adm", "admin", "docker", "lxd"}
                if any(item.strip() in privileged for item in groups.split(",")):
                    return "user tool grants a privileged group"
        return None

    if executable == "sysctl":
        for index, value in enumerate(args):
            path = ""
            if value in ("-p", "--system") and index + 1 < len(args):
                path = args[index + 1]
            elif value.startswith("--system="):
                path = value.split("=", 1)[1]
            if path and not path.startswith("/etc/sysctl.conf") and not path.startswith(
                "/etc/sysctl.d/"
            ):
                return "sysctl loads a configuration outside /etc"
        return None

    if executable == "nft":
        if "-f" in args or "--file" in args or any(
            value.startswith("--file=") for value in args
        ):
            return "nft loads an arbitrary ruleset file"
        return None

    if executable in {"pkill", "pgrep"}:
        for index, value in enumerate(args):
            if value in ("-f", "--full") and index + 1 < len(args):
                if re.search(r"[.*+?\[\](){}|^$\\]", args[index + 1]):
                    return "process match uses a regular expression"
        return None

    if executable == "git":
        joined = " ".join(args)
        if re.search(
            r"(?:-c|--config-env)\s+[^ ]*(?:alias\.|core\.hooksPath|core\.fsmonitor|core\.sshCommand)",
            joined,
        ):
            return "git config can execute a local command"
        if args and args[0] == "config" and re.search(
            r"(?:alias\.|core\.hooksPath|core\.fsmonitor|core\.sshCommand)",
            joined,
        ):
            return "git config can execute a local command"
        return None

    if executable in {"ssh", "scp"}:
        joined = " ".join(args)
        if re.search(r"(?:ProxyCommand|LocalCommand|PermitLocalCommand)", joined):
            return "ssh local command option"
        if executable == "scp" and any(
            value == "-S" or value.startswith("-S") for value in args
        ):
            return "scp local shell option"
        return None

    if executable in {"sftp", "nc", "socat"}:
        return None

    return None


def detect_tripwire(
    command: str, *, resolve_paths: bool = True, read_files: bool = False
) -> str | None:
    """Return a reason when an allowed command carries a destructive payload."""
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not argv:
        return None
    if re.search(
        r"(?:of=|>\s*)/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|dm-)",
        command,
    ):
        return "raw block device write"
    if _has_shell_control(command) or re.search(
        r"\b(?:eval|exec|command|source|builtin)\b", command
    ):
        shell_payload = _scan_shell_code(
            command, resolve_paths=resolve_paths, read_files=read_files
        )
        if shell_payload:
            return shell_payload
    return _detect_argv(
        argv, resolve_paths=resolve_paths, read_files=read_files
    )
