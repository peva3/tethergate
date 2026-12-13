"""Immutable node command policy.

This module is shared by the server (early rejection) and the node agent (the
authoritative enforcement point). It is intentionally dependency-free so the
agent can run with only the Python standard library.

Design rules:

1. Commands are split with ``shlex`` and executed without a shell. Pipes,
   redirections, substitutions, and shell builtins therefore have no effect.
2. A hard floor denies executables whose entire purpose is disk/system
   destruction, arbitrary code execution, privilege/context switching, remote
   shells, container runtimes, and package removal.
3. File-mutating commands may not touch protected system trees. Paths are
   normalized and, on the agent, resolved through symlinks and globs.
4. The executed binary must live in a root-owned, non-writable system
   directory. This blocks the "copy rm to /tmp and call it x" bypass.
5. A few commands have argument-aware checks (dd, systemctl, apt, kill, ...).

This is an accident/rogue-agent barrier, not a kernel sandbox. See
docs/COMMAND-POLICY.md for the limits.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import posixpath
import re
import shlex
import stat
from dataclasses import dataclass

MAX_COMMAND_LENGTH = 16384
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TRUSTED_BIN_DIRS = (
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    # Some distributions route system utilities through root-owned helper
    # trees (e.g. Ubuntu's Rust coreutils under /usr/lib/cargo/bin/coreutils).
    # These are still system paths, not writable by the agent.
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/lib",
    "/lib32",
    "/lib64",
)

# Deleting or overwriting anything below these trees is refused. A target that
# is itself an ancestor of one of these trees is refused too, so `rm -rf /var`
# and `rm -rf /opt` are blocked by /var/lib and /opt/tethergate-agent.
PROTECTED_TREES = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var/lib",
    "/var/log",
    "/var/spool",
    "/run",
    "/userdata",
)

# Tripwire mode: shells, interpreters, git, and remote shells are allowed, with
# the local tripwire scanning their payloads. Container runtimes, build
# toolchains, package managers, and privilege/namespace wrappers are hard-denied
# as direct executables but may appear inside an allowed shell or interpreter.
# Direct disk, boot, firmware, kernel, and protected-tree operations also remain
# hard-denied.
DENY_EXECUTABLES = frozenset(
    {
        "mkfs",
        "mke2fs",
        "mkdosfs",
        "mkntfs",
        "mkexfatfs",
        "mkudffs",
        "mkfs.vfat",
        "mkfs.exfat",
        "mkfs.ntfs",
        "mkswap",
        "wipefs",
        "wipe",
        "blkdiscard",
        "fdisk",
        "sfdisk",
        "cfdisk",
        "gdisk",
        "sgdisk",
        "parted",
        "partprobe",
        "cryptsetup",
        "mdadm",
        "btrfs",
        "lvremove",
        "vgremove",
        "pvremove",
        "lvreduce",
        "zpool",
        "zfs",
        "grub-install",
        "grub-mkconfig",
        "update-grub",
        "update-initramfs",
        "dracut",
        "kernel-install",
        "efibootmgr",
        "bootctl",
        "flashrom",
        "fwupdmgr",
        "fwupdtool",
        "kexec",
        "insmod",
        "rmmod",
        "modprobe",
        "xfs_repair",
        "resize2fs",
        "tune2fs",
        "debugfs",
        # privilege/context indirection and multiplexers
        "su",
        "sudo",
        "doas",
        "pkexec",
        "runuser",
        "setsid",
        "screen",
        "tmux",
        "chroot",
        "unshare",
        "nsenter",
        "setpriv",
        "capsh",
        "bwrap",
        "firejail",
        "systemd-run",
        "busybox",
        "toybox",
        "mknod",
        "pivot_root",
        "dmsetup",
        "killall5",
        # scheduler/build execution bypasses
        "at",
        "batch",
        "crontab",
        "run-parts",
        "start-stop-daemon",
        "visudo",
        "make",
        "cmake",
        "ninja",
        "meson",
        "bazel",
        "gradle",
        "mvn",
        "gcc",
        "cc",
        "g++",
        "clang",
        "clang++",
        "ld",
        "as",
        "go",
        "cargo",
        "rustc",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "bun",
        "pip",
        "pip3",
        "uv",
        "uvx",
        # opaque multiplexers/wrappers that can execute arbitrary inner commands
        "env",
        "xargs",
        "watch",
        "parallel",
        "script",
        "logsave",
        "flock",
        # Container runtimes can reach the host or run untrusted images. Docker
        # is a deliberate operator exception for now; the tripwire still refuses
        # privileged, host-mount, and socket-access forms. A dedicated read-only
        # gate should replace this exception.
        "podman",
        "nerdctl",
        "ctr",
        "runc",
        "crictl",
        "systemd-nspawn",
        "reboot",
        "poweroff",
        "halt",
        "shutdown",
        "setcap",
        # debuggers/tracers can launch arbitrary child processes
        "gdb",
        "gdbserver",
        "lldb",
        "strace",
        "ltrace",
        "perf",
        "valgrind",
        "rr",
        "catchsegv",
        "systemd-tmpfiles",
        "systemd-sysusers",
        "iptables-restore",
        "ip6tables-restore",
        "fw_setenv",
        "sysupgrade",
        "firstboot",
        "jffs2reset",
        "mtd",
        "flash_erase",
        "flash_eraseall",
        "ubiformat",
        "nandwrite",
        "opkg",
        "uci",
        "setarch",
        "linux32",
        "linux64",
        "time",
        "unbuffer",
        "dbus-run-session",
    }
)

_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:", re.IGNORECASE)
_BLOCK_DEVICE_REDIRECT = re.compile(
    r">\s*/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|mtd|dm-)",
    re.IGNORECASE,
)
SHELL_BUILTINS = frozenset(
    {
        ":",
        ".",
        "[",
        "alias",
        "bg",
        "break",
        "builtin",
        "cd",
        "command",
        "continue",
        "declare",
        "dirs",
        "disown",
        "echo",
        "eval",
        "exec",
        "exit",
        "export",
        "false",
        "fc",
        "fg",
        "getopts",
        "hash",
        "history",
        "jobs",
        "let",
        "local",
        "logout",
        "mapfile",
        "popd",
        "printf",
        "pushd",
        "pwd",
        "read",
        "readarray",
        "readonly",
        "return",
        "set",
        "shift",
        "shopt",
        "source",
        "suspend",
        "test",
        "times",
        "trap",
        "true",
        "type",
        "typeset",
        "ulimit",
        "umask",
        "unalias",
        "unset",
        "wait",
    }
)


_CRITICAL_UNITS = (
    "tethergate",
    "tethergate-agent",
    "ssh",
    "sshd",
    "ssh.service",
    "ssh.socket",
    "sshd.service",
    "sshd.socket",
    "tailscaled",
    "systemd-networkd",
    "systemd-resolved",
    "NetworkManager",
    "networking.service",
    "systemd-journald",
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str = ""
    rule: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "rule": self.rule,
        }


def _allow() -> PolicyDecision:
    return PolicyDecision(True)


def _deny(rule: str, reason: str) -> PolicyDecision:
    return PolicyDecision(False, reason, rule)


def _basename(value: str) -> str:
    return posixpath.basename(value.rstrip("/")).lower()


def _has_glob(value: str) -> bool:
    return any(ch in value for ch in "*?[")


def _static_prefix(value: str) -> str:
    cut = len(value)
    for char in "*?[":
        index = value.find(char)
        if index != -1:
            cut = min(cut, index)
    prefix = value[:cut]
    if "/" in prefix:
        prefix = prefix.rsplit("/", 1)[0]
    return posixpath.normpath(prefix or "/")


def _is_protected_static(path: str) -> bool:
    if path in ("", "/"):
        return True
    for root in PROTECTED_TREES:
        if path == root or path.startswith(root + "/"):
            return True
        if root.startswith(path.rstrip("/") + "/"):
            return True
    return False


def is_protected_path(raw: str, *, resolve_paths: bool = True) -> bool:
    """Return True if a path refers to, or contains, a protected system tree."""
    value = (raw or "").strip()
    if not value or value in ("-", "--"):
        return False
    if value.startswith("file://"):
        value = value[7:]
    if not value.startswith("/"):
        value = "/" + value
    normalized = posixpath.normpath(value)
    if _has_glob(normalized):
        if resolve_paths:
            try:
                matches = glob.glob(normalized)
            except OSError:
                matches = []
            if matches:
                return any(
                    is_protected_path(match, resolve_paths=True) for match in matches
                )
        return _is_protected_static(_static_prefix(normalized))
    if resolve_paths:
        try:
            normalized = os.path.realpath(normalized)
        except OSError:
            pass
    return _is_protected_static(normalized)


def _option_value(argv: list[str], names: tuple[str, ...]) -> str | None:
    for index, value in enumerate(argv):
        if value in names:
            if index + 1 < len(argv):
                return argv[index + 1]
            return None
        for name in names:
            if name.startswith("--") and value.startswith(name + "="):
                return value.split("=", 1)[1]
            if (
                name.startswith("-")
                and not name.startswith("--")
                and value.startswith(name)
                and len(value) > len(name)
            ):
                return value[len(name) :]
    return None


def _operands(
    argv: list[str],
    *,
    start: int = 1,
    options_with_values: tuple[str, ...] = (),
    stop_at_first: bool = False,
) -> list[str]:
    result: list[str] = []
    index = start
    while index < len(argv):
        value = argv[index]
        if value == "--":
            result.extend(argv[index + 1 :])
            break
        if value.startswith("-") and value != "-":
            matched = False
            for option in options_with_values:
                if value == option:
                    index += 2
                    matched = True
                    break
                if value.startswith(option + "=") or (
                    option.startswith("-")
                    and not option.startswith("--")
                    and value.startswith(option)
                    and len(value) > len(option)
                ):
                    index += 1
                    matched = True
                    break
            if matched:
                continue
            index += 1
            continue
        result.append(value)
        if stop_at_first:
            break
        index += 1
    return result


def _pathish(values: list[str]) -> list[str]:
    return [
        value
        for value in values
        if value and value != "-" and ("/" in value or value.startswith("."))
    ]


def _check_paths(
    values: list[str], *, resolve_paths: bool, rule: str, label: str
) -> PolicyDecision | None:
    for value in values:
        if is_protected_path(value, resolve_paths=resolve_paths):
            return _deny(rule, f"blocked: {label} would modify protected path {value}")
    return None


def resolve_trusted_executable(name: str) -> tuple[str | None, str | None]:
    """Return the absolute trusted path for *name*, or (None, denial reason)."""
    if "/" in name:
        candidate = name
    else:
        candidate = ""
        for root in TRUSTED_BIN_DIRS:
            proposed = os.path.join(root, name)
            if os.path.isfile(proposed) and os.access(proposed, os.X_OK):
                candidate = proposed
                break
    if not candidate:
        return None, f"blocked: executable {name!r} not found"
    try:
        real = os.path.realpath(candidate)
        info = os.stat(real)
    except OSError as exc:
        return None, f"blocked: cannot stat {name!r}: {exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"blocked: {real} is not a regular file"
    if not any(
        real == root or real.startswith(root + "/") for root in TRUSTED_BIN_DIRS
    ):
        return None, f"blocked: executable {real} is outside trusted system directories"
    if info.st_uid != 0:
        return None, f"blocked: {real} is not root-owned"
    if info.st_mode & 0o022:
        return None, f"blocked: {real} is group/world writable"
    return real, None


def _check_executable(name: str) -> PolicyDecision | None:
    _, error = resolve_trusted_executable(name)
    if error:
        return _deny("untrusted-executable", error)
    return None


def _check_move_like(
    argv: list[str],
    *,
    resolve_paths: bool,
    rule: str,
    options: tuple[str, ...] = ("-t", "--target-directory", "-S", "--suffix"),
) -> PolicyDecision | None:
    values = _operands(argv, options_with_values=options)
    target = _option_value(argv, ("-t", "--target-directory"))
    if target:
        values.append(target)
    return _check_paths(
        values, resolve_paths=resolve_paths, rule=rule, label="operation"
    )


def _check_dest(
    argv: list[str],
    *,
    resolve_paths: bool,
    rule: str,
    options: tuple[str, ...] = (),
) -> PolicyDecision | None:
    values = _operands(argv, options_with_values=options)
    target = _option_value(argv, ("-t", "--target-directory"))
    if target:
        return _check_paths(
            [target], resolve_paths=resolve_paths, rule=rule, label="destination"
        )
    if not values:
        return None
    return _check_paths(
        [values[-1]], resolve_paths=resolve_paths, rule=rule, label="destination"
    )


def _handle_rm(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if "--no-preserve-root" in argv:
        return _deny("root-protection", "blocked: --no-preserve-root is never allowed")
    values = _operands(argv)
    return _check_paths(
        values, resolve_paths=resolve_paths, rule="protected-path", label="delete"
    )


def _handle_chmod_like(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _pathish(argv[1:]),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="permission/ownership change",
    )


def _handle_cp(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    hardlink = any(
        value in ("-l", "--link")
        or (value.startswith("-") and not value.startswith("--") and "l" in value[1:])
        for value in argv[1:]
    )
    options = ("-t", "--target-directory", "-S", "--suffix")
    if hardlink:
        # A hardlink creates a second name for the same inode, so a later
        # write through the copy mutates the protected source too.
        return _check_paths(
            _operands(argv, options_with_values=options),
            resolve_paths=resolve_paths,
            rule="protected-path",
            label="hardlink",
        )
    return _check_dest(
        argv,
        resolve_paths=resolve_paths,
        rule="protected-path",
        options=options,
    )


def _handle_install(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    strip_program = _option_value(argv, ("-s", "--strip-program"))
    if strip_program:
        return _deny(
            "trusted-binary",
            "blocked: install --strip-program executes an arbitrary program",
        )
    return _check_dest(
        argv,
        resolve_paths=resolve_paths,
        rule="protected-path",
        options=(
            "-t",
            "--target-directory",
            "-m",
            "--mode",
            "-o",
            "--owner",
            "-g",
            "--group",
            "-S",
            "--suffix",
        ),
    )


def _handle_ln(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    symbolic = any(
        value in ("-s", "--symbolic")
        or (
            value.startswith("-")
            and not value.startswith("--")
            and "s" in value[1:]
        )
        for value in argv[1:]
    )
    if symbolic:
        return _check_dest(
            argv,
            resolve_paths=resolve_paths,
            rule="protected-path",
            options=("-t", "--target-directory", "-S", "--suffix"),
        )
    return _check_paths(
        _operands(argv, options_with_values=("-t", "--target-directory", "-S", "--suffix")),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="hardlink",
    )


def _handle_rsync(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if (
            value in ("-e", "--rsh")
            or value.startswith("--rsh=")
            or value.startswith("-e")
        ):
            return _deny("remote-exec", "blocked: rsync remote-shell option")
        if value.startswith("--rsync-path"):
            return _deny("remote-exec", "blocked: rsync remote-path option")
        if re.match(r"^[^/]+:", value) and not value.startswith("/"):
            return _deny("remote-exec", "blocked: rsync remote source/destination")
    protected_options = (
        "--temp-dir",
        "--log-file",
        "--backup-dir",
        "--partial-dir",
        "--write-batch",
        "--only-write-batch",
        "--read-batch",
        "-T",
        "-f",
        "--filter",
        "--exclude",
        "--include",
        "--files-from",
        "--exclude-from",
        "--include-from",
    )
    for option in protected_options:
        value = _option_value(argv, (option,))
        if value and is_protected_path(value, resolve_paths=resolve_paths):
            return _deny(
                "protected-path",
                f"blocked: rsync option {option} would write protected path {value}",
            )
    if "--remove-source-files" in argv:
        sources = _operands(
            argv,
            options_with_values=(
                "-e",
                "--rsh",
                "--rsync-path",
                "-f",
                "--filter",
                "--exclude",
                "--include",
                "--files-from",
                "--temp-dir",
                "-T",
            ),
        )[:-1]
        if any(
            is_protected_path(value, resolve_paths=resolve_paths) for value in sources
        ):
            return _deny(
                "protected-path",
                "blocked: rsync --remove-source-files on a protected source",
            )
    return _check_dest(
        argv,
        resolve_paths=resolve_paths,
        rule="protected-path",
        options=(
            "-e",
            "--rsh",
            "--rsync-path",
            "-f",
            "--filter",
            "--exclude",
            "--include",
            "--files-from",
            "--temp-dir",
            "--temp-dir=",
        ),
    )


def _handle_tar(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value == "--remove-files":
            return _deny(
                "archive-remove",
                "blocked: tar --remove-files deletes its source tree",
            )
        if value == "--to-command" or value.startswith("--to-command="):
            return _deny("archive-exec", "blocked: tar --to-command")
        if value in ("-P", "--absolute-names"):
            return _deny(
                "archive-absolute",
                "blocked: tar absolute-name extraction can escape -C",
            )
        if value.startswith("--checkpoint-action") and "exec" in value:
            return _deny("archive-exec", "blocked: tar checkpoint exec action")
        if (
            value in ("-I", "--use-compress-program", "--rsh-command", "--rmt-command")
            or value.startswith("--use-compress-program=")
            or value.startswith("--rsh-command=")
            or value.startswith("--rmt-command=")
            or (value.startswith("-I") and len(value) > 2)
        ):
            return _deny("archive-exec", "blocked: tar external program option")
    archive = _option_value(argv, ("-f", "--file"))
    directory = _option_value(argv, ("-C", "--directory"))
    for value in (archive, directory):
        if value and is_protected_path(value, resolve_paths=resolve_paths):
            return _deny("protected-path", f"blocked: tar target {value} is protected")
    return None


def _handle_systemctl(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    args = _operands(argv, stop_at_first=False)
    if not args:
        return None
    sub = args[0].lower()
    if sub in {
        "kexec",
        "isolate",
        "rescue",
        "emergency",
        "poweroff",
        "reboot",
        "halt",
        "suspend",
        "hibernate",
        "hybrid-sleep",
        "set-default",
        "edit",
        "set-property",
        "link",
        "mask",
    }:
        return _deny("system-state", f"blocked: systemctl {sub}")
    if sub in {"stop", "disable", "restart", "kill"}:
        for raw in args[1:]:
            unit = raw.strip().lower()
            unit = unit.removesuffix(".service").removesuffix(".socket")
            for critical in _CRITICAL_UNITS:
                critical = critical.lower().removesuffix(".service").removesuffix(".socket")
                if unit == critical or fnmatch.fnmatchcase(critical, unit):
                    return _deny(
                        "access-preservation",
                        f"blocked: {sub} would disrupt critical unit {raw}",
                    )
    if sub in {"enable", "add-wants", "add-requires"} and any(
        "/" in value for value in args[1:]
    ):
        return _deny(
            "system-state",
            "blocked: enabling a unit file by path can install persistence",
        )
    return None


def _handle_kill(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value.startswith("-") and value[1:].isdigit():
            # -01 == -1 (every process the caller may signal).
            value = str(int(value))
        if value in ("0", "1", "-1"):
            return _deny("process-safety", f"blocked: kill target {value}")
    return None


_PRIVILEGED_GROUPS = {"root", "sudo", "wheel", "adm", "admin", "docker", "lxd"}


def _group_option_value(raw: list[str]) -> str | None:
    for index, value in enumerate(raw):
        if value in ("-G", "--groups"):
            return raw[index + 1] if index + 1 < len(raw) else None
        if value.startswith("--groups="):
            return value.split("=", 1)[1]
        if value.startswith("-") and not value.startswith("--") and "G" in value[1:]:
            attached = value[value.index("G", 1) + 1 :]
            if attached:
                return attached
            return raw[index + 1] if index + 1 < len(raw) else None
    return None


def _handle_user(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    name = _basename(argv[0])
    values = _operands(argv)
    if name == "chpasswd":
        return _deny(
            "access-preservation",
            "blocked: chpasswd changes account passwords",
        )
    if name == "passwd":
        if any(value in ("root", "0") for value in values):
            return _deny("access-preservation", "blocked: changing the root password")
    if name in {"userdel", "groupdel", "usermod", "chage"}:
        if any(value in ("root", "0") for value in values):
            return _deny("access-preservation", f"blocked: {name} on root")
    if name in {"useradd", "usermod", "adduser", "gpasswd"}:
        raw = argv[1:]
        groups = _group_option_value(raw)
        if groups:
            for group in groups.split(","):
                if group.strip().lower() in _PRIVILEGED_GROUPS:
                    return _deny(
                        "access-preservation",
                        f"blocked: adding a user to privileged group {group.strip()}",
                    )
        if name in {"adduser", "gpasswd"} and any(
            value.strip().lower() in _PRIVILEGED_GROUPS for value in values
        ):
            return _deny(
                "access-preservation",
                "blocked: adding a user to a privileged group",
            )
        if name in {"useradd", "usermod", "adduser"} and any(
            value in ("-p", "--password")
            or value.startswith("--password=")
            or (value.startswith("-p") and len(value) > 2)
            for value in raw
        ):
            return _deny(
                "access-preservation",
                "blocked: password-bearing account changes are not permitted",
            )
    if name in {"useradd", "usermod"}:
        raw = argv[1:]
        for index, value in enumerate(raw):
            if value in ("-u", "--uid") and index + 1 < len(raw):
                if raw[index + 1] in ("0", "+0"):
                    return _deny(
                        "access-preservation",
                        "blocked: creating or modifying a UID-0 account",
                    )
            if value in ("-o", "--non-unique"):
                return _deny(
                    "access-preservation",
                    "blocked: duplicate-UID accounts are not permitted",
                )
            if value.startswith("--uid=") and value.split("=", 1)[1] in ("0", "+0"):
                return _deny(
                    "access-preservation",
                    "blocked: creating or modifying a UID-0 account",
                )
            if value.startswith("-u") and len(value) > 2 and value[2:] in ("0", "+0"):
                return _deny(
                    "access-preservation",
                    "blocked: creating or modifying a UID-0 account",
                )
    return None


def _handle_curl(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if (
            value in ("-K", "--config")
            or value.startswith("--config=")
            or (value.startswith("-K") and len(value) > 2)
        ):
            return _deny("config-injection", "blocked: curl config file")
    targets = []
    for option in (
        "-o",
        "--output",
        "--output-dir",
        "-D",
        "--dump-header",
        "-c",
        "--cookie-jar",
        "--trace",
        "--trace-ascii",
        "--libcurl",
        "--hsts",
        "--alt-svc",
        "--etag-save",
        "--stderr",
    ):
        value = _option_value(argv, (option,))
        if value:
            targets.append(value)
    return _check_paths(
        targets,
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="download",
    )


def _handle_wget(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if "--config" in argv or any(value.startswith("--config=") for value in argv):
        return _deny("config-injection", "blocked: wget config file")
    targets = []
    for option in (
        "-O",
        "--output-document",
        "-P",
        "--directory-prefix",
        "-o",
        "--output-file",
        "-a",
        "--append-output",
        "--save-cookies",
        "--warc-file",
        "--hsts-file",
    ):
        value = _option_value(argv, (option,))
        if value:
            targets.append(value)
    for index, value in enumerate(argv[1:], start=1):
        setting = None
        if value in ("-e", "--execute") and index + 1 < len(argv):
            setting = argv[index + 1]
        elif value.startswith("--execute="):
            setting = value.split("=", 1)[1]
        elif value.startswith("-e") and len(value) > 2:
            setting = value[2:]
        if setting and "=" in setting:
            key, raw = setting.split("=", 1)
            if key in ("output_document", "directory_prefix"):
                targets.append(raw)
    return _check_paths(
        [target for target in targets if target],
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="download",
    )


def _handle_fallocate(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_dest(
        argv,
        resolve_paths=resolve_paths,
        rule="protected-path",
        options=("-l", "--length", "-o", "--offset"),
    )


def _handle_compress(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    values = _operands(
        argv, options_with_values=("-S", "--suffix", "-o", "--output")
    )
    output = _option_value(argv, ("-o", "--output"))
    if output:
        values.append(output)
    return _check_paths(
        values,
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="compression",
    )


def _handle_zip(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(
        value in ("-m", "--move")
        or (value.startswith("-") and not value.startswith("--") and "m" in value[1:])
        for value in argv[1:]
    ):
        return _deny(
            "archive-remove",
            "blocked: zip move deletes its source files",
        )
    values = _operands(
        argv,
        options_with_values=(
            "-b",
            "--temp-path",
            "-x",
            "--exclude",
            "-P",
            "--password",
            "-nw",
            "-n",
            "-TT",
        ),
    )
    if not values:
        return None
    decision = _check_paths(
        [values[0]],
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="zip archive",
    )
    if decision is not None:
        return decision
    temp_path = _option_value(argv, ("-b", "--temp-path"))
    if temp_path:
        return _check_paths(
            [temp_path],
            resolve_paths=resolve_paths,
            rule="protected-path",
            label="zip temp",
        )
    return None


def _handle_archive_extract(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    executable = _basename(argv[0])
    option_names: tuple[str, ...]
    if executable == "unzip":
        option_names = ("-d",)
    elif executable in {"7z", "7za", "7zr"}:
        option_names = ("-o",)
    elif executable == "cpio":
        option_names = ("-D", "--directory")
    else:
        option_names = ("-C", "--directory")
    destination = _option_value(argv, option_names)
    if destination and is_protected_path(destination, resolve_paths=resolve_paths):
        return _deny(
            "protected-path",
            f"blocked: {executable} extraction target {destination} is protected",
        )
    if executable == "bsdtar" and any(
        value == "--remove-files" for value in argv[1:]
    ):
        return _deny(
            "archive-remove",
            "blocked: bsdtar --remove-files deletes its source tree",
        )
    return None


def _handle_mount(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    option_values: list[str] = []
    for value in argv[1:]:
        if value in ("--bind", "-B", "--rbind", "-R", "--move", "-M", "--remount"):
            return _deny(
                "mount-bind",
                "blocked: bind/rbind/move/remount mounts can hide system paths",
            )
    for index, value in enumerate(argv[1:], start=1):
        if value in ("-o", "--options") and index + 1 < len(argv):
            option_values.append(argv[index + 1])
        elif value.startswith("--options="):
            option_values.append(value.split("=", 1)[1])
        elif value.startswith("-o") and len(value) > 2:
            option_values.append(value[2:])
    options = ",".join(option_values).lower()
    if any(
        flag in options
        for flag in ("bind", "rbind", "move", "remount", "loop", "overlay")
    ):
        return _deny(
            "mount-bind",
            "blocked: bind/loop/overlay/remount mounts can hide or replace system paths",
        )
    if any(
        value in ("-t", "--types") and index + 1 < len(argv)
        for index, value in enumerate(argv[1:], start=1)
    ):
        pass
    # Destination is the last non-option operand. /mnt and /media are
    # legitimately used as mount points; every other protected tree is not.
    values = _operands(
        argv,
        options_with_values=("-o", "--options", "-t", "--types", "-L", "-U", "-O"),
    )
    if len(values) >= 2:
        destination = values[-1]
        normalized = posixpath.normpath(destination)
        if not (
            normalized in ("/mnt", "/media")
            or normalized.startswith(("/mnt/", "/media/"))
        ):
            if is_protected_path(destination, resolve_paths=resolve_paths):
                return _deny(
                    "protected-path",
                    f"blocked: mount destination {destination} is protected",
                )
            if any(
                normalized == root or normalized.startswith(root + "/")
                for root in TRUSTED_BIN_DIRS
            ):
                return _deny(
                    "trusted-binary",
                    f"blocked: mount over trusted binary directory {destination}",
                )
    return None


def _handle_service(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    args = _operands(argv)
    if len(args) < 2:
        return None
    unit, action = args[0].lower(), args[1].lower()
    if action in {"stop", "restart", "reload", "force-reload"}:
        if any(critical in unit for critical in _CRITICAL_UNITS):
            return _deny(
                "access-preservation",
                f"blocked: service {unit} {action}",
            )
    return None


def _handle_process_kill(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    args = argv[1:]
    joined = " ".join(args).lower()
    if any(
        marker in joined
        for marker in (
            "tethergate",
            "ssh",
            "sshd",
            "tailscaled",
            "systemd",
            "journald",
        )
    ):
        return _deny(
            "access-preservation",
            "blocked: process-kill target is a critical service",
        )
    full = any(
        value in ("-f", "--full") or (value.startswith("-") and "f" in value[1:])
        for value in args
    )
    if full and any(
        char in value
        for value in args
        if not value.startswith("-")
        for char in "[]().*+?|^$\\"
    ):
        return _deny(
            "access-preservation",
            "blocked: regex process matching can hide a critical target",
        )
    return None


def _handle_fuser(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(
        value in ("-k", "-K", "--kill")
        or (value.startswith("-") and not value.startswith("--") and "k" in value[1:].lower())
        for value in argv[1:]
    ):
        targets = [value for value in argv[1:] if not value.startswith("-")]
        if any(value in ("/", "/etc", "/home", "/root") for value in targets):
            return _deny(
                "process-safety",
                "blocked: fuser kill on a protected root",
            )
    return None


def _handle_hdparm(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(
        value.startswith(("--security-erase", "--security-set-pass", "--security-disable"))
        for value in argv[1:]
    ):
        return _deny("disk-destruction", "blocked: hdparm security erase")
    return None


def _handle_logrotate(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _deny(
        "logrotate-exec",
        "blocked: logrotate configs can run arbitrary postrotate commands",
    )

def _handle_update_alternatives(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    mutating = {
        "--install",
        "--set",
        "--remove",
        "--remove-all",
        "--auto",
        "--all",
        "--config",
        "--altdir",
        "--admindir",
        "--slave",
        "--master",
    }
    if any(value in mutating for value in argv[1:]):
        return _deny(
            "trusted-binary",
            "blocked: update-alternatives mutation can repoint trusted binaries",
        )
    return None


def _handle_fsck(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(value in ("-n", "-N", "--no") for value in argv[1:]):
        return None
    return _deny(
        "disk-repair",
        "blocked: filesystem repair/check without read-only -n",
    )


def _handle_badblocks(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value in ("--write-mode", "--non-destructive"):
            return _deny("disk-write", "blocked: badblocks write mode")
        if value.startswith("-") and not value.startswith("--") and (
            "w" in value[1:] or "n" in value[1:]
        ):
            return _deny("disk-write", "blocked: badblocks write mode")
    return None


def _handle_patch(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    output = _option_value(argv, ("-o", "--output"))
    values = _pathish(argv[1:]) + ([output] if output else [])
    return _check_paths(
        values,
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="patch",
    )


def _handle_dd(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value.startswith("of="):
            target = value[3:]
            if is_protected_path(target, resolve_paths=resolve_paths):
                return _deny(
                    "protected-path",
                    f"blocked: dd output {target} is a protected/device path",
                )
    return None


def _handle_find(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for index, value in enumerate(argv[1:], start=1):
        if value in ("-exec", "-execdir", "-ok", "-okdir"):
            starts = [
                item for item in argv[1:index] if not item.startswith("-")
            ]
            if any(
                is_protected_path(item, resolve_paths=resolve_paths)
                for item in starts
            ):
                return _deny(
                    "protected-path",
                    "blocked: find -exec under a protected start path",
                )
        if value == "-delete":
            starts = [
                item for item in argv[1:index] if not item.startswith("-")
            ]
            decision = _check_paths(
                starts,
                resolve_paths=resolve_paths,
                rule="protected-path",
                label="find delete",
            )
            if decision is not None:
                return decision
        if value in ("-fprint", "-fprint0", "-fprintf", "-fls"):
            if index + 1 < len(argv):
                decision = _check_paths(
                    [argv[index + 1]],
                    resolve_paths=resolve_paths,
                    rule="protected-path",
                    label="find output",
                )
                if decision is not None:
                    return decision
    return None


def _handle_nvme(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    args = _operands(argv)
    if args and args[0].lower() in {
        "format",
        "sanitize",
        "delete-ns",
        "detach-ns",
        "attach-ns",
        "write",
        "write-zeroes",
    }:
        return _deny("disk-destruction", f"blocked: nvme {args[0]}")
    return None


def _handle_mv(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_move_like(argv, resolve_paths=resolve_paths, rule="protected-path")


def _handle_tee(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _operands(argv),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="write",
    )


def _handle_truncate(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _pathish(argv[1:]),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="truncate",
    )


def _handle_touch(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _pathish(argv[1:]),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="touch",
    )


def _handle_mkdir(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _operands(argv, options_with_values=("-m", "--mode")),
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="mkdir",
    )


def _handle_sysctl(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    dangerous = (
        "kernel.core_pattern",
        "kernel.modprobe",
        "kernel.kexec",
        "kernel.unprivileged_userns_clone",
        "kernel.unprivileged_bpf_disabled",
        "fs.suid_dumpable",
        "vm.mmap_min_addr",
        "net.core.bpf_jit",
    )
    for value in argv[1:]:
        if value in ("-w", "--write") or "=" in value:
            key = value.split("=", 1)[0].lstrip("-")
            if any(key.startswith(prefix) for prefix in dangerous):
                return _deny(
                    "kernel-helper",
                    f"blocked: sysctl {key} can install or enable a kernel helper",
                )
    for index, value in enumerate(argv[1:], start=1):
        path: str | None = None
        if value in ("-p", "--system"):
            path = argv[index + 1] if index + 1 < len(argv) else "/etc/sysctl.conf"
        elif value.startswith("--system="):
            path = value.split("=", 1)[1]
        elif value.startswith("-p") and len(value) > 2:
            path = value[2:]
        if path and path != "/etc/sysctl.conf" and not path.startswith(
            "/etc/sysctl.d/"
        ):
            return _deny(
                "config-injection",
                f"blocked: sysctl config {path} is outside /etc",
            )
    return None


def _handle_openssl(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(
        value in ("-engine", "-provider", "--provider")
        or value.startswith("--provider=")
        for value in argv[1:]
    ):
        return _deny("engine", "blocked: openssl engine/provider loading")
    for option in ("-out", "-keyout", "-signkey", "-CAkey", "-inkey"):
        value = _option_value(argv, (option,))
        if value and is_protected_path(value, resolve_paths=resolve_paths):
            return _deny(
                "protected-path",
                f"blocked: openssl {option} targets protected path {value}",
            )
    return None


def _handle_ssh_keygen(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    filename = _option_value(argv, ("-f",))
    if filename and is_protected_path(filename, resolve_paths=resolve_paths):
        return _deny(
            "protected-path",
            f"blocked: ssh-keygen would write protected path {filename}",
        )
    return None


_CRITICAL_PACKAGES = {
    "systemd",
    "systemd-sysv",
    "openssh-server",
    "openssh-client",
    "tethergate-agent",
    "linux-image",
    "linux-generic",
    "grub-pc",
    "grub-efi",
    "init",
    "dbus",
    "policykit-1",
    "sudo",
    "libc6",
    "libc-bin",
    "bash",
    "coreutils",
    "python3",
    "apt",
    "dpkg",
    "openssl",
    "ca-certificates",
    "zlib1g",
    "libssl3",
    "libssl3t64",
}

_PACKAGE_OPTIONS_WITH_VALUES = {
    "-o",
    "--option",
    "-c",
    "--config-file",
    "-t",
    "--target-release",
    "--default-release",
    "-a",
    "--architecture",
}


def _package_subcommand(raw: list[str]) -> str:
    skip = False
    for value in raw:
        if skip:
            skip = False
            continue
        if value.startswith("-"):
            if value in _PACKAGE_OPTIONS_WITH_VALUES:
                skip = True
            continue
        return value.lower()
    return ""


def _package_base(package: str) -> str:
    return package.split(":", 1)[0].split("=", 1)[0].split("/", 1)[0].lower()


def _critical_package(package: str) -> str | None:
    package = package.strip()
    if not package:
        return None
    if any(char in package for char in "*?["):
        for critical in _CRITICAL_PACKAGES:
            if fnmatch.fnmatchcase(critical, package) or fnmatch.fnmatchcase(
                critical + "-example", package
            ):
                return critical
        return None
    base = _package_base(package)
    for critical in _CRITICAL_PACKAGES:
        if base == critical or base.startswith(critical + "-"):
            return critical
    return None


def _handle_package(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    executable = _basename(argv[0])
    raw = argv[1:]
    removing = False
    if executable in {"apt", "apt-get", "aptitude"}:
        removing = _package_subcommand(raw) in {
            "remove",
            "purge",
            "autoremove",
            "dist-upgrade",
        }
    elif executable == "dpkg":
        removing = any(
            value in ("-r", "--remove", "-P", "--purge")
            or (value.startswith("-") and not value.startswith("--") and any(c in value[1:] for c in "rP"))
            for value in raw
        )
    elif executable in {"dnf", "yum", "zypper"}:
        removing = _package_subcommand(raw) in {"remove", "erase", "autoremove"}
    elif executable == "pacman":
        removing = any(value in ("-R", "-Rs", "-Rns", "--remove") or value.startswith("-R") for value in raw)
    if removing:
        operands = [value for value in _operands(argv) if not value.startswith("-")]
        for package in operands:
            critical = _critical_package(package)
            if critical:
                return _deny(
                    "package-removal",
                    f"blocked: removing critical package {package} ({critical})",
                )
    if executable == "dpkg" and any(
        value in ("-i", "--install") or value.startswith("--install=") for value in raw
    ):
        for value in _operands(argv):
            if value.endswith(".deb") and not any(
                value.startswith(root + "/") for root in TRUSTED_BIN_DIRS
            ):
                return _deny(
                    "package-source",
                    f"blocked: installing local package {value}",
                )
    return None


def _handle_firewall(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    executable = _basename(argv[0])
    if executable == "nft":
        if any(value in ("flush", "delete") for value in argv[1:]):
            return _deny(
                "firewall", "blocked: flushing firewall rules can lock out the node"
            )
        if any(
            value in ("-f", "--file")
            or value.startswith("--file=")
            or (value.startswith("-f") and len(value) > 2)
            for value in argv[1:]
        ):
            return _deny(
                "config-injection",
                "blocked: nft rule files can rewrite the firewall",
            )
    if executable in {"iptables", "ip6tables"} and any(
        value in ("-F", "--flush", "-X", "--delete-chain") for value in argv[1:]
    ):
        return _deny("firewall", "blocked: flushing firewall rules can lock out the node")
    return None


def _handle_sed_awk(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    executable = _basename(argv[0])
    joined = " ".join(argv[1:])
    awk_like = executable in {"awk", "gawk", "mawk", "nawk"}
    if awk_like and re.search(
        r"\bsystem\s*\(|\bgetline\b|\||@load\b|@include\b|(?:^|[;{}])\s*[\"]", joined
    ):
        return _deny(
            "engine-exec",
            f"blocked: {executable} program can execute commands or read files",
        )
    in_place = executable == "sed" and any(
        value == "-i"
        or value.startswith("-i")
        or value == "--in-place"
        or value.startswith("--in-place=")
        for value in argv[1:]
    )
    writes = awk_like and ">" in joined
    if in_place or writes:
        for value in _pathish(argv[1:]):
            if is_protected_path(value, resolve_paths=resolve_paths):
                return _deny(
                    "protected-path",
                    f"blocked: {executable} would write protected path {value}",
                )
        for root in PROTECTED_TREES:
            if root in joined:
                return _deny(
                    "protected-path",
                    f"blocked: {executable} program writes a protected path",
                )
    return None


_HANDLERS = {
    "rm": _handle_rm,
    "rmdir": _handle_rm,
    "unlink": _handle_rm,
    "shred": _handle_rm,
    "mv": _handle_mv,
    "cp": _handle_cp,
    "install": _handle_install,
    "ln": _handle_ln,
    "rsync": _handle_rsync,
    "tar": _handle_tar,
    "tee": _handle_tee,
    "truncate": _handle_truncate,
    "touch": _handle_touch,
    "mkdir": _handle_mkdir,
    "dd": _handle_dd,
    "find": _handle_find,
    "chmod": _handle_chmod_like,
    "chown": _handle_chmod_like,
    "chgrp": _handle_chmod_like,
    "chattr": _handle_chmod_like,
    "setfacl": _handle_chmod_like,
    "fallocate": _handle_fallocate,
    "gzip": _handle_compress,
    "gunzip": _handle_compress,
    "bzip2": _handle_compress,
    "bunzip2": _handle_compress,
    "xz": _handle_compress,
    "unxz": _handle_compress,
    "zstd": _handle_compress,
    "unzstd": _handle_compress,
    "lz4": _handle_compress,
    "unlz4": _handle_compress,
    "zip": _handle_zip,
    "patch": _handle_patch,
    "systemctl": _handle_systemctl,
    "service": _handle_service,
    "mount": _handle_mount,
    "pkill": _handle_process_kill,
    "killall": _handle_process_kill,
    "fuser": _handle_fuser,
    "hdparm": _handle_hdparm,
    "logrotate": _handle_logrotate,
    "update-alternatives": _handle_update_alternatives,
    "fsck": _handle_fsck,
    "e2fsck": _handle_fsck,
    "badblocks": _handle_badblocks,
    "kill": _handle_kill,
    "passwd": _handle_user,
    "userdel": _handle_user,
    "groupdel": _handle_user,
    "usermod": _handle_user,
    "chage": _handle_user,
    "curl": _handle_curl,
    "wget": _handle_wget,
    "nvme": _handle_nvme,
    "useradd": _handle_user,
    "adduser": _handle_user,
    "gpasswd": _handle_user,
    "chpasswd": _handle_user,
    "sysctl": _handle_sysctl,
    "unzip": _handle_archive_extract,
    "7z": _handle_archive_extract,
    "7za": _handle_archive_extract,
    "7zr": _handle_archive_extract,
    "cpio": _handle_archive_extract,
    "bsdtar": _handle_archive_extract,
    "openssl": _handle_openssl,
    "ssh-keygen": _handle_ssh_keygen,
    "apt": _handle_package,
    "apt-get": _handle_package,
    "aptitude": _handle_package,
    "dpkg": _handle_package,
    "dnf": _handle_package,
    "yum": _handle_package,
    "zypper": _handle_package,
    "pacman": _handle_package,
    "iptables": _handle_firewall,
    "ip6tables": _handle_firewall,
    "nft": _handle_firewall,
    "ufw": _handle_firewall,
    "sed": _handle_sed_awk,
    "awk": _handle_sed_awk,
    "gawk": _handle_sed_awk,
    "mawk": _handle_sed_awk,
}


def evaluate(
    command: str,
    *,
    resolve_paths: bool = True,
    enforce_exec: bool = True,
) -> PolicyDecision:
    """Evaluate one command line against the hard floor.

    ``resolve_paths`` follows symlinks and expands globs (agent only).
    ``enforce_exec`` validates the binary's location/ownership (agent only).
    The server calls this with both disabled and treats denial as an early
    rejection; the agent evaluates again authoritatively.
    """
    if not isinstance(command, str):
        return _deny("invalid", "blocked: command must be a string")
    if len(command) > MAX_COMMAND_LENGTH:
        return _deny(
            "too-long", f"blocked: command exceeds {MAX_COMMAND_LENGTH} characters"
        )
    if any(char in command for char in ("\x00", "\r", "\n")):
        return _deny("control-char", "blocked: control characters in command")
    if "--no-preserve-root" in command:
        return _deny("root-protection", "blocked: --no-preserve-root is never allowed")
    if _FORK_BOMB.search(command):
        return _deny("fork-bomb", "blocked: fork bomb pattern")
    if _BLOCK_DEVICE_REDIRECT.search(command):
        return _deny("raw-device", "blocked: redirect to a block device")
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        return _deny("parse", f"blocked: cannot parse command: {exc}")
    if not argv:
        return _deny("empty", "blocked: empty command")

    executable = _basename(argv[0])
    if not executable:
        return _deny("invalid", "blocked: empty executable")
    if executable.startswith("mkfs.") or executable in DENY_EXECUTABLES:
        return _deny("denied-executable", f"blocked: {executable} is not permitted")
    if executable.startswith("ld-linux") or executable in {"ld.so", "ld64.so"}:
        return _deny("denied-executable", "blocked: dynamic loader invocation")
    if enforce_exec and not (
        "/" not in argv[0] and executable in SHELL_BUILTINS
    ):
        decision = _check_executable(argv[0])
        if decision is not None:
            return decision

    handler = _HANDLERS.get(executable)
    if handler is not None:
        decision = handler(argv, resolve_paths=resolve_paths, enforce_exec=enforce_exec)
        if decision is not None:
            return decision
    return _allow()
