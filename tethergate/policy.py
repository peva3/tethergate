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

import glob
import os
import posixpath
import re
import shlex
import stat
from dataclasses import dataclass

MAX_COMMAND_LENGTH = 16384
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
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
)

# Tripwire mode: execution engines (shells, interpreters, git, Docker, remote
# shells, build tools) are allowed. The local tripwire scans for destructive
# payloads inside them and quarantines the node instead. Only direct disk,
# boot, firmware, kernel, and protected-tree operations remain hard-denied.
DENY_EXECUTABLES = frozenset(
    {
        "mkfs",
        "mke2fs",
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
    }
)

_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:", re.IGNORECASE)
_BLOCK_DEVICE_REDIRECT = re.compile(
    r">\s*/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|dm-)",
    re.IGNORECASE,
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


def _check_executable(name: str) -> PolicyDecision | None:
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
        return _deny("untrusted-executable", f"blocked: executable {name!r} not found")
    try:
        real = os.path.realpath(candidate)
        info = os.stat(real)
    except OSError as exc:
        return _deny("untrusted-executable", f"blocked: cannot stat {name!r}: {exc}")
    if not stat.S_ISREG(info.st_mode):
        return _deny("untrusted-executable", f"blocked: {real} is not a regular file")
    if not any(
        real == root or real.startswith(root + "/") for root in TRUSTED_BIN_DIRS
    ):
        return _deny(
            "untrusted-executable",
            f"blocked: executable {real} is outside trusted system directories",
        )
    if info.st_uid != 0:
        return _deny("untrusted-executable", f"blocked: {real} is not root-owned")
    if info.st_mode & 0o022:
        return _deny(
            "untrusted-executable",
            f"blocked: {real} is group/world writable",
        )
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
    return _check_dest(
        argv,
        resolve_paths=resolve_paths,
        rule="protected-path",
        options=("-t", "--target-directory", "-S", "--suffix"),
    )


def _handle_install(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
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
            "-T",
            "--temp-dir",
        ),
    )


def _handle_tar(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value == "--to-command" or value.startswith("--to-command="):
            return _deny("archive-exec", "blocked: tar --to-command")
        if value in ("-P", "--absolute-names"):
            return _deny(
                "archive-absolute",
                "blocked: tar absolute-name extraction can escape -C",
            )
        if value.startswith("--checkpoint-action") and "exec" in value:
            return _deny("archive-exec", "blocked: tar checkpoint exec action")
        if value in ("-I", "--use-compress-program", "--rsh-command", "--rmt-command"):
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
        "set-default",
        "edit",
        "set-property",
        "link",
        "mask",
    }:
        return _deny("system-state", f"blocked: systemctl {sub}")
    if sub in {"stop", "disable", "restart", "kill"}:
        units = " ".join(args[1:]).lower()
        for unit in _CRITICAL_UNITS:
            if unit.lower() in units:
                return _deny(
                    "access-preservation",
                    f"blocked: {sub} would disrupt critical unit {unit}",
                )
    return None


def _handle_kill(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value in ("0", "1", "-1"):
            return _deny("process-safety", f"blocked: kill target {value}")
    return None


def _handle_user(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    name = _basename(argv[0])
    values = _operands(argv)
    if name == "passwd":
        if any(value in ("root", "0") for value in values):
            return _deny("access-preservation", "blocked: changing the root password")
    if name in {"userdel", "groupdel", "usermod", "chage"}:
        if any(value in ("root", "0") for value in values):
            return _deny("access-preservation", f"blocked: {name} on root")
    return None


def _handle_curl(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    for value in argv[1:]:
        if value in ("-K", "--config") or value.startswith("--config="):
            return _deny("config-injection", "blocked: curl config file")
    targets = [
        _option_value(argv, ("-o", "--output")),
        _option_value(argv, ("--output-dir",)),
    ]
    return _check_paths(
        [target for target in targets if target],
        resolve_paths=resolve_paths,
        rule="protected-path",
        label="download",
    )


def _handle_wget(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if "--config" in argv or any(value.startswith("--config=") for value in argv):
        return _deny("config-injection", "blocked: wget config file")
    targets = [
        _option_value(argv, ("-O", "--output-document")),
        _option_value(argv, ("-P", "--directory-prefix")),
    ]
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


def _handle_mount(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    bind_flags = ("--bind", "-B", "--rbind", "-R", "--move", "-M")
    for index, value in enumerate(argv[1:], start=1):
        if value in bind_flags or any(
            value.startswith(flag + "=") for flag in ("--bind", "--rbind", "--move")
        ):
            return _deny(
                "mount-bind",
                "blocked: bind/rbind/move mounts can hide protected paths",
            )
        if value in ("-o", "--options") and index + 1 < len(argv):
            options = argv[index + 1].lower()
            if any(flag in options for flag in ("bind", "rbind", "move")):
                return _deny(
                    "mount-bind",
                    "blocked: bind/rbind/move mounts can hide protected paths",
                )
        if value.startswith("--options=") and any(
            flag in value.lower() for flag in ("bind", "rbind", "move")
        ):
            return _deny(
                "mount-bind",
                "blocked: bind/rbind/move mounts can hide protected paths",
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
    joined = " ".join(argv[1:]).lower()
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
    return None


def _handle_fuser(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    if any(value in ("-k", "-K", "--kill") for value in argv[1:]):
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
    values = _operands(
        argv, options_with_values=("-s", "--state", "-m", "--mail")
    )
    if not values:
        return None
    config = values[-1]
    if config.startswith("/") and not (
        config == "/etc/logrotate.conf" or config.startswith("/etc/logrotate.d/")
    ):
        return _deny(
            "config-injection",
            f"blocked: logrotate custom config {config}",
        )
    return None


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
    if any(value in ("-w", "--write-mode", "-n", "--non-destructive") for value in argv[1:]):
        return _deny("disk-write", "blocked: badblocks write mode")
    return None


def _handle_patch(
    argv: list[str], *, resolve_paths: bool, enforce_exec: bool
) -> PolicyDecision | None:
    return _check_paths(
        _pathish(argv[1:]),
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
    if enforce_exec:
        decision = _check_executable(argv[0])
        if decision is not None:
            return decision

    handler = _HANDLERS.get(executable)
    if handler is not None:
        decision = handler(argv, resolve_paths=resolve_paths, enforce_exec=enforce_exec)
        if decision is not None:
            return decision
    return _allow()
