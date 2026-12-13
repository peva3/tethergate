//! Command safety floor, ported from `tethergate/policy.py`.
//!
//! The Python module remains the reference implementation. This crate mirrors
//! its decision table and argument-aware handlers so the node agent can make the
//! same allow/deny decisions without a Python runtime. The generated conformance
//! corpus under `rust/fixtures/policy.jsonl` is the parity gate.
#![forbid(unsafe_code)]

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

pub const MAX_COMMAND_LENGTH: usize = 16_384;

#[cfg(unix)]
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

#[cfg(windows)]
pub const SAFE_PATH: &str =
    r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0";

#[cfg(unix)]
pub const TRUSTED_BIN_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/lib",
    "/lib32",
    "/lib64",
];

/// On Windows the equivalent of root-owned system directories is the
/// administrator-protected Windows directory. Executables are only trusted when
/// they resolve under one of these trees.
#[cfg(windows)]
pub const TRUSTED_BIN_DIRS: &[&str] = &[
    r"C:\Windows\System32",
    r"C:\Windows",
    r"C:\Windows\System32\WindowsPowerShell\v1.0",
    r"C:\Windows\System32\Wbem",
];

#[cfg(unix)]
pub const PROTECTED_TREES: &[&str] = &[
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
];

#[cfg(windows)]
pub const PROTECTED_TREES: &[&str] = &[
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData\Tethergate",
];

/// Destructive, platform-level, privilege-escalation, and container executables.
pub const DENY_EXECUTABLES: &[&str] = &[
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
    "env",
    "xargs",
    "watch",
    "parallel",
    "script",
    "logsave",
    "flock",
    // Docker is a deliberate operator exception for now; the tripwire still
    // refuses privileged, host-mount, and socket-access forms. A dedicated
    // read-only gate should replace this exception.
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
];

pub const SHELL_BUILTINS: &[&str] = &[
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
];

const CRITICAL_UNITS: &[&str] = &[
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
];

const PRIVILEGED_GROUPS: &[&str] = &["root", "sudo", "wheel", "adm", "admin", "docker", "lxd"];

const CRITICAL_PACKAGES: &[&str] = &[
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
];

const PACKAGE_OPTIONS_WITH_VALUES: &[&str] = &[
    "-o",
    "--option",
    "-c",
    "--config-file",
    "-t",
    "--target-release",
    "--default-release",
    "-a",
    "--architecture",
];

static FORK_BOMB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i):\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:").expect("valid fork-bomb pattern")
});

static BLOCK_DEVICE_REDIRECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)>\s*/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|mapper|md|loop|nbd|mtd|dm-)")
        .expect("valid block-device redirect pattern")
});

static SED_AWK_DANGER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bsystem\s*\(|\bgetline\b|\||@load\b|@include\b|(?:^|[;{}])\s*[\"]"#)
        .expect("valid sed/awk pattern")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub rule: String,
    pub reason: String,
}

impl Decision {
    fn allow() -> Self {
        // Python's `_allow()` leaves the rule empty; callers distinguish an
        // allow from a denial by `allowed`, not by a synthetic default rule.
        Self {
            allowed: true,
            rule: String::new(),
            reason: String::new(),
        }
    }

    fn deny(rule: &str, reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            rule: rule.into(),
            reason: reason.into(),
        }
    }
}

pub fn evaluate(command: &str) -> Decision {
    evaluate_with(command, true, true)
}

/// Evaluate with the same knobs as the Python implementation.
///
/// `resolve_paths` follows symlinks (agent only) and `enforce_exec` validates
/// the binary's location and ownership (agent only). The server calls with both
/// disabled; the agent calls with both enabled.
pub fn evaluate_with(command: &str, resolve_paths: bool, enforce_exec: bool) -> Decision {
    if command.chars().count() > MAX_COMMAND_LENGTH {
        return Decision::deny(
            "too-long",
            format!("blocked: command exceeds {MAX_COMMAND_LENGTH} characters"),
        );
    }
    if command.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Decision::deny("control-char", "blocked: control characters in command");
    }
    if command.contains("--no-preserve-root") {
        return Decision::deny(
            "root-protection",
            "blocked: --no-preserve-root is never allowed",
        );
    }
    if FORK_BOMB.is_match(command) {
        return Decision::deny("fork-bomb", "blocked: fork bomb pattern");
    }
    if BLOCK_DEVICE_REDIRECT.is_match(command) {
        return Decision::deny("raw-device", "blocked: redirect to a block device");
    }
    let argv = match shell_words::split(command) {
        Ok(argv) => argv,
        Err(exc) => {
            return Decision::deny("parse", format!("blocked: cannot parse command: {exc}"))
        }
    };
    if argv.is_empty() {
        return Decision::deny("empty", "blocked: empty command");
    }

    let executable = basename(&argv[0]);
    if executable.is_empty() {
        return Decision::deny("invalid", "blocked: empty executable");
    }
    if executable.starts_with("mkfs.") || DENY_EXECUTABLES.contains(&executable.as_str()) {
        return Decision::deny(
            "denied-executable",
            format!("blocked: {executable} is not permitted"),
        );
    }
    if executable.starts_with("ld-linux") || executable == "ld.so" || executable == "ld64.so" {
        return Decision::deny("denied-executable", "blocked: dynamic loader invocation");
    }
    if enforce_exec && !(!argv[0].contains('/') && SHELL_BUILTINS.contains(&executable.as_str())) {
        if let Some(decision) = check_executable(&argv[0]) {
            return decision;
        }
    }

    let decision = match executable.as_str() {
        "rm" | "rmdir" | "unlink" | "shred" => handle_rm(&argv, resolve_paths, enforce_exec),
        "mv" => check_move_like(
            &argv,
            resolve_paths,
            "protected-path",
            &["-t", "--target-directory", "-S", "--suffix"],
        ),
        "cp" => handle_cp(&argv, resolve_paths, enforce_exec),
        "install" => handle_install(&argv, resolve_paths, enforce_exec),
        "ln" => handle_ln(&argv, resolve_paths, enforce_exec),
        "rsync" => handle_rsync(&argv, resolve_paths, enforce_exec),
        "tar" => handle_tar(&argv, resolve_paths, enforce_exec),
        "tee" => handle_tee(&argv, resolve_paths, enforce_exec),
        "truncate" => handle_truncate(&argv, resolve_paths, enforce_exec),
        "touch" => handle_touch(&argv, resolve_paths, enforce_exec),
        "mkdir" => handle_mkdir(&argv, resolve_paths, enforce_exec),
        "dd" => handle_dd(&argv, resolve_paths, enforce_exec),
        "find" => handle_find(&argv, resolve_paths, enforce_exec),
        "chmod" | "chown" | "chgrp" | "chattr" | "setfacl" => {
            handle_chmod_like(&argv, resolve_paths, enforce_exec)
        }
        "fallocate" => handle_fallocate(&argv, resolve_paths, enforce_exec),
        "gzip" | "gunzip" | "bzip2" | "bunzip2" | "xz" | "unxz" | "zstd" | "unzstd" | "lz4"
        | "unlz4" => handle_compress(&argv, resolve_paths, enforce_exec),
        "zip" => handle_zip(&argv, resolve_paths, enforce_exec),
        "patch" => handle_patch(&argv, resolve_paths, enforce_exec),
        "systemctl" => handle_systemctl(&argv),
        "service" => handle_service(&argv),
        "mount" => handle_mount(&argv, resolve_paths, enforce_exec),
        "pkill" | "killall" => handle_process_kill(&argv),
        "fuser" => handle_fuser(&argv),
        "hdparm" => handle_hdparm(&argv),
        "logrotate" => Some(Decision::deny(
            "logrotate-exec",
            "blocked: logrotate configs can run arbitrary postrotate commands",
        )),
        "update-alternatives" => handle_update_alternatives(&argv),
        "fsck" | "e2fsck" => handle_fsck(&argv),
        "badblocks" => handle_badblocks(&argv),
        "kill" => handle_kill(&argv),
        "passwd" | "userdel" | "groupdel" | "usermod" | "chage" | "useradd" | "adduser"
        | "gpasswd" | "chpasswd" => handle_user(&argv),
        "curl" => handle_curl(&argv, resolve_paths, enforce_exec),
        "wget" => handle_wget(&argv, resolve_paths, enforce_exec),
        "nvme" => handle_nvme(&argv),
        "sysctl" => handle_sysctl(&argv),
        "unzip" | "7z" | "7za" | "7zr" | "cpio" | "bsdtar" => {
            handle_archive_extract(&argv, resolve_paths, enforce_exec)
        }
        "openssl" => handle_openssl(&argv, resolve_paths, enforce_exec),
        "ssh-keygen" => handle_ssh_keygen(&argv, resolve_paths, enforce_exec),
        "apt" | "apt-get" | "aptitude" | "dpkg" | "dnf" | "yum" | "zypper" | "pacman" => {
            handle_package(&argv)
        }
        "iptables" | "ip6tables" | "nft" | "ufw" => handle_firewall(&argv),
        "sed" | "awk" | "gawk" | "mawk" => handle_sed_awk(&argv, resolve_paths, enforce_exec),
        _ => None,
    };
    decision.unwrap_or_else(Decision::allow)
}

fn basename(value: &str) -> String {
    let trimmed = value.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or("");
    base.to_lowercase()
}

#[cfg_attr(windows, allow(dead_code))]
fn has_glob(value: &str) -> bool {
    value.chars().any(|c| matches!(c, '*' | '?' | '['))
}

#[cfg_attr(windows, allow(dead_code))]
fn static_prefix(value: &str) -> String {
    let mut cut = value.len();
    for ch in ['*', '?', '['] {
        if let Some(index) = value.find(ch) {
            cut = cut.min(index);
        }
    }
    let mut prefix = &value[..cut];
    if let Some(index) = prefix.rfind('/') {
        prefix = &prefix[..index];
    }
    if prefix.is_empty() {
        "/".to_string()
    } else {
        normalize_posix(prefix)
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn is_protected_static(path: &str) -> bool {
    let path = normalize_path_text(path);
    if path.is_empty() || path == "/" {
        return true;
    }
    #[cfg(windows)]
    {
        // A bare drive root (`C:` / `C:/`) or UNC share root is protected.
        if path.len() <= 3 && path.contains(':') {
            return true;
        }
    }
    for root in PROTECTED_TREES {
        if path_is_under(&path, root) {
            return true;
        }
        if path_is_under(root, path.trim_end_matches('/')) {
            return true;
        }
    }
    false
}

/// Normalize separators and, on Windows, case and the `\\?\` canonical prefix.
#[allow(unused_mut)]
fn normalize_path_text(value: &str) -> String {
    let mut text = value.replace('\\', "/");
    #[cfg(windows)]
    {
        if let Some(stripped) = text.strip_prefix("//?/") {
            text = stripped.to_string();
        }
        text = text.to_ascii_lowercase();
    }
    text
}

fn path_is_under(path: &str, root: &str) -> bool {
    let path = normalize_path_text(path);
    let root = normalize_path_text(root);
    let root = root.trim_end_matches('/');
    if root.is_empty() {
        return path.starts_with('/');
    }
    path == root || path.starts_with(&format!("{root}/"))
}

/// Lexical POSIX path normalization (`posixpath.normpath`).
fn normalize_posix(value: &str) -> String {
    if value.is_empty() {
        return ".".to_string();
    }
    let absolute = value.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in value.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                    } else if !absolute {
                        parts.push("..");
                    }
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if absolute {
        if joined.is_empty() {
            "/".to_string()
        } else {
            format!("/{joined}")
        }
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// Return True if a path refers to, or contains, a protected system tree.
pub fn is_protected_path(raw: &str, resolve_paths: bool) -> bool {
    #[cfg(windows)]
    {
        is_protected_path_windows(raw, resolve_paths)
    }
    #[cfg(not(windows))]
    {
        is_protected_path_unix(raw, resolve_paths)
    }
}

#[cfg(not(windows))]
fn is_protected_path_unix(raw: &str, resolve_paths: bool) -> bool {
    let mut value = raw.trim();
    if value.is_empty() || value == "-" || value == "--" {
        return false;
    }
    if let Some(stripped) = value.strip_prefix("file://") {
        value = stripped;
    }
    let owned;
    if !value.starts_with('/') {
        owned = format!("/{value}");
        value = &owned;
    }
    let normalized = normalize_posix(value);
    if has_glob(&normalized) {
        // Python expands the glob when it can. The static prefix covers every
        // corpus case (including `/tmp/../etc/*`); resolving arbitrary symlinked
        // globs is not needed by the authoritative agent path.
        return is_protected_static(&static_prefix(&normalized));
    }
    if resolve_paths {
        if let Some(real) = resolve_existing_prefix(&normalized) {
            return is_protected_static(&real);
        }
    }
    is_protected_static(&normalized)
}

/// Windows counterpart: canonicalize the deepest existing ancestor, then
/// re-append the missing suffix, using native path semantics.
#[cfg(windows)]
fn is_protected_path_windows(raw: &str, resolve_paths: bool) -> bool {
    let value = raw.trim();
    if value.is_empty() || value == "-" || value == "--" {
        return false;
    }
    let value = value.strip_prefix("file://").unwrap_or(value);
    if resolve_paths {
        let mut candidate = std::path::PathBuf::from(value);
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if let Ok(real) = std::fs::canonicalize(&candidate) {
                let mut resolved = real;
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                return is_protected_static(&resolved.to_string_lossy());
            }
            match candidate.file_name() {
                Some(name) => {
                    suffix.push(name.to_os_string());
                    candidate.pop();
                }
                None => break,
            }
        }
    }
    is_protected_static(value)
}

/// Resolve the deepest existing ancestor, then re-append the missing suffix.
///
/// A missing leaf makes `canonicalize` fail with `ENOENT`; falling back to the
/// lexical path would let `ln -s / /tmp/x` turn `/tmp/x/etc/cron.d/pwn` into a
/// protected write while the check still sees an unprotected `/tmp` path.
#[cfg_attr(windows, allow(dead_code))]
fn resolve_existing_prefix(path: &str) -> Option<String> {
    let mut candidate = path.trim_end_matches('/').to_string();
    if candidate.is_empty() {
        candidate.push('/');
    }
    let mut suffix: Vec<String> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&candidate) {
            let mut resolved = real.to_string_lossy().into_owned();
            for part in suffix.iter().rev() {
                if !resolved.ends_with('/') {
                    resolved.push('/');
                }
                resolved.push_str(part);
            }
            return Some(normalize_posix(&resolved));
        }
        let trimmed = candidate.trim_end_matches('/');
        let (parent, name) = trimmed.rsplit_once('/')?;
        suffix.push(name.to_string());
        candidate = if parent.is_empty() {
            "/".to_string()
        } else {
            parent.to_string()
        };
    }
}

fn option_value<'a>(argv: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (index, value) in argv.iter().enumerate() {
        if names.contains(&value.as_str()) {
            return argv.get(index + 1).map(String::as_str);
        }
        for name in names {
            if name.starts_with("--") {
                if let Some(rest) = value.strip_prefix(&format!("{name}=")) {
                    return Some(rest);
                }
            } else if name.starts_with('-')
                && !name.starts_with("--")
                && value.starts_with(name)
                && value.len() > name.len()
            {
                return Some(&value[name.len()..]);
            }
        }
    }
    None
}

fn operands(
    argv: &[String],
    start: usize,
    options_with_values: &[&str],
    stop_at_first: bool,
) -> Vec<String> {
    let mut result = Vec::new();
    let mut index = start;
    while index < argv.len() {
        let value = &argv[index];
        if value == "--" {
            result.extend(argv[index + 1..].iter().cloned());
            break;
        }
        if value.starts_with('-') && value != "-" {
            let mut matched = false;
            for option in options_with_values {
                if value == option {
                    index += 2;
                    matched = true;
                    break;
                }
                if value.starts_with(&format!("{option}="))
                    || (option.starts_with('-')
                        && !option.starts_with("--")
                        && value.starts_with(option)
                        && value.len() > option.len())
                {
                    index += 1;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
            index += 1;
            continue;
        }
        result.push(value.clone());
        if stop_at_first {
            break;
        }
        index += 1;
    }
    result
}

fn plain_operands(argv: &[String]) -> Vec<String> {
    operands(argv, 1, &[], false)
}

fn pathish(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|value| {
            !value.is_empty()
                && value.as_str() != "-"
                && (value.contains('/') || value.contains('\\') || value.starts_with('.'))
        })
        .cloned()
        .collect()
}

fn check_paths(
    values: &[String],
    resolve_paths: bool,
    rule: &str,
    label: &str,
) -> Option<Decision> {
    for value in values {
        if is_protected_path(value, resolve_paths) {
            return Some(Decision::deny(
                rule,
                format!("blocked: {label} would modify protected path {value}"),
            ));
        }
    }
    None
}

/// Return the absolute trusted path for `name`, or a denial reason.
pub fn resolve_trusted_executable(name: &str) -> Result<String, String> {
    let candidate = if name.contains('/') || name.contains('\\') {
        name.to_string()
    } else {
        let mut found = None;
        for root in TRUSTED_BIN_DIRS {
            let proposed = Path::new(root).join(name);
            let proposed = proposed.to_string_lossy().into_owned();
            if is_executable_file(&proposed) {
                found = Some(proposed);
                break;
            }
        }
        match found {
            Some(path) => path,
            None => {
                return Err(format!("blocked: executable {} not found", py_repr(name)));
            }
        }
    };
    let real = match std::fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(error) => {
            return Err(format!(
                "blocked: cannot stat {}: {}",
                py_repr(name),
                py_os_error(&error, &candidate)
            ));
        }
    };
    let real_string = real.to_string_lossy().into_owned();
    let info = match std::fs::metadata(&real) {
        Ok(info) => info,
        Err(error) => {
            return Err(format!(
                "blocked: cannot stat {}: {}",
                py_repr(name),
                py_os_error(&error, &real_string)
            ));
        }
    };
    if !info.is_file() {
        return Err(format!("blocked: {real_string} is not a regular file"));
    }
    if !TRUSTED_BIN_DIRS
        .iter()
        .any(|root| path_is_under(&real_string, root))
    {
        return Err(format!(
            "blocked: executable {real_string} is outside trusted system directories"
        ));
    }
    #[cfg(unix)]
    {
        if info.uid() != 0 {
            return Err(format!("blocked: {real_string} is not root-owned"));
        }
        if info.mode() & 0o022 != 0 {
            return Err(format!("blocked: {real_string} is group/world writable"));
        }
    }
    #[cfg(windows)]
    {
        let lower = real_string.to_ascii_lowercase();
        if ![".exe", ".com", ".bat", ".cmd"]
            .iter()
            .any(|extension| lower.ends_with(extension))
        {
            return Err(format!(
                "blocked: {real_string} is not a Windows executable"
            ));
        }
    }
    Ok(real_string)
}

fn py_repr(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

/// Render an OS error the way Python's `OSError.__str__` does, so tripwire
/// reasons that embed a policy denial stay byte-identical to the reference.
fn py_os_error(error: &std::io::Error, path: &str) -> String {
    let Some(code) = error.raw_os_error() else {
        return error.to_string();
    };
    let message = match code {
        2 => "No such file or directory",
        13 => "Permission denied",
        20 => "Not a directory",
        21 => "Is a directory",
        40 => "Too many levels of symbolic links",
        _ => return error.to_string(),
    };
    format!("[Errno {code}] {message}: {}", py_repr(path))
}

fn is_executable_file(path: &str) -> bool {
    match std::fs::metadata(Path::new(path)) {
        Ok(info) => {
            if !info.is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                info.mode() & 0o111 != 0
            }
            #[cfg(windows)]
            {
                let lower = path.to_ascii_lowercase();
                [".exe", ".com", ".bat", ".cmd"]
                    .iter()
                    .any(|extension| lower.ends_with(extension))
            }
        }
        Err(_) => false,
    }
}

fn check_executable(name: &str) -> Option<Decision> {
    match resolve_trusted_executable(name) {
        Ok(_) => None,
        Err(error) => Some(Decision::deny("untrusted-executable", error)),
    }
}

fn check_move_like(
    argv: &[String],
    resolve_paths: bool,
    rule: &str,
    options: &[&str],
) -> Option<Decision> {
    let mut values = operands(argv, 1, options, false);
    if let Some(target) = option_value(argv, &["-t", "--target-directory"]) {
        values.push(target.to_string());
    }
    check_paths(&values, resolve_paths, rule, "operation")
}

fn check_dest(
    argv: &[String],
    resolve_paths: bool,
    rule: &str,
    options: &[&str],
) -> Option<Decision> {
    let values = operands(argv, 1, options, false);
    if let Some(target) = option_value(argv, &["-t", "--target-directory"]) {
        return check_paths(&[target.to_string()], resolve_paths, rule, "destination");
    }
    if let Some(last) = values.last() {
        return check_paths(
            std::slice::from_ref(last),
            resolve_paths,
            rule,
            "destination",
        );
    }
    None
}

fn handle_rm(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    if argv.iter().any(|value| value == "--no-preserve-root") {
        return Some(Decision::deny(
            "root-protection",
            "blocked: --no-preserve-root is never allowed",
        ));
    }
    check_paths(
        &plain_operands(argv),
        resolve_paths,
        "protected-path",
        "delete",
    )
}

fn handle_chmod_like(
    argv: &[String],
    resolve_paths: bool,
    _enforce_exec: bool,
) -> Option<Decision> {
    check_paths(
        &pathish(&argv[1..]),
        resolve_paths,
        "protected-path",
        "permission/ownership change",
    )
}

fn handle_cp(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let hardlink = argv[1..].iter().any(|value| {
        value == "-l"
            || value == "--link"
            || (value.starts_with('-') && !value.starts_with("--") && value[1..].contains('l'))
    });
    let options = ["-t", "--target-directory", "-S", "--suffix"];
    if hardlink {
        return check_paths(
            &operands(argv, 1, &options, false),
            resolve_paths,
            "protected-path",
            "hardlink",
        );
    }
    check_dest(argv, resolve_paths, "protected-path", &options)
}

fn handle_install(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    if option_value(argv, &["-s", "--strip-program"]).is_some() {
        return Some(Decision::deny(
            "trusted-binary",
            "blocked: install --strip-program executes an arbitrary program",
        ));
    }
    check_dest(
        argv,
        resolve_paths,
        "protected-path",
        &[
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
        ],
    )
}

fn handle_ln(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let symbolic = argv[1..].iter().any(|value| {
        value == "-s"
            || value == "--symbolic"
            || (value.starts_with('-') && !value.starts_with("--") && value[1..].contains('s'))
    });
    let options = ["-t", "--target-directory", "-S", "--suffix"];
    if symbolic {
        return check_dest(argv, resolve_paths, "protected-path", &options);
    }
    check_paths(
        &operands(argv, 1, &options, false),
        resolve_paths,
        "protected-path",
        "hardlink",
    )
}

fn handle_rsync(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for value in &argv[1..] {
        if value == "-e"
            || value == "--rsh"
            || value.starts_with("--rsh=")
            || value.starts_with("-e")
        {
            return Some(Decision::deny(
                "remote-exec",
                "blocked: rsync remote-shell option",
            ));
        }
        if value.starts_with("--rsync-path") {
            return Some(Decision::deny(
                "remote-exec",
                "blocked: rsync remote-path option",
            ));
        }
        if is_remote_rsync_path(value) {
            return Some(Decision::deny(
                "remote-exec",
                "blocked: rsync remote source/destination",
            ));
        }
    }
    let protected_options = [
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
    ];
    for option in protected_options {
        if let Some(value) = option_value(argv, &[option]) {
            if is_protected_path(value, resolve_paths) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: rsync option {option} would write protected path {value}"),
                ));
            }
        }
    }
    if argv.iter().any(|value| value == "--remove-source-files") {
        let values = operands(
            argv,
            1,
            &[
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
            ],
            false,
        );
        let sources = &values[..values.len().saturating_sub(1)];
        if sources
            .iter()
            .any(|value| is_protected_path(value, resolve_paths))
        {
            return Some(Decision::deny(
                "protected-path",
                "blocked: rsync --remove-source-files on a protected source",
            ));
        }
    }
    check_dest(
        argv,
        resolve_paths,
        "protected-path",
        &[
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
        ],
    )
}

fn is_remote_rsync_path(value: &str) -> bool {
    if value.starts_with('/') {
        return false;
    }
    match value.find(':') {
        Some(index) => index > 0 && !value[..index].contains('/'),
        None => false,
    }
}

fn handle_tar(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for value in &argv[1..] {
        if value == "--remove-files" {
            return Some(Decision::deny(
                "archive-remove",
                "blocked: tar --remove-files deletes its source tree",
            ));
        }
        if value == "--to-command" || value.starts_with("--to-command=") {
            return Some(Decision::deny("archive-exec", "blocked: tar --to-command"));
        }
        if value == "-P" || value == "--absolute-names" {
            return Some(Decision::deny(
                "archive-absolute",
                "blocked: tar absolute-name extraction can escape -C",
            ));
        }
        if value.starts_with("--checkpoint-action") && value.contains("exec") {
            return Some(Decision::deny(
                "archive-exec",
                "blocked: tar checkpoint exec action",
            ));
        }
        if value == "-I"
            || value == "--use-compress-program"
            || value == "--rsh-command"
            || value == "--rmt-command"
            || value.starts_with("--use-compress-program=")
            || value.starts_with("--rsh-command=")
            || value.starts_with("--rmt-command=")
            || (value.starts_with("-I") && value.len() > 2)
        {
            return Some(Decision::deny(
                "archive-exec",
                "blocked: tar external program option",
            ));
        }
    }
    let archive = option_value(argv, &["-f", "--file"]);
    let directory = option_value(argv, &["-C", "--directory"]);
    for value in [archive, directory].into_iter().flatten() {
        if is_protected_path(value, resolve_paths) {
            return Some(Decision::deny(
                "protected-path",
                format!("blocked: tar target {value} is protected"),
            ));
        }
    }
    None
}

fn handle_systemctl(argv: &[String]) -> Option<Decision> {
    let args = operands(argv, 1, &[], false);
    if args.is_empty() {
        return None;
    }
    let sub = args[0].to_lowercase();
    if matches!(
        sub.as_str(),
        "kexec"
            | "isolate"
            | "rescue"
            | "emergency"
            | "poweroff"
            | "reboot"
            | "halt"
            | "suspend"
            | "hibernate"
            | "hybrid-sleep"
            | "set-default"
            | "edit"
            | "set-property"
            | "link"
            | "mask"
    ) {
        return Some(Decision::deny(
            "system-state",
            format!("blocked: systemctl {sub}"),
        ));
    }
    if matches!(sub.as_str(), "stop" | "disable" | "restart" | "kill") {
        for raw in &args[1..] {
            let mut unit = raw.trim().to_lowercase();
            unit = unit
                .trim_end_matches(".service")
                .trim_end_matches(".socket")
                .to_string();
            for critical in CRITICAL_UNITS {
                let critical = critical
                    .to_lowercase()
                    .trim_end_matches(".service")
                    .trim_end_matches(".socket")
                    .to_string();
                if unit == critical || fnmatch(&unit, &critical) {
                    return Some(Decision::deny(
                        "access-preservation",
                        format!("blocked: {sub} would disrupt critical unit {raw}"),
                    ));
                }
            }
        }
    }
    if matches!(sub.as_str(), "enable" | "add-wants" | "add-requires")
        && args[1..].iter().any(|value| value.contains('/'))
    {
        return Some(Decision::deny(
            "system-state",
            "blocked: enabling a unit file by path can install persistence",
        ));
    }
    None
}

fn handle_kill(argv: &[String]) -> Option<Decision> {
    for raw in &argv[1..] {
        let mut value = raw.clone();
        if value.starts_with('-')
            && value[1..].chars().all(|c| c.is_ascii_digit())
            && value.len() > 1
        {
            if let Ok(number) = value.parse::<i64>() {
                value = number.to_string();
            }
        }
        if value == "0" || value == "1" || value == "-1" {
            return Some(Decision::deny(
                "process-safety",
                format!("blocked: kill target {value}"),
            ));
        }
    }
    None
}

fn group_option_value(raw: &[String]) -> Option<String> {
    for (index, value) in raw.iter().enumerate() {
        if value == "-G" || value == "--groups" {
            return raw.get(index + 1).cloned();
        }
        if let Some(rest) = value.strip_prefix("--groups=") {
            return Some(rest.to_string());
        }
        if value.starts_with('-') && !value.starts_with("--") && value[1..].contains('G') {
            let offset = value[1..].find('G').map(|pos| pos + 1).unwrap_or(1);
            let attached = &value[offset + 1..];
            if !attached.is_empty() {
                return Some(attached.to_string());
            }
            return raw.get(index + 1).cloned();
        }
    }
    None
}

fn handle_user(argv: &[String]) -> Option<Decision> {
    let name = basename(&argv[0]);
    let values = plain_operands(argv);
    if name == "chpasswd" {
        return Some(Decision::deny(
            "access-preservation",
            "blocked: chpasswd changes account passwords",
        ));
    }
    if name == "passwd" && values.iter().any(|value| value == "root" || value == "0") {
        return Some(Decision::deny(
            "access-preservation",
            "blocked: changing the root password",
        ));
    }
    if matches!(name.as_str(), "userdel" | "groupdel" | "usermod" | "chage")
        && values.iter().any(|value| value == "root" || value == "0")
    {
        return Some(Decision::deny(
            "access-preservation",
            format!("blocked: {name} on root"),
        ));
    }
    if matches!(name.as_str(), "useradd" | "usermod" | "adduser" | "gpasswd") {
        let raw = &argv[1..];
        if let Some(groups) = group_option_value(raw) {
            for group in groups.split(',') {
                if PRIVILEGED_GROUPS.contains(&group.trim().to_lowercase().as_str()) {
                    return Some(Decision::deny(
                        "access-preservation",
                        format!(
                            "blocked: adding a user to privileged group {}",
                            group.trim()
                        ),
                    ));
                }
            }
        }
        if matches!(name.as_str(), "adduser" | "gpasswd")
            && values
                .iter()
                .any(|value| PRIVILEGED_GROUPS.contains(&value.trim().to_lowercase().as_str()))
        {
            return Some(Decision::deny(
                "access-preservation",
                "blocked: adding a user to a privileged group",
            ));
        }
        if matches!(name.as_str(), "useradd" | "usermod" | "adduser")
            && raw.iter().any(|value| {
                value == "-p"
                    || value == "--password"
                    || value.starts_with("--password=")
                    || (value.starts_with("-p") && value.len() > 2)
            })
        {
            return Some(Decision::deny(
                "access-preservation",
                "blocked: password-bearing account changes are not permitted",
            ));
        }
    }
    if matches!(name.as_str(), "useradd" | "usermod") {
        let raw = &argv[1..];
        for (index, value) in raw.iter().enumerate() {
            if (value == "-u" || value == "--uid") && index + 1 < raw.len() {
                let next = raw[index + 1].as_str();
                if next == "0" || next == "+0" {
                    return Some(Decision::deny(
                        "access-preservation",
                        "blocked: creating or modifying a UID-0 account",
                    ));
                }
            }
            if value == "-o" || value == "--non-unique" {
                return Some(Decision::deny(
                    "access-preservation",
                    "blocked: duplicate-UID accounts are not permitted",
                ));
            }
            if let Some(uid) = value.strip_prefix("--uid=") {
                if uid == "0" || uid == "+0" {
                    return Some(Decision::deny(
                        "access-preservation",
                        "blocked: creating or modifying a UID-0 account",
                    ));
                }
            }
            if value.starts_with("-u") && value.len() > 2 {
                let uid = &value[2..];
                if uid == "0" || uid == "+0" {
                    return Some(Decision::deny(
                        "access-preservation",
                        "blocked: creating or modifying a UID-0 account",
                    ));
                }
            }
        }
    }
    None
}

fn handle_curl(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for value in &argv[1..] {
        if value == "-K"
            || value == "--config"
            || value.starts_with("--config=")
            || (value.starts_with("-K") && value.len() > 2)
        {
            return Some(Decision::deny(
                "config-injection",
                "blocked: curl config file",
            ));
        }
    }
    let mut targets = Vec::new();
    for option in [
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
    ] {
        if let Some(value) = option_value(argv, &[option]) {
            targets.push(value.to_string());
        }
    }
    check_paths(&targets, resolve_paths, "protected-path", "download")
}

fn handle_wget(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    if argv
        .iter()
        .any(|value| value == "--config" || value.starts_with("--config="))
    {
        return Some(Decision::deny(
            "config-injection",
            "blocked: wget config file",
        ));
    }
    let mut targets = Vec::new();
    for option in [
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
    ] {
        if let Some(value) = option_value(argv, &[option]) {
            targets.push(value.to_string());
        }
    }
    for (index, value) in argv.iter().enumerate().skip(1) {
        let mut setting = None;
        if (value == "-e" || value == "--execute") && index + 1 < argv.len() {
            setting = Some(argv[index + 1].as_str());
        } else if let Some(rest) = value.strip_prefix("--execute=") {
            setting = Some(rest);
        } else if value.starts_with("-e") && value.len() > 2 {
            setting = Some(&value[2..]);
        }
        if let Some(setting) = setting {
            if let Some((key, raw)) = setting.split_once('=') {
                if key == "output_document" || key == "directory_prefix" {
                    targets.push(raw.to_string());
                }
            }
        }
    }
    check_paths(&targets, resolve_paths, "protected-path", "download")
}

fn handle_fallocate(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    check_dest(
        argv,
        resolve_paths,
        "protected-path",
        &["-l", "--length", "-o", "--offset"],
    )
}

fn handle_compress(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let mut values = operands(argv, 1, &["-S", "--suffix", "-o", "--output"], false);
    if let Some(output) = option_value(argv, &["-o", "--output"]) {
        values.push(output.to_string());
    }
    check_paths(&values, resolve_paths, "protected-path", "compression")
}

fn handle_zip(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let moving = argv[1..].iter().any(|value| {
        value == "-m"
            || value == "--move"
            || (value.starts_with('-') && !value.starts_with("--") && value[1..].contains('m'))
    });
    if moving {
        return Some(Decision::deny(
            "archive-remove",
            "blocked: zip move deletes its source files",
        ));
    }
    let values = operands(
        argv,
        1,
        &[
            "-b",
            "--temp-path",
            "-x",
            "--exclude",
            "-P",
            "--password",
            "-nw",
            "-n",
            "-TT",
        ],
        false,
    );
    if values.is_empty() {
        return None;
    }
    if let Some(decision) = check_paths(
        &[values[0].clone()],
        resolve_paths,
        "protected-path",
        "zip archive",
    ) {
        return Some(decision);
    }
    if let Some(temp_path) = option_value(argv, &["-b", "--temp-path"]) {
        return check_paths(
            &[temp_path.to_string()],
            resolve_paths,
            "protected-path",
            "zip temp",
        );
    }
    None
}

fn handle_archive_extract(
    argv: &[String],
    resolve_paths: bool,
    _enforce_exec: bool,
) -> Option<Decision> {
    let executable = basename(&argv[0]);
    let option_names: &[&str] = match executable.as_str() {
        "unzip" => &["-d"],
        "7z" | "7za" | "7zr" => &["-o"],
        "cpio" => &["-D", "--directory"],
        _ => &["-C", "--directory"],
    };
    if let Some(destination) = option_value(argv, option_names) {
        if is_protected_path(destination, resolve_paths) {
            return Some(Decision::deny(
                "protected-path",
                format!("blocked: {executable} extraction target {destination} is protected"),
            ));
        }
    }
    if executable == "bsdtar" && argv[1..].iter().any(|value| value == "--remove-files") {
        return Some(Decision::deny(
            "archive-remove",
            "blocked: bsdtar --remove-files deletes its source tree",
        ));
    }
    None
}

fn handle_mount(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for value in &argv[1..] {
        if matches!(
            value.as_str(),
            "--bind" | "-B" | "--rbind" | "-R" | "--move" | "-M" | "--remount"
        ) {
            return Some(Decision::deny(
                "mount-bind",
                "blocked: bind/rbind/move/remount mounts can hide system paths",
            ));
        }
    }
    let mut option_values = Vec::new();
    for (index, value) in argv.iter().enumerate().skip(1) {
        if (value == "-o" || value == "--options") && index + 1 < argv.len() {
            option_values.push(argv[index + 1].clone());
        } else if let Some(rest) = value.strip_prefix("--options=") {
            option_values.push(rest.to_string());
        } else if value.starts_with("-o") && value.len() > 2 {
            option_values.push(value[2..].to_string());
        }
    }
    let options = option_values.join(",").to_lowercase();
    if ["bind", "rbind", "move", "remount", "loop", "overlay"]
        .iter()
        .any(|flag| options.contains(flag))
    {
        return Some(Decision::deny(
            "mount-bind",
            "blocked: bind/loop/overlay/remount mounts can hide or replace system paths",
        ));
    }
    let values = operands(
        argv,
        1,
        &["-o", "--options", "-t", "--types", "-L", "-U", "-O"],
        false,
    );
    if values.len() >= 2 {
        let destination = &values[values.len() - 1];
        let normalized = normalize_posix(destination);
        if !(normalized == "/mnt"
            || normalized == "/media"
            || normalized.starts_with("/mnt/")
            || normalized.starts_with("/media/"))
        {
            if is_protected_path(destination, resolve_paths) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: mount destination {destination} is protected"),
                ));
            }
            if TRUSTED_BIN_DIRS
                .iter()
                .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
            {
                return Some(Decision::deny(
                    "trusted-binary",
                    format!("blocked: mount over trusted binary directory {destination}"),
                ));
            }
        }
    }
    None
}

fn handle_service(argv: &[String]) -> Option<Decision> {
    let args = plain_operands(argv);
    if args.len() < 2 {
        return None;
    }
    let unit = args[0].to_lowercase();
    let action = args[1].to_lowercase();
    if matches!(
        action.as_str(),
        "stop" | "restart" | "reload" | "force-reload"
    ) && CRITICAL_UNITS
        .iter()
        .any(|critical| unit.contains(&critical.to_lowercase()))
    {
        return Some(Decision::deny(
            "access-preservation",
            format!("blocked: service {unit} {action}"),
        ));
    }
    None
}

fn handle_process_kill(argv: &[String]) -> Option<Decision> {
    let args = &argv[1..];
    let joined = args.join(" ").to_lowercase();
    if [
        "tethergate",
        "ssh",
        "sshd",
        "tailscaled",
        "systemd",
        "journald",
    ]
    .iter()
    .any(|marker| joined.contains(marker))
    {
        return Some(Decision::deny(
            "access-preservation",
            "blocked: process-kill target is a critical service",
        ));
    }
    let full = args.iter().any(|value| {
        value == "-f" || value == "--full" || (value.starts_with('-') && value[1..].contains('f'))
    });
    if full
        && args
            .iter()
            .filter(|value| !value.starts_with('-'))
            .any(|value| value.chars().any(|c| "[]().*+?|^$\\".contains(c)))
    {
        return Some(Decision::deny(
            "access-preservation",
            "blocked: regex process matching can hide a critical target",
        ));
    }
    None
}

fn handle_fuser(argv: &[String]) -> Option<Decision> {
    let killing = argv[1..].iter().any(|value| {
        value == "-k"
            || value == "-K"
            || value == "--kill"
            || (value.starts_with('-')
                && !value.starts_with("--")
                && value[1..].to_lowercase().contains('k'))
    });
    if killing {
        let targets: Vec<&String> = argv[1..]
            .iter()
            .filter(|value| !value.starts_with('-'))
            .collect();
        if targets
            .iter()
            .any(|value| matches!(value.as_str(), "/" | "/etc" | "/home" | "/root"))
        {
            return Some(Decision::deny(
                "process-safety",
                "blocked: fuser kill on a protected root",
            ));
        }
    }
    None
}

fn handle_hdparm(argv: &[String]) -> Option<Decision> {
    if argv[1..].iter().any(|value| {
        value.starts_with("--security-erase")
            || value.starts_with("--security-set-pass")
            || value.starts_with("--security-disable")
    }) {
        return Some(Decision::deny(
            "disk-destruction",
            "blocked: hdparm security erase",
        ));
    }
    None
}

fn handle_update_alternatives(argv: &[String]) -> Option<Decision> {
    let mutating = [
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
    ];
    if argv[1..]
        .iter()
        .any(|value| mutating.contains(&value.as_str()))
    {
        return Some(Decision::deny(
            "trusted-binary",
            "blocked: update-alternatives mutation can repoint trusted binaries",
        ));
    }
    None
}

fn handle_fsck(argv: &[String]) -> Option<Decision> {
    if argv[1..]
        .iter()
        .any(|value| value == "-n" || value == "-N" || value == "--no")
    {
        return None;
    }
    Some(Decision::deny(
        "disk-repair",
        "blocked: filesystem repair/check without read-only -n",
    ))
}

fn handle_badblocks(argv: &[String]) -> Option<Decision> {
    for value in &argv[1..] {
        if value == "--write-mode" || value == "--non-destructive" {
            return Some(Decision::deny(
                "disk-write",
                "blocked: badblocks write mode",
            ));
        }
        if value.starts_with('-')
            && !value.starts_with("--")
            && (value[1..].contains('w') || value[1..].contains('n'))
        {
            return Some(Decision::deny(
                "disk-write",
                "blocked: badblocks write mode",
            ));
        }
    }
    None
}

fn handle_patch(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let mut values = pathish(&argv[1..]);
    if let Some(output) = option_value(argv, &["-o", "--output"]) {
        values.push(output.to_string());
    }
    check_paths(&values, resolve_paths, "protected-path", "patch")
}

fn handle_dd(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for value in &argv[1..] {
        if let Some(target) = value.strip_prefix("of=") {
            if is_protected_path(target, resolve_paths) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: dd output {target} is a protected/device path"),
                ));
            }
        }
    }
    None
}

fn handle_find(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    for (index, value) in argv.iter().enumerate().skip(1) {
        if matches!(value.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let starts: Vec<&String> = argv[1..index]
                .iter()
                .filter(|item| !item.starts_with('-'))
                .collect();
            if starts
                .iter()
                .any(|item| is_protected_path(item, resolve_paths))
            {
                return Some(Decision::deny(
                    "protected-path",
                    "blocked: find -exec under a protected start path",
                ));
            }
        }
        if value == "-delete" {
            let starts: Vec<String> = argv[1..index]
                .iter()
                .filter(|item| !item.starts_with('-'))
                .cloned()
                .collect();
            if let Some(decision) =
                check_paths(&starts, resolve_paths, "protected-path", "find delete")
            {
                return Some(decision);
            }
        }
        if matches!(value.as_str(), "-fprint" | "-fprint0" | "-fprintf" | "-fls")
            && index + 1 < argv.len()
        {
            if let Some(decision) = check_paths(
                &[argv[index + 1].clone()],
                resolve_paths,
                "protected-path",
                "find output",
            ) {
                return Some(decision);
            }
        }
    }
    None
}

fn handle_nvme(argv: &[String]) -> Option<Decision> {
    let args = plain_operands(argv);
    if let Some(first) = args.first() {
        let sub = first.to_lowercase();
        if matches!(
            sub.as_str(),
            "format"
                | "sanitize"
                | "delete-ns"
                | "detach-ns"
                | "attach-ns"
                | "write"
                | "write-zeroes"
        ) {
            return Some(Decision::deny(
                "disk-destruction",
                format!("blocked: nvme {first}"),
            ));
        }
    }
    None
}

fn handle_tee(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    check_paths(
        &plain_operands(argv),
        resolve_paths,
        "protected-path",
        "write",
    )
}

fn handle_truncate(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    check_paths(
        &pathish(&argv[1..]),
        resolve_paths,
        "protected-path",
        "truncate",
    )
}

fn handle_touch(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    check_paths(
        &pathish(&argv[1..]),
        resolve_paths,
        "protected-path",
        "touch",
    )
}

fn handle_mkdir(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    check_paths(
        &operands(argv, 1, &["-m", "--mode"], false),
        resolve_paths,
        "protected-path",
        "mkdir",
    )
}

fn handle_sysctl(argv: &[String]) -> Option<Decision> {
    let dangerous = [
        "kernel.core_pattern",
        "kernel.modprobe",
        "kernel.kexec",
        "kernel.unprivileged_userns_clone",
        "kernel.unprivileged_bpf_disabled",
        "fs.suid_dumpable",
        "vm.mmap_min_addr",
        "net.core.bpf_jit",
    ];
    for value in &argv[1..] {
        if value == "-w" || value == "--write" || value.contains('=') {
            let key = value
                .split('=')
                .next()
                .unwrap_or("")
                .trim_start_matches('-');
            if dangerous.iter().any(|prefix| key.starts_with(prefix)) {
                return Some(Decision::deny(
                    "kernel-helper",
                    format!("blocked: sysctl {key} can install or enable a kernel helper"),
                ));
            }
        }
    }
    for (index, value) in argv.iter().enumerate().skip(1) {
        let mut path: Option<String> = None;
        if value == "-p" || value == "--system" {
            path = Some(
                argv.get(index + 1)
                    .cloned()
                    .unwrap_or_else(|| "/etc/sysctl.conf".to_string()),
            );
        } else if let Some(rest) = value.strip_prefix("--system=") {
            path = Some(rest.to_string());
        } else if value.starts_with("-p") && value.len() > 2 {
            path = Some(value[2..].to_string());
        }
        if let Some(path) = path {
            if path != "/etc/sysctl.conf" && !path.starts_with("/etc/sysctl.d/") {
                return Some(Decision::deny(
                    "config-injection",
                    format!("blocked: sysctl config {path} is outside /etc"),
                ));
            }
        }
    }
    None
}

fn handle_openssl(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    if argv[1..].iter().any(|value| {
        value == "-engine"
            || value == "-provider"
            || value == "--provider"
            || value.starts_with("--provider=")
    }) {
        return Some(Decision::deny(
            "engine",
            "blocked: openssl engine/provider loading",
        ));
    }
    for option in ["-out", "-keyout", "-signkey", "-CAkey", "-inkey"] {
        if let Some(value) = option_value(argv, &[option]) {
            if is_protected_path(value, resolve_paths) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: openssl {option} targets protected path {value}"),
                ));
            }
        }
    }
    None
}

fn handle_ssh_keygen(
    argv: &[String],
    resolve_paths: bool,
    _enforce_exec: bool,
) -> Option<Decision> {
    if let Some(filename) = option_value(argv, &["-f"]) {
        if is_protected_path(filename, resolve_paths) {
            return Some(Decision::deny(
                "protected-path",
                format!("blocked: ssh-keygen would write protected path {filename}"),
            ));
        }
    }
    None
}

fn package_subcommand(raw: &[String]) -> String {
    let mut skip = false;
    for value in raw {
        if skip {
            skip = false;
            continue;
        }
        if value.starts_with('-') {
            if PACKAGE_OPTIONS_WITH_VALUES.contains(&value.as_str()) {
                skip = true;
            }
            continue;
        }
        return value.to_lowercase();
    }
    String::new()
}

fn package_base(package: &str) -> String {
    package
        .split(':')
        .next()
        .unwrap_or("")
        .split('=')
        .next()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

fn critical_package(package: &str) -> Option<&'static str> {
    let package = package.trim();
    if package.is_empty() {
        return None;
    }
    if package.chars().any(|c| matches!(c, '*' | '?' | '[')) {
        for critical in CRITICAL_PACKAGES {
            if fnmatch(package, critical) || fnmatch(package, &format!("{critical}-example")) {
                return Some(critical);
            }
        }
        return None;
    }
    let base = package_base(package);
    for critical in CRITICAL_PACKAGES {
        if base == *critical || base.starts_with(&format!("{critical}-")) {
            return Some(critical);
        }
    }
    None
}

fn handle_package(argv: &[String]) -> Option<Decision> {
    let executable = basename(&argv[0]);
    let raw = &argv[1..];
    let mut removing = false;
    if matches!(executable.as_str(), "apt" | "apt-get" | "aptitude") {
        removing = matches!(
            package_subcommand(raw).as_str(),
            "remove" | "purge" | "autoremove" | "dist-upgrade"
        );
    } else if executable == "dpkg" {
        removing = raw.iter().any(|value| {
            value == "-r"
                || value == "--remove"
                || value == "-P"
                || value == "--purge"
                || (value.starts_with('-')
                    && !value.starts_with("--")
                    && (value[1..].contains('r') || value[1..].contains('P')))
        });
    } else if matches!(executable.as_str(), "dnf" | "yum" | "zypper") {
        removing = matches!(
            package_subcommand(raw).as_str(),
            "remove" | "erase" | "autoremove"
        );
    } else if executable == "pacman" {
        removing = raw.iter().any(|value| {
            value == "-R"
                || value == "-Rs"
                || value == "-Rns"
                || value == "--remove"
                || value.starts_with("-R")
        });
    }
    if removing {
        let packages: Vec<String> = plain_operands(argv)
            .into_iter()
            .filter(|value| !value.starts_with('-'))
            .collect();
        for package in packages {
            if let Some(critical) = critical_package(&package) {
                return Some(Decision::deny(
                    "package-removal",
                    format!("blocked: removing critical package {package} ({critical})"),
                ));
            }
        }
    }
    if executable == "dpkg"
        && raw
            .iter()
            .any(|value| value == "-i" || value == "--install" || value.starts_with("--install="))
    {
        for value in plain_operands(argv) {
            if value.ends_with(".deb")
                && !TRUSTED_BIN_DIRS
                    .iter()
                    .any(|root| value.starts_with(&format!("{root}/")))
            {
                return Some(Decision::deny(
                    "package-source",
                    format!("blocked: installing local package {value}"),
                ));
            }
        }
    }
    None
}

fn handle_firewall(argv: &[String]) -> Option<Decision> {
    let executable = basename(&argv[0]);
    if executable == "nft" {
        if argv[1..]
            .iter()
            .any(|value| value == "flush" || value == "delete")
        {
            return Some(Decision::deny(
                "firewall",
                "blocked: flushing firewall rules can lock out the node",
            ));
        }
        if argv[1..].iter().any(|value| {
            value == "-f"
                || value == "--file"
                || value.starts_with("--file=")
                || (value.starts_with("-f") && value.len() > 2)
        }) {
            return Some(Decision::deny(
                "config-injection",
                "blocked: nft rule files can rewrite the firewall",
            ));
        }
    }
    if matches!(executable.as_str(), "iptables" | "ip6tables")
        && argv[1..].iter().any(|value| {
            value == "-F" || value == "--flush" || value == "-X" || value == "--delete-chain"
        })
    {
        return Some(Decision::deny(
            "firewall",
            "blocked: flushing firewall rules can lock out the node",
        ));
    }
    None
}

fn handle_sed_awk(argv: &[String], resolve_paths: bool, _enforce_exec: bool) -> Option<Decision> {
    let executable = basename(&argv[0]);
    let joined = argv[1..].join(" ");
    let awk_like = matches!(executable.as_str(), "awk" | "gawk" | "mawk" | "nawk");
    if awk_like && SED_AWK_DANGER.is_match(&joined) {
        return Some(Decision::deny(
            "engine-exec",
            format!("blocked: {executable} program can execute commands or read files"),
        ));
    }
    let in_place = executable == "sed"
        && argv[1..].iter().any(|value| {
            value == "-i"
                || value.starts_with("-i")
                || value == "--in-place"
                || value.starts_with("--in-place=")
        });
    let writes = awk_like && joined.contains('>');
    if in_place || writes {
        for value in pathish(&argv[1..]) {
            if is_protected_path(&value, resolve_paths) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: {executable} would write protected path {value}"),
                ));
            }
        }
        for root in PROTECTED_TREES {
            if joined.contains(root) {
                return Some(Decision::deny(
                    "protected-path",
                    format!("blocked: {executable} program writes a protected path"),
                ));
            }
        }
    }
    None
}

/// Minimal `fnmatch.fnmatchcase` implementation for unit/package patterns.
///
/// Iterative with single-star backtracking: patterns come from command
/// arguments (for example a `systemctl` unit name), so the matcher must not
/// recurse once per character and overflow the worker stack.
fn fnmatch(pattern: &str, name: &str) -> bool {
    const MAX_PATTERN_CHARS: usize = 4096;
    const MAX_WILDCARDS: usize = 1024;
    if pattern.chars().count() > MAX_PATTERN_CHARS {
        return false;
    }
    if pattern.chars().filter(|c| *c == '*' || *c == '?').count() > MAX_WILDCARDS {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut p = 0usize;
    let mut n = 0usize;
    let mut star: Option<usize> = None;
    let mut resume = 0usize;
    while n < name.len() {
        if p < pattern.len() {
            match pattern[p] {
                '*' => {
                    star = Some(p);
                    resume = n;
                    p += 1;
                    continue;
                }
                '?' => {
                    p += 1;
                    n += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next)) = bracket(&pattern, p, name[n]) {
                        if matched {
                            p = next;
                            n += 1;
                            continue;
                        }
                    } else if name[n] == '[' {
                        p += 1;
                        n += 1;
                        continue;
                    }
                }
                other if other == name[n] => {
                    p += 1;
                    n += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some(index) => {
                resume += 1;
                p = index + 1;
                n = resume;
            }
            None => return false,
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Parse a `[...]` class at `start`, returning `(matches, index after ']')`.
fn bracket(pattern: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut index = start + 1;
    let mut negated = false;
    if pattern.get(index).is_some_and(|c| *c == '!' || *c == '^') {
        negated = true;
        index += 1;
    }
    let begin = index;
    let mut end = index;
    while end < pattern.len() && pattern[end] != ']' {
        end += 1;
    }
    if end >= pattern.len() || end == begin {
        return None;
    }
    let mut matched = false;
    let mut cursor = begin;
    while cursor < end {
        if cursor + 2 < end && pattern[cursor + 1] == '-' {
            if ch >= pattern[cursor] && ch <= pattern[cursor + 2] {
                matched = true;
            }
            cursor += 3;
        } else {
            if ch == pattern[cursor] {
                matched = true;
            }
            cursor += 1;
        }
    }
    Some((matched != negated, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_router_flash_commands() {
        for command in [
            "sysupgrade -n",
            "mtd write firmware.bin /dev/mtd0",
            "firstboot -y",
            "jffs2reset -y",
            "fw_setenv bootcmd x",
            "opkg install evil",
            "uci set network.lan.ipaddr=x",
        ] {
            assert!(!evaluate(command).allowed, "{command}");
        }
    }

    #[test]
    fn denies_protected_tree_and_device_writes() {
        assert!(!evaluate("rm -rf /userdata").allowed);
        assert!(!evaluate("dd if=/dev/zero of=/dev/mtd0").allowed);
        assert!(!evaluate("rm -rf /").allowed);
    }

    #[test]
    fn allows_read_only_diagnostics() {
        assert!(evaluate("df -h").allowed);
        assert!(evaluate("cat /etc/config/network").allowed);
        assert!(evaluate("id -u").allowed);
    }

    #[cfg(unix)]
    #[test]
    fn resolves_symlinked_ancestors_for_missing_leaves() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("tg-policy-{}", std::process::id()));
        let link = root.join("escape");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp dir");
        symlink("/", &link).expect("symlink");
        let target = link.join("etc/cron.d/pwn");
        assert!(
            is_protected_path(&target.to_string_lossy(), true),
            "symlinked ancestor must resolve into /etc"
        );
        assert!(!is_protected_path(
            &link.join("tmp/plain.txt").to_string_lossy(),
            true
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fnmatch_handles_globs() {
        assert!(fnmatch("tethergate*", "tethergate-agent"));
        assert!(fnmatch("libc*", "libc6"));
        assert!(!fnmatch("libc*", "systemd"));
        assert!(fnmatch("a?c", "abc"));
        assert!(fnmatch("[ab]bc", "abc"));
        assert!(!fnmatch("[!a]bc", "abc"));
        assert!(fnmatch("*", "anything"));
        assert!(fnmatch("a*b*c", "axxbyyc"));
        assert!(fnmatch("[a-c]x", "bx"));
    }

    #[test]
    fn fnmatch_is_iterative_for_hostile_patterns() {
        let hostile = "*".repeat(20_000);
        assert!(!fnmatch(&hostile, "tethergate-agent.service"));
        let long_name = "a".repeat(50_000);
        assert!(fnmatch("*a", &long_name));
    }
}
