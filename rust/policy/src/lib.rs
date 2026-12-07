//! Command safety floor. Ported from `tethergate/policy.py`; the Python tests are
//! the source of truth until the shared conformance corpus is green.
#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};

pub const MAX_COMMAND_LENGTH: usize = 16_384;

pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub const PROTECTED_TREES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/media",
    "/mnt", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var/lib",
    "/var/log", "/var/spool", "/run", "/userdata",
];

/// Destructive, platform-level, privilege-escalation, and container executables.
pub const DENY_EXECUTABLES: &[&str] = &[
    "apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "pacman", "opkg",
    "mkfs", "wipefs", "fdisk", "sfdisk", "cfdisk", "gdisk", "sgdisk", "parted",
    "cryptsetup", "mdadm", "btrfs", "zfs", "grub-install", "grub-mkconfig",
    "update-grub", "efibootmgr", "bootctl", "flashrom", "fwupd", "fwupdtool",
    "kexec", "insmod", "rmmod", "modprobe", "sysupgrade", "mtd", "firstboot",
    "jffs2reset", "fw_setenv", "flash_erase", "flash_eraseall", "ubiformat",
    "nandwrite", "uci", "su", "sudo", "doas", "pkexec", "runuser", "setsid",
    "screen", "tmux", "chroot", "unshare", "nsenter", "setpriv", "capsh", "bwrap",
    "docker", "podman", "nerdctl", "systemd-nspawn", "lxc-start", "virsh",
    "reboot", "poweroff", "halt", "shutdown", "busybox",
];

pub const SHELL_BUILTINS: &[&str] = &[
    "cd", "echo", "export", "false", "printf", "pwd", "read", "set", "shift",
    "test", "true", "umask", "unset",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub rule: String,
    pub reason: String,
}

impl Decision {
    fn allow() -> Self {
        Self { allowed: true, rule: "default".into(), reason: String::new() }
    }

    fn deny(rule: &str, reason: impl Into<String>) -> Self {
        Self { allowed: false, rule: rule.into(), reason: reason.into() }
    }
}

pub fn evaluate(command: &str) -> Decision {
    if command.len() > MAX_COMMAND_LENGTH {
        return Decision::deny("length", "command is too long");
    }
    if command.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Decision::deny("control-char", "command contains control characters");
    }
    if command.contains("--no-preserve-root") {
        return Decision::deny("no-preserve-root", "--no-preserve-root is not allowed");
    }
    if command.contains("/dev/mtd") {
        return Decision::deny("block-device", "writes to flash devices are not allowed");
    }
    let argv = match shell_words::split(command) {
        Ok(argv) => argv,
        Err(_) => return Decision::deny("parse", "command could not be parsed"),
    };
    if argv.is_empty() {
        return Decision::deny("parse", "empty command");
    }
    let executable = Path::new(argv[0].as_str())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if executable.starts_with("mkfs.") || DENY_EXECUTABLES.contains(&executable) {
        return Decision::deny(
            "deny-executable",
            format!("{executable} is blocked by the command policy"),
        );
    }
    if executable.starts_with("ld-linux") || executable.starts_with("ld.so") {
        return Decision::deny("dynamic-loader", "the dynamic loader cannot be invoked directly");
    }
    if SHELL_BUILTINS.contains(&executable) {
        return Decision::allow();
    }
    for argument in &argv[1..] {
        let path = Path::new(argument);
        if !path.is_absolute() {
            continue;
        }
        if let Some(tree) = protected_tree(path) {
            let writes = matches!(
                executable,
                "rm" | "mv" | "cp" | "install" | "dd" | "truncate" | "tee" | "sed" | "perl"
            );
            if writes {
                return Decision::deny(
                    "protected-tree",
                    format!("{tree} is protected by the command policy"),
                );
            }
        }
    }
    Decision::allow()
}

fn protected_tree(path: &Path) -> Option<&'static str> {
    let normalized: PathBuf = path.components().collect::<Vec<Component>>().iter().collect();
    if normalized == Path::new("/") || normalized.to_string_lossy().starts_with("/*") {
        return Some("/");
    }
    PROTECTED_TREES
        .iter()
        .copied()
        .find(|tree| normalized == Path::new(tree) || normalized.starts_with(Path::new(tree)))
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
}
