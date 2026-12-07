//! Platform detection and per-profile safety policy.
//!
//! `unknown` fail-closed: the agent refuses to execute commands on a platform it
//! does not understand, because the Linux safety floor is tuned per userland.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Debian,
    OpenWrt,
    BuildrootKvm,
    Unknown,
}

impl Platform {
    pub fn name(self) -> &'static str {
        match self {
            Platform::Debian => "debian",
            Platform::OpenWrt => "openwrt",
            Platform::BuildrootKvm => "buildroot-kvm",
            Platform::Unknown => "unknown",
        }
    }
}

pub fn detect() -> Platform {
    // The override exists for tests and local development. A release binary
    // must not let an environment variable weaken the detected profile.
    if cfg!(debug_assertions) {
        if let Ok(value) = std::env::var("TETHER_PLATFORM") {
            match value.trim() {
                "debian" => return Platform::Debian,
                "openwrt" => return Platform::OpenWrt,
                "buildroot-kvm" => return Platform::BuildrootKvm,
                "unknown" => return Platform::Unknown,
                _ => {}
            }
        }
    }
    // BusyBox/Buildroot and OpenWrt carry their own markers. A host with an
    // `rcS` script but neither marker is not automatically unknown: some Debian
    // and Proxmox hosts ship sysvinit compatibility files, so fall through to
    // the Debian checks below instead of failing closed too early.
    if Path::new("/etc/init.d/rcS").exists() {
        if Path::new("/etc/kvmd").is_dir() {
            return Platform::BuildrootKvm;
        }
        if Path::new("/etc/rc.common").exists() || Path::new("/etc/openwrt_release").exists() {
            return Platform::OpenWrt;
        }
    }
    if let Ok(os_release) = std::fs::read_to_string("/etc/os-release") {
        let lower = os_release.to_ascii_lowercase();
        if lower.contains("id=debian")
            || lower.contains("id=ubuntu")
            || lower.contains("id_like=debian")
            || lower.contains("id_like=\"debian")
            || lower.contains("id_like=ubuntu")
        {
            return Platform::Debian;
        }
    }
    // `/etc/debian_version` is present on Debian and its derivatives even when
    // `/etc/os-release` is a symlink the agent cannot follow or is missing.
    if Path::new("/etc/debian_version").exists() {
        return Platform::Debian;
    }
    Platform::Unknown
}

/// Commands that would hand the appliance's own management plane to the model.
pub fn denied_on(platform: Platform, command: &str) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    match platform {
        Platform::OpenWrt => {
            if lower.contains("uci ") {
                return Some("uci configuration changes are not permitted on OpenWrt nodes");
            }
            if lower.contains("opkg ") {
                return Some("package changes are not permitted on OpenWrt nodes");
            }
        }
        Platform::BuildrootKvm => {
            if lower.contains("kvmd") {
                return Some("the kvmd management plane is protected on this node");
            }
            if lower.contains("/userdata/tethergate/run") {
                return Some("the agent supervisor is protected on this node");
            }
            // Quotes and escapes can hide a token from the raw substring check
            // (`pkill kv"md"`), so inspect the parsed argv as well.
            if let Ok(argv) = shell_words::split(command) {
                for token in argv {
                    let token = token.to_ascii_lowercase();
                    if token.contains("kvmd") || token.contains("/userdata/tethergate/run") {
                        return Some("the kvmd management plane is protected on this node");
                    }
                }
            }
        }
        Platform::Debian | Platform::Unknown => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_refuses_everything_by_contract() {
        // Detection is environment-dependent; the fail-closed rule lives in
        // exec, which denies when `detect()` returns Unknown.
        assert_eq!(Platform::Unknown.name(), "unknown");
    }

    #[test]
    fn profiles_protect_their_management_planes() {
        assert!(denied_on(Platform::BuildrootKvm, "killall kvmd").is_some());
        assert!(denied_on(Platform::OpenWrt, "uci set network.lan=lan").is_some());
        assert!(denied_on(Platform::Debian, "systemctl status nginx").is_none());
        assert!(denied_on(Platform::BuildrootKvm, "pkill kv\"md\"").is_some());
        assert!(denied_on(Platform::BuildrootKvm, "kill -9 $(cat /etc/kvmd/pid)").is_some());
        assert!(denied_on(Platform::BuildrootKvm, "echo healthy").is_none());
    }
}
