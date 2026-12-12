//! Node facts sent in `hello` and periodic heartbeats.

use serde_json::{json, Value};

use crate::sys;

#[cfg(not(windows))]
pub const OS_RELEASE_PATH: &str = "/etc/os-release";
#[cfg(not(windows))]
pub const KERNEL_RELEASE_PATH: &str = "/proc/sys/kernel/osrelease";
#[cfg(not(windows))]
pub const UPTIME_PATH: &str = "/proc/uptime";
#[cfg(not(windows))]
pub const MEMINFO_PATH: &str = "/proc/meminfo";
pub const HOSTNAME_MAX: usize = 120;

pub fn collect() -> Value {
    let (os, os_version, kernel, uptime, memory, disk);

    #[cfg(windows)]
    {
        let version = windows_version();
        os = "Windows".to_string();
        kernel = version.clone();
        os_version = version;
        uptime = sys::uptime_seconds().unwrap_or(0);
        memory = sys::memory().unwrap_or((0, 0));
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        disk = sys::statvfs(&format!("{drive}\\")).unwrap_or((0, 0));
    }

    #[cfg(not(windows))]
    {
        let (name, version) = read_os_release();
        os = name;
        os_version = version;
        kernel = read_first_line(KERNEL_RELEASE_PATH).unwrap_or_default();
        uptime = read_uptime().unwrap_or(0);
        memory = read_memory();
        disk = sys::statvfs("/").unwrap_or((0, 0));
    }

    let hostname = sys::hostname().unwrap_or_else(|| "unknown".to_string());
    let (memory_total, memory_available) = memory;
    let (disk_total, disk_free) = disk;

    json!({
        "os": truncate(&os, 120),
        "os_version": truncate(&os_version, 120),
        "kernel": truncate(&kernel, 120),
        "arch": arch_name(),
        "hostname": truncate(&hostname, HOSTNAME_MAX),
        "uptime_seconds": uptime,
        "cpu_count": cpu_count(),
        "memory_total_bytes": memory_total,
        "memory_available_bytes": memory_available,
        "disk_total_bytes": disk_total,
        "disk_free_bytes": disk_free,
    })
}

pub fn cpu_count() -> u64 {
    std::thread::available_parallelism()
        .map(|value| value.get() as u64)
        .unwrap_or(1)
}

/// Windows build number from `cmd /C ver`. Cached: facts are collected on every
/// heartbeat and the version cannot change under a running process.
#[cfg(windows)]
fn windows_version() -> String {
    use std::sync::OnceLock;

    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION
        .get_or_init(|| {
            let output = std::process::Command::new("cmd")
                .args(["/C", "ver"])
                .output();
            let Ok(output) = output else {
                return String::new();
            };
            let text = String::from_utf8_lossy(&output.stdout);
            let Some(start) = text.find("[Version ") else {
                return text.trim().to_string();
            };
            let rest = &text[start + "[Version ".len()..];
            let Some(end) = rest.find(']') else {
                return rest.trim().to_string();
            };
            rest[..end].trim().to_string()
        })
        .clone()
}

#[cfg(not(windows))]
fn read_os_release() -> (String, String) {
    let Ok(contents) = std::fs::read_to_string(OS_RELEASE_PATH) else {
        return (std::env::consts::OS.to_string(), String::new());
    };
    let mut name = String::new();
    let mut pretty = String::new();
    let mut version = String::new();
    for line in contents.lines() {
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(raw.trim());
        match key.trim() {
            "PRETTY_NAME" => pretty = value,
            "NAME" => name = value,
            "VERSION_ID" => version = value,
            _ => {}
        }
    }
    let os = if !pretty.is_empty() {
        pretty
    } else if !name.is_empty() {
        name
    } else {
        std::env::consts::OS.to_string()
    };
    (os, version)
}

#[cfg(not(windows))]
fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

#[cfg(not(windows))]
fn read_first_line(path: &str) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    let first = contents.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

#[cfg(not(windows))]
fn read_uptime() -> Option<u64> {
    let contents = std::fs::read_to_string(UPTIME_PATH).ok()?;
    let seconds = contents.split_whitespace().next()?.parse::<f64>().ok()?;
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    Some(seconds as u64)
}

#[cfg(not(windows))]
fn read_memory() -> (u64, u64) {
    let Ok(contents) = std::fs::read_to_string(MEMINFO_PATH) else {
        return (0, 0);
    };
    let mut total = 0;
    let mut available = 0;
    let mut free = 0;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else {
            continue;
        };
        let Some(value) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total = value.saturating_mul(1024),
            "MemAvailable:" => available = value.saturating_mul(1024),
            "MemFree:" => free = value.saturating_mul(1024),
            _ => {}
        }
    }
    if available == 0 {
        available = free;
    }
    (total, available)
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Match `platform.machine()` on Linux targets the fleet actually runs.
fn arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "arm" => "armv7l",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_have_the_expected_shape() {
        let facts = collect();
        let object = facts.as_object().expect("facts object");
        for key in [
            "os",
            "kernel",
            "arch",
            "hostname",
            "uptime_seconds",
            "cpu_count",
            "memory_total_bytes",
            "memory_available_bytes",
            "disk_total_bytes",
            "disk_free_bytes",
        ] {
            assert!(object.contains_key(key), "missing {key}");
        }
        assert!(facts["os"].is_string());
        assert!(facts["arch"].is_string());
        assert!(facts["uptime_seconds"].is_u64());
        assert!(facts["cpu_count"].as_u64().unwrap_or(0) >= 1);
        assert!(facts["memory_total_bytes"].is_u64());
        assert!(facts["disk_total_bytes"].is_u64());
    }

    #[cfg(not(windows))]
    #[test]
    fn unquotes_os_release_values() {
        assert_eq!(unquote("\"Debian GNU/Linux 12\""), "Debian GNU/Linux 12");
        assert_eq!(unquote("Buildroot"), "Buildroot");
    }
}
