//! Agent configuration, compatible with the Python `agent.json` schema.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/tethergate-agent/agent.json";

/// Platform default config location. Windows installs under ProgramData so the
/// service account can read it without a per-user profile.
pub fn default_config_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        base.join("Tethergate").join("agent.json")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from(DEFAULT_CONFIG_PATH)
    }
}
pub const DEFAULT_HEARTBEAT_SECONDS: u64 = 15;
pub const MIN_HEARTBEAT_SECONDS: u64 = 5;
pub const MAX_HEARTBEAT_SECONDS: u64 = 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub server_host: String,
    pub server_port: u16,
    pub server_name: String,
    pub node_id: String,
    pub node_name: String,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub ca_file: PathBuf,
    pub heartbeat_seconds: u64,
    pub update_public_key: Option<PathBuf>,
}

pub fn load(path: &Path) -> Result<Config, String> {
    let raw = fs::read(path)
        .map_err(|error| format!("cannot read config {}: {error}", path.display()))?;
    let data: Value = serde_json::from_slice(&raw)
        .map_err(|error| format!("cannot parse config {}: {error}", path.display()))?;
    let object = data
        .as_object()
        .ok_or_else(|| "agent config must be a JSON object".to_string())?;

    let server_host = required_string(object, "server_host")?;
    let server_name = required_string(object, "server_name")?;
    let node_id = required_string(object, "node_id")?;
    let node_name = required_string(object, "node_name")?;
    let cert_rel = required_string(object, "cert_file")?;
    let key_rel = required_string(object, "key_file")?;
    let ca_rel = required_string(object, "ca_file")?;

    let server_port = parse_port(object.get("server_port"))?;
    let heartbeat_seconds = parse_heartbeat(object.get("heartbeat_seconds"))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let cert_file = resolve_relative(base, &cert_rel);
    let key_file = resolve_relative(base, &key_rel);
    let ca_file = resolve_relative(base, &ca_rel);
    let update_public_key = object
        .get("update_public_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| resolve_relative(base, value));
    if let Some(key) = &update_public_key {
        if !key.is_file() {
            return Err(format!(
                "update_public_key does not exist: {}",
                key.display()
            ));
        }
    }

    for (label, file) in [
        ("cert_file", &cert_file),
        ("key_file", &key_file),
        ("ca_file", &ca_file),
    ] {
        if !file.is_file() {
            return Err(format!("{label} does not exist: {}", file.display()));
        }
    }

    check_private_permissions(path, "agent config")?;
    check_private_permissions(&key_file, "client private key")?;

    Ok(Config {
        server_host,
        server_port,
        server_name,
        node_id,
        node_name,
        cert_file,
        key_file,
        ca_file,
        heartbeat_seconds,
        update_public_key,
    })
}

fn required_string(object: &serde_json::Map<String, Value>, key: &str) -> Result<String, String> {
    match object.get(key) {
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(value.clone()),
        Some(Value::String(_)) | None => Err(format!("agent config is missing {key}")),
        Some(_) => Err(format!("agent config field {key} must be a string")),
    }
}

fn parse_port(value: Option<&Value>) -> Result<u16, String> {
    let number = match value {
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| "server_port must be an integer".to_string())?,
        Some(Value::String(text)) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| "server_port must be an integer".to_string())?,
        _ => return Err("agent config is missing server_port".to_string()),
    };
    if !(1..=65_535).contains(&number) {
        return Err("server_port is out of range".to_string());
    }
    Ok(number as u16)
}

fn parse_heartbeat(value: Option<&Value>) -> Result<u64, String> {
    let requested = match value {
        None | Some(Value::Null) => DEFAULT_HEARTBEAT_SECONDS,
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| "heartbeat_seconds must be an integer".to_string())?,
        Some(Value::String(text)) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| "heartbeat_seconds must be an integer".to_string())?,
        _ => return Err("heartbeat_seconds must be an integer".to_string()),
    };
    Ok(requested.clamp(MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS))
}

fn resolve_relative(base: &Path, value: &str) -> PathBuf {
    let candidate = PathBuf::from(value);
    if candidate.is_absolute() {
        candidate
    } else {
        base.join(candidate)
    }
}

#[cfg(unix)]
fn check_private_permissions(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = fs::metadata(path)
        .map_err(|error| format!("cannot stat {label} {}: {error}", path.display()))?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!("{label} must not be group/world accessible"));
    }
    if crate::sys::running_as_root() && metadata.uid() != 0 {
        return Err(format!("{label} must be owned by root"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_permissions(_path: &Path, _label: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "tethergate-agent-test-{tag}-{}-{}",
            std::process::id(),
            crate::sys::entropy()
        ));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn write_private(path: &Path, contents: &str) {
        let mut file = fs::File::create(path).expect("create");
        file.write_all(contents.as_bytes()).expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn write_config(dir: &Path, heartbeat: &str) -> PathBuf {
        let config = dir.join("agent.json");
        let body = format!(
            r#"{{
                "server_host": "127.0.0.1",
                "server_port": 8443,
                "server_name": "localhost",
                "node_id": "node-1",
                "node_name": "rm1",
                "cert_file": "certs/client.crt",
                "key_file": "certs/client.key",
                "ca_file": "ca.crt"{heartbeat}
            }}"#
        );
        write_private(&config, &body);
        config
    }

    #[test]
    fn resolves_relative_credential_paths_against_config_dir() {
        let dir = temp_dir("relative");
        fs::create_dir_all(dir.join("certs")).expect("certs");
        write_private(&dir.join("certs/client.crt"), "cert");
        write_private(&dir.join("certs/client.key"), "key");
        write_private(&dir.join("ca.crt"), "ca");
        let config_path = write_config(&dir, "");
        let config = load(&config_path).expect("load config");
        assert_eq!(config.cert_file, dir.join("certs/client.crt"));
        assert_eq!(config.key_file, dir.join("certs/client.key"));
        assert_eq!(config.ca_file, dir.join("ca.crt"));
        assert_eq!(config.server_port, 8443);
        assert_eq!(config.heartbeat_seconds, DEFAULT_HEARTBEAT_SECONDS);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clamps_heartbeat_and_accepts_strings() {
        let dir = temp_dir("heartbeat");
        fs::create_dir_all(dir.join("certs")).expect("certs");
        write_private(&dir.join("certs/client.crt"), "cert");
        write_private(&dir.join("certs/client.key"), "key");
        write_private(&dir.join("ca.crt"), "ca");
        let low = write_config(&dir, r#", "heartbeat_seconds": 1"#);
        assert_eq!(load(&low).expect("low").heartbeat_seconds, 5);
        let high = write_config(&dir, r#", "heartbeat_seconds": "999""#);
        assert_eq!(load(&high).expect("high").heartbeat_seconds, 60);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_world_readable_config() {
        let dir = temp_dir("perms");
        fs::create_dir_all(dir.join("certs")).expect("certs");
        write_private(&dir.join("certs/client.crt"), "cert");
        write_private(&dir.join("certs/client.key"), "key");
        write_private(&dir.join("ca.crt"), "ca");
        let config_path = write_config(&dir, "");
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = load(&config_path).expect_err("must reject");
        assert!(error.contains("group/world accessible"), "{error}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_missing_fields() {
        let dir = temp_dir("missing");
        let config_path = dir.join("agent.json");
        write_private(&config_path, r#"{"server_host":"x"}"#);
        let error = load(&config_path).expect_err("must reject");
        assert!(error.contains("missing"), "{error}");
        fs::remove_dir_all(&dir).ok();
    }
}
