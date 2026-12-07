//! Signed-bundle self-update, rollback, and uninstall scheduling.
//!
//! The server sends a gzip tarball whose `tethergate-agent` member is the new
//! binary. The bundle SHA-256 is verified before extraction and the installed
//! binary is replaced atomically. The supervisor (systemd or the BusyBox loop)
//! restarts the agent after it exits.

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use sha2::{Digest, Sha256};

const BUNDLE_LIMIT: u64 = 64 * 1024 * 1024;

/// Root of the agent installation. Matches the Python layout:
/// `/opt/tethergate-agent` on systemd hosts, `/userdata/tethergate` on RM1.
pub fn home() -> PathBuf {
    if let Ok(value) = std::env::var("TETHER_AGENT_HOME") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin) = exe.parent() {
            if bin.file_name().and_then(|name| name.to_str()) == Some("bin") {
                if let Some(root) = bin.parent() {
                    return root.to_path_buf();
                }
            }
        }
    }
    PathBuf::from("/opt/tethergate-agent")
}

pub fn binary_path() -> PathBuf {
    binary_path_in(&home())
}

fn binary_path_in(root: &Path) -> PathBuf {
    root.join("bin").join("tethergate-agent")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn stage_in(root: &Path, bundle_base64: &str, expected_sha: &str) -> Result<PathBuf, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(bundle_base64)
        .map_err(|error| format!("bundle is not valid base64: {error}"))?;
    if bytes.len() as u64 > BUNDLE_LIMIT {
        return Err("update bundle is too large".to_string());
    }
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected_sha.trim()) {
        return Err(format!(
            "update bundle checksum mismatch: expected {expected_sha}, got {actual}"
        ));
    }

    let decoder = flate2::read::GzDecoder::new(bytes.as_slice());
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|error| format!("update bundle is not a tar archive: {error}"))?;
    let mut binary: Option<Vec<u8>> = None;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read bundle entry: {error}"))?;
        let path = entry
            .path()
            .map_err(|error| format!("bundle entry has an invalid path: {error}"))?
            .into_owned();
        if path.file_name().and_then(|name| name.to_str()) != Some("tethergate-agent") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err("bundle agent member is not a regular file".to_string());
        }
        let mut data = Vec::new();
        entry
            .take(BUNDLE_LIMIT + 1)
            .read_to_end(&mut data)
            .map_err(|error| format!("cannot read bundle agent: {error}"))?;
        if data.len() as u64 > BUNDLE_LIMIT {
            return Err("bundle agent binary is too large".to_string());
        }
        binary = Some(data);
        break;
    }
    let binary = binary.ok_or_else(|| "update bundle has no tethergate-agent".to_string())?;
    if binary.len() < 1024 {
        return Err("update bundle agent binary is implausibly small".to_string());
    }

    let bin_dir = root.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|error| format!("cannot create {}: {error}", bin_dir.display()))?;
    let staged = bin_dir.join(format!(".tethergate-agent-new-{}", std::process::id()));
    fs::write(&staged, &binary).map_err(|error| format!("cannot write staged binary: {error}"))?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
        .map_err(|error| format!("cannot set staged permissions: {error}"))?;
    if let Ok(file) = fs::File::open(&staged) {
        let _ = file.sync_all();
    }
    Ok(staged)
}

fn swap(staged: &Path, target: &Path) -> Result<(), String> {
    if target.exists() {
        let previous = target.with_extension("prev");
        fs::copy(target, &previous)
            .map_err(|error| format!("cannot keep previous binary: {error}"))?;
    }
    fs::rename(staged, target).map_err(|error| format!("cannot install new binary: {error}"))?;
    Ok(())
}

pub fn install(bundle_base64: &str, expected_sha: &str) -> Result<(), String> {
    install_in(&home(), bundle_base64, expected_sha)
}

fn install_in(root: &Path, bundle_base64: &str, expected_sha: &str) -> Result<(), String> {
    let staged = stage_in(root, bundle_base64, expected_sha)?;
    let result = swap(&staged, &binary_path_in(root));
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

pub fn rollback() -> Result<(), String> {
    rollback_in(&home())
}

fn rollback_in(root: &Path) -> Result<(), String> {
    let target = binary_path_in(root);
    let previous = target.with_extension("prev");
    if !previous.is_file() {
        return Err("no previous binary is available for rollback".to_string());
    }
    let staged = target.with_extension(format!("rollback-{}", std::process::id()));
    fs::copy(&previous, &staged).map_err(|error| format!("cannot stage rollback: {error}"))?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
        .map_err(|error| format!("cannot set rollback permissions: {error}"))?;
    fs::rename(&staged, &target).map_err(|error| format!("cannot install rollback: {error}"))?;
    Ok(())
}

fn systemd_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Build the shell command that removes the agent after this process exits.
pub fn uninstall_script(pid: u32) -> String {
    let home = home();
    if systemd_running() {
        format!(
            "sleep 2; kill {pid} 2>/dev/null || true; \
             systemctl disable --now tethergate-agent.service 2>/dev/null || true; \
             rm -f /etc/systemd/system/tethergate-agent.service; \
             systemctl daemon-reload 2>/dev/null || true; \
             rm -rf {} /etc/tethergate-agent",
            home.display()
        )
    } else {
        let pidfile = if Path::new("/run").is_dir() {
            "/run/tethergate-agent.pid"
        } else {
            "/var/run/tethergate-agent.pid"
        };
        format!(
            "sleep 2; kill {pid} 2>/dev/null || true; \
             kill \"$(cat {pidfile})\" 2>/dev/null || true; \
             rm -f /etc/kvmd/user/scripts/S99tethergate; \
             rm -rf {} /etc/tethergate-agent",
            home.display()
        )
    }
}

pub fn schedule_uninstall(pid: u32) -> Result<(), String> {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(uninstall_script(pid))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("cannot schedule uninstall: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tethergate-update-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.subsec_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(root.join("bin")).expect("dir");
        root
    }

    fn bundle(payload: &[u8]) -> (String, String) {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut archive = tar::Builder::new(&mut encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            archive
                .append_data(&mut header, "tethergate-agent", payload)
                .expect("append");
            archive.finish().expect("finish");
        }
        let archive = encoder.finish().expect("gzip");
        (
            base64::engine::general_purpose::STANDARD.encode(&archive),
            sha256_hex(&archive),
        )
    }

    #[test]
    fn verifies_checksum_before_extracting() {
        let root = temp_root("checksum");
        let (encoded, _sha) = bundle(&vec![0u8; 2048]);
        let error = stage_in(&root, &encoded, &"0".repeat(64)).expect_err("must reject");
        assert!(error.contains("checksum mismatch"), "{error}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn installs_and_rolls_back_a_binary() {
        let root = temp_root("install");
        let target = root.join("bin").join("tethergate-agent");
        fs::write(&target, vec![1u8; 2048]).expect("old");

        let (encoded, sha) = bundle(&vec![2u8; 4096]);
        install_in(&root, &encoded, &sha).expect("install");
        let installed = fs::read(&target).expect("read");
        assert_eq!(installed.len(), 4096);

        rollback_in(&root).expect("rollback");
        let restored = fs::read(&target).expect("read");
        assert_eq!(restored.len(), 2048);
        fs::remove_dir_all(&root).ok();
    }
}
