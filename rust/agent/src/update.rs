//! Signed-bundle self-update, rollback, and uninstall scheduling.
//!
//! The server streams the new binary in verified chunks (`update_begin`,
//! `update_chunk`, `update_end`). The size, SHA-256, and optional Ed25519
//! signature are checked before the installed binary is replaced atomically.
//! The supervisor (systemd or the BusyBox loop) restarts the agent afterwards.

use std::fs;
#[cfg(all(test, unix))]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use sha2::{Digest, Sha256};

const BUNDLE_LIMIT: u64 = 32 * 1024 * 1024;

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
    #[cfg(unix)]
    {
        PathBuf::from("/opt/tethergate-agent")
    }
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Tethergate")
    }
}

pub fn binary_path() -> PathBuf {
    binary_path_in(&home())
}

fn staging_dir(root: &Path) -> Result<PathBuf, String> {
    let path = root.join("staging");
    fs::create_dir_all(&path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("cannot set staging permissions: {error}"))?;
    Ok(path)
}

fn binary_path_in(root: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        root.join("bin").join("tethergate-agent")
    }
    #[cfg(windows)]
    {
        root.join("bin").join("tethergate-agent.exe")
    }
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

/// Legacy gzip bundle staging, retained for the compatibility tests only.
#[cfg(all(test, unix))]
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

    let staging = staging_dir(root)?;
    let staged = staging.join(format!(".tethergate-agent-new-{}", std::process::id()));
    let mut handle = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staged)
        .map_err(|error| format!("cannot create staged binary: {error}"))?;
    std::io::Write::write_all(&mut handle, &binary)
        .map_err(|error| format!("cannot write staged binary: {error}"))?;
    drop(handle);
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
    #[cfg(unix)]
    fs::rename(staged, target).map_err(|error| format!("cannot install new binary: {error}"))?;
    #[cfg(windows)]
    {
        // A running .exe cannot be replaced. Park the verified binary next to
        // the target and let a detached script stop the service, move it into
        // place, and start the service again.
        let next = target.with_extension("new");
        fs::copy(staged, &next)
            .map_err(|error| format!("cannot stage new binary: {error}"))?;
        schedule_replace(target, &next)?;
    }
    Ok(())
}

/// Replace a file that may belong to the running process. Used by rollback.
#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    let next = to.with_extension("new");
    fs::copy(from, &next).map_err(|error| format!("cannot stage replacement: {error}"))?;
    schedule_replace(to, &next)
}

/// Spawn a detached cmd script that stops the service, swaps the executable,
/// and starts the service. The agent calls `request_stop()` right after an
/// update, so the script must own the restart.
#[cfg(windows)]
fn schedule_replace(target: &Path, next: &Path) -> Result<(), String> {
    let script = std::env::temp_dir().join(format!(
        "tethergate-update-{}-{}.cmd",
        std::process::id(),
        crate::sys::entropy()
    ));
    let body = format!(
        "@echo off\r\n\
         set TASK=TethergateAgent\r\n\
         schtasks /Query /TN %TASK% >nul 2>&1\r\n\
         if errorlevel 1 goto move\r\n\
         schtasks /End /TN %TASK% >nul 2>&1\r\n\
         taskkill /F /IM tethergate-agent.exe >nul 2>&1\r\n\
         timeout /t 2 /nobreak >nul\r\n\
         :move\r\n\
         move /y \"{}\" \"{}\" >nul 2>&1\r\n\
         if errorlevel 1 ( timeout /t 1 /nobreak >nul & goto move )\r\n\
         schtasks /Run /TN %TASK% >nul 2>&1\r\n\
         del \"%~f0\"\r\n",
        next.display(),
        target.display()
    );
    fs::write(&script, body).map_err(|error| format!("cannot write update script: {error}"))?;
    let path = script.to_string_lossy().to_string();
    Command::new("cmd")
        .args(["/C", "start", "", "/B", &path])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot schedule update script: {error}"))?;
    Ok(())
}

#[cfg(all(test, unix))]
fn install_in(root: &Path, bundle_base64: &str, expected_sha: &str) -> Result<(), String> {
    let staged = stage_in(root, bundle_base64, expected_sha)?;
    let result = swap(&staged, &binary_path_in(root));
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

/// Receives a chunked binary over the control channel. The server cannot put a
/// static binary in one JSON line, so it sends `update_begin`, numbered
/// `update_chunk` messages, then `update_end`.
pub struct UpdateReceiver {
    request_id: String,
    version: String,
    expected_sha: String,
    expected_size: u64,
    expected_chunks: u64,
    received_chunks: u64,
    written: u64,
    staged: PathBuf,
    file: Option<fs::File>,
    signature: Option<Vec<u8>>,
    keep: bool,
}

impl UpdateReceiver {
    pub fn start(message: &serde_json::Value) -> Result<Self, String> {
        Self::start_in(&home(), message)
    }

    pub fn start_in(root: &Path, message: &serde_json::Value) -> Result<Self, String> {
        let request_id = message
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if request_id.is_empty() || request_id.len() > 128 {
            return Err("update request id is missing or too long".to_string());
        }
        let version = message
            .get("version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if version.is_empty() || version.len() > 64 {
            return Err("update version is missing or too long".to_string());
        }
        let expected_sha = message
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("update checksum must be 64 hex characters".to_string());
        }
        let expected_size = message
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "update size is missing".to_string())?;
        if expected_size == 0 || expected_size > BUNDLE_LIMIT {
            return Err("update size is outside the allowed range".to_string());
        }
        let expected_chunks = message
            .get("chunks")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "update chunk count is missing".to_string())?;
        if expected_chunks == 0 || expected_chunks > 4096 {
            return Err("update chunk count is outside the allowed range".to_string());
        }
        let signature = match message.get("signature").and_then(serde_json::Value::as_str) {
            Some(value) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map_err(|error| format!("update signature is not valid base64: {error}"))?;
                if bytes.len() != 64 {
                    return Err("update signature must be 64 bytes".to_string());
                }
                Some(bytes)
            }
            None => None,
        };
        let staging = staging_dir(root)?;
        let staged = staging.join(format!(
            ".tethergate-agent-part-{}-{}",
            std::process::id(),
            request_id.replace(|c: char| !c.is_ascii_alphanumeric(), "")
        ));
        let mut builder = fs::OpenOptions::new();
        builder.create_new(true).write(true);
        #[cfg(unix)]
        {
            builder.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = builder
            .open(&staged)
            .map_err(|error| format!("cannot create staged binary: {error}"))?;
        Ok(Self {
            request_id,
            version,
            expected_sha,
            expected_size,
            expected_chunks,
            received_chunks: 0,
            written: 0,
            staged,
            file: Some(file),
            signature,
            keep: false,
        })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    pub fn chunk(&mut self, message: &serde_json::Value) -> Result<(), String> {
        let request_id = message
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if request_id != self.request_id {
            return Err("update chunk belongs to a different request".to_string());
        }
        let seq = message
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "update chunk sequence is missing".to_string())?;
        if seq != self.received_chunks {
            return Err(format!(
                "update chunk out of order: expected {}, got {seq}",
                self.received_chunks
            ));
        }
        let data = message
            .get("data")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|error| format!("update chunk is not valid base64: {error}"))?;
        self.written += bytes.len() as u64;
        if self.written > self.expected_size {
            return Err("update chunks exceed the declared size".to_string());
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| "update receiver is already closed".to_string())?;
        std::io::Write::write_all(file, &bytes)
            .map_err(|error| format!("cannot write update chunk: {error}"))?;
        self.received_chunks += 1;
        Ok(())
    }

    /// Verify the complete payload and return the staged path for installation.
    pub fn finish(mut self) -> Result<PathBuf, String> {
        if self.received_chunks != self.expected_chunks {
            self.cleanup();
            return Err(format!(
                "update ended after {} of {} chunks",
                self.received_chunks, self.expected_chunks
            ));
        }
        if self.written != self.expected_size {
            self.cleanup();
            return Err(format!(
                "update size mismatch: expected {}, got {}",
                self.expected_size, self.written
            ));
        }
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|error| format!("cannot flush update: {error}"))?;
        }
        let data = match fs::read(&self.staged) {
            Ok(data) => data,
            Err(error) => {
                self.cleanup();
                return Err(format!("cannot verify update: {error}"));
            }
        };
        let actual = sha256_hex(&data);
        if actual != self.expected_sha {
            self.cleanup();
            return Err(format!(
                "update checksum mismatch: expected {}, got {actual}",
                self.expected_sha
            ));
        }
        if data.len() < 1024 {
            self.cleanup();
            return Err("update binary is implausibly small".to_string());
        }
        #[cfg(unix)]
        fs::set_permissions(&self.staged, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot set update permissions: {error}"))?;
        self.keep = true;
        Ok(self.staged.clone())
    }

    fn cleanup(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.staged);
    }

    pub fn discard(mut self) {
        self.cleanup();
    }
}

impl Drop for UpdateReceiver {
    fn drop(&mut self) {
        if !self.keep {
            self.cleanup();
        }
    }
}

/// Verify an Ed25519 signature over the staged artifact.
///
/// The configured public key may be a PEM SubjectPublicKeyInfo file, a raw
/// 32-byte DER file, or a base64 blob of either.
pub fn verify_signature(path: &Path, signature: &[u8], key_path: &Path) -> Result<(), String> {
    let raw =
        fs::read(key_path).map_err(|error| format!("cannot read update public key: {error}"))?;
    let text = String::from_utf8_lossy(&raw);
    let key = parse_public_key(text.trim(), &raw)?;
    let data = fs::read(path).map_err(|error| format!("cannot read update: {error}"))?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key.as_slice())
        .verify(&data, signature)
        .map_err(|_| "update signature does not match".to_string())
}

fn parse_public_key(text: &str, raw: &[u8]) -> Result<Vec<u8>, String> {
    let der = if text.starts_with("-----BEGIN") {
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|error| format!("update public key PEM is invalid: {error}"))?
    } else if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(text) {
        decoded
    } else {
        raw.to_vec()
    };
    if der.len() == 32 {
        return Ok(der);
    }
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if der.len() == 44 && der.starts_with(&ED25519_SPKI_PREFIX) {
        return Ok(der[12..].to_vec());
    }
    Err("update public key must be an Ed25519 PEM or 32-byte key".to_string())
}

pub fn install_staged(staged: &Path) -> Result<(), String> {
    install_staged_in(&home(), staged)
}

pub fn install_staged_in(root: &Path, staged: &Path) -> Result<(), String> {
    swap(staged, &binary_path_in(root))
}

pub fn rollback() -> Result<String, String> {
    rollback_in(&home())
}

fn rollback_in(root: &Path) -> Result<String, String> {
    let target = binary_path_in(root);
    let previous = target.with_extension("prev");
    if !previous.is_file() {
        return Err("no previous binary is available for rollback".to_string());
    }
    let staged = target.with_extension(format!("rollback-{}", std::process::id()));
    fs::copy(&previous, &staged).map_err(|error| format!("cannot stage rollback: {error}"))?;
    #[cfg(unix)]
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
        .map_err(|error| format!("cannot set rollback permissions: {error}"))?;
    #[cfg(unix)]
    fs::rename(&staged, &target).map_err(|error| format!("cannot install rollback: {error}"))?;
    #[cfg(windows)]
    replace_file(&staged, &target)
        .map_err(|error| format!("cannot install rollback: {error}"))?;
    Ok(binary_version(&target).unwrap_or_else(|| "unknown".to_string()))
}

/// Read the version reported by an installed binary, if it can run.
fn binary_version(path: &Path) -> Option<String> {
    let output = Command::new(path).arg("version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next()?.trim();
    let version = line.strip_prefix("tethergate-agent ").unwrap_or(line);
    if version.is_empty() {
        None
    } else {
        Some(version.to_string())
    }
}

#[cfg(unix)]
fn systemd_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Build the command that removes the agent after this process exits.
#[cfg(unix)]
pub fn uninstall_script(pid: u32) -> String {
    let home = home();
    if systemd_running() {
        format!(
            "kill {pid} 2>/dev/null || true; \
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

/// Build the command that removes the agent and its ProgramData directory.
/// Runs after the service has stopped, so it can delete the running binary's
/// directory once the process image is released.
#[cfg(windows)]
pub fn uninstall_script(pid: u32) -> String {
    let home = home();
    format!(
        "@echo off\r\n\
         set TASK=TethergateAgent\r\n\
         schtasks /End /TN %TASK% >nul 2>&1\r\n\
         taskkill /F /IM tethergate-agent.exe >nul 2>&1\r\n\
         :wait\r\n\
         tasklist /FI \"PID eq {pid}\" 2>nul | find \"{pid}\" >nul\r\n\
         if not errorlevel 1 (\r\n\
           timeout /t 1 /nobreak >nul\r\n\
           goto wait\r\n\
         )\r\n\
         schtasks /Delete /TN %TASK% /F >nul 2>&1\r\n\
         rmdir /s /q \"{}\"\r\n",
        home.display()
    )
}

#[cfg(unix)]
fn systemd_run_args(pid: u32, script: &str) -> Vec<String> {
    vec![
        "--quiet".to_string(),
        "--collect".to_string(),
        "--unit".to_string(),
        format!("tethergate-uninstall-{pid}"),
        "--on-active=3".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
    ]
}

pub fn schedule_uninstall(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        let script = uninstall_script(pid);
        let path = std::env::temp_dir().join(format!(
            "tethergate-uninstall-{pid}-{}.cmd",
            crate::sys::entropy()
        ));
        std::fs::write(&path, script)
            .map_err(|error| format!("cannot write uninstall script: {error}"))?;
        Command::new("cmd")
            .args(["/C", "start", "", "/B"])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("cannot schedule uninstall: {error}"))
    }

    #[cfg(unix)]
    {
        let script = uninstall_script(pid);
        // A plain child runs inside the agent's cgroup, so `systemctl disable --now`
        // would kill it before it can remove the unit and key directory. A transient
        // unit outlives the agent; BusyBox has no cgroups and uses the plain child.
        if systemd_running() {
            match Command::new("systemd-run")
                .args(systemd_run_args(pid, &script))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(_) => return Ok(()),
                Err(error) => {
                    eprintln!("systemd-run failed ({error}); falling back to a detached shell");
                }
            }
        }
        Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("cannot schedule uninstall: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use flate2::write::GzEncoder;
    #[cfg(unix)]
    use flate2::Compression;
    use ring::signature::KeyPair;

    #[cfg(unix)]
    #[test]
    fn uninstall_uses_a_transient_systemd_unit() {
        let args = systemd_run_args(4242, "rm -rf /opt/tethergate-agent");
        assert_eq!(args[0], "--quiet");
        assert!(args.contains(&"--collect".to_string()));
        assert!(args.contains(&"--on-active=3".to_string()));
        assert!(args.contains(&"tethergate-uninstall-4242".to_string()));
        assert_eq!(args[args.len() - 3], "/bin/sh");
        assert_eq!(args[args.len() - 2], "-c");
    }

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

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[test]
    fn verifies_checksum_before_extracting() {
        let root = temp_root("checksum");
        let (encoded, _sha) = bundle(&vec![0u8; 2048]);
        let error = stage_in(&root, &encoded, &"0".repeat(64)).expect_err("must reject");
        assert!(error.contains("checksum mismatch"), "{error}");
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn installs_and_rolls_back_a_binary() {
        let root = temp_root("install");
        let target = root.join("bin").join("tethergate-agent");
        fs::write(&target, vec![1u8; 2048]).expect("old");

        let (encoded, sha) = bundle(&vec![2u8; 4096]);
        install_in(&root, &encoded, &sha).expect("install");
        let installed = fs::read(&target).expect("read");
        assert_eq!(installed.len(), 4096);

        let restored_version = rollback_in(&root).expect("rollback");
        assert_eq!(restored_version, "unknown");
        let restored = fs::read(&target).expect("read");
        assert_eq!(restored.len(), 2048);
        fs::remove_dir_all(&root).ok();
    }

    fn begin(payload: &[u8], chunks: u64) -> serde_json::Value {
        serde_json::json!({
            "type": "update_begin",
            "request_id": "req-1",
            "version": "9.9.9",
            "sha256": sha256_hex(payload),
            "size": payload.len(),
            "chunks": chunks,
        })
    }

    fn chunk(seq: u64, payload: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "type": "update_chunk",
            "request_id": "req-1",
            "seq": seq,
            "data": base64::engine::general_purpose::STANDARD.encode(payload),
        })
    }

    fn signed_keypair() -> (ring::signature::Ed25519KeyPair, Vec<u8>) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(pair.public_key().as_ref());
        let body = base64::engine::general_purpose::STANDARD.encode(&spki);
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        (pair, pem.into_bytes())
    }

    #[test]
    fn verifies_and_rejects_update_signatures() {
        let dir = temp_root("signature");
        fs::create_dir_all(&dir).unwrap();
        let artifact = dir.join("agent");
        fs::write(&artifact, b"signed payload").unwrap();
        let key_file = dir.join("update.pub");
        let (pair, pem) = signed_keypair();
        fs::write(&key_file, &pem).unwrap();
        let signature = pair.sign(b"signed payload");
        verify_signature(&artifact, signature.as_ref(), &key_file).unwrap();
        assert!(verify_signature(&artifact, &[0u8; 64], &key_file).is_err());
        fs::write(&artifact, b"tampered payload").unwrap();
        assert!(verify_signature(&artifact, signature.as_ref(), &key_file).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn receives_a_chunked_binary_and_installs_it() {
        let root = temp_root("chunked");
        let payload = vec![7u8; 4096];
        let target = root.join("bin").join("tethergate-agent");
        fs::write(&target, vec![1u8; 2048]).expect("old");

        let mut receiver = UpdateReceiver::start_in(&root, &begin(&payload, 2)).expect("begin");
        receiver
            .chunk(&chunk(0, &payload[..2048]))
            .expect("chunk 0");
        receiver
            .chunk(&chunk(1, &payload[2048..]))
            .expect("chunk 1");
        let staged = receiver.finish().expect("finish");
        install_staged_in(&root, &staged).expect("install");
        assert_eq!(fs::read(&target).expect("read"), payload);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_out_of_order_and_short_transfers() {
        let root = temp_root("order");
        let payload = vec![3u8; 2048];
        let mut receiver = UpdateReceiver::start_in(&root, &begin(&payload, 2)).expect("begin");
        let error = receiver
            .chunk(&chunk(1, &payload[1024..]))
            .expect_err("must reject");
        assert!(error.contains("out of order"), "{error}");
        receiver.discard();
        let leftovers: Vec<_> = fs::read_dir(root.join("bin"))
            .expect("read bin")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tethergate-agent-part-")
            })
            .collect();
        assert!(leftovers.is_empty(), "discard must remove the partial file");
        fs::remove_dir_all(&root).ok();

        let root = temp_root("short");
        let mut receiver = UpdateReceiver::start_in(&root, &begin(&payload, 2)).expect("begin");
        receiver.chunk(&chunk(0, &payload[..1024])).expect("chunk");
        let error = receiver.finish().expect_err("must reject");
        assert!(error.contains("1 of 2 chunks"), "{error}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_a_payload_that_does_not_match_the_checksum() {
        let root = temp_root("tamper");
        let payload = vec![5u8; 2048];
        let mut start = begin(&payload, 1);
        start["sha256"] = serde_json::Value::String("0".repeat(64));
        let mut receiver = UpdateReceiver::start_in(&root, &start).expect("begin");
        receiver.chunk(&chunk(0, &payload)).expect("chunk");
        let error = receiver.finish().expect_err("must reject");
        assert!(error.contains("checksum mismatch"), "{error}");
        fs::remove_dir_all(&root).ok();
    }
}
