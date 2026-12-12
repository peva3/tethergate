//! Bounded file transfer with an allowlist and no symlink traversal.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const TRANSFER_MAX_BYTES: usize = 512 * 1024;

#[cfg(unix)]
pub const FILE_ROOTS: &[&str] = &["/tmp", "/var/log", "/home", "/root", "/srv", "/opt", "/etc"];

#[cfg(windows)]
pub const FILE_ROOTS: &[&str] = &[r"C:\Users", r"C:\Temp", r"C:\Windows\Temp"];

/// Writes are narrower than reads: no system configuration, binaries, logs,
/// root dotfiles, or platform management paths.
#[cfg(unix)]
pub const FILE_WRITE_ROOTS: &[&str] = &["/tmp", "/var/tmp", "/home", "/srv"];

#[cfg(windows)]
pub const FILE_WRITE_ROOTS: &[&str] = &[r"C:\Users", r"C:\Temp", r"C:\Windows\Temp"];

const SHELL_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
];

#[cfg(unix)]
pub const FILE_DENY_PREFIXES: &[&str] = &[
    "/etc/tethergate-agent",
    "/etc/kvmd",
    "/etc/ld.so.conf",
    "/etc/ld.so.cache",
    "/etc/dropbear",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/passwd-",
    "/etc/group-",
    "/etc/security",
    "/etc/pam.d",
    "/etc/apt/auth.conf",
    "/etc/apt/auth.conf.d",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/pki",
    "/etc/letsencrypt",
    "/etc/systemd",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/ld.so.preload",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/crontab",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/rc.local",
    "/etc/init.d",
    "/etc/update-motd.d",
    "/etc/rc0.d",
    "/etc/rc1.d",
    "/etc/rc2.d",
    "/etc/rc3.d",
    "/etc/rc4.d",
    "/etc/rc5.d",
    "/etc/rc6.d",
    "/etc/rcS.d",
    "/root/.ssh",
    "/root/.gnupg",
];

#[cfg(windows)]
pub const FILE_DENY_PREFIXES: &[&str] = &[
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows\boot",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData\Tethergate",
    r"C:\ProgramData\Microsoft\Crypto",
];

const SECRET_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    ".netrc",
    ".pgpass",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
];

fn normalized_text(value: &str) -> String {
    let mut text = value.replace('\\', "/");
    if cfg!(windows) {
        text = text.to_ascii_lowercase();
    }
    text
}

fn under(path: &str, root: &str) -> bool {
    let path = normalized_text(path);
    let root = normalized_text(root);
    let root = root.trim_end_matches('/');
    path == root || path.starts_with(&format!("{root}/"))
}

pub fn safe_path(raw: &str) -> Result<PathBuf, String> {
    safe_path_for(raw, false)
}

pub fn safe_path_for(raw: &str, write: bool) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("invalid path".to_string());
    }
    let original = Path::new(raw);
    if !original.is_absolute() {
        return Err("path must be absolute".to_string());
    }
    let normalized = normalize(original)?;
    let text = normalized.to_string_lossy();

    let roots = if write { FILE_WRITE_ROOTS } else { FILE_ROOTS };
    if !roots.iter().any(|root| under(&text, root)) {
        return Err("path is outside the file-transfer allowlist".to_string());
    }
    if FILE_DENY_PREFIXES
        .iter()
        .any(|prefix| under(&text, prefix))
    {
        return Err("path is protected".to_string());
    }
    for component in normalized.components() {
        if let Component::Normal(part) = component {
            let part = part.to_string_lossy();
            if SECRET_COMPONENTS.contains(&part.as_ref()) {
                return Err("path contains credential material".to_string());
            }
        }
    }
    if normalized_text(&text).contains("/.config/gcloud") {
        return Err("path contains credential material".to_string());
    }
    let name = normalized
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    if name == "authorized_keys" || name == "known_hosts" || name.starts_with("id_") {
        return Err("path contains credential material".to_string());
    }
    if write && SHELL_STARTUP_FILES.contains(&name.as_str()) {
        return Err("path is a shell startup file".to_string());
    }
    let suffix = normalized
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    if matches!(suffix.as_str(), ".key" | ".p12" | ".pfx") {
        return Err("path contains credential material".to_string());
    }

    reject_symlink_components(&normalized)?;
    Ok(normalized)
}

#[cfg(unix)]
fn normalize(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err("path escapes the filesystem root".to_string());
                }
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(_) => return Err("unsupported path prefix".to_string()),
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn normalize(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push("\\"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err("path escapes the filesystem root".to_string());
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    Ok(out)
}

/// Reject a symlink in any component that already exists. For a write target
/// that does not exist yet, the deepest existing prefix is checked and the
/// atomic rename never follows a symlink at the final name.
#[cfg(unix)]
fn reject_symlink_components(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => return Err("invalid path component".to_string()),
            Component::Normal(part) => current.push(part),
            Component::Prefix(_) => return Err("unsupported path prefix".to_string()),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err("refusing to follow a symlink".to_string());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("cannot inspect {}: {error}", current.display())),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn reject_symlink_components(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                current.push("\\");
            }
            Component::CurDir => continue,
            Component::ParentDir => return Err("invalid path component".to_string()),
            Component::Normal(part) => current.push(part),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err("refusing to follow a symlink".to_string());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("cannot inspect {}: {error}", current.display())),
        }
    }
    Ok(())
}

pub fn read_file(raw: &str) -> Result<Value, String> {
    let path = safe_path(raw)?;
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err("path is not a regular file".to_string());
    }
    if metadata.len() > TRANSFER_MAX_BYTES as u64 {
        return Err("file is larger than the transfer limit".to_string());
    }
    let mut builder = OpenOptions::new();
    builder.read(true);
    #[cfg(unix)]
    {
        builder.custom_flags(libc::O_NOFOLLOW);
    }
    let handle = builder
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    let mut data = Vec::with_capacity(metadata.len() as usize);
    handle
        .take(TRANSFER_MAX_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if data.len() > TRANSFER_MAX_BYTES {
        return Err("file is larger than the transfer limit".to_string());
    }
    let digest = hex_digest(&data);
    Ok(json!({
        "ok": true,
        "path": path.to_string_lossy(),
        "size": data.len(),
        "sha256": digest,
        "content": BASE64.encode(&data),
    }))
}

pub fn write_file(
    raw: &str,
    content_b64: &str,
    expected_sha256: &str,
    mode: u32,
) -> Result<Value, String> {
    let path = safe_path_for(raw, true)?;
    if !(0o600..=0o644).contains(&mode) {
        return Err("mode must be between 0600 and 0644".to_string());
    }
    let data = BASE64
        .decode(content_b64)
        .map_err(|_| "invalid file content".to_string())?;
    if data.len() > TRANSFER_MAX_BYTES {
        return Err("file is larger than the transfer limit".to_string());
    }
    if expected_sha256.is_empty() {
        return Err("content checksum does not match".to_string());
    }
    let digest = hex_digest(&data);
    if !digest.eq_ignore_ascii_case(expected_sha256) {
        return Err("content checksum does not match".to_string());
    }
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err("refusing to write through a symlink".to_string())
        }
        Ok(metadata) if metadata.is_dir() => return Err("destination is a directory".to_string()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect {}: {error}", path.display())),
    }
    let parent = path
        .parent()
        .ok_or_else(|| "destination has no parent directory".to_string())?;
    if !parent.is_dir() {
        return Err("destination directory does not exist".to_string());
    }
    let temp = temp_peer(parent);
    let result = write_and_replace(&temp, &path, &data, mode);
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    Ok(json!({
        "ok": true,
        "path": path.to_string_lossy(),
        "size": data.len(),
        "sha256": digest,
    }))
}

fn write_and_replace(
    temp: &Path,
    destination: &Path,
    data: &[u8],
    mode: u32,
) -> Result<(), String> {
    #[cfg(windows)]
    let _ = mode;
    let mut builder = OpenOptions::new();
    builder.write(true).create_new(true);
    #[cfg(unix)]
    {
        builder.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut handle = builder
        .open(temp)
        .map_err(|error| format!("cannot create temporary file: {error}"))?;
    handle
        .write_all(data)
        .map_err(|error| format!("cannot write temporary file: {error}"))?;
    handle
        .flush()
        .map_err(|error| format!("cannot flush temporary file: {error}"))?;
    handle
        .sync_all()
        .map_err(|error| format!("cannot fsync temporary file: {error}"))?;
    #[cfg(unix)]
    fs::set_permissions(temp, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("cannot set file mode: {error}"))?;
    drop(handle);
    #[cfg(unix)]
    return fs::rename(temp, destination)
        .map_err(|error| format!("cannot install {}: {error}", destination.display()));
    #[cfg(windows)]
    {
        // Windows cannot atomically rename over an existing file. Try the
        // rename first for new files; for an existing destination copy over it
        // and drop the temporary. The destination is still replaced as a whole
        // because CopyFile truncates it only when the copy starts.
        match fs::rename(temp, destination) {
            Ok(()) => Ok(()),
            Err(_) => {
                fs::copy(temp, destination).map_err(|error| {
                    format!("cannot install {}: {error}", destination.display())
                })?;
                let _ = fs::remove_file(temp);
                Ok(())
            }
        }
    }
}

fn temp_peer(parent: &Path) -> PathBuf {
    for attempt in 0..64u64 {
        let name = format!(
            ".tethergate-{}-{}-{attempt}",
            std::process::id(),
            crate::sys::entropy()
        );
        let candidate = parent.join(name);
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    parent.join(format!(".tethergate-{}-fallback", std::process::id()))
}

pub fn hex_digest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "tethergate-files-test-{tag}-{}-{}",
            std::process::id(),
            crate::sys::entropy()
        ));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    #[test]
    fn writes_are_confined_and_deny_persistence_paths() {
        for raw in [
            "/etc/pam.d/common-auth",
            "/root/.bashrc",
            "/var/log/syslog",
            "/opt/tethergate-agent/bin/tethergate-agent",
            "/home/user/.bashrc",
            "/home/user/.profile",
        ] {
            assert!(safe_path_for(raw, true).is_err(), "must deny write {raw}");
        }
        assert!(safe_path_for("/tmp/tethergate-write.txt", true).is_ok());
        assert!(safe_path_for("/srv/data/report.txt", true).is_ok());
    }

    #[test]
    fn allowlist_denies_credentials_and_system_paths() {
        for raw in [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/ssh/ssh_config",
            "/root/.ssh/id_rsa",
            "/home/user/.aws/credentials",
            "/etc/ssl/private/server.key",
            "/etc/systemd/system/x.service",
            "/etc/cron.d/job",
            "/root/.bashrc.key",
            "/proc/self/environ",
            "relative/path",
            "/tmp/../etc/shadow",
        ] {
            assert!(safe_path(raw).is_err(), "must deny {raw}");
        }
        assert!(safe_path("/tmp/tethergate-test.txt").is_ok());
        assert!(safe_path("/var/log/tethergate/agent.log").is_ok());
    }

    #[test]
    fn rejects_symlinked_components() {
        let dir = temp_dir("symlink");
        let real = dir.join("real");
        fs::create_dir_all(&real).expect("real");
        let link = dir.join("link");
        symlink(&real, &link).expect("symlink");
        let target = link.join("file.txt");
        let error = safe_path(&target.to_string_lossy()).expect_err("must reject");
        assert!(error.contains("symlink"), "{error}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn base64_and_sha256_write_read_round_trip() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("agent-test.txt");
        let data = b"tethergate file transfer round trip\n";
        let encoded = BASE64.encode(data);
        let digest = hex_digest(data);
        let result = write_file(&path.to_string_lossy(), &encoded, &digest, 0o640).expect("write");
        assert_eq!(result["ok"], true);
        assert_eq!(result["size"], data.len());
        let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let read = read_file(&path.to_string_lossy()).expect("read");
        assert_eq!(read["ok"], true);
        assert_eq!(read["sha256"], digest);
        assert_eq!(
            BASE64
                .decode(read["content"].as_str().unwrap())
                .expect("decode"),
            data
        );
        assert!(write_file(&path.to_string_lossy(), &encoded, "deadbeef", 0o640).is_err());
        fs::remove_dir_all(&dir).ok();
    }
}
