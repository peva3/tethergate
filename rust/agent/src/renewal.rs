//! Client certificate rotation.
//!
//! The agent checks its certificate once every six hours. When fewer than 30
//! days remain it generates a fresh P-256 key and CSR, asks the server to sign
//! it, and installs the pair atomically with `.prev` backups, matching the
//! Python agent's recovery behaviour.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use x509_parser::prelude::{parse_x509_pem, FromDer, X509Certificate};
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::sys;

pub const RENEW_BEFORE_SECONDS: i64 = 30 * 24 * 60 * 60;
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Request {
    pub request_id: String,
    pub key_pem: String,
    pub csr_pem: String,
    public_point: Vec<u8>,
}

pub fn needs_renewal(cert_path: &Path) -> Result<bool, String> {
    let data = fs::read(cert_path)
        .map_err(|error| format!("cannot read {}: {error}", cert_path.display()))?;
    let not_after = certificate_not_after(&data)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before the epoch: {error}"))?
        .as_secs() as i64;
    Ok(not_after - now <= RENEW_BEFORE_SECONDS)
}

pub fn create_request(node_id: &str) -> Result<Request, String> {
    let key = KeyPair::generate().map_err(|error| format!("cannot generate key: {error}"))?;
    let mut params =
        CertificateParams::new(Vec::new()).map_err(|error| format!("cannot build CSR: {error}"))?;
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, "tethergate node");
    name.push(DnType::CommonName, node_id);
    params.distinguished_name = name;
    let csr = params
        .serialize_request(&key)
        .map_err(|error| format!("cannot serialize CSR: {error}"))?;
    Ok(Request {
        request_id: format!("{:016x}{:016x}", sys::entropy(), sys::entropy()),
        key_pem: key.serialize_pem(),
        csr_pem: csr
            .pem()
            .map_err(|error| format!("cannot encode CSR: {error}"))?,
        public_point: spki_point(&key.public_key_der())?,
    })
}

/// Install a renewed certificate and key as a recoverable pair.
pub fn install(
    cert_path: &Path,
    key_path: &Path,
    certificate: &str,
    request: &Request,
) -> Result<(), String> {
    let body = certificate.trim();
    if !body.starts_with("-----BEGIN CERTIFICATE-----")
        || !body.ends_with("-----END CERTIFICATE-----")
    {
        return Err("server sent an invalid certificate".to_string());
    }
    if !request.key_pem.contains("PRIVATE KEY-----") {
        return Err("generated private key is invalid".to_string());
    }
    let point = certificate_point(body.as_bytes())?;
    if point != request.public_point {
        return Err("server certificate does not match the new key".to_string());
    }

    backup(cert_path)?;
    backup(key_path)?;
    atomic_write(cert_path, format!("{body}\n").as_bytes(), 0o644)?;
    if let Err(error) = atomic_write(key_path, request.key_pem.as_bytes(), 0o600) {
        restore(cert_path)?;
        restore(key_path)?;
        return Err(error);
    }

    // Re-read both files so a partial or mismatched install is caught now,
    // while the backups are still in place.
    let installed_point = certificate_point(
        &fs::read(cert_path).map_err(|error| format!("cannot verify certificate: {error}"))?,
    )?;
    let key_data =
        fs::read(key_path).map_err(|error| format!("cannot verify private key: {error}"))?;
    if installed_point != request.public_point
        || !String::from_utf8_lossy(&key_data).contains("PRIVATE KEY-----")
    {
        restore(cert_path)?;
        restore(key_path)?;
        return Err("installed certificate and key do not match".to_string());
    }
    Ok(())
}

/// Compare the public key in a certificate with the private key beside it.
pub fn credentials_match(cert_path: &Path, key_path: &Path) -> Result<bool, String> {
    let cert = fs::read(cert_path)
        .map_err(|error| format!("cannot read {}: {error}", cert_path.display()))?;
    let cert_point = certificate_point(&cert)?;
    let key_pem = fs::read_to_string(key_path)
        .map_err(|error| format!("cannot read {}: {error}", key_path.display()))?;
    let key = KeyPair::from_pem(&key_pem)
        .map_err(|error| format!("cannot parse {}: {error}", key_path.display()))?;
    Ok(cert_point == key.public_key_raw())
}

/// Validate the live certificate/key pair at startup. When the pair is broken
/// by a crash between the two writes, restore the `.prev` backups if they match.
pub fn ensure_credentials(cert_path: &Path, key_path: &Path) -> Result<(), String> {
    if credentials_match(cert_path, key_path)? {
        return Ok(());
    }
    let cert_backup = backup_path(cert_path);
    let key_backup = backup_path(key_path);
    if cert_backup.is_file()
        && key_backup.is_file()
        && credentials_match(&cert_backup, &key_backup)?
    {
        let cert_data = fs::read(&cert_backup)
            .map_err(|error| format!("cannot read {}: {error}", cert_backup.display()))?;
        let key_data = fs::read(&key_backup)
            .map_err(|error| format!("cannot read {}: {error}", key_backup.display()))?;
        atomic_write(cert_path, &cert_data, 0o644)?;
        atomic_write(key_path, &key_data, 0o600)?;
        if credentials_match(cert_path, key_path)? {
            return Ok(());
        }
    }
    Err("certificate and private key do not match and no usable backup exists".to_string())
}

pub fn restore(path: &Path) -> Result<(), String> {
    let backup = backup_path(path);
    if !backup.is_file() {
        return Ok(());
    }
    fs::copy(&backup, path).map_err(|error| {
        format!(
            "cannot restore {} from {}: {error}",
            path.display(),
            backup.display()
        )
    })?;
    Ok(())
}

fn certificate_not_after(data: &[u8]) -> Result<i64, String> {
    let (_, pem) = parse_x509_pem(data).map_err(|error| format!("cannot parse PEM: {error}"))?;
    let (_, certificate) = X509Certificate::from_der(&pem.contents)
        .map_err(|error| format!("cannot parse: {error}"))?;
    Ok(certificate.validity().not_after.timestamp())
}

fn certificate_point(data: &[u8]) -> Result<Vec<u8>, String> {
    let (_, pem) = parse_x509_pem(data).map_err(|error| format!("cannot parse PEM: {error}"))?;
    let (_, certificate) = X509Certificate::from_der(&pem.contents)
        .map_err(|error| format!("cannot parse: {error}"))?;
    Ok(certificate.public_key().subject_public_key.data.to_vec())
}

fn spki_point(der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der)
        .map_err(|error| format!("cannot parse public key: {error}"))?;
    Ok(spki.subject_public_key.data.to_vec())
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".prev");
    path.with_file_name(name)
}

fn backup(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    let backup = backup_path(path);
    fs::copy(path, &backup)
        .map_err(|error| format!("cannot back up {}: {error}", path.display()))?;
    Ok(())
}

fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(windows)]
    let _ = mode;
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let temp = parent.join(format!(".renew-{}-{}", std::process::id(), sys::entropy()));
    let result = (|| {
        fs::write(&temp, contents)
            .map_err(|error| format!("cannot write {}: {error}", temp.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&temp, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("cannot chmod {}: {error}", temp.display()))?;
        #[cfg(unix)]
        return fs::rename(&temp, path)
            .map_err(|error| format!("cannot install {}: {error}", path.display()));
        #[cfg(windows)]
        {
            // Windows will not rename over an existing file. Replace the
            // destination by copying, then drop the temporary.
            match fs::rename(&temp, path) {
                Ok(()) => Ok(()),
                Err(_) => {
                    fs::copy(&temp, path).map_err(|error| {
                        format!("cannot install {}: {error}", path.display())
                    })?;
                    let _ = fs::remove_file(&temp);
                    Ok(())
                }
            }
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "tethergate-renew-{tag}-{}-{}",
            std::process::id(),
            sys::entropy()
        ));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn self_signed(not_after: (i32, u8, u8)) -> (String, String) {
        let key = KeyPair::generate().expect("key");
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "node-1");
        params.distinguished_name = name;
        params.not_before = rcgen::date_time_ymd(2019, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let certificate = params.self_signed(&key).expect("self signed");
        (certificate.pem(), key.serialize_pem())
    }

    #[test]
    fn detects_certificates_inside_the_renewal_window() {
        let dir = temp_dir("window");
        let (cert_pem, _key) = self_signed((2020, 1, 1));
        let path = dir.join("client.crt");
        fs::write(&path, cert_pem).expect("write");
        assert!(needs_renewal(&path).expect("check"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn accepts_a_fresh_certificate() {
        let dir = temp_dir("fresh");
        let (cert_pem, _key) = self_signed((2099, 1, 1));
        let path = dir.join("client.crt");
        fs::write(&path, cert_pem).expect("write");
        assert!(!needs_renewal(&path).expect("check"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restores_matching_credentials_from_backup() {
        let dir = temp_dir("restore");
        let (cert_pem, key_pem) = self_signed((2099, 1, 1));
        let (_, other_key) = self_signed((2099, 1, 1));
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");
        fs::write(&cert_path, &cert_pem).expect("cert");
        fs::write(&key_path, &key_pem).expect("key");
        fs::write(backup_path(&cert_path), &cert_pem).expect("cert backup");
        fs::write(backup_path(&key_path), &key_pem).expect("key backup");
        fs::write(&key_path, other_key.as_bytes()).expect("broken key");
        assert!(!credentials_match(&cert_path, &key_path).expect("match check"));
        ensure_credentials(&cert_path, &key_path).expect("restore");
        assert!(credentials_match(&cert_path, &key_path).expect("restored match"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_a_certificate_for_another_key() {
        let dir = temp_dir("mismatch");
        let request = create_request("node-1").expect("request");
        let (other_cert, _other_key) = self_signed((2099, 1, 1));
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");
        fs::write(&cert_path, "placeholder").expect("write");
        fs::write(&key_path, request.key_pem.as_bytes()).expect("write");
        let error = install(&cert_path, &key_path, &other_cert, &request).expect_err("must reject");
        assert!(error.contains("does not match"), "{error}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn request_contains_a_csr_and_private_key() {
        let request = create_request("node-1").expect("request");
        assert!(request
            .csr_pem
            .starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(request.key_pem.contains("PRIVATE KEY-----"));
        assert!(!request.request_id.is_empty());
    }
}
