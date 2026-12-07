//! Blocking mutual-TLS transport for the NDJSON protocol.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use tethergate_proto::{decode_line, encode, ProtocolError, MAX_LINE_BYTES};

use crate::config::Config;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const READ_POLL_TIMEOUT: Duration = Duration::from_secs(1);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;

pub struct Connection {
    stream: StreamOwned<ClientConnection, TcpStream>,
    buffer: Vec<u8>,
}

impl Connection {
    pub fn connect(config: &Config) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        for certificate in load_certificates(&config.ca_file)? {
            roots
                .add(certificate)
                .map_err(|error| format!("cannot add CA certificate: {error}"))?;
        }
        if roots.is_empty() {
            return Err("CA file did not contain a certificate".to_string());
        }
        let client_certificates = load_certificates(&config.cert_file)?;
        if client_certificates.is_empty() {
            return Err("client certificate file did not contain a certificate".to_string());
        }
        let client_key = load_private_key(&config.key_file)?;

        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls_config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .map_err(|error| format!("cannot configure TLS versions: {error}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certificates, client_key)
            .map_err(|error| format!("cannot configure client certificate: {error}"))?;

        let server_name = server_name(&config.server_name)?;
        let mut socket = connect_tcp(&config.server_host, config.server_port)?;
        socket
            .set_nodelay(true)
            .map_err(|error| format!("cannot configure socket: {error}"))?;
        socket
            .set_read_timeout(Some(READ_POLL_TIMEOUT))
            .map_err(|error| format!("cannot configure read timeout: {error}"))?;
        socket
            .set_write_timeout(Some(READ_POLL_TIMEOUT))
            .map_err(|error| format!("cannot configure write timeout: {error}"))?;

        let mut connection = ClientConnection::new(Arc::new(tls_config), server_name)
            .map_err(|error| format!("cannot create TLS session: {error}"))?;
        let started = Instant::now();
        while connection.is_handshaking() {
            if started.elapsed() >= HANDSHAKE_TIMEOUT {
                return Err("TLS handshake timed out".to_string());
            }
            match connection.complete_io(&mut socket) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("TLS handshake failed: {error}")),
            }
        }

        socket
            .set_read_timeout(Some(READ_POLL_TIMEOUT))
            .map_err(|error| format!("cannot configure read timeout: {error}"))?;
        socket
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(|error| format!("cannot configure write timeout: {error}"))?;
        Ok(Self {
            stream: StreamOwned::new(connection, socket),
            buffer: Vec::new(),
        })
    }

    pub fn send(&mut self, message: &Value) -> Result<(), String> {
        let bytes = encode(message).map_err(|error| format!("cannot encode message: {error}"))?;
        self.write_bytes(&bytes)
    }

    /// Encode a result, halving output if the JSON line would exceed the
    /// protocol limit. Mirrors the Python agent's shrink-on-too-large loop.
    pub fn send_bounded(&mut self, mut message: Value) -> Result<(), String> {
        loop {
            match encode(&message) {
                Ok(bytes) => return self.write_bytes(&bytes),
                Err(ProtocolError::TooLarge) => {
                    let stdout = message
                        .get("stdout")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let stderr = message
                        .get("stderr")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if stdout.is_empty() && stderr.is_empty() {
                        return Err("outbound message is too large".to_string());
                    }
                    message["stdout"] = Value::String(half(&stdout));
                    message["stderr"] = Value::String(half(&stderr));
                    message["truncated"] = Value::Bool(true);
                }
                Err(error) => return Err(format!("cannot encode message: {error}")),
            }
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|error| format!("write failed: {error}"))?;
        self.stream
            .flush()
            .map_err(|error| format!("flush failed: {error}"))
    }

    /// Return one complete message if one is available. `Ok(None)` means the
    /// poll timeout elapsed without a complete line.
    pub fn poll_message(&mut self) -> Result<Option<Value>, String> {
        if let Some(message) = take_line(&mut self.buffer)
            .map_err(|error| format!("invalid inbound message: {error}"))?
        {
            return Ok(Some(message));
        }
        if self.buffer.len() > MAX_LINE_BYTES {
            return Err("inbound line exceeds the size limit".to_string());
        }
        let mut chunk = [0u8; 65_536];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("server closed the connection".to_string()),
                Ok(count) => {
                    self.buffer.extend_from_slice(&chunk[..count]);
                    if self.buffer.len() > MAX_BUFFER_BYTES {
                        return Err("inbound buffer exceeds the size limit".to_string());
                    }
                    return take_line(&mut self.buffer)
                        .map_err(|error| format!("invalid inbound message: {error}"));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(format!("read failed: {error}")),
            }
        }
    }
}

fn half(value: &str) -> String {
    let count = value.chars().count();
    value.chars().take(count / 2).collect()
}

fn take_line(buffer: &mut Vec<u8>) -> Result<Option<Value>, ProtocolError> {
    while let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
        let line: Vec<u8> = buffer.drain(..=position).collect();
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        return decode_line(&line).map(Some);
    }
    if buffer.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    Ok(None)
}

fn load_certificates(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let data =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut reader = BufReader::new(io::Cursor::new(data));
    let certificates: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?;
    Ok(certificates)
}

fn load_private_key(path: &std::path::Path) -> Result<PrivateKeyDer<'static>, String> {
    let data =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut reader = BufReader::new(io::Cursor::new(data));
    rustls_pemfile::private_key(&mut reader)
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?
        .ok_or_else(|| format!("no private key found in {}", path.display()))
}

fn server_name(value: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(value.to_string())
        .map_err(|_| format!("server_name is not a valid DNS name: {value}"))
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {host}:{port}: {error}"))?
        .collect();
    if addresses.is_empty() {
        return Err(format!("cannot resolve {host}:{port}"));
    }
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut last_error = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(format!(
        "cannot connect to {host}:{port}: {}",
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}
