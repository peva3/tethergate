//! Connection lifecycle, handshake, heartbeat, and message dispatch.

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::config::Config;
use crate::update::UpdateReceiver;
use crate::{exec, facts, files, logging, renewal, sys, tls, update};

const PROTOCOL_VERSION: u64 = 1;
const HELLO_TIMEOUT: Duration = Duration::from_secs(20);

struct RenewalState {
    request: Option<renewal::Request>,
    sent_at: Option<Instant>,
    next_check: Instant,
}

impl RenewalState {
    fn new() -> Self {
        Self {
            request: None,
            sent_at: None,
            next_check: Instant::now(),
        }
    }

    fn clear(&mut self, retry: Duration) {
        self.request = None;
        self.sent_at = None;
        self.next_check = Instant::now() + retry;
    }
}

pub fn run(config: &Config) {
    match renewal::ensure_credentials(&config.cert_file, &config.key_file) {
        Ok(()) => logging::info("certificate and private key match"),
        Err(error) => {
            logging::error(format!("credential check failed: {error}"));
            return;
        }
    }
    let mut backoff = 1.0f64;
    let busy = Arc::new(AtomicBool::new(false));
    while !sys::stop_requested() {
        match run_session(config, &busy) {
            Ok(()) => {
                logging::info("session ended");
                backoff = 1.0;
            }
            Err(error) => {
                logging::warn(format!("connection failed: {error}"));
            }
        }
        if sys::stop_requested() {
            break;
        }
        let jitter = 0.75 + (sys::entropy() % 1_001) as f64 / 1_000.0 * 0.5;
        let delay = (backoff * jitter).min(60.0);
        logging::info(format!("reconnecting in {delay:.1}s"));
        sleep_interruptible(Duration::from_secs_f64(delay));
        backoff = (backoff * 2.0).min(60.0);
    }
    logging::info("shutting down");
}

fn run_session(config: &Config, busy: &Arc<AtomicBool>) -> Result<(), String> {
    logging::info(format!(
        "connecting to {}:{}",
        config.server_host, config.server_port
    ));
    let mut connection = tls::Connection::connect(config)?;

    let hello = json!({
        "type": "hello",
        "protocol_version": PROTOCOL_VERSION,
        "node_id": config.node_id,
        "node_name": config.node_name,
        "hostname": sys::hostname().unwrap_or_default(),
        "agent_version": env!("CARGO_PKG_VERSION"),
        "agent_bundle": "",
        "runtime": "rust",
        "csr_renewal": true,
        "facts": facts::collect(),
    });
    logging::debug(format!("sending hello for node {}", config.node_name));
    connection.send(&hello)?;

    let deadline = Instant::now() + HELLO_TIMEOUT;
    let ack = loop {
        if let Some(message) = connection.poll_message()? {
            break message;
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for hello_ack".to_string());
        }
        if sys::stop_requested() {
            return Ok(());
        }
    };

    match ack.get("type").and_then(Value::as_str) {
        Some("error") => {
            let error = ack
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("server rejected the connection");
            return Err(format!("server rejected the connection: {error}"));
        }
        Some("hello_ack") => {}
        Some(other) => {
            return Err(format!("unexpected handshake response: {other}"));
        }
        None => return Err("handshake response has no type".to_string()),
    }
    if ack.get("node_id").and_then(Value::as_str) != Some(config.node_id.as_str()) {
        return Err("server acknowledged a different node id".to_string());
    }
    if let Some(version) = ack.get("protocol_version").and_then(Value::as_u64) {
        if version != PROTOCOL_VERSION {
            return Err(format!(
                "server protocol version {version} is not supported"
            ));
        }
    }
    if let Some(certificate) = ack.get("renewed_certificate").and_then(Value::as_str) {
        if !certificate.trim().is_empty() {
            match install_certificate(&config.cert_file, certificate) {
                Ok(()) => logging::info("installed renewed client certificate"),
                Err(error) => logging::warn(format!(
                    "could not install renewed client certificate: {error}"
                )),
            }
        }
    }
    logging::info(format!(
        "connected to server {}",
        ack.get("server_version")
            .and_then(Value::as_str)
            .unwrap_or("?")
    ));

    let connection = Arc::new(Mutex::new(connection));
    let heartbeat = Duration::from_secs(config.heartbeat_seconds);
    let mut next_heartbeat = Instant::now() + heartbeat;
    let mut renewal_state = RenewalState::new();
    let mut update_state: Option<UpdateReceiver> = None;

    loop {
        if sys::stop_requested() {
            return Ok(());
        }
        let message = {
            let mut guard = connection
                .lock()
                .map_err(|_| "connection lock poisoned".to_string())?;
            guard.poll_message()?
        };
        if let Some(message) = message {
            if handle_message(
                config,
                &connection,
                busy,
                &mut renewal_state,
                &mut update_state,
                message,
            )? {
                return Err("certificate rotated; reconnecting".to_string());
            }
        }
        if sys::stop_requested() {
            return Ok(());
        }
        if update_state.is_none() {
            renewal_tick(config, &connection, &mut renewal_state)?;
        }
        if Instant::now() >= next_heartbeat {
            let beat = json!({
                "type": "heartbeat",
                "ts": sys::unix_now(),
                "facts": facts::collect(),
            });
            send(&connection, &beat)?;
            next_heartbeat = Instant::now() + heartbeat;
        }
    }
}

fn handle_message(
    config: &Config,
    connection: &Arc<Mutex<tls::Connection>>,
    busy: &Arc<AtomicBool>,
    renewal_state: &mut RenewalState,
    update_state: &mut Option<UpdateReceiver>,
    message: Value,
) -> Result<bool, String> {
    let kind = message.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "ping" => {
            send(connection, &json!({"type": "pong", "ts": sys::unix_now()}))?;
        }
        "exec" => handle_exec(connection, busy, message)?,
        "file_get" | "file_put" => handle_file(connection, message)?,
        "update_begin" => {
            if busy.load(Ordering::SeqCst) {
                logging::warn("refusing agent update because the node is busy");
                send(
                    connection,
                    &json!({
                        "type": "update_result",
                        "request_id": string_field(&message, "request_id"),
                        "update_ok": false,
                        "error": "node is busy with a command",
                    }),
                )?;
                return Ok(false);
            }
            if let Some(receiver) = update_state.take() {
                receiver.discard();
            }
            match UpdateReceiver::start(&message) {
                Ok(receiver) => {
                    logging::info(format!("receiving agent update {}", receiver.version()));
                    *update_state = Some(receiver);
                }
                Err(error) => {
                    logging::warn(format!("agent update refused: {error}"));
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": string_field(&message, "request_id"),
                            "update_ok": false,
                            "error": error,
                        }),
                    )?;
                }
            }
        }
        "update_chunk" => {
            let failure = match update_state.as_mut() {
                Some(receiver) => receiver.chunk(&message).err(),
                None => Some("update chunk arrived without a begin message".to_string()),
            };
            if let Some(error) = failure {
                let request_id = string_field(&message, "request_id");
                if let Some(receiver) = update_state.take() {
                    receiver.discard();
                }
                logging::warn(format!("agent update failed: {error}"));
                send(
                    connection,
                    &json!({
                        "type": "update_result",
                        "request_id": request_id,
                        "update_ok": false,
                        "error": error,
                    }),
                )?;
            }
        }
        "update_end" => {
            let Some(receiver) = update_state.take() else {
                return Err("update end arrived without a begin message".to_string());
            };
            let request_id = string_field(&message, "request_id");
            let version = receiver.version().to_string();
            let signature = receiver.signature().map(<[u8]>::to_vec);
            let staged = match receiver.finish() {
                Ok(staged) => staged,
                Err(error) => {
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": false,
                            "error": error,
                        }),
                    )?;
                    return Ok(false);
                }
            };
            if let Some(key) = &config.update_public_key {
                let verdict = match signature.as_deref() {
                    Some(signature) => update::verify_signature(&staged, signature, key),
                    None => {
                        Err("update is not signed but this node pins a signing key".to_string())
                    }
                };
                if let Err(error) = verdict {
                    let _ = std::fs::remove_file(&staged);
                    logging::warn(format!("agent update rejected: {error}"));
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": false,
                            "error": error,
                        }),
                    )?;
                    return Ok(false);
                }
            }
            match update::install_staged(&staged) {
                Ok(()) => {
                    logging::info(format!("agent update installed: {version}"));
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": true,
                            "version": version,
                        }),
                    )?;
                    sys::request_stop();
                }
                Err(error) => {
                    let _ = std::fs::remove_file(&staged);
                    logging::warn(format!("agent update failed: {error}"));
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": false,
                            "error": error,
                        }),
                    )?;
                }
            }
        }
        "update_agent" => {
            let request_id = string_field(&message, "request_id");
            logging::warn("refusing single-message update; use the chunked update path");
            send(
                connection,
                &json!({
                    "type": "update_result",
                    "request_id": request_id,
                    "update_ok": false,
                    "error": "single-message agent updates are not supported; use the chunked update path",
                }),
            )?;
        }
        "rollback_agent" => {
            let request_id = string_field(&message, "request_id");
            if busy.load(Ordering::SeqCst) {
                logging::warn("refusing agent rollback because the node is busy");
                send(
                    connection,
                    &json!({
                        "type": "update_result",
                        "request_id": request_id,
                        "update_ok": false,
                        "error": "node is busy with a command",
                    }),
                )?;
                return Ok(false);
            }
            match update::rollback() {
                Ok(version) => {
                    logging::info("agent rollback installed");
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": true,
                            "version": version,
                        }),
                    )?;
                    sys::request_stop();
                }
                Err(error) => {
                    logging::warn(format!("agent rollback failed: {error}"));
                    send(
                        connection,
                        &json!({
                            "type": "update_result",
                            "request_id": request_id,
                            "update_ok": false,
                            "error": error,
                        }),
                    )?;
                }
            }
        }
        "uninstall" => {
            let request_id = string_field(&message, "request_id");
            if busy.load(Ordering::SeqCst) {
                logging::warn("refusing uninstall because the node is busy");
                send(
                    connection,
                    &json!({
                        "type": "uninstall_result",
                        "request_id": request_id,
                        "uninstall_ok": false,
                        "error": "node is busy with a command",
                    }),
                )?;
                return Ok(false);
            }
            match update::schedule_uninstall(std::process::id()) {
                Ok(()) => {
                    logging::info("agent uninstall scheduled");
                    send(
                        connection,
                        &json!({
                            "type": "uninstall_result",
                            "request_id": request_id,
                            "uninstall_ok": true,
                        }),
                    )?;
                    sys::request_stop();
                }
                Err(error) => {
                    logging::warn(format!("agent uninstall failed: {error}"));
                    send(
                        connection,
                        &json!({
                            "type": "uninstall_result",
                            "request_id": request_id,
                            "uninstall_ok": false,
                            "error": error,
                        }),
                    )?;
                }
            }
        }
        "renew_cert_result" => {
            if handle_renewal_result(config, renewal_state, &message) {
                return Ok(true);
            }
        }
        other => logging::debug(format!("ignoring message type {other}")),
    }
    Ok(false)
}

fn renewal_tick(
    config: &Config,
    connection: &Arc<Mutex<tls::Connection>>,
    state: &mut RenewalState,
) -> Result<(), String> {
    if let Some(sent) = state.sent_at {
        if sent.elapsed() > renewal::REQUEST_TIMEOUT {
            logging::warn("certificate renewal timed out");
            state.clear(Duration::from_secs(3600));
        }
        return Ok(());
    }
    if Instant::now() < state.next_check {
        return Ok(());
    }
    state.next_check = Instant::now() + renewal::CHECK_INTERVAL;
    match renewal::needs_renewal(&config.cert_file) {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(error) => {
            logging::warn(format!("cannot check certificate expiry: {error}"));
            return Ok(());
        }
    }
    match renewal::create_request(&config.node_id) {
        Ok(request) => {
            let message = json!({
                "type": "renew_cert",
                "request_id": request.request_id,
                "csr": request.csr_pem,
            });
            logging::info("requesting client certificate rotation");
            state.request = Some(request);
            state.sent_at = Some(Instant::now());
            if let Err(error) = send(connection, &message) {
                logging::warn(format!("cannot send renewal request: {error}"));
                state.clear(Duration::from_secs(3600));
            }
        }
        Err(error) => {
            logging::warn(format!("cannot create renewal request: {error}"));
            state.clear(Duration::from_secs(3600));
        }
    }
    Ok(())
}

fn handle_renewal_result(config: &Config, state: &mut RenewalState, message: &Value) -> bool {
    let Some(request) = state.request.take() else {
        logging::debug("ignoring unsolicited renew_cert_result");
        return false;
    };
    if message.get("request_id").and_then(Value::as_str) != Some(request.request_id.as_str()) {
        state.request = Some(request);
        return false;
    }
    if message.get("ok") != Some(&Value::Bool(true)) {
        logging::warn(format!(
            "server rejected certificate renewal: {}",
            message
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        ));
        state.clear(Duration::from_secs(3600));
        return false;
    }
    let Some(certificate) = message.get("certificate").and_then(Value::as_str) else {
        logging::warn("server sent an invalid renewal response");
        state.clear(Duration::from_secs(3600));
        return false;
    };
    match renewal::install(&config.cert_file, &config.key_file, certificate, &request) {
        Ok(()) => {
            logging::info("installed rotated client certificate and key");
            state.clear(Duration::from_secs(3600));
            true
        }
        Err(error) => {
            logging::warn(format!("cannot install rotated certificate: {error}"));
            state.clear(Duration::from_secs(3600));
            false
        }
    }
}

fn handle_exec(
    connection: &Arc<Mutex<tls::Connection>>,
    busy: &Arc<AtomicBool>,
    message: Value,
) -> Result<(), String> {
    let request_id = string_field(&message, "request_id");
    if request_id.is_empty() {
        return Ok(());
    }
    let command = string_field(&message, "command");
    let timeout = message
        .get("timeout_seconds")
        .or_else(|| message.get("timeout"))
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .clamp(exec::MIN_TIMEOUT_SECONDS, exec::MAX_TIMEOUT_SECONDS);

    if busy.swap(true, Ordering::SeqCst) {
        logging::warn("rejecting exec because the node is busy");
        let result = json!({
            "type": "result",
            "request_id": request_id,
            "allowed": false,
            "exit_code": null,
            "stdout": "",
            "stderr": "node is busy with another command",
            "duration_ms": 0,
            "timed_out": false,
            "truncated": false,
        });
        send(connection, &result)?;
        return Ok(());
    }

    let worker_connection = Arc::clone(connection);
    let worker_busy = Arc::clone(busy);
    let worker = std::thread::Builder::new()
        .name(format!("exec-{}", short_id(&request_id)))
        .spawn(move || {
            let mut result = exec::execute_command(&command, timeout);
            if let Some(object) = result.as_object_mut() {
                object.insert("type".to_string(), Value::String("result".to_string()));
                object.insert("request_id".to_string(), Value::String(request_id));
            }
            let outcome = match worker_connection.lock() {
                Ok(mut guard) => guard.send_bounded(result),
                Err(_) => Err("connection lock poisoned".to_string()),
            };
            if let Err(error) = outcome {
                logging::warn(format!("could not send command result: {error}"));
            }
            worker_busy.store(false, Ordering::SeqCst);
        });
    if let Err(error) = worker {
        busy.store(false, Ordering::SeqCst);
        return Err(format!("cannot start command worker: {error}"));
    }
    Ok(())
}

fn handle_file(connection: &Arc<Mutex<tls::Connection>>, message: Value) -> Result<(), String> {
    let request_id = string_field(&message, "request_id");
    if request_id.is_empty() {
        return Ok(());
    }
    let path = string_field(&message, "path");
    let kind = message.get("type").and_then(Value::as_str).unwrap_or("");
    let result = if kind == "file_get" {
        files::read_file(&path)
    } else {
        let content = string_field(&message, "content");
        let sha256 = string_field(&message, "sha256");
        let mode = message
            .get("mode")
            .and_then(Value::as_u64)
            .map(|value| value.min(0o1000) as u32)
            .unwrap_or(0o644);
        files::write_file(&path, &content, &sha256, mode)
    };

    let mut result = match result {
        Ok(value) => value,
        Err(error) => {
            logging::warn(format!("file transfer {kind} failed: {error}"));
            json!({"ok": false, "error": error})
        }
    };
    if let Some(object) = result.as_object_mut() {
        object.insert("type".to_string(), Value::String("result".to_string()));
        object.insert("request_id".to_string(), Value::String(request_id));
    }
    send(connection, &result)
}

fn send(connection: &Arc<Mutex<tls::Connection>>, message: &Value) -> Result<(), String> {
    let mut guard = connection
        .lock()
        .map_err(|_| "connection lock poisoned".to_string())?;
    guard.send(message)
}

fn string_field(message: &Value, key: &str) -> String {
    message
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn short_id(value: &str) -> String {
    value.chars().take(8).collect()
}

fn sleep_interruptible(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !sys::stop_requested() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn install_certificate(path: &std::path::Path, pem: &str) -> Result<(), String> {
    let body = pem.trim();
    if !body.starts_with("-----BEGIN CERTIFICATE-----")
        || !body.ends_with("-----END CERTIFICATE-----")
    {
        return Err("server sent an invalid certificate".to_string());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "certificate path has no parent".to_string())?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let temp = parent.join(format!(".cert-{}-{}", std::process::id(), sys::entropy()));
    fs::write(&temp, format!("{body}\n"))
        .map_err(|error| format!("cannot write temporary certificate: {error}"))?;
    #[cfg(windows)]
    let result = {
        // Windows rename refuses to overwrite, including a certificate that is
        // being renewed. Remove the old file first; the new one is already
        // written and fsync'd in the same directory.
        if path.exists() {
            fs::remove_file(path)
                .map_err(|error| format!("cannot replace certificate: {error}"))?;
        }
        fs::rename(&temp, path).map_err(|error| format!("cannot install certificate: {error}"))
    };
    #[cfg(unix)]
    let result =
        fs::rename(&temp, path).map_err(|error| format!("cannot install certificate: {error}"));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
