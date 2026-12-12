//! Command execution: policy first, then tripwire, then an argv-only spawn.

#[cfg(unix)]
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::platform;

use tethergate_policy::{evaluate, SAFE_PATH};
use tethergate_tripwire::detect_with;

pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const MIN_TIMEOUT_SECONDS: u64 = 1;
pub const MAX_TIMEOUT_SECONDS: u64 = 300;
#[cfg(unix)]
pub const TRUSTED_BIN_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/lib",
    "/lib32",
    "/lib64",
];
#[cfg(unix)]
const EXEC_ENV: &[(&str, &str)] = &[
    ("PATH", SAFE_PATH),
    ("HOME", "/root"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("TERM", "dumb"),
];
#[cfg(windows)]
const EXEC_ENV: &[(&str, &str)] = &[
    ("PATH", SAFE_PATH),
    ("SystemRoot", r"C:\Windows"),
    ("TEMP", r"C:\Windows\Temp"),
    ("TMP", r"C:\Windows\Temp"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("TERM", "dumb"),
];

enum Resolved {
    Found(PathBuf),
    NotFound,
    Untrusted(String),
}

pub fn execute_command(command: &str, timeout_seconds: u64) -> Value {
    let started = Instant::now();
    let timeout = timeout_seconds.clamp(MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS);

    let platform = platform::detect();
    if platform == platform::Platform::Unknown {
        return json!({
            "allowed": false,
            "reason": "this node platform is not recognised; command execution is disabled",
            "rule": "platform",
            "exit_code": null,
            "stdout": "",
            "stderr": "this node platform is not recognised; command execution is disabled",
            "duration_ms": elapsed_ms(started),
            "timed_out": false,
            "truncated": false,
        });
    }
    if let Some(reason) = platform::denied_on(platform, command) {
        return json!({
            "allowed": false,
            "reason": reason,
            "rule": "platform-protected",
            "exit_code": null,
            "stdout": "",
            "stderr": reason,
            "duration_ms": elapsed_ms(started),
            "timed_out": false,
            "truncated": false,
        });
    }

    let decision = evaluate(command);
    if !decision.allowed {
        return json!({
            "allowed": false,
            "reason": decision.reason,
            "rule": decision.rule,
            "exit_code": null,
            "stdout": "",
            "stderr": decision.reason,
            "duration_ms": elapsed_ms(started),
            "timed_out": false,
            "truncated": false,
        });
    }

    if let Some(reason) = detect_with(command, true, true) {
        return json!({
            "allowed": true,
            "tripwire": true,
            "reason": reason,
            "rule": "tripwire",
            "exit_code": null,
            "stdout": "",
            "stderr": "",
            "duration_ms": elapsed_ms(started),
            "timed_out": false,
            "truncated": false,
        });
    }

    let argv = match shell_words::split(command) {
        Ok(argv) => argv,
        Err(error) => {
            return json!({
                "allowed": false,
                "reason": format!("cannot parse command: {error}"),
                "rule": "parse",
                "exit_code": null,
                "stdout": "",
                "stderr": "",
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            })
        }
    };
    if argv.is_empty() {
        return json!({
            "allowed": false,
            "reason": "empty command",
            "rule": "parse",
            "exit_code": null,
            "stdout": "",
            "stderr": "",
            "duration_ms": elapsed_ms(started),
            "timed_out": false,
            "truncated": false,
        });
    }

    let resolved = match resolve_executable(&argv[0]) {
        Resolved::Found(path) => path,
        Resolved::NotFound => {
            return json!({
                "allowed": true,
                "exit_code": 127,
                "stdout": "",
                "stderr": format!("command not found: {}", argv[0]),
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            })
        }
        Resolved::Untrusted(reason) => {
            return json!({
                "allowed": false,
                "reason": reason,
                "rule": "untrusted-executable",
                "exit_code": null,
                "stdout": "",
                "stderr": reason,
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            })
        }
    };

    let cwd = match create_temp_cwd() {
        Ok(path) => path,
        Err(error) => {
            return json!({
                "allowed": false,
                "reason": error,
                "rule": "spawn-failed",
                "exit_code": null,
                "stdout": "",
                "stderr": "",
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            })
        }
    };

    let result = run_child(&resolved, &argv, &cwd, timeout, started);
    cleanup_temp_cwd(&cwd);
    result
}

fn cleanup_temp_cwd(cwd: &Path) {
    if crate::sys::is_mountpoint(cwd) {
        crate::logging::warn(format!(
            "command left a mount over {}; refusing recursive cleanup",
            cwd.display()
        ));
        return;
    }
    match fs::symlink_metadata(cwd) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let _ = fs::remove_file(cwd);
        }
        Ok(_) => {
            if let Err(error) = fs::remove_dir_all(cwd) {
                if error.kind() != ErrorKind::NotFound {
                    crate::logging::warn(format!(
                        "could not remove temporary command directory {}: {error}",
                        cwd.display()
                    ));
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => crate::logging::warn(format!(
            "could not inspect temporary command directory {}: {error}",
            cwd.display()
        )),
    }
}

#[cfg(unix)]
fn run_child(
    executable: &Path,
    argv: &[String],
    cwd: &Path,
    timeout_seconds: u64,
    started: Instant,
) -> Value {
    let mut command = Command::new(executable);
    // Keep the caller's argv[0]; only the program path is resolved.
    command.arg0(&argv[0]);
    command.args(&argv[1..]);
    command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .process_group(0);
    for (key, value) in EXEC_ENV {
        command.env(key, value);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let code = if error.kind() == ErrorKind::NotFound {
                127
            } else {
                126
            };
            return json!({
                "allowed": true,
                "exit_code": code,
                "stdout": "",
                "stderr": format!("could not execute command: {error}"),
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            });
        }
    };
    let pid = child.id();

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    if let Some(pipe) = stdout.as_ref() {
        crate::sys::set_nonblocking(pipe.as_raw_fd());
    }
    if let Some(pipe) = stderr.as_ref() {
        crate::sys::set_nonblocking(pipe.as_raw_fd());
    }

    let deadline = started + Duration::from_secs(timeout_seconds);
    let kill_deadline = Duration::from_secs(5);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut out_total = 0usize;
    let mut err_total = 0usize;
    let mut out_eof = stdout.is_none();
    let mut err_eof = stderr.is_none();
    let mut status: Option<ExitStatus> = None;
    let mut exited_at: Option<Instant> = None;
    let mut timed_out = false;
    let mut killed_at: Option<Instant> = None;

    loop {
        drain(stdout.as_mut(), &mut out, &mut out_total, &mut out_eof);
        drain(stderr.as_mut(), &mut err, &mut err_total, &mut err_eof);

        if status.is_none() {
            if let Ok(Some(exit)) = child.try_wait() {
                status = Some(exit);
                exited_at = Some(Instant::now());
            }
        }

        if status.is_none() && Instant::now() >= deadline && killed_at.is_none() {
            timed_out = true;
            killed_at = Some(Instant::now());
            crate::sys::kill_process_group(pid);
            for descendant in descendants(pid).into_iter().rev() {
                crate::sys::kill_pid(descendant);
            }
        }

        if status.is_none() {
            if let Some(killed) = killed_at {
                if killed.elapsed() >= kill_deadline {
                    // The child did not reap after SIGKILL; stop waiting. The
                    // init process will reap it eventually.
                    break;
                }
            }
        }

        if status.is_some() {
            if out_eof && err_eof {
                break;
            }
            // A descendant can keep the pipe open after the root exits. Do not
            // wait forever for EOF; report what was collected.
            if exited_at.is_some_and(|at| at.elapsed() >= Duration::from_secs(1)) {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // One final drain catches data that arrived between the last poll and exit.
    drain(stdout.as_mut(), &mut out, &mut out_total, &mut out_eof);
    drain(stderr.as_mut(), &mut err, &mut err_total, &mut err_eof);
    if status.is_none() {
        if let Ok(Some(exit)) = child.try_wait() {
            status = Some(exit);
        }
    }

    let truncated = out_total > MAX_OUTPUT_BYTES || err_total > MAX_OUTPUT_BYTES;
    json!({
        "allowed": true,
        "exit_code": status.and_then(exit_code),
        "stdout": String::from_utf8_lossy(&out),
        "stderr": String::from_utf8_lossy(&err),
        "duration_ms": elapsed_ms(started),
        "timed_out": timed_out,
        "truncated": truncated,
    })
}

#[cfg(windows)]
fn run_child(
    executable: &Path,
    argv: &[String],
    cwd: &Path,
    timeout_seconds: u64,
    started: Instant,
) -> Value {
    use std::os::windows::process::CommandExt;
    // A new process group lets `taskkill /T` reach descendants without
    // signalling the agent's own console group.
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let mut command = Command::new(executable);
    if argv.len() > 1 {
        command.args(&argv[1..]);
    }
    command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .creation_flags(CREATE_NEW_PROCESS_GROUP);
    for (key, value) in EXEC_ENV {
        command.env(key, value);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let code = if error.kind() == ErrorKind::NotFound {
                127
            } else {
                126
            };
            return json!({
                "allowed": true,
                "exit_code": code,
                "stdout": "",
                "stderr": format!("could not execute command: {error}"),
                "duration_ms": elapsed_ms(started),
                "timed_out": false,
                "truncated": false,
            });
        }
    };
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // Blocking reader threads are the simplest correct Windows implementation:
    // the agent's event loop keeps polling the child and can kill the tree on
    // timeout, which closes the pipes and lets the readers finish.
    let out_thread = std::thread::spawn(move || read_limited(stdout));
    let err_thread = std::thread::spawn(move || read_limited(stderr));

    let deadline = started + Duration::from_secs(timeout_seconds);
    let mut status: Option<ExitStatus> = None;
    let mut timed_out = false;
    loop {
        if let Ok(Some(exit)) = child.try_wait() {
            status = Some(exit);
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            crate::sys::kill_process_group(pid);
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let (out, out_total) = out_thread.join().unwrap_or_default();
    let (err, err_total) = err_thread.join().unwrap_or_default();
    let truncated = out_total > MAX_OUTPUT_BYTES || err_total > MAX_OUTPUT_BYTES;
    json!({
        "allowed": true,
        "exit_code": status.and_then(exit_code),
        "stdout": String::from_utf8_lossy(&out),
        "stderr": String::from_utf8_lossy(&err),
        "duration_ms": elapsed_ms(started),
        "timed_out": timed_out,
        "truncated": truncated,
    })
}

/// Read a child pipe into a bounded buffer, returning (captured, total_seen).
#[cfg(windows)]
fn read_limited(pipe: Option<impl Read>) -> (Vec<u8>, usize) {
    let Some(mut pipe) = pipe else {
        return (Vec::new(), 0);
    };
    let mut chunk = [0u8; 65_536];
    let mut sink = Vec::new();
    let mut total = 0usize;
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                total = total.saturating_add(count);
                let room = MAX_OUTPUT_BYTES.saturating_sub(sink.len());
                if room > 0 {
                    sink.extend_from_slice(&chunk[..room.min(count)]);
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (sink, total)
}

#[cfg(unix)]
fn drain(pipe: Option<&mut impl Read>, sink: &mut Vec<u8>, total: &mut usize, eof: &mut bool) {
    let Some(pipe) = pipe else {
        *eof = true;
        return;
    };
    if *eof {
        return;
    }
    let mut chunk = [0u8; 65_536];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => {
                *eof = true;
                break;
            }
            Ok(count) => {
                *total = total.saturating_add(count);
                let room = MAX_OUTPUT_BYTES.saturating_sub(sink.len());
                if room > 0 {
                    let take = room.min(count);
                    sink.extend_from_slice(&chunk[..take]);
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                *eof = true;
                break;
            }
        }
    }
}

#[cfg(unix)]
fn exit_code(status: ExitStatus) -> Option<i32> {
    status
        .code()
        .or_else(|| status.signal().map(|signal| -signal))
}

#[cfg(windows)]
fn exit_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

#[cfg(unix)]
fn resolve_executable(name: &str) -> Resolved {
    let candidate = if name.contains('/') {
        let path = PathBuf::from(name);
        if !path.exists() {
            return Resolved::NotFound;
        }
        path
    } else {
        let mut found = None;
        for root in SAFE_PATH.split(':') {
            let proposed = Path::new(root).join(name);
            if proposed.is_file() {
                found = Some(proposed);
                break;
            }
        }
        match found {
            Some(path) => path,
            None => return Resolved::NotFound,
        }
    };

    let real = match fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(error) => {
            return Resolved::Untrusted(format!("blocked: cannot stat {name:?}: {error}"))
        }
    };
    let metadata = match fs::metadata(&real) {
        Ok(metadata) => metadata,
        Err(error) => {
            return Resolved::Untrusted(format!("blocked: cannot stat {name:?}: {error}"))
        }
    };
    if !metadata.is_file() {
        return Resolved::Untrusted(format!("blocked: {} is not a regular file", real.display()));
    }
    let real_text = real.to_string_lossy();
    let trusted = TRUSTED_BIN_DIRS
        .iter()
        .any(|root| real_text == *root || real_text.starts_with(&format!("{root}/")));
    if !trusted {
        return Resolved::Untrusted(format!(
            "blocked: executable {} is outside trusted system directories",
            real.display()
        ));
    }
    if metadata.uid() != 0 {
        return Resolved::Untrusted(format!("blocked: {} is not root-owned", real.display()));
    }
    if metadata.mode() & 0o022 != 0 {
        return Resolved::Untrusted(format!(
            "blocked: {} is group/world writable",
            real.display()
        ));
    }
    Resolved::Found(real)
}

#[cfg(windows)]
fn resolve_executable(name: &str) -> Resolved {
    // The policy crate owns the Windows trusted-directory list and extension
    // rules; reuse it rather than keeping a second copy in the agent.
    match tethergate_policy::resolve_trusted_executable(name) {
        Ok(path) => Resolved::Found(PathBuf::from(path)),
        Err(error) if error.contains("not found") => Resolved::NotFound,
        Err(error) => Resolved::Untrusted(error),
    }
}

#[cfg(unix)]
fn create_temp_cwd() -> Result<PathBuf, String> {
    for attempt in 0..64u64 {
        let path = PathBuf::from(format!(
            "/tmp/tethergate-exec-{}-{}-{attempt}",
            std::process::id(),
            crate::sys::entropy()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create temporary command directory: {error}"
                ))
            }
        }
    }
    Err("cannot create a unique temporary command directory".to_string())
}

#[cfg(windows)]
fn create_temp_cwd() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    for attempt in 0..64u64 {
        let path = base.join(format!(
            "tethergate-exec-{}-{}-{attempt}",
            std::process::id(),
            crate::sys::entropy()
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create temporary command directory: {error}"
                ))
            }
        }
    }
    Err("cannot create a unique temporary command directory".to_string())
}

/// Read `/proc/*/stat` and return every descendant of `root`, children last.
#[cfg(unix)]
fn descendants(root: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        // After the comm field: state, ppid, pgrp, ...
        let Some(parent) = fields.get(1).and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        children.entry(parent).or_default().push(pid);
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        if let Some(items) = children.get(&parent) {
            for child in items {
                if seen.insert(*child) {
                    found.push(*child);
                    pending.push(*child);
                }
            }
        }
    }
    found
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_denial_is_reported_as_a_result() {
        let result = execute_command("sysupgrade -n", 5);
        assert_eq!(result["allowed"], false);
        assert_eq!(result["rule"], "denied-executable");
        assert!(result["exit_code"].is_null());
        assert!(result["reason"].as_str().unwrap().contains("sysupgrade"));
    }

    #[test]
    fn tripwire_is_reported_after_policy() {
        let result = execute_command("bash -c 'rm -rf /'", 5);
        assert_eq!(result["allowed"], true);
        assert_eq!(result["tripwire"], true);
        assert_eq!(result["rule"], "tripwire");
    }

    #[test]
    fn path_traversal_is_denied_by_policy() {
        let result = execute_command("rm -rf /", 5);
        assert_eq!(result["allowed"], false);
    }

    #[test]
    fn runs_a_benign_command_when_available() {
        if !Path::new("/usr/bin/true").exists() && !Path::new("/bin/true").exists() {
            return;
        }
        let result = execute_command("true", 5);
        assert_eq!(result["allowed"], true);
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["timed_out"], false);
    }

    #[test]
    fn timeout_kills_the_process_group() {
        if !Path::new("/usr/bin/sleep").exists() && !Path::new("/bin/sleep").exists() {
            return;
        }
        let result = execute_command("sleep 5", 1);
        assert_eq!(result["allowed"], true);
        assert_eq!(result["timed_out"], true);
        assert!(result["duration_ms"].as_u64().unwrap_or(0) < 4_000);
    }
}
