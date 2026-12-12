#![deny(unsafe_op_in_unsafe_fn)]

mod agent;
mod config;
mod exec;
mod facts;
mod files;
mod logging;
mod platform;
mod renewal;
mod sys;
mod tls;
mod update;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("version") | Some("--version") | Some("-V") => {
            println!("tethergate-agent {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("policy-check") => run_policy_check(&args[1..]),
        Some("run") => run_agent(&args[1..]),
        Some("status") => run_status(&args[1..]),
        Some("doctor") => run_doctor(&args[1..]),
        Some("enroll-csr") => run_enroll_csr(&args[1..]),
        _ => {
            eprintln!(
                "usage: tethergate-agent <run|status|doctor [--config PATH] | enroll-csr --dir DIR --node-id UUID | version | policy-check COMMAND>"
            );
            ExitCode::from(2)
        }
    }
}

/// Generate the key and CSR used by the Windows installer. The installer posts
/// the CSR to the enrollment endpoint and lets the server issue the certificate;
/// keeping key generation inside the agent avoids requiring OpenSSL on Windows.
fn run_enroll_csr(args: &[String]) -> ExitCode {
    let mut directory = None;
    let mut node_id = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dir" => {
                index += 1;
                directory = args.get(index).cloned();
            }
            "--node-id" => {
                index += 1;
                node_id = args.get(index).cloned();
            }
            other => {
                eprintln!("enroll-csr: unknown argument {other:?}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }
    let (Some(directory), Some(node_id)) = (directory, node_id) else {
        eprintln!("usage: tethergate-agent enroll-csr --dir DIR --node-id UUID");
        return ExitCode::from(2);
    };
    let request = match renewal::create_request(&node_id) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("enroll-csr: {error}");
            return ExitCode::FAILURE;
        }
    };
    let directory = PathBuf::from(directory);
    if let Err(error) = fs::create_dir_all(&directory) {
        eprintln!("enroll-csr: cannot create {}: {error}", directory.display());
        return ExitCode::FAILURE;
    }
    let key_path = directory.join("key.pem");
    let csr_path = directory.join("csr.pem");
    if let Err(error) = fs::write(&key_path, request.key_pem.as_bytes()) {
        eprintln!("enroll-csr: cannot write {}: {error}", key_path.display());
        return ExitCode::FAILURE;
    }
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(error) = fs::write(&csr_path, request.csr_pem.as_bytes()) {
        eprintln!("enroll-csr: cannot write {}: {error}", csr_path.display());
        return ExitCode::FAILURE;
    }
    println!("{}", csr_path.display());
    ExitCode::SUCCESS
}

fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        return config::default_config_path();
    }
    let system = PathBuf::from(config::DEFAULT_CONFIG_PATH);
    if system.exists() {
        return system;
    }
    let busybox = update::home().join("etc/agent.json");
    if busybox.exists() || !std::path::Path::new("/run/systemd/system").is_dir() {
        return busybox;
    }
    system
}

fn config_path_from(args: &[String]) -> Result<PathBuf, String> {
    let mut path = default_config_path();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("--config requires a path".to_string());
                };
                path = PathBuf::from(value);
            }
            other if other.starts_with("--config=") => {
                path = PathBuf::from(&other["--config=".len()..]);
            }
            other => return Err(format!("unknown option: {other}")),
        }
        index += 1;
    }
    Ok(path)
}

fn supervisor_name() -> &'static str {
    if cfg!(windows) {
        return "windows-task";
    }
    if std::path::Path::new("/run/systemd/system").is_dir() {
        "systemd"
    } else {
        "busybox"
    }
}

#[cfg(windows)]
fn windows_task_installed() -> bool {
    std::process::Command::new("schtasks")
        .args(["/Query", "/TN", "TethergateAgent"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn windows_task_installed() -> bool {
    false
}

fn run_status(args: &[String]) -> ExitCode {
    let path = match config_path_from(args) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let loaded = config::load(&path);
    let binary = update::binary_path();
    let report = match &loaded {
        Ok(config) => serde_json::json!({
            "config": path,
            "config_loaded": true,
            "node_name": config.node_name,
            "node_id": config.node_id,
            "server_host": config.server_host,
            "server_port": config.server_port,
            "supervisor": supervisor_name(),
            "platform": platform::detect().name(),
            "agent_home": update::home(),
            "binary": binary,
            "binary_present": binary.is_file(),
            "agent_version": env!("CARGO_PKG_VERSION"),
        }),
        Err(error) => serde_json::json!({
            "config": path,
            "config_loaded": false,
            "error": error,
            "supervisor": supervisor_name(),
            "platform": platform::detect().name(),
            "agent_home": update::home(),
            "binary": binary,
            "binary_present": binary.is_file(),
            "agent_version": env!("CARGO_PKG_VERSION"),
        }),
    };
    println!("{report}");
    if loaded.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_doctor(args: &[String]) -> ExitCode {
    let path = match config_path_from(args) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let mut failures = 0;
    let mut check = |name: &str, ok: bool, detail: String| {
        if ok {
            println!("ok    {name}: {detail}");
        } else {
            failures += 1;
            println!("FAIL  {name}: {detail}");
        }
    };
    check(
        "root",
        sys::running_as_root(),
        if cfg!(windows) {
            "agent must run with administrator rights to execute commands".to_string()
        } else {
            "agent must run as root to execute commands".to_string()
        },
    );
    let loaded = config::load(&path);
    check(
        "config",
        loaded.is_ok(),
        match &loaded {
            Ok(config) => format!("{} ({})", path.display(), config.node_name),
            Err(error) => error.clone(),
        },
    );
    let binary = update::binary_path();
    check("binary", binary.is_file(), format!("{}", binary.display()));
    let supervisor_ok = if cfg!(windows) {
        windows_task_installed()
    } else {
        supervisor_name() == "systemd" || std::path::Path::new("/etc/init.d/rcS").exists()
    };
    check(
        "supervisor",
        supervisor_ok,
        format!("detected {}", supervisor_name()),
    );
    check(
        "clock",
        sys::unix_now() > 1_700_000_000,
        format!("unix time {}", sys::unix_now()),
    );
    if platform::detect() == platform::Platform::BuildrootKvm {
        check(
            "persistence",
            std::path::Path::new("/userdata").is_dir(),
            "/userdata partition".to_string(),
        );
    }
    if let Ok(config) = &loaded {
        let endpoint = format!("{}:{}", config.server_host, config.server_port);
        let reachable = (|| {
            use std::net::ToSocketAddrs;
            use std::time::Duration;
            let address = endpoint.to_socket_addrs().ok()?.next()?;
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3)).ok()
        })()
        .is_some();
        check("server", reachable, endpoint);
        check(
            "cert",
            config.cert_file.is_file(),
            format!("{}", config.cert_file.display()),
        );
        check(
            "key",
            config.key_file.is_file(),
            format!("{}", config.key_file.display()),
        );
        check(
            "ca",
            config.ca_file.is_file(),
            format!("{}", config.ca_file.display()),
        );
    }
    if failures == 0 {
        println!("doctor: all checks passed");
        ExitCode::SUCCESS
    } else {
        println!("doctor: {failures} check(s) failed");
        ExitCode::from(1)
    }
}

fn run_policy_check(args: &[String]) -> ExitCode {
    let command = args.join(" ");
    let decision = tethergate_policy::evaluate(&command);
    let tripwire = tethergate_tripwire::detect(&command);
    println!(
        "{}",
        serde_json::json!({
            "allowed": decision.allowed,
            "rule": decision.rule,
            "reason": decision.reason,
            "tripwire": tripwire,
        })
    );
    ExitCode::SUCCESS
}

fn run_agent(args: &[String]) -> ExitCode {
    sys::apply_resource_limits();
    let mut config_path = default_config_path();
    let mut verbose = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--config requires a path");
                    return ExitCode::from(2);
                };
                config_path = PathBuf::from(value);
            }
            "--verbose" => verbose = true,
            "--foreground" => {}
            other if other.starts_with("--config=") => {
                config_path = PathBuf::from(&other["--config=".len()..]);
            }
            other => {
                eprintln!("unknown run option: {other}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }

    logging::init(verbose);
    sys::install_stop_handlers();
    let config = match config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            logging::error(error);
            return ExitCode::from(2);
        }
    };
    logging::info(format!(
        "tethergate-agent {} starting for node {}",
        env!("CARGO_PKG_VERSION"),
        config.node_name
    ));
    agent::run(&config);
    ExitCode::SUCCESS
}
