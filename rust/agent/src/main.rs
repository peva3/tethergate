#![deny(unsafe_op_in_unsafe_fn)]

mod agent;
mod config;
mod exec;
mod facts;
mod files;
mod logging;
mod renewal;
mod sys;
mod tls;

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
        _ => {
            eprintln!(
                "usage: tethergate-agent <run [--config PATH] [--verbose] | version | policy-check COMMAND>"
            );
            ExitCode::from(2)
        }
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
    let mut config_path = PathBuf::from(config::DEFAULT_CONFIG_PATH);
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
