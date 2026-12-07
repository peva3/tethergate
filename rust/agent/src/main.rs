#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("version") => {
            println!("tethergate-agent {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("policy-check") => {
            let command = args.get(1).cloned().unwrap_or_default();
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
        _ => {
            eprintln!("usage: tethergate-agent <version|policy-check COMMAND>");
            ExitCode::from(2)
        }
    }
}
