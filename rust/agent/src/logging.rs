//! Minimal stderr logger with timestamps. Never pass secrets or file contents.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::sys;

static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn init(verbose: bool) {
    VERBOSE.store(verbose, Ordering::Relaxed);
}

pub fn debug_enabled() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn debug(message: impl AsRef<str>) {
    if debug_enabled() {
        emit("DEBUG", message.as_ref());
    }
}

pub fn info(message: impl AsRef<str>) {
    emit("INFO", message.as_ref());
}

pub fn warn(message: impl AsRef<str>) {
    emit("WARN", message.as_ref());
}

pub fn error(message: impl AsRef<str>) {
    emit("ERROR", message.as_ref());
}

fn emit(level: &str, message: &str) {
    eprintln!(
        "{} {} tethergate-agent: {}",
        sys::timestamp_now(),
        level,
        message
    );
}
