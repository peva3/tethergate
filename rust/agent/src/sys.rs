//! Small OS helpers. Everything unsafe lives here or in a documented block.

#[cfg(unix)]
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_signum: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

#[cfg(windows)]
unsafe extern "system" fn handle_ctrl(_ctrl_type: u32) -> i32 {
    STOP.store(true, Ordering::SeqCst);
    1
}

/// Install SIGINT/SIGTERM (Unix) or console-control (Windows) handlers that
/// request a clean shutdown.
#[cfg(unix)]
pub fn install_stop_handlers() {
    // SAFETY: `handle_signal` only performs an atomic store, which is
    // async-signal-safe. The handler addresses live for the process lifetime.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(windows)]
pub fn install_stop_handlers() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    // SAFETY: the handler has the signature the console API expects and only
    // performs an atomic store.
    unsafe {
        SetConsoleCtrlHandler(Some(handle_ctrl), 1);
    }
}

pub fn request_stop() {
    STOP.store(true, Ordering::SeqCst);
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

#[cfg(unix)]
pub fn running_as_root() -> bool {
    // SAFETY: geteuid(2) has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn running_as_root() -> bool {
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

    // SAFETY: IsUserAnAdmin has no preconditions and only inspects the current
    // process token.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Lower process resource limits before any command can run: no core dumps
/// (which would capture key material), a bounded file size, and caps on file
/// descriptors and processes. Errors are ignored because the same limits are
/// also set by the systemd unit or the BusyBox supervisor.
#[cfg(unix)]
pub fn apply_resource_limits() {
    // `RLIMIT_*` is `u32` on glibc and `i32` on musl, so take `i64` and cast
    // back at the call site.
    fn limit(resource: i64, value: libc::rlim_t) {
        let limits = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: setrlimit only reads the provided struct.
        unsafe {
            libc::setrlimit(resource as _, &limits);
        }
    }
    limit(libc::RLIMIT_CORE as i64, 0);
    limit(libc::RLIMIT_FSIZE as i64, 256 * 1024 * 1024);
    limit(libc::RLIMIT_NOFILE as i64, 1024);
    limit(libc::RLIMIT_NPROC as i64, 512);
}

/// Windows has no equivalent of POSIX rlimits. Job objects would be the
/// equivalent, but they need per-command handles and add no protection for the
/// agent itself. Keep the call site uniform and document the gap.
#[cfg(windows)]
pub fn apply_resource_limits() {}

/// True when `path` is a mount point. Used before deleting a command's
/// temporary working directory: a command must not be able to trick the agent
/// into recursively deleting a filesystem it mounted there.
#[cfg(unix)]
pub fn is_mountpoint(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    if let Ok(contents) = std::fs::read_to_string("/proc/self/mountinfo") {
        let wanted = path.to_string_lossy();
        for line in contents.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // mountinfo: id parent major:minor root mountpoint ...
            if fields.get(4).copied() == Some(wanted.as_ref()) {
                return true;
            }
        }
    }
    let (Ok(metadata), Some(parent)) = (std::fs::metadata(path), path.parent()) else {
        return false;
    };
    let Ok(parent_metadata) = std::fs::metadata(parent) else {
        return false;
    };
    metadata.dev() != parent_metadata.dev()
}

/// On Windows a drive root, or any reparse point (junction/symlink), is never a
/// safe target for recursive deletion.
#[cfg(windows)]
pub fn is_mountpoint(path: &std::path::Path) -> bool {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut components = resolved.components();
    if components.next().is_some() && components.next().is_none() {
        return true;
    }
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// Read the node hostname without invoking a shell or a DNS lookup.
#[cfg(unix)]
pub fn hostname() -> Option<String> {
    let value = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(windows)]
pub fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Return (total_bytes, available_bytes) for the filesystem holding `path`.
#[cfg(unix)]
pub fn statvfs(path: &str) -> Option<(u64, u64)> {
    let path = CString::new(path).ok()?;
    // SAFETY: `stat` is a valid, zero-initialised statvfs buffer and the path
    // is a valid NUL-terminated C string for the duration of the call.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: see above.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let block = stat.f_frsize.max(1) as u64;
    let total = (stat.f_blocks as u64).saturating_mul(block);
    let available = (stat.f_bavail as u64).saturating_mul(block);
    Some((total, available))
}

#[cfg(windows)]
pub fn statvfs(path: &str) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    // SAFETY: the path is NUL-terminated and every output pointer is valid for
    // the duration of the call.
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut total_free)
    };
    if ok == 0 {
        None
    } else {
        Some((total, available))
    }
}

/// Physical memory (total, available) in bytes.
#[cfg(windows)]
pub fn memory() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    // SAFETY: MEMORYSTATUSEX is a plain C struct; zeroing it is valid and the
    // length field tells the API which version it received.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: the pointer is valid and the struct is correctly initialised.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        None
    } else {
        Some((status.ullTotalPhys, status.ullAvailPhys))
    }
}

/// Seconds since the system booted.
#[cfg(windows)]
pub fn uptime_seconds() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;

    // SAFETY: GetTickCount64 has no preconditions.
    Some(unsafe { GetTickCount64() } / 1000)
}

/// Send SIGKILL to a whole process group. A negative pid addresses the group.
#[cfg(unix)]
pub fn kill_process_group(pid: u32) {
    if pid == 0 || pid > i32::MAX as u32 {
        return;
    }
    // SAFETY: kill(2) is async-signal-safe and the pid value is range checked.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

/// Terminate a process and its descendants.
#[cfg(windows)]
pub fn kill_process_group(pid: u32) {
    if pid == 0 {
        return;
    }
    let _ = std::process::Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(unix)]
pub fn kill_pid(pid: u32) {
    if pid == 0 || pid > i32::MAX as u32 {
        return;
    }
    // SAFETY: kill(2) is async-signal-safe and the pid value is range checked.
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

#[cfg(windows)]
#[allow(dead_code)]
pub fn kill_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Put a file descriptor into non-blocking mode. Used for child output pipes.
#[cfg(unix)]
pub fn set_nonblocking(fd: std::os::unix::io::RawFd) -> bool {
    // SAFETY: fcntl(2) only inspects/modifies flags on a live descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return false;
        }
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
    }
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Format the current wall clock as `YYYY-MM-DDTHH:MM:SSZ` (UTC) without
/// pulling in a date/time crate.
pub fn timestamp_now() -> String {
    format_timestamp(unix_now())
}

pub fn format_timestamp(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let time_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// Howard Hinnant's civil-from-days algorithm, valid for the Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

/// Nanosecond-ish monotonic-ish entropy used only for jitter and temp names.
pub fn entropy() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ ((std::process::id() as u64) << 32)
}

#[cfg(test)]
mod tests {
    use super::format_timestamp;

    #[test]
    fn formats_unix_epoch() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_timestamp(1_796_606_720), "2026-12-07T01:25:20Z");
    }

    #[cfg(unix)]
    #[test]
    fn root_is_a_mountpoint() {
        assert!(super::is_mountpoint(std::path::Path::new("/")));
    }
}
