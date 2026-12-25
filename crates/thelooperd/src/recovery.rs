//! Crash-recovery helpers: persisted desired state and stale-Tor cleanup.
//!
//! The firewall tables live in the kernel and survive a daemon crash. The
//! persisted `desired` flag in `/run/thelooper/state.json` tells a restarted
//! daemon whether the user wanted the tunnel up. On a clean boot `/run` is
//! empty, so nothing is recovered unless `auto_connect` is enabled.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Monotonic milliseconds since the daemon started (for UI timers).
pub fn mono_ms(origin: Instant) -> u64 {
    origin.elapsed().as_millis() as u64
}

// ---------------------------------------------------------------------------
// state.json
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesiredRead {
    Missing,
    Corrupt,
    Valid(bool),
}

/// Read the persisted "user wants to be connected" flag.
pub fn read_desired(path: &Path) -> DesiredRead {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DesiredRead::Missing,
        Err(_) => return DesiredRead::Corrupt,
    };
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(v) => match v.get("desired").and_then(|d| d.as_bool()) {
            Some(b) => DesiredRead::Valid(b),
            None => DesiredRead::Corrupt,
        },
        Err(_) => DesiredRead::Corrupt,
    }
}

/// Atomically write `state.json` (mode 0644). Best-effort from the caller's
/// point of view; callers log failures.
pub fn write_desired(path: &Path, desired: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::json!({ "desired": desired }).to_string() + "\n";
    std::fs::write(&tmp, body.as_bytes())?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path)
}

// ---------------------------------------------------------------------------
// Stale Tor cleanup
// ---------------------------------------------------------------------------

/// Does `pid` look like the Tor process we launched with `-f <torrc>`?
///
/// Guards against killing an unrelated process after PID reuse: the command
/// line must mention our torrc path, or the process name must be exactly `tor`.
pub fn pid_looks_like_our_tor(pid: u32, torrc: &Path) -> bool {
    if pid <= 1 {
        return false;
    }
    let torrc_str = torrc.to_string_lossy();
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let joined: Vec<String> = cmdline
            .split(|&b| b == 0)
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if joined.iter().any(|arg| arg == torrc_str.as_ref()) {
            return true;
        }
    }
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        && comm.trim() == "tor"
    {
        return true;
    }
    false
}

fn pid_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM means it exists but is not ours; we only call this as root or for
    // our own children, so treat EPERM as alive to stay conservative.
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

async fn wait_pid_gone(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !pid_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stop a Tor process left behind by a crashed daemon.
///
/// Returns `Ok(Some(pid))` if a matching process was killed, `Ok(None)` if
/// there was no pid file or the pid did not look like our Tor. The pid file is
/// removed in all cases.
pub async fn kill_stale_tor(pid_file: &Path, torrc: &Path) -> Result<Option<u32>, String> {
    let pid = match crate::tor::supervisor::read_pid_file(pid_file).await {
        Ok(Some(pid)) => pid,
        Ok(None) => {
            let _ = tokio::fs::remove_file(pid_file).await;
            return Ok(None);
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(pid_file).await;
            return Err(format!("cannot read pid file {}: {e}", pid_file.display()));
        }
    };
    let mut killed = None;
    if pid_looks_like_our_tor(pid, torrc) {
        // SAFETY: plain kill(2) after verifying /proc/<pid>.
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        if !wait_pid_gone(pid, Duration::from_secs(2)).await {
            // SAFETY: same verified pid; escalate to SIGKILL.
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
            let _ = wait_pid_gone(pid, Duration::from_secs(1)).await;
        }
        killed = Some(pid);
    } else {
        tracing::warn!(
            pid,
            "stale pid file points to a process that is not our tor; not killing it"
        );
    }
    let _ = tokio::fs::remove_file(pid_file).await;
    Ok(killed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn desired_state_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("run/state.json");
        assert_eq!(read_desired(&path), DesiredRead::Missing);
        write_desired(&path, true).unwrap();
        assert_eq!(read_desired(&path), DesiredRead::Valid(true));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"desired\":true}\n"
        );
        write_desired(&path, false).unwrap();
        assert_eq!(read_desired(&path), DesiredRead::Valid(false));
        std::fs::write(&path, "garbage{").unwrap();
        assert_eq!(read_desired(&path), DesiredRead::Corrupt);
        std::fs::write(&path, "{}").unwrap();
        assert_eq!(read_desired(&path), DesiredRead::Corrupt);
        std::fs::write(&path, "{\"desired\":\"yes\"}").unwrap();
        assert_eq!(read_desired(&path), DesiredRead::Corrupt);
    }

    #[tokio::test]
    async fn stale_tor_is_terminated_and_pid_file_removed() {
        let dir = TempDir::new().unwrap();
        let torrc = dir.path().join("torrc");
        std::fs::write(&torrc, "x").unwrap();
        let pid_file = dir.path().join("tor.pid");

        // A process whose command line mentions our torrc path.
        let mut child = tokio::process::Command::new("/usr/bin/python3")
            .args(["-c", "import time; time.sleep(60)"])
            .arg(&torrc)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        // Wait until the child is visible with its full cmdline.
        let mut visible = false;
        for _ in 0..50 {
            if pid_looks_like_our_tor(pid, &torrc) {
                visible = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(visible, "child cmdline never became visible");
        std::fs::write(&pid_file, format!("{pid}\n")).unwrap();

        let killed = kill_stale_tor(&pid_file, &torrc).await.unwrap();
        assert_eq!(killed, Some(pid));
        assert!(!pid_file.exists());
        // Reap the child (it is our own); it must have been terminated.
        let status = child.wait().await.unwrap();
        assert!(!status.success(), "stale child should have been terminated");
        assert!(!pid_alive(pid), "stale tor should be gone");
    }

    #[tokio::test]
    async fn unrelated_pid_is_not_killed() {
        let dir = TempDir::new().unwrap();
        let torrc = dir.path().join("torrc");
        std::fs::write(&torrc, "x").unwrap();
        let pid_file = dir.path().join("tor.pid");

        let mut child = tokio::process::Command::new("/usr/bin/python3")
            .args(["-c", "import time; time.sleep(60)"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        assert!(!pid_looks_like_our_tor(pid, &torrc));
        std::fs::write(&pid_file, format!("{pid}\n")).unwrap();

        assert_eq!(kill_stale_tor(&pid_file, &torrc).await.unwrap(), None);
        assert!(!pid_file.exists());
        assert!(pid_alive(pid), "unrelated process must survive");
        // Still alive: try_wait should be None, then kill it ourselves.
        assert!(child.try_wait().unwrap().is_none());
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[tokio::test]
    async fn missing_or_garbage_pid_file_is_handled() {
        let dir = TempDir::new().unwrap();
        let torrc = dir.path().join("torrc");
        let pid_file = dir.path().join("tor.pid");
        assert_eq!(kill_stale_tor(&pid_file, &torrc).await.unwrap(), None);
        std::fs::write(&pid_file, "not-a-pid").unwrap();
        assert_eq!(kill_stale_tor(&pid_file, &torrc).await.unwrap(), None);
        assert!(!pid_file.exists());
        assert!(!pid_looks_like_our_tor(0, &torrc));
        assert!(!pid_looks_like_our_tor(1, &torrc));
    }
}
