//! Tor engine: torrc generation, control-protocol client, bootstrap status
//! parsing and process supervision.

pub mod bootstrap;
pub mod control;
#[cfg(target_os = "linux")]
pub mod supervisor;
#[cfg(target_os = "linux")]
pub mod torrc;

#[cfg(unix)]
use std::ffi::CStr;
use std::time::Duration;
use thiserror::Error;

/// Errors from the Tor subsystem. Care is taken never to include the control
/// cookie (or the AUTHENTICATE command containing it) in any error message.
#[derive(Debug, Error)]
pub enum TorError {
    #[error("tor control I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tor control protocol error: {0}")]
    Protocol(String),
    #[error("tor control command failed ({code}): {message}")]
    Command { code: u16, message: String },
    #[error("tor control authentication failed: {0}")]
    Auth(String),
    #[error("tor control connection closed")]
    Closed,
    #[error("tor control command timed out after {0:?}")]
    Timeout(Duration),
    #[error("torrc error: {0}")]
    Config(String),
    #[error("tor user `{0}` not found")]
    UserNotFound(String),
    #[error("tor process error: {0}")]
    Process(String),
    #[error("failed to run tor binary at {path}: {source}")]
    Spawn {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Reasonable default timeout for a single control command.
pub const CONTROL_CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolved identity of the unprivileged user Tor runs as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// Look up a system user by name (via `getpwnam_r`).
///
/// The firewall exempts exactly `tor_uid`, and torrc's `User` line uses
/// `tor_name`; both come from this single lookup so they can never disagree.
#[cfg(unix)]
pub fn resolve_user(name: &str) -> Result<TorUser, TorError> {
    if name.is_empty() || name.contains('\0') {
        return Err(TorError::UserNotFound(name.to_string()));
    }
    let cname =
        std::ffi::CString::new(name).map_err(|_| TorError::UserNotFound(name.to_string()))?;
    let mut buf_len: libc::size_t = 16 * 1024;
    loop {
        let mut buf = vec![0u8; buf_len as usize];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf_len,
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return Err(TorError::UserNotFound(name.to_string()));
            }
            // SAFETY: pw_name points into `buf`, which is still alive here.
            let resolved = unsafe { CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned();
            return Ok(TorUser {
                name: resolved,
                uid: pwd.pw_uid,
                gid: pwd.pw_gid,
            });
        }
        if rc == libc::ERANGE && buf_len < 1024 * 1024 {
            buf_len *= 2;
            continue;
        }
        return Err(TorError::Process(format!(
            "getpwnam_r({name:?}) failed with errno {rc}"
        )));
    }
}

/// Resolve the numeric UID of the current process.
#[cfg(unix)]
pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    #[test]
    fn resolve_nonexistent_user_fails_cleanly() {
        match resolve_user("definitely-no-such-user-thelooper") {
            Err(TorError::UserNotFound(name)) => {
                assert_eq!(name, "definitely-no-such-user-thelooper")
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(resolve_user("").is_err());
    }

    #[test]
    fn resolve_current_user_works() {
        // Determine our own name via getpwuid_r, then look it up again.
        let uid = current_uid();
        let mut buf = vec![0u8; 16384];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        assert_eq!(rc, 0);
        assert!(!result.is_null());
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned();
        let user = resolve_user(&name).unwrap();
        assert_eq!(user.uid, uid);
        assert_eq!(user.name, name);
    }
}
