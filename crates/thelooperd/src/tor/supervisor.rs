//! Tor process supervision: secure directory preparation, torrc writing,
//! spawning with log capture, pid file handling and graceful shutdown.

use super::torrc::{TorrcParams, render_torrc};
use super::{TorError, TorUser};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

pub const TOR_BIN: &str = "/usr/bin/tor";
pub const GEOIP_FILE: &str = "/usr/share/tor/geoip";
pub const GEOIP6_FILE: &str = "/usr/share/tor/geoip6";

/// How long `stop()` waits after SIGTERM before sending SIGKILL.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// Ports Tor listens on (loopback only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorPorts {
    pub socks_port: u16,
    pub trans_port: u16,
    pub dns_port: u16,
}

impl Default for TorPorts {
    fn default() -> Self {
        Self {
            socks_port: thelooper_proto::DEFAULT_SOCKS_PORT,
            trans_port: thelooper_proto::DEFAULT_TRANS_PORT,
            dns_port: thelooper_proto::DEFAULT_DNS_PORT,
        }
    }
}

/// Everything needed to prepare and launch the daemon-owned Tor process.
#[derive(Clone, Debug)]
pub struct TorLaunch {
    pub bin: PathBuf,
    pub torrc_path: PathBuf,
    /// Directory containing the control socket (owned by the tor user, 0700).
    pub runtime_dir: PathBuf,
    pub control_socket: PathBuf,
    /// Tor's DataDirectory (owned by the tor user, 0700).
    pub data_dir: PathBuf,
    pub pid_file: PathBuf,
    pub geoip_file: PathBuf,
    pub geoip6_file: PathBuf,
    pub ports: TorPorts,
    /// `Some` in production (daemon runs as root, Tor drops to this user).
    /// `None` for unprivileged development/tests (Tor runs as the caller).
    pub user: Option<TorUser>,
}

impl TorLaunch {
    /// Build the torrc for this launch and the given exit-country selection.
    pub fn build_torrc(&self, exit_country: Option<&str>) -> Result<String, TorError> {
        let params = TorrcParams {
            user: self.user.as_ref().map(|u| u.name.clone()),
            data_dir: self.data_dir.clone(),
            socks_port: self.ports.socks_port,
            trans_port: self.ports.trans_port,
            dns_port: self.ports.dns_port,
            control_socket: self.control_socket.clone(),
            geoip_file: self.geoip_file.clone(),
            geoip6_file: self.geoip6_file.clone(),
            exit_country: exit_country.map(str::to_string),
        };
        render_torrc(&params)
    }
}

/// Create a directory, verify it is a real directory (not a symlink), set
/// mode 0700 and — when `user` is set — chown it to that user.
async fn ensure_private_dir(path: &Path, user: Option<&TorUser>) -> Result<(), TorError> {
    tokio::fs::create_dir_all(path).await.map_err(|e| {
        TorError::Process(format!("cannot create directory {}: {e}", path.display()))
    })?;
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|e| TorError::Process(format!("cannot stat {}: {e}", path.display())))?;
    if !meta.file_type().is_dir() {
        return Err(TorError::Process(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(|e| TorError::Process(format!("cannot chmod {}: {e}", path.display())))?;
    if let Some(user) = user {
        std::os::unix::fs::chown(path, Some(user.uid), Some(user.gid)).map_err(|e| {
            TorError::Process(format!(
                "cannot chown {} to {}: {e}",
                path.display(),
                user.name
            ))
        })?;
    }
    Ok(())
}

/// Write the torrc with mode 0600 (atomic replace via temp file + rename).
pub async fn write_torrc_file(path: &Path, content: &str) -> Result<(), TorError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| TorError::Process(format!("cannot create {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, content.as_bytes())
        .await
        .map_err(|e| TorError::Process(format!("cannot write {}: {e}", tmp.display())))?;
    tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .await
        .map_err(|e| TorError::Process(format!("cannot chmod {}: {e}", tmp.display())))?;
    tokio::fs::rename(&tmp, path).await.map_err(|e| {
        TorError::Process(format!(
            "cannot rename {} to {}: {e}",
            tmp.display(),
            path.display()
        ))
    })?;
    Ok(())
}

/// Remove a stale control socket at `path`. Refuses to remove non-sockets.
async fn remove_stale_socket(path: &Path) -> Result<(), TorError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                tokio::fs::remove_file(path).await.map_err(|e| {
                    TorError::Process(format!(
                        "cannot remove stale socket {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(())
            } else {
                Err(TorError::Process(format!(
                    "refusing to remove {}: exists but is not a socket",
                    path.display()
                )))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TorError::Process(format!(
            "cannot stat {}: {e}",
            path.display()
        ))),
    }
}

/// Write the pid file atomically (mode 0644).
pub async fn write_pid_file(path: &Path, pid: u32) -> Result<(), TorError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| TorError::Process(format!("cannot create {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("pid.tmp");
    let data = format!("{pid}\n");
    tokio::fs::write(&tmp, data.as_bytes())
        .await
        .map_err(|e| TorError::Process(format!("cannot write {}: {e}", tmp.display())))?;
    tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .await
        .map_err(|e| TorError::Process(format!("cannot chmod {}: {e}", tmp.display())))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| TorError::Process(format!("cannot rename pid file: {e}")))?;
    Ok(())
}

/// Read a pid from a pid file. Returns `Ok(None)` if the file does not exist.
pub async fn read_pid_file(path: &Path) -> std::io::Result<Option<u32>> {
    match tokio::fs::read_to_string(path).await {
        Ok(s) => Ok(s.trim().parse::<u32>().ok().filter(|p| *p > 1)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

async fn remove_file_quiet(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::debug!(path = %path.display(), error = %e, "could not remove file"),
    }
}

fn spawn_log_pump<R>(stream: &'static str, reader: R, tx: mpsc::UnboundedSender<String>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    tracing::debug!(target: "tor", stream, "{line}");
                    // Ignore send errors (daemon stopping) but keep draining so
                    // Tor never blocks on a full pipe.
                    let _ = tx.send(line);
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
}

/// Handle to the daemon-owned Tor child process.
pub struct TorProcess {
    launch: TorLaunch,
    child: Option<Child>,
}

impl TorProcess {
    pub fn new(launch: TorLaunch) -> Self {
        Self {
            launch,
            child: None,
        }
    }

    pub fn launch(&self) -> &TorLaunch {
        &self.launch
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub fn is_spawned(&self) -> bool {
        self.child.is_some()
    }

    /// Prepare directories and torrc, remove a stale socket, and spawn Tor.
    ///
    /// Log lines from Tor's stdout/stderr are forwarded to `logs` (and at
    /// debug level to tracing). Returns the child PID.
    pub async fn start(
        &mut self,
        exit_country: Option<&str>,
        logs: mpsc::UnboundedSender<String>,
    ) -> Result<u32, TorError> {
        if self.child.is_some() {
            return Err(TorError::Process("tor is already spawned".into()));
        }
        let user = self.launch.user.clone();
        ensure_private_dir(&self.launch.runtime_dir, user.as_ref()).await?;
        ensure_private_dir(&self.launch.data_dir, user.as_ref()).await?;
        // Runtime dir for torrc/pid is created by the daemon's runtime setup;
        // make sure the parent exists for tests and dev runs.
        if let Some(parent) = self.launch.torrc_path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                TorError::Process(format!("cannot create {}: {e}", parent.display()))
            })?;
        }
        let torrc = self.launch.build_torrc(exit_country)?;
        write_torrc_file(&self.launch.torrc_path, &torrc).await?;
        remove_stale_socket(&self.launch.control_socket).await?;
        remove_file_quiet(&self.launch.pid_file).await;

        let mut cmd = Command::new(&self.launch.bin);
        cmd.arg("-f")
            .arg(&self.launch.torrc_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|source| TorError::Spawn {
            path: self.launch.bin.display().to_string(),
            source,
        })?;
        let pid = child
            .id()
            .ok_or_else(|| TorError::Process("tor exited immediately after spawn".into()))?;
        if let Some(stdout) = child.stdout.take() {
            spawn_log_pump("stdout", stdout, logs.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_pump("stderr", stderr, logs);
        }
        self.child = Some(child);
        if let Err(e) = write_pid_file(&self.launch.pid_file, pid).await {
            tracing::warn!(error = %e, "could not write tor pid file");
        }
        Ok(pid)
    }

    /// Non-blocking check whether Tor has exited. Reaps the child if it has.
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, TorError> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(TorError::Process(format!("try_wait failed: {e}"))),
        }
    }

    /// Stop Tor: SIGTERM, wait up to [`STOP_GRACE`], then SIGKILL. Always
    /// removes the pid file and stale control socket afterwards.
    pub async fn stop(&mut self) -> Result<(), TorError> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                if let Some(pid) = child.id() {
                    // SAFETY: plain kill(2) on our own child PID.
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                }
                match tokio::time::timeout(STOP_GRACE, child.wait()).await {
                    Ok(_) => {}
                    Err(_) => {
                        tracing::warn!("tor did not exit after SIGTERM; sending SIGKILL");
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                    }
                }
            }
            self.child = None;
        }
        remove_file_quiet(&self.launch.pid_file).await;
        remove_file_quiet(&self.launch.control_socket).await;
        Ok(())
    }

    /// Force-kill without waiting (used by recovery/cleanup paths).
    pub async fn kill(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
            let _ = child.wait().await;
            self.child = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    fn dev_launch(dir: &TempDir) -> TorLaunch {
        let root = dir.path();
        TorLaunch {
            bin: PathBuf::from(TOR_BIN),
            torrc_path: root.join("run/torrc"),
            runtime_dir: root.join("tor-run"),
            control_socket: root.join("tor-run/control.sock"),
            data_dir: root.join("tor-data"),
            pid_file: root.join("run/tor.pid"),
            geoip_file: PathBuf::from(GEOIP_FILE),
            geoip6_file: PathBuf::from(GEOIP6_FILE),
            ports: TorPorts {
                socks_port: 19055,
                trans_port: 19040,
                dns_port: 19053,
            },
            user: None,
        }
    }

    #[test]
    fn build_torrc_contains_ports_user_and_country() {
        let dir = TempDir::new().unwrap();
        let mut launch = dev_launch(&dir);
        launch.user = Some(TorUser {
            name: "tor".into(),
            uid: 43,
            gid: 43,
        });
        let rc = launch.build_torrc(Some("de")).unwrap();
        assert!(rc.contains("User tor\n"));
        assert!(rc.contains("DataDirectory "));
        assert!(rc.contains("SocksPort 127.0.0.1:19055\n"));
        assert!(rc.contains("TransPort 127.0.0.1:19040\n"));
        assert!(rc.contains("DNSPort 127.0.0.1:19053\n"));
        assert!(rc.contains(&format!(
            "ControlSocket {}",
            launch.control_socket.display()
        )));
        assert!(rc.ends_with("ExitNodes {de}\nStrictNodes 1\n"));
        launch.user = None;
        let rc = launch.build_torrc(None).unwrap();
        assert!(!rc.contains("ExitNodes"));
        assert!(!rc.contains("User "));
    }

    #[test]
    fn build_torrc_rejects_bad_country() {
        let dir = TempDir::new().unwrap();
        let launch = dev_launch(&dir);
        assert!(launch.build_torrc(Some("de\nUser root")).is_err());
    }

    #[tokio::test]
    async fn ensure_private_dir_sets_mode_and_rejects_symlink() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("private");
        ensure_private_dir(&target, None).await.unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link, None).await.is_err());
    }

    #[tokio::test]
    async fn torrc_file_is_written_with_mode_0600() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("sub/torrc");
        write_torrc_file(&path, "Log notice stdout\n")
            .await
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "Log notice stdout\n"
        );
    }

    #[tokio::test]
    async fn stale_socket_is_removed_but_regular_file_is_not() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("control.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        assert!(sock.exists());
        remove_stale_socket(&sock).await.unwrap();
        // Listening socket was unlinked from the filesystem by remove_file.
        assert!(std::fs::symlink_metadata(&sock).is_err());

        let regular = dir.path().join("important.txt");
        std::fs::write(&regular, "keep me").unwrap();
        assert!(remove_stale_socket(&regular).await.is_err());
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "keep me");
        // Missing file is fine.
        remove_stale_socket(&dir.path().join("missing.sock"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn pid_file_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("run/tor.pid");
        assert_eq!(read_pid_file(&path).await.unwrap(), None);
        write_pid_file(&path, 4321).await.unwrap();
        assert_eq!(read_pid_file(&path).await.unwrap(), Some(4321));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "4321\n");
        // Bogus pid values are ignored.
        std::fs::write(&path, "not-a-pid").unwrap();
        assert_eq!(read_pid_file(&path).await.unwrap(), None);
        std::fs::write(&path, "0\n").unwrap();
        assert_eq!(read_pid_file(&path).await.unwrap(), None);
    }

    #[tokio::test]
    async fn start_with_missing_binary_fails_typed() {
        let dir = TempDir::new().unwrap();
        let mut launch = dev_launch(&dir);
        launch.bin = PathBuf::from("/nonexistent/tor-binary");
        let mut proc = TorProcess::new(launch);
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = proc.start(None, tx).await.unwrap_err();
        match err {
            TorError::Spawn { path, .. } => assert_eq!(path, "/nonexistent/tor-binary"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(!proc.is_spawned());
    }

    #[tokio::test]
    async fn stop_without_spawn_is_ok() {
        let dir = TempDir::new().unwrap();
        let mut proc = TorProcess::new(dev_launch(&dir));
        proc.stop().await.unwrap();
        assert!(proc.try_wait().unwrap().is_none());
    }
}
