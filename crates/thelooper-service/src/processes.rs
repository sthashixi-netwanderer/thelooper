//! All executable paths and input files are relative to the protected service
//! directory. No executable or configuration is supplied by the GUI.
use crate::config;
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::process::Child;

pub fn directory() -> io::Result<PathBuf> {
    std::env::current_exe()?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("Missing service directory"))
}

fn program(dir: &Path, name: &str) -> Command {
    let mut cmd = Command::new(dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)));
    cmd.current_dir(dir).stdin(Stdio::null());
    cmd
}

fn start(cmd: Command, args: &[&str]) -> io::Result<Child> {
    tokio::process::Command::from(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
}

fn write_tunnel(dir: &Path, secret: &str) -> io::Result<()> {
    let bytes = serde_json::to_vec(&config::tunnel(secret))?;
    fs::write(dir.join("tunnel.json"), bytes)
}

fn write_tor(dir: &Path, secret: &str, country: Option<&str>) -> io::Result<()> {
    let text = config::tor(secret, country).map_err(io::Error::other)?;
    fs::write(dir.join("torrc"), text)
}

pub fn remove_configs(dir: &Path) {
    for name in ["torrc", "tunnel.json", "control.port", "control.cookie"] {
        let _ = fs::remove_file(dir.join(name));
    }
}

/// Staging-only check. Never overwrite an installed service's active files.
pub fn check_bundle(dir: &Path) -> io::Result<()> {
    for name in ["data/geoip", "data/geoip6"] {
        if fs::metadata(dir.join(name))?.len() == 0 {
            return Err(io::Error::other("Empty GeoIP data"));
        }
    }
    if [
        "owner",
        "torrc",
        "control.port",
        "control.cookie",
        "tunnel.json",
    ]
    .iter()
    .any(|p| dir.join(p).exists())
    {
        return Err(io::Error::other("Check only a fresh staging directory"));
    }
    let validate = || -> io::Result<()> {
        write_tunnel(dir, "packaging-check")?;
        write_tor(dir, "packaging-check", Some("de"))?;
        for cmd in [
            program(dir, "tor/tor").args(["--verify-config", "-f", "torrc"]),
            program(dir, "sing-box").args(["check", "-c", "tunnel.json"]),
        ] {
            if !cmd.status()?.success() {
                return Err(io::Error::other("Invalid runtime configuration"));
            }
        }
        Ok(())
    };
    let result = validate();
    remove_configs(dir);
    result
}

pub fn start_tunnel(dir: &Path, secret: &str) -> io::Result<Child> {
    #[cfg(any(windows, target_os = "macos"))]
    if crate::platform::adapter_present()? {
        return Err(io::Error::other(
            "TheLooper network adapter or address already in use",
        ));
    }
    let cmd = program(dir, "sing-box");
    #[cfg(windows)]
    let cmd = {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;
        let mut group = cmd;
        group.creation_flags(CREATE_NEW_PROCESS_GROUP);
        group
    };
    write_tunnel(dir, secret)?;
    start(cmd, &["run", "-c", "tunnel.json"])
}

pub async fn stop_tunnel(child: &mut Option<Child>) -> io::Result<()> {
    #[cfg(windows)]
    if let Some(p) = child {
        use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
        if p.try_wait()?.is_none()
            && let Some(pid) = p.id()
        {
            // Go maps CTRL_BREAK to os.Interrupt. Target only the process
            // group we started, so sing-box can tear down DNS and routes.
            if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) } != 0 {
                let _ = tokio::time::timeout(Duration::from_secs(5), p.wait()).await;
            }
        }
    }
    if let Some(p) = child {
        terminate(p).await?;
        // Retain the reaped handle on failure so Retry Disconnect rechecks
        // the interface even after the original process exited.
        #[cfg(any(windows, target_os = "macos"))]
        wait_for_removal(crate::platform::adapter_present).await?;
        *child = None;
    }
    Ok(())
}

#[cfg(any(windows, target_os = "macos", test))]
async fn wait_for_removal(mut present: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    for _ in 0..30 {
        if !present()? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::Error::other("TheLooper adapter is still present"))
}

#[tokio::test]
async fn removal_waits_for_adapter_and_reports_inspection_errors() {
    let mut states = [true, false].into_iter();
    wait_for_removal(|| Ok(states.next().unwrap()))
        .await
        .unwrap();
    assert!(states.next().is_none());
    assert!(
        wait_for_removal(|| Err(io::Error::other("failed")))
            .await
            .is_err()
    );
}

pub fn start_tor(dir: &Path, secret: &str, country: Option<&str>) -> io::Result<Child> {
    for name in ["control.port", "control.cookie"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    write_tor(dir, secret, country)?;
    start(
        program(dir, "tor/tor"),
        &[
            "-f",
            "torrc",
            "--__OwningControllerProcess",
            &std::process::id().to_string(),
        ],
    )
}

pub fn alive(child: &mut Option<Child>) -> bool {
    child
        .as_mut()
        .is_some_and(|p| matches!(p.try_wait(), Ok(None)))
}

pub async fn stop(child: &mut Option<Child>) -> io::Result<()> {
    if let Some(p) = child {
        terminate(p).await?;
        *child = None;
    }
    Ok(())
}

async fn terminate(p: &mut Child) -> io::Result<()> {
    if p.try_wait()?.is_none() {
        #[cfg(target_os = "macos")]
        if let Some(pid) = p.id() {
            // SAFETY: the child has not been reaped, so its pid cannot be reused.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), p.wait()).await;
        }
        if p.try_wait()?.is_none() {
            tokio::time::timeout(Duration::from_secs(4), p.kill()).await??;
        }
    }
    Ok(())
}
