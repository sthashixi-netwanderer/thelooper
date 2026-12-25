//! First-run entry point. Only the authenticated installer runs from the bundle;
//! systemd always executes an independent, root-owned copy.
use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const UNIT: &str = include_str!("../../../packaging/thelooperd.service");
const SERVICE: &str = "/etc/systemd/system/thelooperd.service";
const DAEMON: &str = "/usr/local/lib/thelooper/thelooperd";

pub fn owner(s: &str) -> Result<u32, String> {
    s.parse::<u32>()
        .ok()
        .filter(|uid| (1..u32::MAX).contains(uid))
        .ok_or_else(|| "A desktop user must authorize setup".into())
}

fn publish(path: &Path, mut source: impl Read, mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "Unsafe installation directory: {}",
            dir.display()
        )));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    io::copy(&mut source, &mut tmp)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

fn command(bin: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin")
        .args(args)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "{bin} {} failed ({status})",
            args.join(" ")
        )));
    }
    Ok(())
}

pub fn run() -> Result<(), String> {
    if thelooperd::tor::current_uid() != 0 {
        return Err("Setup requires administrator approval through polkit".into());
    }
    let uid = owner(&std::env::var("PKEXEC_UID").unwrap_or_default())?;
    install(uid).map_err(|e| format!("Setup failed: {e}"))
}

fn install(uid: u32) -> io::Result<()> {
    let unit = UNIT.replace("@UID@", &uid.to_string());
    let service = Path::new(SERVICE);
    if service.try_exists()? && fs::read_to_string(service)? != unit {
        return Err(io::Error::other(
            "A different TheLooper service or owner is already configured",
        ));
    }
    let mut args = vec!["-S", "--needed", "--noconfirm"];
    for (package, file) in [
        ("tor", "/usr/bin/tor"),
        ("nftables", "/usr/bin/nft"),
        ("conntrack-tools", "/usr/bin/conntrack"),
        ("curl", "/usr/bin/curl"),
    ] {
        if !Path::new(file).is_file() {
            args.push(package);
        }
    }
    if args.len() > 3 {
        command("/usr/bin/pacman", &args)?;
    }
    thelooperd::tor::resolve_user("tor").map_err(io::Error::other)?;
    for file in ["/usr/share/tor/geoip", "/usr/share/tor/geoip6"] {
        if !Path::new(file).is_file() {
            return Err(io::Error::other(format!("Tor package is missing {file}")));
        }
    }
    publish(Path::new(DAEMON), File::open("/proc/self/exe")?, 0o755)?;
    publish(service, unit.as_bytes(), 0o644)?;
    command("/usr/bin/systemctl", &["daemon-reload"])?;
    command(
        "/usr/bin/systemctl",
        &["enable", "--now", "thelooperd.service"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_a_non_root_desktop_uid() {
        for invalid in ["", "0", "-1", "4294967295", "1000\nExecStart=/bin/false"] {
            assert!(owner(invalid).is_err());
        }
        assert_eq!(owner("1000").unwrap(), 1000);
    }
}
