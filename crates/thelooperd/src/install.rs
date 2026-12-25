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
const PACKAGED: &str = "/usr/lib/thelooper/thelooperd";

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
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("DEBIAN_FRONTEND", "noninteractive")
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

fn packages(manager: &str) -> Option<(&'static str, &'static [&'static str])> {
    match manager {
        "apt-get" => Some((
            "/usr/bin/apt-get",
            &[
                "install",
                "-y",
                "tor",
                "tor-geoipdb",
                "nftables",
                "conntrack",
                "curl",
            ],
        )),
        "dnf" => Some((
            "/usr/bin/dnf",
            &[
                "install",
                "-y",
                "tor",
                "nftables",
                "conntrack-tools",
                "curl",
            ],
        )),
        "pacman" => Some((
            "/usr/bin/pacman",
            &[
                "-S",
                "--needed",
                "--noconfirm",
                "tor",
                "nftables",
                "conntrack-tools",
                "curl",
            ],
        )),
        _ => None,
    }
}

fn install(uid: u32) -> io::Result<()> {
    let packaged = std::env::current_exe()? == Path::new(PACKAGED);
    let mut unit = UNIT.replace("@UID@", &uid.to_string());
    if packaged {
        unit = unit.replace(DAEMON, PACKAGED);
    }
    let service = Path::new(SERVICE);
    if service.try_exists()? && fs::read_to_string(service)? != unit {
        return Err(io::Error::other(
            "A different TheLooper service or owner is already configured",
        ));
    }
    let required = [
        thelooperd::fw::tool("nft"),
        thelooperd::fw::tool("conntrack"),
        "/usr/bin/tor".into(),
        "/usr/bin/curl".into(),
        "/usr/share/tor/geoip".into(),
        "/usr/share/tor/geoip6".into(),
    ];
    if required.iter().any(|path| !path.is_file()) {
        let (program, args) = ["apt-get", "dnf", "pacman"]
            .into_iter()
            .filter_map(packages)
            .find(|(bin, _)| Path::new(bin).is_file())
            .ok_or_else(|| io::Error::other("No supported system package manager found"))?;
        command(program, args)?;
    }
    let config = thelooperd::daemon::DaemonConfig::production().map_err(io::Error::other)?;
    for file in [
        config.paths.tor_bin.as_path(),
        config.paths.geoip_file.as_path(),
        config.paths.geoip6_file.as_path(),
        config.fw.nft.bin(),
        config.fw.conntrack.bin(),
        &config.curl_bin,
    ] {
        if !file.is_file() {
            return Err(io::Error::other(format!(
                "Required file missing: {}",
                file.display()
            )));
        }
    }
    if !packaged {
        publish(Path::new(DAEMON), File::open("/proc/self/exe")?, 0o755)?;
    }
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
    fn platform_packages_match_system_tools() {
        let deb = packages("apt-get").unwrap();
        assert_eq!(deb.0, "/usr/bin/apt-get");
        assert!(deb.1.contains(&"conntrack") && deb.1.contains(&"tor-geoipdb"));
        assert!(packages("dnf").unwrap().1.contains(&"conntrack-tools"));
        assert!(packages("pacman").unwrap().1.contains(&"--needed"));
        assert!(packages("custom").is_none());
    }

    #[test]
    fn only_accepts_a_non_root_desktop_uid() {
        for invalid in ["", "0", "-1", "4294967295", "1000\nExecStart=/bin/false"] {
            assert!(owner(invalid).is_err());
        }
        assert_eq!(owner("1000").unwrap(), 1000);
    }
}
