//! LaunchServices normally uses GPUI's reopen callback. Direct executable
//! launches also need to find the existing process, even without a window.
use std::{fs, io, os::unix::net::UnixDatagram, path::Path};

fn bind_or_show(dir: &Path, demo: bool) -> io::Result<Option<UnixDatagram>> {
    // Serialize probing and reclaiming a socket left by a previous run.
    let lock = fs::File::options()
        .create(true)
        .append(true)
        .open(dir.join("launch.lock"))?;
    lock.lock()?;
    let path = dir.join(if demo { "demo.sock" } else { "show.sock" });
    let sender = UnixDatagram::unbound()?;
    sender.set_nonblocking(true)?;
    match sender.send_to(&[1], &path) {
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
        Err(e) => return Err(e),
    }
    UnixDatagram::bind(path).map(Some)
}

#[cfg(target_os = "macos")]
pub fn claim_instance(
    requests: async_channel::Sender<super::Request>,
    demo: bool,
) -> io::Result<Option<std::thread::JoinHandle<()>>> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::home_dir()
        .ok_or_else(|| io::Error::other("Missing home directory"))?
        .join("Library/Caches/org.thelooper");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let Some(socket) = bind_or_show(&dir, demo)? else {
        return Ok(None);
    };
    std::thread::Builder::new()
        .name("launcher".into())
        .spawn(move || {
            while socket.recv(&mut [0]).is_ok() {
                if requests.try_send(super::Request::Show).is_err() {
                    break;
                }
            }
        })
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_launch_signals_the_original_and_stale_sockets_are_reclaimed() {
        let dir = tempfile::tempdir().unwrap();
        let claim = |demo| bind_or_show(dir.path(), demo).unwrap();
        let first = claim(false).unwrap();
        let demo = claim(true).unwrap();
        assert!(claim(false).is_none());
        first.set_nonblocking(true).unwrap();
        demo.set_nonblocking(true).unwrap();
        let mut message = [0];
        assert_eq!(first.recv(&mut message).unwrap(), 1);
        assert_eq!(
            demo.recv(&mut message).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(first);
        assert!(claim(false).is_some());
    }
}
