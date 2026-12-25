use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
#[cfg(any(target_os = "macos", test))]
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};
use tokio::net::UnixListener;
pub use tokio::net::UnixStream as Stream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

#[cfg(target_os = "macos")]
pub fn adapter_present() -> io::Result<bool> {
    // macOS chooses the utun number. Identify our adapter by its configured
    // point-to-point address, never by a guessed interface index.
    let mut first = std::ptr::null_mut();
    // SAFETY: getifaddrs owns all list nodes until freeifaddrs. Only read
    // sockaddr_in for non-null AF_INET entries.
    unsafe {
        if libc::getifaddrs(&mut first) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut node = first;
        let mut found = false;
        while !node.is_null() {
            let address = (*node).ifa_addr;
            if !address.is_null()
                && (*address).sa_family as i32 == libc::AF_INET
                && (*address.cast::<libc::sockaddr_in>())
                    .sin_addr
                    .s_addr
                    .to_ne_bytes()
                    == crate::config::TUN_IP.octets()
            {
                found = true;
                break;
            }
            node = (*node).ifa_next;
        }
        libc::freeifaddrs(first);
        Ok(found)
    }
}

pub fn run() -> io::Result<()> {
    tokio::runtime::Runtime::new()?.block_on(async {
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let (stop, shutdown) = oneshot::channel();
        let service = crate::service::run(shutdown);
        tokio::pin!(service);
        tokio::select! {
            result = &mut service => return result,
            _ = term.recv() => (),
            _ = interrupt.recv() => (),
        }
        let _ = stop.send(());
        service.await
    })
}

pub struct Listener {
    socket: UnixListener,
    #[cfg(target_os = "macos")]
    owner: u32,
    #[cfg(not(target_os = "macos"))]
    _temp: tempfile::TempDir,
}

impl Listener {
    // Linux is an isolated harness. Never open the Linux daemon's control socket.
    #[cfg(not(target_os = "macos"))]
    pub fn bind() -> io::Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix("thelooper-test-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        let path = temp.path().join("ctl.sock");
        let socket = UnixListener::bind(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        eprintln!("TheLooper test socket: {}", path.display());
        Ok(Self {
            socket,
            _temp: temp,
        })
    }

    #[cfg(target_os = "macos")]
    pub fn bind() -> io::Result<Self> {
        use super::owner;
        use std::os::unix::fs::{DirBuilderExt, chown};

        let owner = owner::mac_uid(&owner::read()?)?;
        let path = Path::new(thelooper_proto::DEFAULT_SOCKET_PATH);
        let dir = path.parent().expect("absolute socket path");
        if let Err(err) = fs::DirBuilder::new().mode(0o755).create(dir)
            && err.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
        // /var/run is system-owned. Ensure its child can't be redirected or
        // replaced by an unprivileged process before touching the socket.
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe socket directory",
            ));
        }
        fs::set_permissions(dir, Permissions::from_mode(0o755))?;
        remove_stale_socket(path)?;
        let socket = UnixListener::bind(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o660))?;
        chown(path, Some(owner), Some(ADMIN_GID))?;
        Ok(Self { socket, owner })
    }

    pub async fn accept(&mut self) -> io::Result<Stream> {
        #[cfg(not(target_os = "macos"))]
        return self.socket.accept().await.map(|(stream, _)| stream);

        // The designated user owns the socket inode and can chmod it. Verify
        // credentials independently before handing a stream to the protocol.
        #[cfg(target_os = "macos")]
        loop {
            let (stream, _) = self.socket.accept().await?;
            if allowed_peer(&stream, self.owner) {
                return Ok(stream);
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(thelooper_proto::DEFAULT_SOCKET_PATH);
    }
}

#[cfg(any(target_os = "macos", test))]
fn remove_stale_socket(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "expected a control socket",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "macos", test))]
const ADMIN_GID: u32 = 80; // macOS built-in admin group

#[cfg(any(target_os = "macos", test))]
fn authorized(owner: u32, uid: u32, groups: &[u32]) -> bool {
    uid == owner || uid == 0 || groups.contains(&ADMIN_GID)
}

#[cfg(target_os = "macos")]
fn allowed_peer(stream: &Stream, owner: u32) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: xucred consists solely of integers. The descriptor is borrowed
    // for the call and length describes the writable credential buffer.
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    rc == 0
        && len as usize == size_of::<libc::xucred>()
        && cred.cr_version == libc::XUCRED_VERSION
        && cred
            .cr_groups
            .get(..cred.cr_ngroups as usize)
            .is_some_and(|groups| authorized(owner, cred.cr_uid, groups))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn accepts_the_real_peer_uid_from_the_kernel() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&path)?;
        let _peer = Stream::connect(&path).await?;
        let (stream, _) = listener.accept().await?;
        assert!(allowed_peer(&stream, stream.peer_cred()?.uid()));
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn private_harness_accepts_repeated_connections_then_cleans_up() -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut listener = Listener::bind()?;
        let path = listener
            .socket
            .local_addr()?
            .as_pathname()
            .unwrap()
            .to_owned();
        let dir = path.parent().unwrap();
        assert!(dir.starts_with(std::env::temp_dir()));
        assert_eq!(dir.metadata()?.mode() & 0o777, 0o700);
        assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
        for byte in [42, 83] {
            let mut client = Stream::connect(&path).await?;
            client.write_u8(byte).await?;
            assert_eq!(listener.accept().await?.read_u8().await?, byte);
        }
        drop(listener);
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn stale_socket_cleanup_preserves_other_files_and_symlinks() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ctl.sock");
        fs::write(&path, "keep")?;
        assert!(remove_stale_socket(&path).is_err());
        assert_eq!(fs::read_to_string(&path)?, "keep");
        fs::remove_file(&path)?;
        let other = dir.path().join("other.sock");
        drop(std::os::unix::net::UnixListener::bind(&other)?);
        std::os::unix::fs::symlink(&other, &path)?;
        assert!(remove_stale_socket(&path).is_err());
        assert!(path.is_symlink());
        remove_stale_socket(&other)?;
        assert!(!other.exists());
        Ok(())
    }

    #[test]
    fn only_owner_root_and_local_admins_can_control_the_daemon() {
        assert!(authorized(501, 501, &[20]));
        assert!(authorized(501, 0, &[]));
        assert!(authorized(501, 502, &[20, 80]));
        assert!(!authorized(501, 502, &[20, 81]));
    }
}
