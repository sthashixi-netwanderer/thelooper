//! Unix-socket IPC server: peer authentication (SO_PEERCRED), NDJSON request
//! parsing, snapshot-on-connect and event streaming.

use crate::daemon::ActorMsg;
use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thelooper_proto::{
    ErrorInfo, Event, LineReader, MAX_LINE_BYTES, Reply, Request, ServerMessage, Snapshot,
    write_json,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot};

/// Who may talk to the daemon socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthPolicy {
    /// Root or a member of the `thelooper` group (production).
    Production,
    /// The account that approved the desktop installation, plus root.
    Owner(u32),
    /// Only processes with this effective UID (plus root). For development and
    /// tests.
    DevUid(u32),
}

/// Maximum number of simultaneous IPC clients.
pub const MAX_CLIENTS: usize = 64;

#[test]
fn desktop_access_does_not_depend_on_login_groups() {
    let policy = AuthPolicy::Owner(1000);
    assert!(peer_allowed(&policy, 1000, 123));
    assert!(peer_allowed(&policy, 0, 0));
    assert!(!peer_allowed(&policy, 1001, 123));
}

/// Resolve the numeric GID of a group name.
pub fn lookup_group_gid(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut buf = vec![0u8; 16 * 1024];
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            &mut grp,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        None
    } else {
        Some(grp.gr_gid)
    }
}

/// True if `uid` is a member of the group `group_name` according to the
/// system account database (primary or supplementary group).
pub fn user_in_group_by_name(uid: u32, group_name: &str) -> bool {
    let target_gid = match lookup_group_gid(group_name) {
        Some(g) => g,
        None => return false,
    };
    let mut buf = vec![0u8; 16 * 1024];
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
    if rc != 0 || result.is_null() {
        return false;
    }
    let mut ngroups: libc::c_int = 64;
    let mut groups = vec![0 as libc::gid_t; ngroups as usize];
    let name_ptr = pwd.pw_name;
    // SAFETY: name_ptr points into `buf` and stays valid for this call.
    let ret =
        unsafe { libc::getgrouplist(name_ptr, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups) };
    if ret == -1 {
        // Buffer too small; ngroups now holds the required count.
        let need = ngroups.max(1) as usize;
        groups = vec![0 as libc::gid_t; need];
        ngroups = need as libc::c_int;
        let ret2 =
            unsafe { libc::getgrouplist(name_ptr, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups) };
        if ret2 == -1 {
            return false;
        }
    }
    let count = ngroups.max(0) as usize;
    groups[..count].contains(&target_gid)
}

/// Authorization decision from peer credentials.
pub fn peer_allowed(policy: &AuthPolicy, uid: u32, gid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    match policy {
        AuthPolicy::Production => {
            if let Some(gid_target) = lookup_group_gid(thelooper_proto::ADMIN_GROUP)
                && gid == gid_target
            {
                return true;
            }
            user_in_group_by_name(uid, thelooper_proto::ADMIN_GROUP)
        }
        AuthPolicy::Owner(allowed) | AuthPolicy::DevUid(allowed) => uid == *allowed,
    }
}

pub fn bind_authorized(path: &Path, policy: &AuthPolicy) -> Result<UnixListener, String> {
    let listener = bind_socket(path, matches!(policy, AuthPolicy::Production))?;
    if let AuthPolicy::Owner(uid) = policy {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .and_then(|_| std::os::unix::fs::chown(path, Some(*uid), None))
            .map_err(|e| format!("Cannot authorize the desktop account: {e}"))?;
    }
    Ok(listener)
}

/// Bind the control socket, removing a stale socket file first.
///
/// Returns the listener. Socket permissions are set to 0660 (and in
/// production mode ownership is changed to root:thelooper).
pub fn bind_socket(path: &Path, production: bool) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                std::fs::remove_file(path)
                    .map_err(|e| format!("cannot remove stale socket {}: {e}", path.display()))?;
            } else {
                return Err(format!(
                    "refusing to replace {}: exists and is not a socket",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("cannot chmod {}: {e}", path.display()))?;
    if production {
        let gid = lookup_group_gid(thelooper_proto::ADMIN_GROUP).ok_or_else(|| {
            format!(
                "group `{}` does not exist; create it or reinstall",
                thelooper_proto::ADMIN_GROUP
            )
        })?;
        std::os::unix::fs::chown(path, Some(0), Some(gid))
            .map_err(|e| format!("cannot chown {}: {e}", path.display()))?;
    }
    Ok(listener)
}

/// Spawn the accept loop. Each authorized client gets a snapshot followed by
/// the event stream.
pub fn spawn_server(
    listener: UnixListener,
    actor_tx: mpsc::Sender<ActorMsg>,
    events_tx: broadcast::Sender<Event>,
    policy: AuthPolicy,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let (stream, _addr) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "ipc accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let tx = actor_tx.clone();
            let ev = events_tx.clone();
            let pol = policy.clone();
            tokio::spawn(async move {
                handle_client(stream, tx, ev, pol).await;
                drop(permit);
            });
        }
    })
}

async fn send_error_reply(
    out_tx: &mpsc::Sender<ServerMessage>,
    id: u64,
    code: &str,
    message: impl Into<String>,
) {
    let _ = out_tx
        .send(ServerMessage::Reply(Reply::err(
            id,
            ErrorInfo::new(code, message),
        )))
        .await;
}

async fn handle_client(
    stream: UnixStream,
    actor_tx: mpsc::Sender<ActorMsg>,
    events_tx: broadcast::Sender<Event>,
    policy: AuthPolicy,
) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if !peer_allowed(&policy, cred.uid(), cred.gid()) {
        tracing::warn!(
            uid = cred.uid(),
            gid = cred.gid(),
            pid = cred.pid(),
            "ipc peer rejected"
        );
        // Close immediately without sending anything.
        return;
    }

    // Subscribe before fetching the snapshot so no event is lost. The client
    // may see an event twice (once in the snapshot, once in the stream);
    // clients treat events as idempotent state updates.
    let mut evrx = events_tx.subscribe();
    let (snap_tx, snap_rx) = oneshot::channel();
    if actor_tx
        .send(ActorMsg::Snapshot { reply: snap_tx })
        .await
        .is_err()
    {
        return;
    }
    let snap = match snap_rx.await {
        Ok(s) => s,
        Err(_) => return,
    };

    let (reader, mut writer) = stream.into_split();
    if write_json(
        &mut writer,
        &ServerMessage::Event {
            event: Event::Snapshot { snapshot: snap },
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<ServerMessage>(512);
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if write_json(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });
    let ev_tx = out_tx.clone();
    let event_task = tokio::spawn(async move {
        loop {
            match evrx.recv().await {
                Ok(ev) => {
                    if ev_tx
                        .send(ServerMessage::Event { event: ev })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(skipped = n, "ipc client lagged on events");
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let mut lines = LineReader::new(reader);
    loop {
        match lines.next_line(MAX_LINE_BYTES).await {
            Ok(None) => break,
            Ok(Some(line)) => {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<Request>(&line) {
                    Ok(req) => {
                        let (reply_tx, reply_rx) = oneshot::channel();
                        if actor_tx
                            .send(ActorMsg::Request {
                                cmd: req.cmd,
                                reply: reply_tx,
                            })
                            .await
                            .is_err()
                        {
                            send_error_reply(
                                &out_tx,
                                req.id,
                                "unavailable",
                                "daemon is shutting down",
                            )
                            .await;
                            break;
                        }
                        let out = out_tx.clone();
                        let id = req.id;
                        tokio::spawn(async move {
                            let msg = match reply_rx.await {
                                Ok(Ok(data)) => ServerMessage::Reply(Reply::ok(id, data)),
                                Ok(Err(err)) => ServerMessage::Reply(Reply::err(id, err)),
                                Err(_) => ServerMessage::Reply(Reply::err(
                                    id,
                                    ErrorInfo::new("unavailable", "daemon closed the request"),
                                )),
                            };
                            let _ = out.send(msg).await;
                        });
                    }
                    Err(e) => {
                        // Best-effort id extraction so clients can correlate.
                        let id = serde_json::from_str::<serde_json::Value>(&line)
                            .ok()
                            .and_then(|v| v.get("id").and_then(|i| i.as_u64()))
                            .unwrap_or(0);
                        send_error_reply(
                            &out_tx,
                            id,
                            "bad_request",
                            format!("invalid request: {e}"),
                        )
                        .await;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                send_error_reply(&out_tx, 0, "bad_request", "line too long or invalid UTF-8").await;
                // Stream is out of sync; close the connection.
                break;
            }
            Err(_) => break,
        }
    }
    // Reader finished: stop streaming events, then let the writer drain queued
    // replies and exit.
    event_task.abort();
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
}

// Helper used by Snapshot construction in daemon.
pub fn snapshot_json(snapshot: &Snapshot) -> serde_json::Value {
    serde_json::to_value(snapshot).unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_always_allowed() {
        assert!(peer_allowed(&AuthPolicy::Production, 0, 0));
        assert!(peer_allowed(&AuthPolicy::DevUid(1234), 0, 0));
    }

    #[test]
    fn dev_uid_policy_allows_only_that_uid() {
        let p = AuthPolicy::DevUid(1000);
        assert!(peer_allowed(&p, 1000, 1000));
        assert!(!peer_allowed(&p, 1001, 1000));
    }

    #[test]
    fn nonexistent_group_does_not_authorize() {
        assert!(!user_in_group_by_name(
            1000,
            "definitely-no-such-group-thelooper"
        ));
        assert_eq!(lookup_group_gid("definitely-no-such-group-thelooper"), None);
    }

    #[test]
    fn current_users_primary_group_is_detected() {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if let Some((name, _)) = group_name_of_gid(gid) {
            assert!(
                user_in_group_by_name(uid, &name),
                "own primary group {name} must match"
            );
        }
    }

    fn group_name_of_gid(gid: u32) -> Option<(String, u32)> {
        let mut buf = vec![0u8; 16 * 1024];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(
                gid,
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc != 0 || result.is_null() {
            None
        } else {
            let name = unsafe { std::ffi::CStr::from_ptr(grp.gr_name) }
                .to_string_lossy()
                .into_owned();
            Some((name, grp.gr_gid))
        }
    }
}
