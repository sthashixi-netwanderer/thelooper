#![cfg(target_os = "linux")]
//! Integration tests: spawn the real `thelooperd` binary in a temporary
//! runtime directory (dev mode, no root) and drive it over the real Unix
//! socket with fake `nft`/`conntrack`/`tor` binaries.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use thelooper_proto::{
    Command, Event, LineReader, MAX_LINE_BYTES, Reply, Request, ServerMessage, State, write_json,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

struct DaemonHandle {
    child: tokio::process::Child,
    tmp: TempDir,
    socket: PathBuf,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl DaemonHandle {
    fn pid(&self) -> u32 {
        self.child.id().unwrap_or(0)
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

async fn spawn_daemon(allow_uid: Option<u32>) -> DaemonHandle {
    let tmp = tempfile::Builder::new()
        .prefix("tl-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = tmp.path().to_path_buf();
    let fake_nft = write_script(
        &root,
        "fake-nft",
        "#!/bin/sh\necho 'simulated nft failure' >&2\nexit 1\n",
    );
    let fake_ok = write_script(&root, "fake-ok", "#!/bin/sh\nexit 0\n");
    let fake_tor = write_script(
        &root,
        "fake-tor",
        "#!/bin/sh\n# pretend to be tor; never called because firewall fails first\nexit 42\n",
    );
    let config = root.join("config.toml");
    let socket = root.join("ctl.sock");

    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_thelooperd"));
    cmd.arg("run")
        .arg("--dev-uid")
        .arg("--runtime-dir")
        .arg(&root)
        .arg("--config")
        .arg(&config)
        .arg("--tor-bin")
        .arg(&fake_tor)
        .arg("--nft-bin")
        .arg(&fake_nft)
        .arg("--conntrack-bin")
        .arg(&fake_ok)
        .arg("--curl-bin")
        .arg(&fake_ok)
        .args([
            "--socks-port",
            "29311",
            "--trans-port",
            "29312",
            "--dns-port",
            "29313",
        ])
        .args(["--log-level", "warn"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(uid) = allow_uid {
        cmd.arg("--allow-uid").arg(uid.to_string());
    }
    let child = cmd.spawn().expect("spawn thelooperd");

    let handle = DaemonHandle { child, tmp, socket };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !handle.socket.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon socket never appeared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle
}

struct Client {
    reader: LineReader<BufReader<OwnedReadHalf>>,
    writer: OwnedWriteHalf,
    next_id: u64,
}

impl Client {
    async fn connect(socket: &Path) -> Client {
        let stream = UnixStream::connect(socket)
            .await
            .expect("connect to daemon socket");
        let (r, w) = stream.into_split();
        Client {
            reader: LineReader::new(BufReader::new(r)),
            writer: w,
            next_id: 1,
        }
    }

    async fn read_msg(&mut self) -> Option<ServerMessage> {
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.reader.next_line(MAX_LINE_BYTES),
        )
        .await
        {
            Ok(Ok(Some(line))) => {
                Some(ServerMessage::parse_line(&line).expect("valid server message"))
            }
            Ok(Ok(None)) => None,
            Ok(Err(e)) => panic!("read error: {e}"),
            Err(_) => panic!("timed out waiting for server message"),
        }
    }

    async fn send_raw(&mut self, text: &str) {
        self.writer.write_all(text.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    /// Send a request and read messages until the matching reply arrives,
    /// returning (reply, events seen in the meantime).
    async fn request_collect(&mut self, cmd: Command) -> (Reply, Vec<Event>) {
        let id = self.next_id;
        self.next_id += 1;
        let req = Request { id, cmd };
        write_json(&mut self.writer, &req).await.unwrap();
        let mut events = Vec::new();
        loop {
            match self
                .read_msg()
                .await
                .expect("connection closed before reply")
            {
                ServerMessage::Reply(r) if r.id == id => return (r, events),
                ServerMessage::Event { event } => events.push(event),
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn ipc_snapshot_requests_events_and_rollback() {
    let mut d = spawn_daemon(None).await;

    // Snapshot is sent immediately on connect.
    let mut c1 = Client::connect(&d.socket).await;
    match c1.read_msg().await {
        Some(ServerMessage::Event {
            event: Event::Snapshot { snapshot },
        }) => {
            assert_eq!(snapshot.state, State::Disconnected);
            assert_eq!(snapshot.settings, thelooper_proto::Settings::default());
            assert_eq!(snapshot.stats, thelooper_proto::Stats::default());
        }
        other => panic!("expected snapshot, got {other:?}"),
    }

    // get_state returns the same snapshot shape.
    let (reply, _) = c1.request_collect(Command::GetState).await;
    assert!(reply.ok, "get_state failed: {reply:?}");
    let data = reply.data.expect("snapshot data");
    assert_eq!(data["state"]["type"], "disconnected");
    assert_eq!(data["settings"]["allow_dhcp"], true);

    // Malformed JSON gets an error reply and the daemon stays up.
    c1.send_raw("not json at all\n").await;
    let msg = c1.read_msg().await.expect("reply");
    match msg {
        ServerMessage::Reply(r) => {
            assert!(!r.ok);
            assert_eq!(r.error.unwrap().code, "bad_request");
        }
        other => panic!("expected error reply, got {other:?}"),
    }
    // Malformed JSON gets an id-less error reply; the daemon stays up.
    c1.send_raw("{\"id\":42,\"cmd\":\n").await;
    let msg = c1.read_msg().await.expect("reply");
    match msg {
        ServerMessage::Reply(r) => {
            assert_eq!(r.id, 0);
            assert!(!r.ok);
            assert_eq!(r.error.unwrap().code, "bad_request");
        }
        other => panic!("expected error reply, got {other:?}"),
    }

    // Unknown extra field is rejected.
    c1.send_raw("{\"id\":7,\"cmd\":\"connect\",\"evil\":true}\n")
        .await;
    match c1.read_msg().await.expect("reply") {
        ServerMessage::Reply(r) => {
            assert_eq!(r.id, 7);
            assert!(!r.ok);
            assert_eq!(r.error.unwrap().code, "bad_request");
        }
        other => panic!("unexpected {other:?}"),
    }
    // Unknown command rejected.
    c1.send_raw("{\"id\":8,\"cmd\":\"frobnicate\"}\n").await;
    match c1.read_msg().await.expect("reply") {
        ServerMessage::Reply(r) => {
            assert_eq!(r.id, 8);
            assert!(!r.ok);
        }
        other => panic!("unexpected {other:?}"),
    }

    // Settings patch works and is persisted.
    let (reply, _) = c1
        .request_collect(Command::SetSettings {
            patch: thelooper_proto::SettingsPatch {
                auto_connect: Some(true),
                ..Default::default()
            },
        })
        .await;
    assert!(reply.ok, "{reply:?}");
    assert_eq!(reply.data.unwrap()["settings"]["auto_connect"], true);

    // A second simultaneous client sees the same state/settings.
    let mut c2 = Client::connect(&d.socket).await;
    match c2.read_msg().await {
        Some(ServerMessage::Event {
            event: Event::Snapshot { snapshot },
        }) => {
            assert_eq!(snapshot.state, State::Disconnected);
            assert!(snapshot.settings.auto_connect);
        }
        other => panic!("expected snapshot, got {other:?}"),
    }

    // Connect fails at the (fake) firewall; both clients must see the failure
    // and the daemon must end up Failed (no rules were installed).
    let (reply, events_seen) = c1.request_collect(Command::Connect).await;
    assert!(reply.ok, "connect request failed: {reply:?}");
    // c1 already saw the state transitions while waiting for the reply.
    assert!(
        events_seen.iter().any(|e| matches!(
            e,
            Event::State { state: State::Failed { reason } } if reason.contains("simulated nft failure")
        )),
        "c1 events: {events_seen:?}"
    );
    // Drain c2 until it observes the same Failed state.
    async fn wait_failed(c: &mut Client) {
        let mut states = Vec::new();
        loop {
            if let ServerMessage::Event {
                event: Event::State { state },
            } = c.read_msg().await.expect("message")
            {
                let is_failed = matches!(state, State::Failed { .. });
                states.push(state);
                if is_failed {
                    break;
                }
            }
        }
        match states.last().unwrap() {
            State::Failed { reason } => {
                assert!(reason.contains("simulated nft failure"), "reason: {reason}")
            }
            other => panic!("expected failed, got {other:?}"),
        }
    }
    wait_failed(&mut c2).await;

    // Both clients ask for state concurrently and agree.
    let (r1, _) = c1.request_collect(Command::GetState).await;
    let (r2, _) = c2.request_collect(Command::GetState).await;
    assert_eq!(r1.data.unwrap()["state"]["type"], "failed");
    assert_eq!(r2.data.unwrap()["state"]["type"], "failed");

    // Failed -> Disconnect clears immediately.
    let (reply, _) = c1.request_collect(Command::Disconnect).await;
    assert!(reply.ok);
    let (reply, _) = c1.request_collect(Command::GetState).await;
    assert_eq!(reply.data.unwrap()["state"]["type"], "disconnected");

    // Invalid country code is rejected.
    let (reply, _) = c1
        .request_collect(Command::SetExitCountry {
            country: Some("d3".into()),
        })
        .await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, "invalid_country");
    let (reply, _) = c1
        .request_collect(Command::SetExitCountry {
            country: Some("de".into()),
        })
        .await;
    assert!(reply.ok);
    assert_eq!(reply.data.unwrap()["settings"]["exit_country"], "de");

    // NewIdentity requires Connected.
    let (reply, _) = c1.request_collect(Command::NewIdentity).await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, "not_connected");

    // Verify reports failure from the fake curl? The fake exits 0 with no
    // JSON body, so the daemon returns a verify_failed error.
    let (reply, _) = c1.request_collect(Command::Verify).await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, "verify_failed");

    // Graceful shutdown on SIGTERM removes the socket.
    unsafe {
        libc::kill(d.pid() as i32, libc::SIGTERM);
    }
    let status = tokio::time::timeout(Duration::from_secs(10), d.child.wait())
        .await
        .expect("daemon did not exit")
        .expect("wait");
    assert!(status.success(), "daemon exit status: {status}");
    assert!(!d.socket.exists(), "socket must be removed on shutdown");

    // Settings persisted across restart (config file written).
    let cfg = std::fs::read_to_string(d.tmp.path().join("config.toml")).unwrap();
    assert!(cfg.contains("auto_connect = true"), "config: {cfg}");
    assert!(cfg.contains("exit_country"), "config: {cfg}");
}

#[tokio::test]
async fn unauthorized_peer_is_disconnected_without_data() {
    let own = thelooperd::tor::current_uid();
    let other = if own == 999_999 { 999_998 } else { 999_999 };
    let d = spawn_daemon(Some(other)).await;
    let stream = UnixStream::connect(&d.socket).await.expect("connect");
    let (r, _w) = stream.into_split();
    let mut reader = LineReader::new(BufReader::new(r));
    let res = tokio::time::timeout(Duration::from_secs(3), reader.next_line(MAX_LINE_BYTES)).await;
    match res {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(line))) => panic!("unauthorized peer must receive no data, got: {line:?}"),
        Ok(Err(_)) => {}
        Err(_) => panic!("unauthorized connection was not closed"),
    }
}

#[tokio::test]
async fn daemon_missing_socket_reports_connection_error() {
    let err = UnixStream::connect("/tmp/definitely-no-thelooper-daemon.sock").await;
    assert!(err.is_err());
}
