//! Thin asynchronous client for the daemon's NDJSON Unix-socket IPC.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thelooper_proto::{
    Command, ErrorInfo, Event, LineReader, LogEntry, MAX_LINE_BYTES, Reply, ServerMessage,
    Settings, Snapshot, State, Stats, write_json,
};
use tokio::io::BufReader;
#[cfg(unix)]
use tokio::net::UnixStream as Stream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient as Stream;

#[derive(Debug)]
pub enum CliError {
    /// Could not connect to the daemon socket.
    Connect {
        path: PathBuf,
        detail: String,
        denied: bool,
        missing: bool,
    },
    Io(std::io::Error),
    Protocol(String),
    /// Daemon answered with an error reply.
    Daemon(ErrorInfo),
    Timeout(String),
    /// Operation ended in a failed state.
    Failed(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Connect {
                path,
                detail,
                denied,
                missing,
            } => {
                if *denied {
                    write!(
                        f,
                        "permission denied opening {}: {detail}\n\
                         Use the desktop account that installed TheLooper.",
                        path.display()
                    )
                } else if *missing {
                    write!(
                        f,
                        "daemon is not running (socket {} not found): {detail}\n\
                         Open TheLooper to set up the system service.",
                        path.display()
                    )
                } else {
                    write!(f, "cannot connect to {}: {detail}", path.display())
                }
            }
            CliError::Io(e) => write!(f, "I/O error: {e}"),
            CliError::Protocol(msg) => write!(f, "protocol error: {msg}"),
            CliError::Daemon(e) => write!(f, "{}: {}", e.code, e.message),
            CliError::Timeout(msg) => write!(f, "timed out: {msg}"),
            CliError::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Io(e)
    }
}

/// A live connection to `thelooperd`: snapshot on connect, then event stream.
pub struct Connection {
    reader: LineReader<BufReader<tokio::io::ReadHalf<Stream>>>,
    writer: tokio::io::WriteHalf<Stream>,
    next_id: u64,
    pub state: State,
    pub settings: Settings,
    pub stats: Stats,
    pub logs: Vec<LogEntry>,
}

impl Connection {
    pub async fn connect(socket: &Path) -> Result<Self, CliError> {
        #[cfg(unix)]
        let result = Stream::connect(socket).await;
        #[cfg(windows)]
        let result = tokio::net::windows::named_pipe::ClientOptions::new().open(socket);
        let stream = result.map_err(|e| CliError::Connect {
            path: socket.to_path_buf(),
            denied: e.kind() == std::io::ErrorKind::PermissionDenied,
            missing: e.kind() == std::io::ErrorKind::NotFound,
            detail: e.to_string(),
        })?;
        let (r, w) = tokio::io::split(stream);
        let mut conn = Self {
            reader: LineReader::new(BufReader::new(r)),
            writer: w,
            next_id: 1,
            state: State::Disconnected,
            settings: Settings::default(),
            stats: Stats::default(),
            logs: Vec::new(),
        };
        // The first message must be the snapshot.
        match conn.read_msg().await? {
            Some(ServerMessage::Event { event }) => {
                conn.apply(&event);
                if !matches!(event, Event::Snapshot { .. }) {
                    return Err(CliError::Protocol(
                        "daemon did not send a snapshot first".into(),
                    ));
                }
            }
            Some(other) => {
                return Err(CliError::Protocol(format!(
                    "expected snapshot, got {}",
                    short_msg(&other)
                )));
            }
            None => {
                return Err(CliError::Protocol(
                    "daemon closed the connection (authorization rejected?)".into(),
                ));
            }
        }
        Ok(conn)
    }

    /// Read the next protocol message. `Ok(None)` means the daemon closed the
    /// connection or sent a line we could not parse.
    pub async fn read_msg(&mut self) -> Result<Option<ServerMessage>, CliError> {
        loop {
            match self.reader.next_line(MAX_LINE_BYTES).await {
                Ok(None) => return Ok(None),
                Ok(Some(line)) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match ServerMessage::parse_line(&line) {
                        Ok(msg) => return Ok(Some(msg)),
                        Err(e) => {
                            return Err(CliError::Protocol(format!(
                                "invalid message from daemon: {e}"
                            )));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    return Err(CliError::Protocol(
                        "line from daemon exceeded size limit".into(),
                    ));
                }
                Err(e) => return Err(CliError::Io(e)),
            }
        }
    }

    pub fn apply(&mut self, event: &Event) {
        match event {
            Event::Snapshot { snapshot } => {
                let Snapshot {
                    state,
                    settings,
                    stats,
                    logs,
                } = snapshot;
                self.state = state.clone();
                self.settings = settings.clone();
                self.stats = stats.clone();
                self.logs = logs.clone();
            }
            Event::State { state } => self.state = state.clone(),
            Event::Stats { stats } => self.stats = stats.clone(),
            Event::Settings { settings } => self.settings = settings.clone(),
            Event::Log { entry } => {
                self.logs.push(entry.clone());
                if self.logs.len() > 500 {
                    let overflow = self.logs.len() - 500;
                    self.logs.drain(..overflow);
                }
            }
        }
    }

    /// Send a command and return its correlation id.
    pub async fn send(&mut self, cmd: Command) -> Result<u64, CliError> {
        let id = self.next_id;
        self.next_id += 1;
        write_json(&mut self.writer, &thelooper_proto::Request { id, cmd }).await?;
        Ok(id)
    }

    /// Read messages until the reply for `id` arrives, feeding intermediate
    /// events to `on_event`.
    pub async fn read_reply(
        &mut self,
        id: u64,
        on_event: &mut impl FnMut(&Event),
    ) -> Result<serde_json::Value, CliError> {
        loop {
            let Some(msg) = self.read_msg().await? else {
                return Err(CliError::Protocol(
                    "daemon closed the connection before replying".into(),
                ));
            };
            match msg {
                ServerMessage::Event { event } => {
                    self.apply(&event);
                    on_event(&event);
                }
                ServerMessage::Reply(Reply {
                    id: rid,
                    ok,
                    data,
                    error,
                }) if rid == id => {
                    if ok {
                        return Ok(data.unwrap_or(serde_json::Value::Null));
                    }
                    return Err(CliError::Daemon(error.unwrap_or_else(|| {
                        ErrorInfo::new("error", "daemon reported failure")
                    })));
                }
                _ => {}
            }
        }
    }

    /// Send a command and wait for its reply.
    pub async fn request(&mut self, cmd: Command) -> Result<serde_json::Value, CliError> {
        let id = self.send(cmd).await?;
        self.read_reply(id, &mut |_| {}).await
    }

    /// Read the current full snapshot via `get_state`.
    pub async fn get_state(&mut self) -> Result<Snapshot, CliError> {
        let data = self.request(Command::GetState).await?;
        serde_json::from_value::<Snapshot>(data)
            .map_err(|e| CliError::Protocol(format!("invalid snapshot from daemon: {e}")))
    }

    /// Wait until `predicate(&self.state)` holds, reading and applying events.
    /// Invokes `on_event` for every event seen while waiting.
    pub async fn wait_for_state(
        &mut self,
        timeout: Duration,
        mut on_event: impl FnMut(&Event),
        predicate: impl Fn(&State) -> bool,
    ) -> Result<State, CliError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if predicate(&self.state) {
                return Ok(self.state.clone());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CliError::Timeout(format!(
                    "state is still {:?} after {}s",
                    self.state.kind(),
                    timeout.as_secs()
                )));
            }
            let msg = tokio::time::timeout(remaining, self.read_msg())
                .await
                .map_err(|_| {
                    CliError::Timeout(format!(
                        "state is still {:?} after {}s",
                        self.state.kind(),
                        timeout.as_secs()
                    ))
                })??;
            match msg {
                Some(ServerMessage::Event { event }) => {
                    self.apply(&event);
                    on_event(&event);
                }
                Some(_) => {}
                None => {
                    return Err(CliError::Protocol(
                        "daemon closed the connection while waiting".into(),
                    ));
                }
            }
        }
    }
}

fn short_msg(msg: &ServerMessage) -> &'static str {
    match msg {
        ServerMessage::Reply(_) => "reply",
        ServerMessage::Event { .. } => "event",
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use thelooper_proto::{Event, LogLevel, Reply, ServerMessage, Snapshot, write_json};
    use tokio::net::UnixListener;

    fn snap(state: State, logs: Vec<LogEntry>) -> Snapshot {
        Snapshot {
            state,
            settings: Settings::default(),
            stats: Stats::default(),
            logs,
        }
    }

    #[tokio::test]
    async fn connects_snapshot_request_and_events() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            write_json(
                &mut w,
                &ServerMessage::Event {
                    event: Event::Snapshot {
                        snapshot: snap(
                            State::Disconnected,
                            vec![LogEntry {
                                ts_ms: 1,
                                level: LogLevel::Info,
                                message: "hello".into(),
                            }],
                        ),
                    },
                },
            )
            .await
            .unwrap();
            let mut lines = LineReader::new(BufReader::new(r));
            let line = lines.next_line(MAX_LINE_BYTES).await.unwrap().unwrap();
            let req: thelooper_proto::Request = serde_json::from_str(&line).unwrap();
            assert_eq!(req.cmd, Command::Connect);
            write_json(&mut w, &ServerMessage::Reply(Reply::ok(req.id, None)))
                .await
                .unwrap();
            // Followed by an event stream.
            write_json(
                &mut w,
                &ServerMessage::Event {
                    event: Event::State {
                        state: State::Connected {
                            since: 10,
                            exit: None,
                        },
                    },
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut conn = Connection::connect(&sock).await.unwrap();
        assert_eq!(conn.state, State::Disconnected);
        assert_eq!(conn.logs.len(), 1);
        conn.request(Command::Connect).await.unwrap();
        let st = conn
            .wait_for_state(Duration::from_secs(2), |_| {}, |s| s.is_connected())
            .await
            .unwrap();
        assert_eq!(
            st,
            State::Connected {
                since: 10,
                exit: None
            }
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn daemon_error_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            write_json(
                &mut w,
                &ServerMessage::Event {
                    event: Event::Snapshot {
                        snapshot: snap(State::Disconnected, vec![]),
                    },
                },
            )
            .await
            .unwrap();
            let mut lines = LineReader::new(BufReader::new(r));
            let line = lines.next_line(MAX_LINE_BYTES).await.unwrap().unwrap();
            let req: thelooper_proto::Request = serde_json::from_str(&line).unwrap();
            write_json(
                &mut w,
                &ServerMessage::Reply(Reply::err(req.id, ErrorInfo::new("cooldown", "wait 5s"))),
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let mut conn = Connection::connect(&sock).await.unwrap();
        match conn.request(Command::NewIdentity).await {
            Err(CliError::Daemon(e)) => {
                assert_eq!(e.code, "cooldown");
                assert!(e.message.contains("wait"));
            }
            other => panic!("expected daemon error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn missing_socket_is_classified() {
        let err = Connection::connect(Path::new("/tmp/definitely-missing-thelooper.sock"))
            .await
            .err()
            .unwrap();
        match err {
            CliError::Connect { missing, .. } => assert!(missing),
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(err.to_string().contains("daemon is not running"));
    }

    #[tokio::test]
    async fn closed_connection_before_snapshot_is_protocol_error() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        match Connection::connect(&sock).await {
            Err(CliError::Protocol(m)) => assert!(m.contains("closed")),
            Err(other) => panic!("expected protocol error, got {other:?}"),
            Ok(_) => panic!("expected protocol error, got a connection"),
        }
    }
}
