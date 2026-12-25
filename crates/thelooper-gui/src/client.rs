//! Background bridge thread: owns a tokio runtime and the IPC connection to
//! `thelooperd`, auto-reconnects every 2 s, and talks to the GPUI thread over
//! async-channel (`AppEvent` in, `AppCommand` out).
//!
//! Also implements `--demo`: a self-contained simulated daemon so the UI can
//! be exercised and screenshotted without root.

use async_channel::{Receiver, Sender};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;
use thelooper_proto::{
    Command, ErrorInfo, Event, ExitInfo, LineReader, LogEntry, LogLevel, MAX_LINE_BYTES, Request,
    ServerMessage, Settings, SettingsPatch, Snapshot, Stage, State, Stats, VerifyMode,
    VerifyResult, write_json,
};
use tokio::io::{AsyncRead, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub fn uses_default_service(demo: bool, socket: &std::path::Path) -> bool {
    !demo && socket == std::path::Path::new(thelooper_proto::DEFAULT_SOCKET_PATH)
}

#[cfg(target_os = "linux")]
fn setup_error(code: Option<i32>, stderr: &str) -> String {
    match code {
        Some(126) => "Setup cancelled. Retry when you’re ready to authorize the service.".into(),
        Some(127) => "Authorization failed. Check your desktop’s polkit agent and retry.".into(),
        _ => stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("The service could not be installed.")
            .chars()
            .take(250)
            .collect(),
    }
}

/// Called on a worker, once on first launch or on explicit retry. Never read
/// a password in the GUI and never search PATH for a privileged executable.
#[cfg(target_os = "linux")]
pub fn install_service() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let gui = std::env::current_exe().map_err(|e| e.to_string())?;
    let daemon = gui.with_file_name("thelooperd");
    let meta = daemon
        .symlink_metadata()
        .map_err(|_| "Missing companion thelooperd. Rebuild the application bundle.")?;
    if !meta.is_file()
        || meta.mode() & 0o022 != 0
        || meta.uid() != gui.metadata().map_err(|e| e.to_string())?.uid()
    {
        return Err("The daemon must be a regular file owned by the app owner, without group or public write access.".into());
    }
    let out = std::process::Command::new("/usr/bin/pkexec")
        .arg("--disable-internal-agent")
        .arg(daemon)
        .arg("install")
        .output()
        .map_err(|e| format!("Could not start polkit: {e}"))?;
    if !out.status.success() {
        return Err(setup_error(
            out.status.code(),
            &String::from_utf8_lossy(&out.stderr),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn install_service() -> Result<(), String> {
    Err("Run the TheLooper installer to repair the system service.".into())
}

#[cfg(target_os = "linux")]
#[test]
fn only_absent_services_offer_setup() {
    use std::io::ErrorKind::*;
    let mut state = crate::model::AppState::default();
    for kind in [
        NotFound,
        ConnectionRefused,
        PermissionDenied,
        TimedOut,
        InvalidData,
    ] {
        state.apply(
            connect_error("/run/thelooper/ctl.sock".as_ref(), kind.into()),
            1,
        );
        assert_eq!(
            state.daemon_missing,
            matches!(kind, NotFound | ConnectionRefused)
        );
    }
    state.apply(AppEvent::DaemonUnavailable("Unexpected snapshot".into()), 2);
    assert!(!state.daemon_missing);
}

#[test]
fn use_local_listeners_only_for_normal_launch() {
    assert!(uses_default_service(
        false,
        thelooper_proto::DEFAULT_SOCKET_PATH.as_ref()
    ));
    assert!(!uses_default_service(
        true,
        thelooper_proto::DEFAULT_SOCKET_PATH.as_ref()
    ));
    assert!(!uses_default_service(false, "/tmp/test.sock".as_ref()));
    #[cfg(target_os = "linux")]
    assert!(setup_error(Some(126), "").contains("cancelled"));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Connect,
    Disconnect,
    NewIdentity,
    SetCountry,
    SetSettings,
    Verify,
}

#[derive(Clone, Debug)]
pub enum AppCommand {
    Connect,
    Disconnect,
    NewIdentity,
    Verify,
    SetCountry(Option<String>),
    SetSettings(SettingsPatch),
}

impl AppCommand {
    pub fn action(&self) -> ActionKind {
        match self {
            AppCommand::Connect => ActionKind::Connect,
            AppCommand::Disconnect => ActionKind::Disconnect,
            AppCommand::NewIdentity => ActionKind::NewIdentity,
            AppCommand::SetCountry(_) => ActionKind::SetCountry,
            AppCommand::SetSettings(_) => ActionKind::SetSettings,
            AppCommand::Verify => ActionKind::Verify,
        }
    }

    fn into_proto(self) -> Command {
        match self {
            AppCommand::Connect => Command::Connect,
            AppCommand::Disconnect => Command::Disconnect,
            AppCommand::NewIdentity => Command::NewIdentity,
            AppCommand::Verify => Command::Verify,
            AppCommand::SetCountry(country) => Command::SetExitCountry { country },
            AppCommand::SetSettings(patch) => Command::SetSettings { patch },
        }
    }
}

#[derive(Clone, Debug)]
pub enum AppEvent {
    Snapshot(Snapshot),
    State(State),
    Stats(Stats),
    Settings(Settings),
    Log(LogEntry),
    DaemonMissing(String),
    DaemonUnavailable(String),
    ActionResult {
        action: ActionKind,
        result: Result<serde_json::Value, ErrorInfo>,
    },
}

fn event_to_app(event: Event) -> AppEvent {
    match event {
        Event::Snapshot { snapshot } => AppEvent::Snapshot(snapshot),
        Event::State { state } => AppEvent::State(state),
        Event::Stats { stats } => AppEvent::Stats(stats),
        Event::Settings { settings } => AppEvent::Settings(settings),
        Event::Log { entry } => AppEvent::Log(entry),
    }
}

/// Start the bridge thread. Returns immediately; events flow on `event_tx`.
pub fn spawn_bridge(
    socket: PathBuf,
    demo: bool,
    event_tx: Sender<AppEvent>,
    command_rx: Receiver<AppCommand>,
) {
    let _ = std::thread::Builder::new()
        .name("thelooper-bridge".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = event_tx.try_send(AppEvent::DaemonUnavailable(format!(
                        "could not start bridge runtime: {e}"
                    )));
                    return;
                }
            };
            rt.block_on(async move {
                if demo {
                    run_demo(event_tx, command_rx).await;
                } else {
                    run_bridge(socket, event_tx, command_rx).await;
                }
            });
        });
}

async fn read_message<R: AsyncRead + Unpin>(
    lines: &mut LineReader<BufReader<R>>,
) -> Option<ServerMessage> {
    loop {
        match lines.next_line(MAX_LINE_BYTES).await {
            Ok(Some(line)) => {
                if line.trim().is_empty() {
                    continue;
                }
                match ServerMessage::parse_line(&line) {
                    Ok(msg) => return Some(msg),
                    Err(_) => return None,
                }
            }
            Ok(None) => return None,
            Err(_) => return None,
        }
    }
}

fn connect_error(socket: &std::path::Path, error: std::io::Error) -> AppEvent {
    use std::io::ErrorKind;
    match error.kind() {
        #[cfg(not(target_os = "linux"))]
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => AppEvent::DaemonUnavailable(
            "Service unavailable. Retrying… If this persists, run the TheLooper installer again."
                .into(),
        ),
        #[cfg(target_os = "linux")]
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => AppEvent::DaemonMissing(format!(
            "No routing service is listening at {}. Retrying…",
            socket.display()
        )),
        ErrorKind::PermissionDenied => AppEvent::DaemonUnavailable(
            "Access denied. Open TheLooper from the account that installed it.".into(),
        ),
        _ => AppEvent::DaemonUnavailable(format!("Cannot reach {}: {error}", socket.display())),
    }
}

async fn run_bridge(socket: PathBuf, tx: Sender<AppEvent>, rx: Receiver<AppCommand>) {
    loop {
        if tx.is_closed() {
            return;
        }
        #[cfg(unix)]
        let connection = UnixStream::connect(&socket).await;
        #[cfg(windows)]
        let connection = tokio::net::windows::named_pipe::ClientOptions::new().open(&socket);
        let stream = match connection {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(connect_error(&socket, e)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let (r, mut writer) = tokio::io::split(stream);
        let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<ServerMessage>();
        let reader_task = tokio::spawn(async move {
            let mut lines = LineReader::new(BufReader::new(r));
            while let Some(msg) = read_message(&mut lines).await {
                if msg_tx.send(msg).is_err() {
                    break;
                }
            }
        });

        // Wait for the initial snapshot.
        let snapshot = match tokio::time::timeout(Duration::from_secs(10), msg_rx.recv()).await {
            Ok(Some(ServerMessage::Event {
                event: Event::Snapshot { snapshot },
            })) => snapshot,
            other => {
                reader_task.abort();
                let detail = match other {
                    Err(_) => {
                        "The service did not respond within 10 seconds. Retrying…".to_string()
                    }
                    Ok(None) => {
                        "The service closed the connection before reporting its status.".to_string()
                    }
                    Ok(Some(_)) => "The service sent an unexpected first message.".to_string(),
                };
                let _ = tx.send(AppEvent::DaemonUnavailable(detail)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        // Don't replay actions queued against a previous service instance.
        while rx.try_recv().is_ok() {}
        if tx.send(AppEvent::Snapshot(snapshot)).await.is_err() {
            reader_task.abort();
            return;
        }

        let mut next_id = 1u64;
        let mut pending: VecDeque<(u64, ActionKind)> = VecDeque::new();
        'session: loop {
            tokio::select! {
                cmd = rx.recv() => {
                    let Ok(cmd) = cmd else {
                        reader_task.abort();
                        return;
                    };
                    let action = cmd.action();
                    let id = next_id;
                    next_id += 1;
                    if write_json(&mut writer, &Request { id, cmd: cmd.into_proto() }).await.is_err() {
                        let _ = tx.send(AppEvent::ActionResult {
                            action,
                            result: Err(ErrorInfo::new("io", "connection to daemon lost")),
                        }).await;
                        break 'session;
                    }
                    pending.push_back((id, action));
                }
                msg = msg_rx.recv() => {
                    match msg {
                        Some(ServerMessage::Event { event }) => {
                            if tx.send(event_to_app(event)).await.is_err() {
                                reader_task.abort();
                                return;
                            }
                        }
                        Some(ServerMessage::Reply(reply)) => {
                            if let Some(pos) = pending.iter().position(|(id, _)| *id == reply.id) {
                                let (_, action) = pending.remove(pos).unwrap();
                                let result = if reply.ok {
                                    Ok(reply.data.unwrap_or(serde_json::Value::Null))
                                } else {
                                    Err(reply.error.unwrap_or_else(|| {
                                        ErrorInfo::new("error", "daemon reported failure")
                                    }))
                                };
                                let _ = tx.send(AppEvent::ActionResult { action, result }).await;
                            }
                        }
                        None => {
                            // Reader ended: daemon went away.
                            for (_, action) in pending.drain(..) {
                                let _ = tx.send(AppEvent::ActionResult {
                                    action,
                                    result: Err(ErrorInfo::new("io", "connection to daemon lost")),
                                }).await;
                            }
                            break 'session;
                        }
                    }
                }
            }
        }
        reader_task.abort();
        let _ = tx
            .send(AppEvent::DaemonUnavailable(
                "Lost connection to the routing service. Retrying…".into(),
            ))
            .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// ---------------------------------------------------------------------------
// Demo mode
// ---------------------------------------------------------------------------

/// Minimal simulated daemon used by `thelooper-gui --demo`.
struct Demo {
    tx: Sender<AppEvent>,
    settings: Settings,
    state: State,
    stats: Stats,
    verify_direct: Option<String>,
    auto_connect_wait: u32,
    /// In-flight connection animation: ticks until connected.
    connect_step: Option<u32>,
    connect_with_country: Option<String>,
    disconnect_step: Option<u32>,
    verify_wait: Option<u32>,
    newnym_wait: Option<u32>,
    tick: u32,
    country_cycle: u32,
}

impl Demo {
    async fn send(&self, ev: AppEvent) {
        let _ = self.tx.send(ev).await;
    }

    fn log(&self, level: LogLevel, message: &str) -> AppEvent {
        let ts = now_ms();
        AppEvent::Log(LogEntry {
            ts_ms: ts,
            level,
            message: message.into(),
        })
    }

    fn exit_for(&mut self) -> ExitInfo {
        let country = self.settings.exit_country.clone();
        self.country_cycle += 1;
        let (cc, name, ip) = match (country.as_deref(), self.country_cycle % 2) {
            (Some("de"), 0) => ("de", "DresdenExit", "45.153.160.140"),
            (Some("de"), _) => ("de", "NurembergExit", "45.153.160.141"),
            (Some("us"), _) => ("us", "LibertyExit", "104.244.72.115"),
            (Some("nl"), _) => ("nl", "AmsterdamExit", "185.220.101.4"),
            (Some("jp"), _) => ("jp", "TokyoExit", "185.220.101.22"),
            (Some("gb"), _) => ("gb", "LondonExit", "185.220.101.33"),
            _ => ("de", "DresdenExit", "45.153.160.140"),
        };
        ExitInfo {
            nickname: format!(
                "{name}{}",
                if self.country_cycle.is_multiple_of(2) {
                    ""
                } else {
                    "2"
                }
            ),
            fingerprint: format!(
                "{:0>40}",
                match cc {
                    "de" => "0061D22AFD1F06D4E6F35006BD3D9C21D7981EA9",
                    "us" => "A53C46F5B157DD83365A6AB8F17A3C4B4C3E0E1D",
                    "nl" => "0C475B0E7A6B2B9F2C5EB1C4F7C0F6A4D4C4F6A2",
                    "jp" => "11A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4",
                    _ => "2B5C7D9E1F3A5B7C9D1E3F5A7B9C1D3E5F7A9B1C",
                }
                .chars()
                .take(40)
                .collect::<String>()
            ),
            ip: Some(ip.into()),
            country: Some(cc.into()),
            circuit_id: format!("{}", 1000 + self.country_cycle),
            hops: vec!["GuardRelay1".into(), "MiddleRelay7".into(), name.into()],
        }
    }

    fn start_connect(&mut self) {
        self.state = State::Connecting {
            stage: Stage::Firewall,
            progress: 0,
            summary: "Arming firewall".into(),
        };
        self.connect_step = Some(0);
        self.disconnect_step = None;
    }

    async fn tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if self.tick == 1 {
            // Initial auto-connect so the demo showcases the full flow.
            self.auto_connect_wait = 6;
            return;
        }
        if self.auto_connect_wait > 0 {
            self.auto_connect_wait -= 1;
            if self.auto_connect_wait == 0 && matches!(self.state, State::Disconnected) {
                self.start_connect();
                self.send(AppEvent::State(self.state.clone())).await;
            }
        }
        if let Some(step) = self.connect_step {
            let next = step + 1;
            match next {
                1 => {
                    self.state = State::Connecting {
                        stage: Stage::Firewall,
                        progress: 10,
                        summary: "Flushing connection tracking".into(),
                    };
                }
                2 => {
                    self.state = State::Connecting {
                        stage: Stage::TorStart,
                        progress: 20,
                        summary: "Waiting for Tor to bootstrap".into(),
                    };
                }
                6 => {
                    self.state = State::Connecting {
                        stage: Stage::Bootstrap,
                        progress: 38,
                        summary: "Connecting to a relay".into(),
                    };
                }
                10 => {
                    self.state = State::Connecting {
                        stage: Stage::Bootstrap,
                        progress: 71,
                        summary: "Handshaking with a relay".into(),
                    };
                }
                14 => {
                    self.state = State::Connecting {
                        stage: Stage::Bootstrap,
                        progress: 95,
                        summary: "Establishing an encrypted directory connection".into(),
                    };
                }
                18 => {
                    let exit = self.exit_for();
                    let country = self
                        .connect_with_country
                        .take()
                        .or_else(|| self.settings.exit_country.clone());
                    let _ = country;
                    let name = exit.nickname.clone();
                    self.state = State::Connected {
                        since: now_ms() / 1000,
                        exit: Some(exit),
                    };
                    self.connect_step = None;
                    self.send(AppEvent::State(self.state.clone())).await;
                    self.send(self.log(LogLevel::Info, "Bootstrapped 100% (done)"))
                        .await;
                    self.send(self.log(LogLevel::Info, &format!("Circuit established via {name}")))
                        .await;
                    return;
                }
                _ => {
                    self.connect_step = Some(next);
                    self.send(AppEvent::State(self.state.clone())).await;
                    return;
                }
            }
            self.connect_step = Some(next);
            self.send(AppEvent::State(self.state.clone())).await;
            return;
        }
        if let Some(step) = self.disconnect_step {
            let next = step + 1;
            if next >= 3 {
                self.disconnect_step = None;
                self.state = State::Disconnected;
                self.stats = Stats::default();
                self.send(AppEvent::State(self.state.clone())).await;
                self.send(self.log(LogLevel::Info, "Disconnected; firewall rules removed"))
                    .await;
            } else {
                self.disconnect_step = Some(next);
            }
            return;
        }
        if let Some(wait) = self.verify_wait {
            if wait <= 1 {
                self.verify_wait = None;
                let res = VerifyResult {
                    country: if self.state.is_connected() {
                        self.exit_for().country
                    } else {
                        None
                    },
                    ip: if matches!(self.state, State::Connected { .. }) {
                        self.exit_for()
                            .ip
                            .unwrap_or_else(|| "45.153.160.140".into())
                    } else {
                        self.verify_direct
                            .clone()
                            .unwrap_or_else(|| "104.28.239.8".into())
                    },
                    is_tor: matches!(self.state, State::Connected { .. }),
                    mode: if self.state.is_armed() {
                        VerifyMode::Transparent
                    } else {
                        VerifyMode::Direct
                    },
                };
                let _ = self
                    .send(AppEvent::ActionResult {
                        action: ActionKind::Verify,
                        result: Ok(serde_json::to_value(&res).unwrap()),
                    })
                    .await;
            } else {
                self.verify_wait = Some(wait - 1);
            }
        }
        if let Some(wait) = self.newnym_wait {
            if wait <= 1 {
                self.newnym_wait = None;
                if let State::Connected { since, .. } = &self.state {
                    let since = *since;
                    let exit = self.exit_for();
                    let name = exit.nickname.clone();
                    self.state = State::Connected {
                        since,
                        exit: Some(exit),
                    };
                    self.send(AppEvent::State(self.state.clone())).await;
                    self.send(self.log(
                        LogLevel::Info,
                        &format!("New identity applied; exit now {name}"),
                    ))
                    .await;
                }
                self.send(AppEvent::ActionResult {
                    action: ActionKind::NewIdentity,
                    result: Ok(serde_json::Value::Null),
                })
                .await;
            } else {
                self.newnym_wait = Some(wait - 1);
            }
        }
        if matches!(self.state, State::Connected { .. }) {
            let down = 180_000
                + ((self.tick as u64 * 7919) % 240_000)
                + if self.tick.is_multiple_of(7) {
                    700_000
                } else {
                    0
                };
            let up = 30_000 + ((self.tick as u64 * 3571) % 90_000);
            self.stats.bytes_read += down / 2;
            self.stats.bytes_written += up / 2;
            self.stats.circuits = 6;
            self.stats.blocked_packets += if self.tick.is_multiple_of(9) { 1 } else { 0 };
            self.send(AppEvent::Stats(self.stats.clone())).await;
            if self.tick.is_multiple_of(24) {
                self.send(self.log(LogLevel::Info, "Heartbeat: Tor circuits healthy"))
                    .await;
            }
        }
    }

    async fn handle(&mut self, cmd: AppCommand) {
        let action = cmd.action();
        match cmd {
            AppCommand::Connect => {
                if matches!(
                    self.state,
                    State::Disconnected | State::Failed { .. } | State::Degraded { .. }
                ) {
                    self.start_connect();
                    let _ = self
                        .send(AppEvent::ActionResult {
                            action,
                            result: Ok(serde_json::Value::Null),
                        })
                        .await;
                    self.send(AppEvent::State(self.state.clone())).await;
                    self.send(self.log(LogLevel::Info, "Arming firewall and starting Tor"))
                        .await;
                } else {
                    let _ = self
                        .send(AppEvent::ActionResult {
                            action,
                            result: Ok(serde_json::Value::Null),
                        })
                        .await;
                }
            }
            AppCommand::Disconnect => {
                if !matches!(self.state, State::Disconnected) {
                    self.connect_step = None;
                    self.state = State::Disconnecting;
                    self.disconnect_step = Some(0);
                    let _ = self
                        .send(AppEvent::ActionResult {
                            action,
                            result: Ok(serde_json::Value::Null),
                        })
                        .await;
                    self.send(AppEvent::State(self.state.clone())).await;
                } else {
                    let _ = self
                        .send(AppEvent::ActionResult {
                            action,
                            result: Ok(serde_json::Value::Null),
                        })
                        .await;
                }
            }
            AppCommand::NewIdentity => {
                if matches!(self.state, State::Connected { .. }) {
                    self.newnym_wait = Some(4);
                    self.send(self.log(LogLevel::Info, "New identity requested (SIGNAL NEWNYM)"))
                        .await;
                } else {
                    let _ = self
                        .send(AppEvent::ActionResult {
                            action,
                            result: Err(ErrorInfo::new("not_connected", "Tor is not connected")),
                        })
                        .await;
                }
            }
            AppCommand::Verify => {
                self.verify_wait = Some(4);
            }
            AppCommand::SetCountry(country) => {
                self.settings.exit_country = country.clone();
                let settings = self.settings.clone();
                let _ = self
                    .send(AppEvent::ActionResult {
                        action,
                        result: Ok(serde_json::json!({ "settings": settings })),
                    })
                    .await;
                self.send(AppEvent::Settings(settings)).await;
                if matches!(self.state, State::Connected { .. }) {
                    self.start_connect();
                    self.send(AppEvent::State(self.state.clone())).await;
                    self.send(self.log(LogLevel::Info, "Restarting Tor for new exit country"))
                        .await;
                }
            }
            AppCommand::SetSettings(patch) => {
                self.settings.apply(&patch);
                let settings = self.settings.clone();
                let _ = self
                    .send(AppEvent::ActionResult {
                        action,
                        result: Ok(serde_json::json!({ "settings": settings })),
                    })
                    .await;
                self.send(AppEvent::Settings(settings)).await;
            }
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tokio::test]
async fn demo_replies_once_per_identity() {
    let (tx, events) = async_channel::unbounded();
    let (commands, rx) = async_channel::unbounded();
    let worker = tokio::spawn(run_demo(tx, rx));
    commands.send(AppCommand::Connect).await.unwrap();
    let mut count = 0;
    let mut samples = 0;
    while let Ok(event) = events.recv().await {
        match event {
            AppEvent::State(State::Connected { .. }) if samples == 0 => {
                samples = 1;
                commands.send(AppCommand::NewIdentity).await.unwrap();
            }
            AppEvent::ActionResult {
                action: ActionKind::NewIdentity,
                ..
            } => count += 1,
            AppEvent::Stats(_) if samples > 0 => {
                samples += 1;
                if samples > 6 {
                    break;
                }
            }
            _ => (),
        }
    }
    worker.abort();
    assert_eq!(count, 1);
}

async fn run_demo(tx: Sender<AppEvent>, rx: Receiver<AppCommand>) {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<AppCommand>();
    // Forward async-channel commands into the tokio select below.
    tokio::spawn(async move {
        while let Ok(c) = rx.recv().await {
            if cmd_tx.send(c).is_err() {
                break;
            }
        }
    });
    let mut demo = Demo {
        tx: tx.clone(),
        settings: Settings::default(),
        state: State::Disconnected,
        stats: Stats::default(),
        verify_direct: Some("104.28.239.8".into()),
        auto_connect_wait: 0,
        connect_step: None,
        connect_with_country: None,
        disconnect_step: None,
        verify_wait: None,
        newnym_wait: None,
        tick: 0,
        country_cycle: 0,
    };
    let snap = Snapshot {
        state: demo.state.clone(),
        settings: demo.settings.clone(),
        stats: demo.stats.clone(),
        logs: vec![LogEntry {
            ts_ms: now_ms(),
            level: LogLevel::Info,
            message: "Demo mode: simulated daemon (no root, no real tunnel)".into(),
        }],
    };
    let _ = tx.send(AppEvent::Snapshot(snap)).await;
    let mut interval = tokio::time::interval(Duration::from_millis(180));
    loop {
        tokio::select! {
            _ = interval.tick() => demo.tick().await,
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(c) => demo.handle(c).await,
                    None => return,
                }
            }
        }
    }
}
