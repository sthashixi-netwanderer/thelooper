//! The daemon actor: executes state-machine effects, supervises Tor, polls
//! stats and answers IPC requests.

use crate::config::{load_settings, save_settings};
use crate::fw::{Firewall, FwParams};
use crate::ipc::{self, AuthPolicy};
use crate::machine::{Effect, FAILED_DISMISS_SECS, In, Machine};
use crate::recovery::{self, DesiredRead};
use crate::tor::TorUser;
use crate::tor::bootstrap::TorEvent;
use crate::tor::control::TorControl;
use crate::tor::supervisor::{GEOIP_FILE, GEOIP6_FILE, TorLaunch, TorPorts, TorProcess};
use crate::verify;
use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thelooper_proto::{
    CONNECT_TIMEOUT_SECS, Command, ErrorInfo, Event, ExitInfo, LogEntry, LogLevel, MAX_LINE_BYTES,
    Settings, Snapshot, State, Stats,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::MissedTickBehavior;

/// Maximum number of log entries retained for snapshots / `logs`.
pub const LOG_CAPACITY: usize = 500;

/// All filesystem paths the daemon owns.
#[derive(Clone, Debug)]
pub struct DaemonPaths {
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
    pub torrc_path: PathBuf,
    pub pid_file: PathBuf,
    pub state_path: PathBuf,
    pub config_path: PathBuf,
    pub control_socket: PathBuf,
    pub data_dir: PathBuf,
    pub tor_bin: PathBuf,
    pub geoip_file: PathBuf,
    pub geoip6_file: PathBuf,
}

impl DaemonPaths {
    /// Production paths (all constants from `thelooper-proto`).
    pub fn production() -> Self {
        Self {
            runtime_dir: PathBuf::from(thelooper_proto::RUNTIME_DIR),
            socket_path: PathBuf::from(thelooper_proto::DEFAULT_SOCKET_PATH),
            torrc_path: PathBuf::from(thelooper_proto::TORRC_PATH),
            pid_file: PathBuf::from(thelooper_proto::TOR_PID_PATH),
            state_path: PathBuf::from(thelooper_proto::STATE_PATH),
            config_path: PathBuf::from(thelooper_proto::CONFIG_PATH),
            control_socket: PathBuf::from(thelooper_proto::TOR_CONTROL_SOCKET),
            data_dir: PathBuf::from(thelooper_proto::TOR_DATA_DIR),
            tor_bin: PathBuf::from(thelooper_proto::TOR_BINARY),
            geoip_file: PathBuf::from(GEOIP_FILE),
            geoip6_file: PathBuf::from(GEOIP6_FILE),
        }
    }

    /// Development/test layout: everything under `root`.
    pub fn dev(root: &Path) -> Self {
        Self {
            runtime_dir: root.to_path_buf(),
            socket_path: root.join("ctl.sock"),
            torrc_path: root.join("torrc"),
            pid_file: root.join("tor.pid"),
            state_path: root.join("state.json"),
            config_path: root.join("config.toml"),
            control_socket: root.join("tor-run").join("control.sock"),
            data_dir: root.join("tor-data"),
            tor_bin: PathBuf::from(thelooper_proto::TOR_BINARY),
            geoip_file: PathBuf::from(GEOIP_FILE),
            geoip6_file: PathBuf::from(GEOIP6_FILE),
        }
    }
}

/// Configuration for the daemon process (production or test).
#[derive(Clone)]
pub struct DaemonConfig {
    pub paths: DaemonPaths,
    pub ports: TorPorts,
    pub fw: Firewall,
    /// `Some` in production: Tor drops privileges to this user and the firewall
    /// exempts its UID. `None` in dev/test runs.
    pub tor_user: Option<TorUser>,
    pub curl_bin: PathBuf,
    pub auth: AuthPolicy,
    pub production: bool,
}

fn tor_account(etc: &std::path::Path) -> &'static str {
    if etc.join("fedora-release").is_file() {
        "toranon"
    } else if etc.join("debian_version").is_file() {
        "debian-tor"
    } else {
        thelooper_proto::TOR_USER
    }
}

#[test]
fn distro_accounts_match_the_installed_tor_package() {
    let etc = tempfile::tempdir().unwrap();
    assert_eq!(tor_account(etc.path()), "tor");
    std::fs::write(etc.path().join("fedora-release"), "Fedora Linux 45").unwrap();
    assert_eq!(tor_account(etc.path()), "toranon");
    std::fs::remove_file(etc.path().join("fedora-release")).unwrap();
    std::fs::write(etc.path().join("debian_version"), "13").unwrap();
    assert_eq!(tor_account(etc.path()), "debian-tor");
}

impl DaemonConfig {
    pub fn production() -> Result<Self, String> {
        let name = tor_account(std::path::Path::new("/etc"));
        let tor_user = crate::tor::resolve_user(name).map_err(|e| e.to_string())?;
        if tor_user.uid == 0 {
            return Err("Tor requires an unprivileged system account".into());
        }
        Ok(Self {
            paths: DaemonPaths::production(),
            ports: TorPorts::default(),
            fw: Firewall::new(),
            tor_user: Some(tor_user),
            curl_bin: verify::default_curl(),
            auth: AuthPolicy::Production,
            production: true,
        })
    }
}

/// Asynchronous completions delivered to the actor.
pub enum AsyncMsg {
    Bootstrap {
        flow: u64,
        progress: u8,
        summary: String,
    },
    ControlEstablished {
        flow: u64,
        control: Arc<TorControl>,
    },
    TorReady {
        flow: u64,
        now_ms: u64,
        exit: Option<ExitInfo>,
    },
    TorConnectFailed {
        flow: u64,
        reason: String,
    },
    ControlClosed {
        flow: u64,
        now_ms: u64,
        reason: String,
    },
    Stats {
        flow: u64,
        stats: Stats,
        exit: Option<ExitInfo>,
    },
    BlockedOnly {
        flow: u64,
        count: u64,
    },
    Timer {
        flow: u64,
        kind: TimerKind,
    },
    NewNym {
        flow: u64,
        result: Result<(), String>,
        reply: oneshot::Sender<Result<Option<serde_json::Value>, ErrorInfo>>,
    },
    Verify {
        flow: u64,
        result: Result<thelooper_proto::VerifyResult, String>,
        reply: oneshot::Sender<Result<Option<serde_json::Value>, ErrorInfo>>,
    },
    TorLog {
        line: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerKind {
    ConnectTimeout,
    Reconnect,
    FailedDismiss,
}

pub enum ActorMsg {
    Request {
        cmd: Command,
        reply: oneshot::Sender<Result<Option<serde_json::Value>, ErrorInfo>>,
    },
    Snapshot {
        reply: oneshot::Sender<Snapshot>,
    },
    Async(AsyncMsg),
}

struct Daemon {
    cfg: DaemonConfig,
    machine: Machine,
    stats: Stats,
    logs: VecDeque<LogEntry>,
    events_tx: broadcast::Sender<Event>,
    msg_tx: mpsc::Sender<ActorMsg>,
    /// Flow generation: bumped whenever Tor or the firewall is replaced/stopped
    /// so late watcher events and timers from old flows are ignored.
    flow: u64,
    gen_shared: Arc<AtomicU64>,
    tor_proc: Option<TorProcess>,
    control: Option<Arc<TorControl>>,
}

impl Daemon {
    fn new(
        cfg: DaemonConfig,
        msg_tx: mpsc::Sender<ActorMsg>,
        events_tx: broadcast::Sender<Event>,
    ) -> Self {
        let settings = match load_settings(&cfg.paths.config_path) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load settings; using defaults");
                Settings::default()
            }
        };
        Self {
            cfg,
            machine: Machine::new(settings),
            stats: Stats::default(),
            logs: VecDeque::new(),
            events_tx,
            msg_tx,
            flow: 1,
            gen_shared: Arc::new(AtomicU64::new(1)),
            tor_proc: None,
            control: None,
        }
    }

    fn bump_gen(&mut self) {
        self.flow = self.flow.wrapping_add(1).max(1);
        self.gen_shared.store(self.flow, Ordering::SeqCst);
    }

    fn broadcast(&self, event: Event) {
        let _ = self.events_tx.send(event);
    }

    fn push_log(&mut self, level: LogLevel, message: String) {
        match level {
            LogLevel::Info => tracing::info!("{message}"),
            LogLevel::Warn => tracing::warn!("{message}"),
            LogLevel::Error => tracing::error!("{message}"),
        }
        let entry = LogEntry {
            ts_ms: recovery::now_ms(),
            level,
            message,
        };
        if self.logs.len() >= LOG_CAPACITY {
            self.logs.pop_front();
        }
        self.logs.push_back(entry.clone());
        self.broadcast(Event::Log { entry });
    }

    fn snapshot(&self) -> Snapshot {
        let logs: Vec<LogEntry> = self.logs.iter().rev().take(200).rev().cloned().collect();
        Snapshot {
            state: self.machine.state.clone(),
            settings: self.machine.settings.clone(),
            stats: self.stats.clone(),
            logs,
        }
    }

    fn fw_params(&self) -> FwParams {
        let tor_uid = self
            .cfg
            .tor_user
            .as_ref()
            .map(|u| u.uid)
            .unwrap_or_else(crate::tor::current_uid);
        FwParams {
            tor_uid,
            trans_port: self.cfg.ports.trans_port,
            dns_port: self.cfg.ports.dns_port,
            allow_dhcp: self.machine.settings.allow_dhcp,
        }
    }

    fn preflight(&self) -> Result<(), String> {
        for (label, path) in [
            ("tor", self.cfg.paths.tor_bin.as_path()),
            ("nft", self.cfg.fw.nft.bin()),
            ("conntrack", self.cfg.fw.conntrack.bin()),
            ("curl", self.cfg.curl_bin.as_path()),
            ("GeoIP file", self.cfg.paths.geoip_file.as_path()),
            ("GeoIPv6 file", self.cfg.paths.geoip6_file.as_path()),
        ] {
            if !path.exists() {
                return Err(format!(
                    "required file {label} not found at {}",
                    path.display()
                ));
            }
        }
        if self.cfg.production && self.cfg.tor_user.is_none() {
            return Err("Tor system user is not configured".into());
        }
        Ok(())
    }

    /// Feed one event into the reducer and execute all effects (including
    /// inline follow-up events) in order.
    async fn handle_input(&mut self, input: In) {
        let mut queue: VecDeque<In> = VecDeque::from([input]);
        while let Some(ev) = queue.pop_front() {
            let before_state = self.machine.state.clone();
            let before_settings = self.machine.settings.clone();
            let effects = self.machine.apply(ev);
            if self.machine.state != before_state {
                self.broadcast(Event::State {
                    state: self.machine.state.clone(),
                });
            }
            if self.machine.settings != before_settings {
                self.broadcast(Event::Settings {
                    settings: self.machine.settings.clone(),
                });
            }
            for eff in effects {
                match eff {
                    Effect::SaveDesired(d) => {
                        if let Err(e) = recovery::write_desired(&self.cfg.paths.state_path, d) {
                            tracing::warn!(error = %e, "could not persist desired state");
                        }
                    }
                    Effect::SaveSettings => {
                        if let Err(e) =
                            save_settings(&self.cfg.paths.config_path, &self.machine.settings)
                        {
                            self.push_log(LogLevel::Error, format!("Could not save settings: {e}"));
                        }
                    }
                    Effect::Log(level, msg) => self.push_log(level, msg),
                    Effect::ArmFirewall => {
                        self.bump_gen();
                        self.control = None;
                        let params = self.fw_params();
                        match self.cfg.fw.arm(&params).await {
                            Ok(()) => queue.push_back(In::FirewallArmed),
                            Err(e) => queue.push_back(In::FirewallFailed(e.to_string())),
                        }
                    }
                    Effect::FlushConntrackStep => match self.cfg.fw.flush_conntrack().await {
                        Ok(()) => queue.push_back(In::ConntrackDone),
                        Err(e) => queue.push_back(In::ConntrackFailed(e.to_string())),
                    },
                    Effect::StartTorStep => {
                        self.bump_gen();
                        self.control = None;
                        match self.start_tor().await {
                            Ok(()) => queue.push_back(In::TorStarted),
                            Err(e) => queue.push_back(In::TorStartFailed(e)),
                        }
                    }
                    Effect::RestartTor => {
                        self.bump_gen();
                        self.control = None;
                        self.stop_tor().await;
                        match self.start_tor().await {
                            Ok(()) => queue.push_back(In::TorStarted),
                            Err(e) => queue.push_back(In::TorStartFailed(e)),
                        }
                    }
                    Effect::StopForRecovery => {
                        self.bump_gen();
                        self.control = None;
                        self.stop_tor().await;
                    }
                    Effect::StartBootstrapWatch => self.spawn_bootstrap_watch(),
                    Effect::ScheduleConnectTimeout(secs) => {
                        self.spawn_timer(TimerKind::ConnectTimeout, secs)
                    }
                    Effect::ScheduleReconnect(secs) => self.spawn_timer(TimerKind::Reconnect, secs),
                    Effect::ScheduleFailedDismiss(secs) => {
                        self.spawn_timer(TimerKind::FailedDismiss, secs)
                    }
                    Effect::Cleanup => {
                        self.bump_gen();
                        self.control = None;
                        let res = self.do_cleanup().await;
                        queue.push_back(In::CleanupDone(res));
                    }
                    Effect::Rollback => {
                        self.bump_gen();
                        self.control = None;
                        queue.push_back(In::CleanupDone(self.do_cleanup().await));
                    }
                    Effect::FlushConntrackQuiet => {
                        if let Err(e) = self.cfg.fw.flush_conntrack().await {
                            tracing::debug!(error = %e, "post-recovery conntrack flush failed");
                        }
                    }
                    Effect::RearmFirewall => {
                        let params = self.fw_params();
                        match self.cfg.fw.arm(&params).await {
                            Ok(()) => queue.push_back(In::RearmSucceeded),
                            Err(e) => queue.push_back(In::RearmFailed(e.to_string())),
                        }
                    }
                }
            }
        }
    }

    fn spawn_timer(&self, kind: TimerKind, secs: u64) {
        let tx = self.msg_tx.clone();
        let flow = self.flow;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            let _ = tx
                .send(ActorMsg::Async(AsyncMsg::Timer { flow, kind }))
                .await;
        });
    }

    fn spawn_bootstrap_watch(&mut self) {
        let tx = self.msg_tx.clone();
        let flow = self.flow;
        let socket = self.cfg.paths.control_socket.clone();
        let gen_shared = self.gen_shared.clone();
        tokio::spawn(async move {
            bootstrap_watch(tx, flow, socket, gen_shared).await;
        });
    }

    async fn start_tor(&mut self) -> Result<(), String> {
        // Kill a Tor left behind by a crashed daemon before spawning a new one.
        match recovery::kill_stale_tor(&self.cfg.paths.pid_file, &self.cfg.paths.torrc_path).await {
            Ok(Some(pid)) => {
                self.push_log(LogLevel::Warn, format!("Stopped stale Tor process {pid}"));
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "stale tor cleanup failed"),
        }
        let launch = TorLaunch {
            bin: self.cfg.paths.tor_bin.clone(),
            torrc_path: self.cfg.paths.torrc_path.clone(),
            runtime_dir: self
                .cfg
                .paths
                .control_socket
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.cfg.paths.runtime_dir.clone()),
            control_socket: self.cfg.paths.control_socket.clone(),
            data_dir: self.cfg.paths.data_dir.clone(),
            pid_file: self.cfg.paths.pid_file.clone(),
            geoip_file: self.cfg.paths.geoip_file.clone(),
            geoip6_file: self.cfg.paths.geoip6_file.clone(),
            ports: self.cfg.ports,
            user: self.cfg.tor_user.clone(),
        };
        let mut proc = TorProcess::new(launch);
        let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
        let tx = self.msg_tx.clone();
        tokio::spawn(async move {
            while let Some(line) = log_rx.recv().await {
                if tx
                    .send(ActorMsg::Async(AsyncMsg::TorLog { line }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        proc.start(self.machine.settings.exit_country.as_deref(), log_tx)
            .await
            .map_err(|e| e.to_string())?;
        self.tor_proc = Some(proc);
        Ok(())
    }

    async fn stop_tor(&mut self) {
        if let Some(mut proc) = self.tor_proc.take()
            && let Err(e) = proc.stop().await
        {
            tracing::warn!(error = %e, "error stopping tor");
        }
    }

    /// Stop Tor, remove our firewall tables, flush conntrack. Returns an error
    /// only if removing the firewall tables failed (rules may still be armed).
    async fn do_cleanup(&mut self) -> Result<(), String> {
        self.stop_tor().await;
        let mut result = Ok(());
        if let Err(e) = self.cfg.fw.remove().await {
            result = Err(e.to_string());
        } else if let Err(e) = self.cfg.fw.flush_conntrack().await {
            self.push_log(LogLevel::Warn, format!("Could not flush conntrack: {e}"));
        }
        result
    }

    async fn startup(&mut self) {
        let desired = recovery::read_desired(&self.cfg.paths.state_path);
        match desired {
            DesiredRead::Valid(true) => {
                self.push_log(
                    LogLevel::Info,
                    "Recovering active tunnel after daemon restart".into(),
                );
                self.handle_input(In::Connect).await;
            }
            DesiredRead::Valid(false) | DesiredRead::Missing | DesiredRead::Corrupt => {
                if matches!(desired, DesiredRead::Corrupt) {
                    self.push_log(LogLevel::Warn, "Ignoring corrupt state.json".into());
                }
                // Clean any residue from a previous crash; both calls are
                // idempotent and best-effort here.
                if let Err(e) = self.cfg.fw.remove().await
                    && self.cfg.production
                {
                    self.handle_input(In::CleanupDone(Err(e.to_string()))).await;
                    return;
                }
                match recovery::kill_stale_tor(&self.cfg.paths.pid_file, &self.cfg.paths.torrc_path)
                    .await
                {
                    Ok(Some(pid)) => {
                        self.push_log(LogLevel::Warn, format!("Stopped stale Tor process {pid}"))
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "stale tor cleanup failed"),
                }
                if self.machine.settings.auto_connect {
                    match self.preflight() {
                        Ok(()) => self.handle_input(In::Connect).await,
                        Err(e) => {
                            self.push_log(LogLevel::Error, format!("Auto-connect skipped: {e}"))
                        }
                    }
                }
            }
        }
    }

    async fn graceful_shutdown(&mut self) {
        self.bump_gen();
        self.control = None;
        self.stop_tor().await;
        if let Err(e) = self.cfg.fw.remove().await {
            tracing::warn!(error = %e, "shutdown: could not remove firewall rules");
        }
        if let Err(e) = self.cfg.fw.flush_conntrack().await {
            tracing::warn!(error = %e, "shutdown: could not flush conntrack");
        }
        // state.json is intentionally preserved: if the user wanted to be
        // connected, the next daemon start reconnects.
    }

    async fn run_loop<S: Future<Output = ()>>(
        &mut self,
        msg_rx: &mut mpsc::Receiver<ActorMsg>,
        shutdown: S,
    ) {
        tokio::pin!(shutdown);
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_stats = Instant::now();
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                msg = msg_rx.recv() => match msg {
                    Some(m) => self.handle_msg(m).await,
                    None => break,
                },
                _ = tick.tick() => {
                    self.on_tick().await;
                    if last_stats.elapsed() >= Duration::from_secs(1) {
                        last_stats = Instant::now();
                        self.on_stats_tick();
                    }
                }
            }
        }
    }

    async fn handle_msg(&mut self, msg: ActorMsg) {
        match msg {
            ActorMsg::Snapshot { reply } => {
                let _ = reply.send(self.snapshot());
            }
            ActorMsg::Request { cmd, reply } => self.handle_command(cmd, reply).await,
            ActorMsg::Async(a) => self.handle_async(a).await,
        }
    }

    async fn handle_command(
        &mut self,
        cmd: Command,
        reply: oneshot::Sender<Result<Option<serde_json::Value>, ErrorInfo>>,
    ) {
        match cmd {
            Command::GetState => {
                let snap = self.snapshot();
                let _ = reply.send(Ok(Some(ipc::snapshot_json(&snap))));
            }
            Command::Connect if matches!(self.machine.state, State::CleanupFailed { .. }) => {
                let _ = reply.send(Err(ErrorInfo::new(
                    "cleanup",
                    "Retry Disconnect before connecting",
                )));
            }
            Command::Connect => match self.preflight() {
                Err(msg) => {
                    let _ = reply.send(Err(ErrorInfo::new("preflight_failed", msg)));
                }
                Ok(()) => {
                    self.handle_input(In::Connect).await;
                    let _ = reply.send(Ok(None));
                }
            },
            Command::Disconnect => {
                self.handle_input(In::Disconnect).await;
                let _ = reply.send(match &self.machine.state {
                    State::CleanupFailed { reason } => {
                        Err(ErrorInfo::new("cleanup", reason.clone()))
                    }
                    _ => Ok(None),
                });
            }
            Command::NewIdentity => {
                if !matches!(self.machine.state, State::Connected { .. }) {
                    let _ =
                        reply.send(Err(ErrorInfo::new("not_connected", "Tor is not connected")));
                    return;
                }
                let Some(control) = self.control.clone() else {
                    let _ = reply.send(Err(ErrorInfo::new(
                        "not_connected",
                        "Tor control connection is not ready",
                    )));
                    return;
                };
                let now_ms = recovery::now_ms();
                if let Err(secs) = self.machine.newnym_available(now_ms) {
                    let _ = reply.send(Err(ErrorInfo::new(
                        "cooldown",
                        format!("New Identity was requested recently; try again in {secs}s"),
                    )));
                    return;
                }
                let tx = self.msg_tx.clone();
                let flow = self.flow;
                tokio::spawn(async move {
                    let result = control.newnym().await.map_err(|e| e.to_string());
                    let _ = tx
                        .send(ActorMsg::Async(AsyncMsg::NewNym {
                            flow,
                            result,
                            reply,
                        }))
                        .await;
                });
            }
            Command::Verify => {
                let flow = self.flow;
                let control = self.control.clone();
                let fw = self.cfg.fw.clone();
                let production = self.cfg.production;
                let mode = if self.machine.state.is_armed() {
                    thelooper_proto::VerifyMode::Transparent
                } else {
                    thelooper_proto::VerifyMode::Direct
                };
                let curl = self.cfg.curl_bin.clone();
                let tx = self.msg_tx.clone();
                tokio::spawn(async move {
                    let mut result = if production
                        && mode == thelooper_proto::VerifyMode::Transparent
                        && !fw.presence().await.is_ok_and(|p| p.both())
                    {
                        Err("Cannot confirm both routing tables. Disconnect and retry.".into())
                    } else {
                        verify::check(&curl, mode).await
                    };
                    if let (Some(ctrl), Ok(verified)) = (control, &mut result)
                        && verified.is_tor
                    {
                        verified.country = ctrl.ip_to_country(&verified.ip).await.ok().flatten();
                    }
                    let _ = tx
                        .send(ActorMsg::Async(AsyncMsg::Verify {
                            flow,
                            result,
                            reply,
                        }))
                        .await;
                });
            }
            Command::Logs { limit } => {
                let limit = limit.unwrap_or(100).clamp(1, LOG_CAPACITY as u32) as usize;
                let logs: Vec<LogEntry> =
                    self.logs.iter().rev().take(limit).rev().cloned().collect();
                let _ = reply.send(Ok(Some(serde_json::json!({ "logs": logs }))));
            }
            Command::SetExitCountry { country } => {
                let normalized = match country {
                    None => None,
                    Some(c) => match thelooper_proto::normalize_country(&c) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = reply.send(Err(ErrorInfo::new("invalid_country", e)));
                            return;
                        }
                    },
                };
                self.handle_input(In::SetExitCountry(normalized)).await;
                let _ = reply.send(Ok(Some(
                    serde_json::json!({ "settings": self.machine.settings }),
                )));
            }
            Command::SetSettings { patch } => {
                self.handle_input(In::SettingsPatched(patch)).await;
                if let Some(err) = self.machine.last_patch_error.take() {
                    let _ = reply.send(Err(ErrorInfo::new("firewall", err)));
                } else {
                    let _ = reply.send(Ok(Some(
                        serde_json::json!({ "settings": self.machine.settings }),
                    )));
                }
            }
        }
    }

    async fn handle_async(&mut self, msg: AsyncMsg) {
        match msg {
            AsyncMsg::Bootstrap {
                flow,
                progress,
                summary,
            } => {
                if flow == self.flow {
                    self.handle_input(In::Bootstrap { progress, summary }).await;
                }
            }
            AsyncMsg::ControlEstablished { flow, control } => {
                if flow == self.flow {
                    self.control = Some(control);
                }
            }
            AsyncMsg::TorReady { flow, now_ms, exit } => {
                if flow == self.flow {
                    self.handle_input(In::TorReady { now_ms, exit }).await;
                }
            }
            AsyncMsg::TorConnectFailed { flow, reason } => {
                if flow == self.flow {
                    self.handle_input(In::TorConnectFailed(reason)).await;
                }
            }
            AsyncMsg::ControlClosed {
                flow,
                now_ms,
                reason,
            } => {
                if flow == self.flow {
                    self.bump_gen();
                    self.control = None;
                    self.handle_input(In::ControlClosed { now_ms, reason })
                        .await;
                }
            }
            AsyncMsg::Stats { flow, stats, exit } => {
                if flow != self.flow {
                    return;
                }
                self.stats = stats;
                self.broadcast(Event::Stats {
                    stats: self.stats.clone(),
                });
                if let Some(exit) = exit {
                    let changed = match &self.machine.state {
                        State::Connected { exit: current, .. } => current.as_ref() != Some(&exit),
                        _ => false,
                    };
                    if changed {
                        self.handle_input(In::ExitRefreshed(exit)).await;
                    }
                }
            }
            AsyncMsg::BlockedOnly { flow, count } => {
                if flow == self.flow {
                    self.stats.blocked_packets = count;
                    self.broadcast(Event::Stats {
                        stats: self.stats.clone(),
                    });
                }
            }
            AsyncMsg::Timer { flow, kind } => {
                if flow != self.flow {
                    return;
                }
                match kind {
                    TimerKind::ConnectTimeout => {
                        self.handle_input(In::ConnectTimeout).await;
                    }
                    TimerKind::Reconnect => {
                        self.handle_input(In::ReconnectTimerFired {
                            now_ms: recovery::now_ms(),
                        })
                        .await;
                    }
                    TimerKind::FailedDismiss => {
                        self.handle_input(In::FailedDismiss).await;
                    }
                }
            }
            AsyncMsg::NewNym { flow, reply, .. } | AsyncMsg::Verify { flow, reply, .. }
                if flow != self.flow =>
            {
                let _ = reply.send(Err(ErrorInfo::new("stale", "The connection changed")));
            }
            AsyncMsg::NewNym { result, reply, .. } => match result {
                Ok(()) => {
                    self.machine.record_newnym(recovery::now_ms());
                    self.push_log(
                        LogLevel::Info,
                        "New identity requested (SIGNAL NEWNYM)".into(),
                    );
                    let _ = reply.send(Ok(None));
                }
                Err(e) => {
                    let _ = reply.send(Err(ErrorInfo::new(
                        "tor_error",
                        format!("NEWNYM failed: {e}"),
                    )));
                }
            },
            AsyncMsg::Verify { result, reply, .. } => match result {
                Ok(res) => {
                    let detail = if res.is_tor {
                        format!("Verify: egress IP {} is a Tor exit", res.ip)
                    } else if res.mode == thelooper_proto::VerifyMode::Direct {
                        format!("Verify: direct egress IP {} (not through Tor)", res.ip)
                    } else {
                        format!(
                            "Verify: WARNING egress IP {} is not recognised as Tor",
                            res.ip
                        )
                    };
                    let level = if res.is_tor || res.mode == thelooper_proto::VerifyMode::Direct {
                        LogLevel::Info
                    } else {
                        LogLevel::Warn
                    };
                    self.push_log(level, detail);
                    let _ = reply.send(Ok(Some(
                        serde_json::to_value(res).unwrap_or(serde_json::Value::Null),
                    )));
                }
                Err(e) => {
                    self.push_log(LogLevel::Warn, format!("Verify failed: {e}"));
                    let _ = reply.send(Err(ErrorInfo::new("verify_failed", e)));
                }
            },
            AsyncMsg::TorLog { line } => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return;
                }
                let lower = trimmed.to_ascii_lowercase();
                let level = if lower.contains("[err]") {
                    LogLevel::Error
                } else if lower.contains("[warn]") {
                    LogLevel::Warn
                } else {
                    LogLevel::Info
                };
                let msg: String = trimmed.chars().take(512).collect();
                self.push_log(level, msg);
            }
        }
    }

    async fn on_tick(&mut self) {
        let exited = match self.tor_proc.as_mut() {
            Some(p) => match p.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(error = %e, "try_wait on tor failed");
                    None
                }
            },
            None => None,
        };
        let Some(status) = exited else { return };
        self.tor_proc = None;
        if matches!(
            self.machine.state,
            State::Connecting { .. } | State::Connected { .. } | State::Degraded { .. }
        ) {
            self.bump_gen();
            self.control = None;
            let reason = format!("Tor process exited ({status})");
            self.handle_input(In::TorDied {
                now_ms: recovery::now_ms(),
                reason,
            })
            .await;
        }
    }

    fn on_stats_tick(&mut self) {
        if !self.machine.state.is_armed() {
            return;
        }
        let flow = self.flow;
        if let Some(ctrl) = self.control.clone() {
            let tx = self.msg_tx.clone();
            let fw = self.cfg.fw.clone();
            let prev = self.stats.clone();
            tokio::spawn(async move {
                let traffic = ctrl.traffic().await.ok();
                let circuits = ctrl
                    .circuits()
                    .await
                    .ok()
                    .map(|cs| cs.iter().filter(|c| c.status == "BUILT").count() as u32);
                let exit = ctrl.exit_info().await.ok().flatten();
                let blocked = fw.blocked_packets().await.ok();
                let stats = Stats {
                    bytes_read: traffic.map(|t| t.0).unwrap_or(prev.bytes_read),
                    bytes_written: traffic.map(|t| t.1).unwrap_or(prev.bytes_written),
                    circuits: circuits.unwrap_or(prev.circuits),
                    blocked_packets: blocked.unwrap_or(prev.blocked_packets),
                };
                let _ = tx
                    .send(ActorMsg::Async(AsyncMsg::Stats { flow, stats, exit }))
                    .await;
            });
        } else {
            let tx = self.msg_tx.clone();
            let fw = self.cfg.fw.clone();
            tokio::spawn(async move {
                if let Ok(count) = fw.blocked_packets().await {
                    let _ = tx
                        .send(ActorMsg::Async(AsyncMsg::BlockedOnly { flow, count }))
                        .await;
                }
            });
        }
    }
}

async fn bootstrap_watch(
    tx: mpsc::Sender<ActorMsg>,
    flow: u64,
    socket: PathBuf,
    gen_shared: Arc<AtomicU64>,
) {
    let stale = || gen_shared.load(Ordering::SeqCst) != flow;
    // 1. Wait for the control socket and authenticate.
    let control = loop {
        if stale() {
            return;
        }
        match TorControl::connect(&socket).await {
            Ok(c) => break c,
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    };
    if stale() {
        return;
    }
    if tx
        .send(ActorMsg::Async(AsyncMsg::ControlEstablished {
            flow,
            control: control.clone(),
        }))
        .await
        .is_err()
    {
        return;
    }
    let mut evrx = control.subscribe();
    let mut ready = false;
    let mut last_progress: Option<u8> = None;
    let mut error_streak = 0u32;

    loop {
        if stale() {
            return;
        }
        // Drain event channel non-blockingly: only Closed matters here (polling
        // below provides progress and readiness).
        loop {
            match evrx.try_recv() {
                Ok(TorEvent::Closed) => {
                    let msg = if ready {
                        AsyncMsg::ControlClosed {
                            flow,
                            now_ms: recovery::now_ms(),
                            reason: "Tor control connection closed".into(),
                        }
                    } else {
                        AsyncMsg::TorConnectFailed {
                            flow,
                            reason: "Tor control connection closed".into(),
                        }
                    };
                    let _ = tx.send(ActorMsg::Async(msg)).await;
                    return;
                }
                Ok(_) => {}
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Closed) => break,
            }
        }

        if !ready {
            match control.bootstrap_phase().await {
                Ok(bs) => {
                    error_streak = 0;
                    if last_progress != Some(bs.progress) {
                        last_progress = Some(bs.progress);
                        let _ = tx
                            .send(ActorMsg::Async(AsyncMsg::Bootstrap {
                                flow,
                                progress: bs.progress,
                                summary: bs.summary.clone(),
                            }))
                            .await;
                    }
                    let established = control.circuit_established().await.unwrap_or(false);
                    if bs.progress >= 100 && established {
                        let mut exit = None;
                        for _ in 0..20 {
                            if stale() {
                                return;
                            }
                            match control.exit_info().await {
                                Ok(Some(info)) => {
                                    exit = Some(info);
                                    break;
                                }
                                Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
                                Err(_) => break,
                            }
                        }
                        ready = true;
                        let _ = tx
                            .send(ActorMsg::Async(AsyncMsg::TorReady {
                                flow,
                                now_ms: recovery::now_ms(),
                                exit,
                            }))
                            .await;
                    }
                }
                Err(e) => {
                    error_streak += 1;
                    if error_streak >= 40 {
                        let _ = tx
                            .send(ActorMsg::Async(AsyncMsg::TorConnectFailed {
                                flow,
                                reason: format!("Tor control error: {e}"),
                            }))
                            .await;
                        return;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Run the daemon until `shutdown` resolves.
pub async fn run(cfg: DaemonConfig, shutdown: impl Future<Output = ()>) -> Result<(), String> {
    let listener = ipc::bind_authorized(&cfg.paths.socket_path, &cfg.auth)?;
    let (msg_tx, mut msg_rx) = mpsc::channel::<ActorMsg>(256);
    let (events_tx, _) = broadcast::channel::<Event>(1024);
    let mut daemon = Daemon::new(cfg, msg_tx.clone(), events_tx.clone());
    daemon.startup().await;
    let _server = ipc::spawn_server(
        listener,
        msg_tx.clone(),
        events_tx.clone(),
        daemon.cfg.auth.clone(),
    );
    daemon.run_loop(&mut msg_rx, shutdown).await;
    daemon.graceful_shutdown().await;
    let _ = std::fs::remove_file(&daemon.cfg.paths.socket_path);
    Ok(())
}

/// Emergency cleanup (`thelooperd cleanup`): remove tables, stop stale Tor,
/// drop persisted state. Safe to run repeatedly; must run as root.
pub async fn emergency_cleanup() -> Result<(), String> {
    let paths = DaemonPaths::production();
    let fw = Firewall::new();
    let mut errors = Vec::new();
    if let Err(e) = fw.remove().await {
        errors.push(format!("remove firewall tables: {e}"));
    }
    match recovery::kill_stale_tor(&paths.pid_file, &paths.torrc_path).await {
        Ok(Some(pid)) => println!("stopped stale tor (pid {pid})"),
        Ok(None) => {}
        Err(e) => errors.push(format!("stop stale tor: {e}")),
    }
    for p in [&paths.state_path, &paths.pid_file, &paths.control_socket] {
        match std::fs::remove_file(p) {
            Ok(()) => println!("removed {}", p.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("remove {}: {e}", p.display())),
        }
    }
    if errors.is_empty() {
        println!("cleanup complete: firewall tables, Tor process and state removed");
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Firewall selftest (`thelooperd fw-selftest`): arm default rules, verify both
/// tables exist, print counter, then remove and verify they are gone.
pub async fn fw_selftest() -> Result<(), String> {
    let fw = Firewall::new();
    let params = FwParams::default();
    println!(
        "arming default ruleset (uid {}, trans {}, dns {})",
        params.tor_uid, params.trans_port, params.dns_port
    );
    fw.arm(&params).await.map_err(|e| e.to_string())?;
    let presence = fw.presence().await.map_err(|e| e.to_string())?;
    if !presence.both() {
        let _ = fw.remove().await;
        return Err(format!("expected both tables after arm, got {presence:?}"));
    }
    println!("tables armed: ip={} ip6={}", presence.ip, presence.ip6);
    let blocked = fw.blocked_packets().await.map_err(|e| e.to_string())?;
    println!("blocked counter readable: {blocked} packets");
    fw.remove().await.map_err(|e| e.to_string())?;
    let presence = fw.presence().await.map_err(|e| e.to_string())?;
    if presence.any() {
        return Err(format!("tables still present after remove: {presence:?}"));
    }
    println!("tables removed cleanly");
    Ok(())
}

/// Tor selftest (`thelooperd tor-selftest`): start Tor unprivileged on
/// alternate ports in a temp dir, wait for bootstrap, print exit, stop.
pub async fn tor_selftest() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("thelooper-tor-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run_dir = dir.join("run");
    std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    let launch = TorLaunch {
        bin: PathBuf::from(thelooper_proto::TOR_BINARY),
        torrc_path: dir.join("torrc"),
        runtime_dir: dir.join("tor-run"),
        control_socket: dir.join("tor-run/control.sock"),
        data_dir: dir.join("tor-data"),
        pid_file: dir.join("tor.pid"),
        geoip_file: PathBuf::from(GEOIP_FILE),
        geoip6_file: PathBuf::from(GEOIP6_FILE),
        ports: TorPorts {
            socks_port: 19055,
            trans_port: 19040,
            dns_port: 19053,
        },
        user: None,
    };
    let socket = launch.control_socket.clone();
    let mut proc = TorProcess::new(launch);
    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        while let Some(line) = log_rx.recv().await {
            println!("[tor] {line}");
        }
    });
    let pid = proc.start(None, log_tx).await.map_err(|e| e.to_string())?;
    println!("started tor pid {pid}");
    let result = async {
        let deadline = Instant::now() + Duration::from_secs(CONNECT_TIMEOUT_SECS);
        let control = loop {
            if Instant::now() >= deadline {
                return Err("timed out waiting for control socket".to_string());
            }
            match TorControl::connect(&socket).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        };
        loop {
            let bs = control.bootstrap_phase().await.map_err(|e| e.to_string())?;
            let est = control.circuit_established().await.unwrap_or(false);
            println!("bootstrap {}% ({}) established={est}", bs.progress, bs.tag);
            if bs.progress >= 100 && est {
                break;
            }
            if Instant::now() >= deadline {
                return Err("timed out bootstrapping tor".into());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if let Some(info) = control.exit_info().await.map_err(|e| e.to_string())? {
            println!(
                "exit: {} ({}) ip={:?} country={:?} hops={}",
                info.nickname,
                info.fingerprint,
                info.ip,
                info.country,
                info.hops.join(" -> ")
            );
        }
        control.newnym().await.map_err(|e| e.to_string())?;
        println!("NEWNYM accepted");
        let _ = control.shutdown().await;
        Ok(())
    }
    .await;
    proc.stop().await.map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&dir);
    result
}

// Silence unused constant warning if MAX_LINE_BYTES used only in ipc.
const _: usize = MAX_LINE_BYTES;
const _: u64 = FAILED_DISMISS_SECS;
