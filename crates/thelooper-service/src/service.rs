//! One owner for the process handles and state. Neither a slow IPC peer nor a
//! pending Tor Check request should hold up Disconnect or child monitoring.
use crate::{platform, processes};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thelooper_proto::*;
use thelooperd::{tor::control::TorControl, verify};
use tokio::{
    process::Child,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time,
};

type Peer = mpsc::Sender<ServerMessage>;
type ResultData = Result<Value, ErrorInfo>;
type Incoming = (Request, Peer);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn failure(e: impl ToString) -> ErrorInfo {
    ErrorInfo::new("service", e.to_string())
}
fn answer(peer: &Peer, id: u64, result: ResultData) {
    let reply = match result {
        Ok(data) => Reply::ok(id, Some(data)),
        Err(e) => Reply::err(id, e),
    };
    let _ = peer.try_send(reply.into());
}

async fn session(
    stream: platform::Stream,
    tx: mpsc::Sender<Incoming>,
    peer: Peer,
    mut outgoing: mpsc::Receiver<ServerMessage>,
) -> io::Result<()> {
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = LineReader::new(read);
    loop {
        tokio::select! {
            message = outgoing.recv() => {
                let Some(message) = message else { return Ok(()) };
                time::timeout(Duration::from_secs(5), write_json(&mut write, &message)).await??;
            }
            line = reader.next_line(MAX_LINE_BYTES) => {
                let Some(line) = line? else { return Ok(()) };
                let request = serde_json::from_str::<Request>(&line)?;
                if tx.try_send((request, peer.clone())).is_err() { return Ok(()) }
            }
        }
    }
}

struct Check {
    task: JoinHandle<ResultData>,
    waiters: Vec<(Peer, u64)>,
}

struct Service {
    dir: PathBuf,
    snapshot: Snapshot,
    peers: Vec<(Peer, JoinHandle<io::Result<()>>)>,
    tunnel: Option<Child>,
    tor: Option<Child>,
    control: Option<Arc<TorControl>>,
    secret: String,
    deadline: Instant,
    retry_at: Option<Instant>,
    attempt: u8,
    last_identity: Option<Instant>,
    check: Option<Check>,
}

impl Service {
    fn new(dir: PathBuf) -> io::Result<Self> {
        let settings = match fs::read(dir.join("settings.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir,
            snapshot: Snapshot {
                state: State::Disconnected,
                settings,
                stats: Stats::default(),
                logs: vec![],
            },
            peers: vec![],
            tunnel: None,
            tor: None,
            control: None,
            secret: String::new(),
            deadline: Instant::now(),
            retry_at: None,
            attempt: 0,
            last_identity: None,
            check: None,
        })
    }

    fn emit(&mut self, event: Event) {
        self.emit_except(event, None);
    }

    fn emit_except(&mut self, event: Event, except: Option<&Peer>) {
        self.peers.retain(|(peer, task)| {
            if except.is_some_and(|sender| peer.same_channel(sender)) {
                return true;
            }
            if peer
                .try_send(ServerMessage::Event {
                    event: event.clone(),
                })
                .is_err()
            {
                task.abort();
                false
            } else {
                true
            }
        });
    }

    fn cancel_check(&mut self) {
        if let Some(check) = self.check.take() {
            check.task.abort();
            for (peer, id) in check.waiters {
                answer(&peer, id, Err(ErrorInfo::new("stale", "Route changed")));
            }
        }
    }

    fn state(&mut self, state: State) {
        if state == self.snapshot.state {
            return;
        }
        self.cancel_check();
        let (level, message) = match &state {
            State::Connecting { summary, .. } => (LogLevel::Info, summary.clone()),
            State::Degraded { reason, .. } => (LogLevel::Warn, reason.clone()),
            State::Failed { reason } | State::CleanupFailed { reason } => {
                (LogLevel::Error, reason.clone())
            }
            _ => (LogLevel::Info, state.kind().to_owned()),
        };
        self.snapshot.state = state.clone();
        self.emit(Event::State { state });
        let entry = LogEntry {
            ts_ms: now_ms(),
            level,
            message,
        };
        if self.snapshot.logs.len() >= 80 {
            self.snapshot.logs.remove(0);
        }
        self.snapshot.logs.push(entry.clone());
        self.emit(Event::Log { entry });
    }

    fn stats(&mut self, stats: Stats) {
        self.snapshot.stats = stats.clone();
        self.emit(Event::Stats { stats });
    }

    async fn stop(&mut self, reason: Option<String>) -> ResultData {
        self.state(State::Disconnecting);
        self.retry_at = None;
        self.control = None;
        let tor = processes::stop(&mut self.tor).await;
        let tunnel = processes::stop_tunnel(&mut self.tunnel).await;
        self.stats(Stats::default());
        if let Err(e) = tor.and(tunnel) {
            let reason = format!("Could not stop networking: {e}. Retry Disconnect.");
            self.state(State::CleanupFailed {
                reason: reason.clone(),
            });
            return Err(failure(reason));
        }
        self.secret.clear();
        processes::remove_configs(&self.dir);
        if let Some(reason) = reason {
            self.state(State::Failed {
                reason: reason.clone(),
            });
            Err(failure(reason))
        } else {
            self.state(State::Disconnected);
            Ok(Value::Null)
        }
    }

    fn launch_tor(&mut self, recovering: bool) -> io::Result<()> {
        self.tor = Some(processes::start_tor(
            &self.dir,
            &self.secret,
            self.snapshot.settings.exit_country.as_deref(),
        )?);
        self.retry_at = None;
        self.deadline = Instant::now()
            + Duration::from_secs(if recovering {
                RECOVERY_TIMEOUT_SECS
            } else {
                CONNECT_TIMEOUT_SECS
            });
        if recovering {
            self.state(State::Degraded {
                since: now_ms() / 1000,
                reason: "Restarting Tor; tunnel still active".into(),
                recovering: true,
            });
        } else {
            self.state(State::Connecting {
                stage: Stage::TorStart,
                progress: 0,
                summary: "Starting Tor".into(),
            });
        }
        Ok(())
    }

    async fn connect(&mut self) -> ResultData {
        if matches!(self.snapshot.state, State::CleanupFailed { .. }) {
            return Err(failure("Retry Disconnect first"));
        }
        if self.snapshot.state.is_armed() {
            return Ok(Value::Null);
        }
        self.attempt = 0;
        self.secret = uuid::Uuid::new_v4().simple().to_string();
        match processes::start_tunnel(&self.dir, &self.secret) {
            Ok(child) => self.tunnel = Some(child),
            Err(e) => return self.stop(Some(format!("Cannot start tunnel: {e}"))).await,
        }
        if let Err(e) = self.launch_tor(false) {
            return self.stop(Some(format!("Cannot start Tor: {e}"))).await;
        }
        Ok(Value::Null)
    }

    // Only a failed initial connection rolls back the tunnel. On an established
    // route, retain it throughout recovery, even with auto-reconnect disabled.
    async fn lost_tor(&mut self, reason: &str) {
        if matches!(self.snapshot.state, State::Connecting { .. }) {
            let _ = self.stop(Some(reason.into())).await;
            return;
        }
        self.control = None;
        self.state(State::Degraded {
            since: now_ms() / 1000,
            reason: reason.into(),
            recovering: false,
        });
        if processes::stop(&mut self.tor).await.is_err() {
            self.state(State::CleanupFailed {
                reason: "Tor did not stop. Retry Disconnect.".into(),
            });
            self.retry_at = None;
            return;
        }
        self.retry_at = self.snapshot.settings.auto_reconnect.then(|| {
            Instant::now() + Duration::from_secs(thelooperd::machine::backoff_delay(self.attempt))
        });
        self.attempt = self.attempt.saturating_add(1);
    }

    async fn save(&mut self, settings: Settings) -> ResultData {
        let changed = self.snapshot.settings.exit_country != settings.exit_country;
        let tmp = self.dir.join("settings.tmp");
        fs::write(&tmp, json!(settings).to_string())
            .and_then(|_| fs::rename(tmp, self.dir.join("settings.json")))
            .map_err(failure)?;
        self.snapshot.settings = settings.clone();
        self.emit(Event::Settings {
            settings: settings.clone(),
        });
        if changed
            && matches!(
                self.snapshot.state,
                State::Connected { .. } | State::Connecting { .. } | State::Degraded { .. }
            )
        {
            let recovering = !matches!(self.snapshot.state, State::Connecting { .. });
            self.control = None;
            self.cancel_check();
            if let Err(e) = processes::stop(&mut self.tor)
                .await
                .and_then(|_| self.launch_tor(recovering))
            {
                self.lost_tor("Could not change Tor country").await;
                return Err(failure(e));
            }
        } else if matches!(
            self.snapshot.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ) {
            self.retry_at = settings.auto_reconnect.then(Instant::now);
        }
        Ok(json!({"settings":settings}))
    }

    async fn command(&mut self, cmd: Command) -> ResultData {
        match cmd {
            Command::GetState => Ok(json!(self.snapshot)),
            Command::Connect => self.connect().await,
            Command::Disconnect => self.stop(None).await,
            Command::Logs { limit } => {
                let logs = &self.snapshot.logs;
                Ok(json!({"logs":&logs[logs.len().saturating_sub(limit.unwrap_or(80) as usize)..]}))
            }
            Command::SetExitCountry { country } => {
                let exit_country = normalize_country(country.as_deref().unwrap_or_default())
                    .map_err(|_| failure("Invalid exit country"))?;
                self.save(Settings {
                    exit_country,
                    ..self.snapshot.settings.clone()
                })
                .await
            }
            Command::SetSettings { patch } => {
                if patch.allow_dhcp.is_some() {
                    return Err(failure("DHCP filtering is Linux only"));
                }
                let mut settings = self.snapshot.settings.clone();
                settings.apply(&patch);
                self.save(settings).await
            }
            Command::NewIdentity => {
                let control = self
                    .control
                    .clone()
                    .filter(|_| self.snapshot.state.is_connected())
                    .ok_or_else(|| failure("Tor is not connected"))?;
                if self
                    .last_identity
                    .is_some_and(|t| t.elapsed().as_secs() < NEWNYM_COOLDOWN_SECS)
                {
                    return Err(ErrorInfo::new(
                        "cooldown",
                        "Wait ten seconds between identities",
                    ));
                }
                control.newnym().await.map_err(failure)?;
                self.last_identity = Some(Instant::now());
                self.cancel_check();
                Ok(Value::Null)
            }
            Command::Verify => Err(failure("Verification needs a live client")),
        }
    }

    fn verify(&mut self, peer: Peer, id: u64) {
        let mode = if self.snapshot.state.is_connected() {
            VerifyMode::Transparent
        } else if !self.snapshot.state.is_armed() {
            VerifyMode::Direct
        } else {
            return answer(&peer, id, Err(failure("Route changing")));
        };
        if let Some(check) = self.check.as_mut() {
            check.waiters.retain(|(client, _)| !client.is_closed());
            if check.waiters.len() >= 16 {
                return answer(&peer, id, Err(failure("Too many pending checks")));
            }
            check.waiters.push((peer, id));
            return;
        }
        let control = self.control.clone();
        let task = tokio::spawn(async move {
            let mut result = verify::check(&system_curl(), mode).await.map_err(failure)?;
            if result.is_tor
                && let Some(control) = control
            {
                result.country = control.ip_to_country(&result.ip).await.ok().flatten();
            }
            Ok(json!(result))
        });
        self.check = Some(Check {
            waiters: vec![(peer, id)],
            task,
        });
    }

    async fn tick(&mut self) {
        if matches!(
            self.snapshot.state,
            State::Connected { .. } | State::Connecting { .. } | State::Degraded { .. }
        ) {
            self.monitor().await;
        }
        if self.check.as_ref().is_some_and(|c| c.task.is_finished())
            && let Some(c) = self.check.take()
        {
            let result = c
                .task
                .await
                .unwrap_or_else(|_| Err(failure("Verification stopped")));
            for (peer, id) in c.waiters {
                answer(&peer, id, result.clone());
            }
        }
    }

    async fn monitor(&mut self) {
        #[cfg(any(windows, target_os = "macos"))]
        if !matches!(self.snapshot.state, State::Connecting { .. })
            && !matches!(platform::adapter_present(), Ok(true))
        {
            let _ = self
                .stop(Some("Tunnel unavailable. Traffic may go direct.".into()))
                .await;
            return;
        }
        if !processes::alive(&mut self.tunnel) {
            let _ = self
                .stop(Some("Tunnel stopped. Traffic may go direct.".into()))
                .await;
            return;
        }
        if matches!(
            self.snapshot.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ) {
            if self.retry_at.is_some_and(|t| Instant::now() >= t) && self.launch_tor(true).is_err()
            {
                self.lost_tor("Tor restart failed").await;
            }
            return;
        }
        if !processes::alive(&mut self.tor) {
            self.lost_tor("Tor stopped").await;
            return;
        }
        if !self.snapshot.state.is_connected() && Instant::now() >= self.deadline {
            self.lost_tor("Tor connection timed out").await;
            return;
        }
        if self.control.is_none() {
            let Ok(Ok(control)) =
                time::timeout(Duration::from_secs(1), TorControl::connect_local(&self.dir)).await
            else {
                return;
            };
            self.control = Some(control);
        }
        let control = self.control.clone().unwrap();
        if self.snapshot.state.is_connected() {
            match time::timeout(Duration::from_secs(2), control.traffic()).await {
                Ok(Ok((bytes_read, bytes_written))) => self.stats(Stats {
                    bytes_read,
                    bytes_written,
                    ..Stats::default()
                }),
                _ => self.lost_tor("Tor control connection lost").await,
            }
            return;
        }
        match time::timeout(Duration::from_secs(2), control.bootstrap_phase()).await {
            Ok(Ok(status)) if status.progress == 100 => {
                #[cfg(any(windows, target_os = "macos"))]
                if !matches!(platform::adapter_present(), Ok(true)) {
                    let _ = self
                        .stop(Some("Tunnel unavailable. Traffic may go direct.".into()))
                        .await;
                    return;
                }
                self.attempt = 0;
                self.state(State::Connected {
                    since: now_ms() / 1000,
                    exit: None,
                });
            }
            Ok(Ok(status)) => {
                if matches!(self.snapshot.state, State::Connecting { .. }) {
                    self.state(State::Connecting {
                        stage: Stage::Bootstrap,
                        progress: status.progress,
                        summary: status.summary,
                    });
                }
            }
            _ => self.lost_tor("Tor bootstrap failed").await,
        }
    }
}

pub async fn run(mut shutdown: oneshot::Receiver<()>) -> io::Result<()> {
    let mut service = Service::new(processes::directory()?)?;
    let mut listener = platform::Listener::bind()?;
    let (tx, mut rx) = mpsc::channel::<Incoming>(64);
    let mut clock = time::interval(Duration::from_secs(1));
    clock.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    if service.snapshot.settings.auto_connect {
        let _ = service.connect().await;
    }
    let result = loop {
        tokio::select! {
            _ = &mut shutdown => break Ok(()),
            _ = clock.tick() => service.tick().await,
            stream = listener.accept() => {
                let stream = match stream { Ok(s) => s, Err(e) => break Err(e) };
                service.peers.retain(|(_, task)| !task.is_finished());
                if service.peers.len() >= 16 { continue; }
                let (peer, outgoing) = mpsc::channel(64);
                let event = Event::Snapshot { snapshot: service.snapshot.clone() };
                let _ = peer.try_send(ServerMessage::Event { event });
                let task = tokio::spawn(session(stream, tx.clone(), peer.clone(), outgoing));
                service.peers.push((peer, task));
            }
            Some((request, peer)) = rx.recv() => {
                if peer.is_closed() { continue; }
                if request.cmd == Command::Verify {
                    service.verify(peer, request.id);
                } else {
                    let identity = request.cmd == Command::NewIdentity;
                    let result = service.command(request.cmd).await;
                    // The requester rechecks on reply and keeps its freshness retry count.
                    if identity && result.is_ok() {
                        service.emit_except(Event::Snapshot {snapshot:service.snapshot.clone()},Some(&peer));
                    }
                    answer(&peer, request.id, result);
                }
            }
        }
    };
    service
        .stop(None)
        .await
        .map_err(|e| io::Error::other(e.message))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_reopened_window_can_join_an_ongoing_route_check() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        let (peer, old_window) = mpsc::channel(1);
        app.check = Some(Check {
            waiters: vec![(peer, 1)],
            task: tokio::spawn(async { Ok(json!("sample")) }),
        });
        drop(old_window);
        let (next, mut replies) = mpsc::channel(1);
        let (other, mut other_replies) = mpsc::channel(1);
        app.verify(next, 2);
        app.verify(other, 3);
        tokio::task::yield_now().await;
        app.tick().await;
        for (id, rx) in [(2, &mut replies), (3, &mut other_replies)] {
            let ServerMessage::Reply(reply) = rx.try_recv().unwrap() else {
                panic!()
            };
            assert_eq!(reply.id, id);
            assert_eq!(reply.data, Some(json!("sample")));
        }
    }

    #[tokio::test]
    async fn identity_refreshes_other_clients_without_resetting_requester_retries() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        let (requester, mut own) = mpsc::channel(1);
        let (other, mut events) = mpsc::channel(1);
        for peer in [requester.clone(), other] {
            app.peers.push((peer, tokio::spawn(std::future::pending())));
        }
        app.emit_except(
            Event::Snapshot {
                snapshot: app.snapshot.clone(),
            },
            Some(&requester),
        );
        assert!(own.try_recv().is_err());
        assert!(matches!(
            events.try_recv(),
            Ok(ServerMessage::Event {
                event: Event::Snapshot { .. }
            })
        ));
    }

    #[tokio::test]
    async fn recovery_keeps_the_tunnel_until_disconnect_and_cancels_old_checks() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        app.snapshot.state = State::Connected {
            since: 1,
            exit: None,
        };
        let (peer, mut replies) = mpsc::channel(1);
        app.check = Some(Check {
            waiters: vec![(peer, 4)],
            task: tokio::spawn(std::future::pending()),
        });
        app.lost_tor("Tor stopped").await;
        assert!(matches!(
            app.snapshot.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ));
        assert!(app.retry_at.is_some());
        let ServerMessage::Reply(reply) = replies.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(reply.error.unwrap().code, "stale");
        app.command(Command::Disconnect).await.unwrap();
        assert!(app.retry_at.is_none());
        assert!(!app.snapshot.state.is_armed());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "Needs a private network namespace and THELOOPER_TEST_BUNDLE containing Tor, GeoIP and sing-box"]
    async fn isolated_tun_smoke() {
        let outer = std::env::var("THELOOPER_OUTER_NETNS").unwrap();
        assert!(outer.starts_with("net:["));
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            PathBuf::from(outer)
        );
        let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
        let devices: Vec<_> = interfaces
            .lines()
            .skip(2)
            .map(|line| line.split(':').next().unwrap().trim())
            .collect();
        assert!(devices.len() == 2 && devices.contains(&"lo") && devices.contains(&"tap0"));
        let bundle = PathBuf::from(std::env::var_os("THELOOPER_TEST_BUNDLE").unwrap());
        let temp = tempfile::tempdir().unwrap();
        for name in ["tor", "data", "sing-box"] {
            std::os::unix::fs::symlink(bundle.join(name), temp.path().join(name)).unwrap();
        }
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        assert!(
            !verify::check(&system_curl(), VerifyMode::Direct)
                .await
                .unwrap()
                .is_tor
        );
        app.connect().await.unwrap();
        while matches!(app.snapshot.state, State::Connecting { .. }) {
            time::sleep(Duration::from_secs(1)).await;
            app.tick().await;
            eprintln!("{:?}", app.snapshot.state);
        }
        assert!(app.snapshot.state.is_connected());
        let (peer, mut replies) = mpsc::channel(1);
        app.verify(peer, 1);
        while app.check.is_some() {
            time::sleep(Duration::from_secs(1)).await;
            app.tick().await;
        }
        let ServerMessage::Reply(reply) = replies.try_recv().unwrap() else {
            panic!()
        };
        assert!(reply.ok, "{:?}", reply.error);
        assert_eq!(reply.data.unwrap()["is_tor"], true);
        app.command(Command::NewIdentity).await.unwrap();
        assert_eq!(
            app.command(Command::NewIdentity).await.unwrap_err().code,
            "cooldown"
        );
        app.tor.as_mut().unwrap().kill().await.unwrap();
        app.tick().await;
        assert!(matches!(app.snapshot.state, State::Degraded { .. }));
        assert!(processes::alive(&mut app.tunnel));
        assert!(
            verify::check(&system_curl(), VerifyMode::Transparent)
                .await
                .is_err()
        );
        app.command(Command::Disconnect).await.unwrap();
        assert!(
            !verify::check(&system_curl(), VerifyMode::Direct)
                .await
                .unwrap()
                .is_tor
        );
    }

    #[tokio::test]
    async fn missing_helpers_roll_back_without_starting_a_tunnel() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        assert_eq!(app.snapshot.state, State::Disconnected);
        assert!(!app.snapshot.settings.auto_connect);
        assert!(app.command(Command::Connect).await.is_err());
        assert!(matches!(app.snapshot.state, State::Failed { .. }));
        assert!(app.tunnel.is_none() && app.tor.is_none());
        app.command(Command::Disconnect).await.unwrap();
        assert_eq!(app.snapshot.state, State::Disconnected);
    }

    #[tokio::test]
    async fn invalid_country_never_persists() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        assert!(
            app.command(Command::SetExitCountry {
                country: Some("de\nUser root".into())
            })
            .await
            .is_err()
        );
        assert!(app.snapshot.settings.exit_country.is_none());
        app.command(Command::SetExitCountry {
            country: Some("DE".into()),
        })
        .await
        .unwrap();
        assert_eq!(
            Service::new(temp.path().to_owned())
                .unwrap()
                .snapshot
                .settings
                .exit_country
                .as_deref(),
            Some("de")
        );
    }

    #[tokio::test]
    async fn lost_tunnel_invalidates_verified_state_and_warns() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = Service::new(temp.path().to_owned()).unwrap();
        app.snapshot.state = State::Connected {
            since: 1,
            exit: None,
        };
        app.tick().await;
        assert!(matches!(&app.snapshot.state,State::Failed{reason} if reason.contains("direct")));
        assert!(app.retry_at.is_none());
    }
}
