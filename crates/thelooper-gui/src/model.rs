//! Pure UI model: `AppState` is updated only by `AppEvent`s, and the GPUI
//! view renders purely from it. Everything here is synchronous and unit-tested.

use crate::client::{ActionKind, AppEvent};
use std::collections::VecDeque;
use thelooper_proto::{
    ErrorInfo, ExitInfo, LogEntry, LogLevel, NEWNYM_COOLDOWN_SECS, Settings, Snapshot, Stage,
    State, Stats, VerifyMode, VerifyResult,
};

/// Number of samples in the traffic chart.
pub const HISTORY_LEN: usize = 60;
/// Maximum recent log entries retained for the activity panel.
pub const RECENT_LOGS: usize = 12;
/// How long a toast stays visible.
pub const TOAST_MS: u64 = 4500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    pub kind: ToastKind,
    pub message: String,
    pub expires_ms: u64,
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub daemon_online: bool,
    pub daemon_missing: bool,
    pub daemon_error: Option<String>,
    pub state: State,
    pub settings: Settings,
    pub stats: Stats,
    /// Recent log entries, oldest first.
    pub logs: VecDeque<LogEntry>,
    /// Download/upload throughput samples in bytes/second.
    pub down_history: VecDeque<f32>,
    pub up_history: VecDeque<f32>,
    pub down_rate: f32,
    pub up_rate: f32,
    /// Time (ms) of the last stats sample and the sample itself.
    pub last_stats: Option<(u64, Stats)>,
    pub verify: Option<VerifyResult>,
    pub verify_pending: bool,
    pub check_attempted: bool,
    pub pending_action: Option<ActionKind>,
    pub newnym_ready_at_ms: u64,
    pub toast: Option<Toast>,
    /// Whether the local UI has a cached direct-IP verification (disconnected).
    pub last_time_connected_ms: u64,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            daemon_online: false,
            daemon_missing: false,
            daemon_error: None,
            state: State::Disconnected,
            settings: Settings::default(),
            stats: Stats::default(),
            logs: VecDeque::new(),
            down_history: VecDeque::new(),
            up_history: VecDeque::new(),
            down_rate: 0.0,
            up_rate: 0.0,
            last_stats: None,
            verify: None,
            verify_pending: false,
            check_attempted: false,
            pending_action: None,
            newnym_ready_at_ms: 0,
            toast: None,
            last_time_connected_ms: 0,
        }
    }
}

impl AppState {
    pub fn new(now_ms: u64) -> Self {
        Self {
            last_time_connected_ms: now_ms,
            ..Default::default()
        }
    }

    /// Apply one bridge event. `now_ms` is the current wall clock in ms.
    pub fn apply(&mut self, event: AppEvent, now_ms: u64) {
        match event {
            AppEvent::Snapshot(snap) => self.apply_snapshot(snap, now_ms),
            AppEvent::State(state) => self.apply_state(state, now_ms),
            AppEvent::Stats(stats) => self.apply_stats(stats, now_ms),
            AppEvent::Settings(settings) => self.settings = settings,
            AppEvent::Log(entry) => self.push_log(entry),
            AppEvent::DaemonUnavailable(msg) => self.apply_daemon_down(msg, false),
            AppEvent::DaemonMissing(msg) => self.apply_daemon_down(msg, true),
            AppEvent::ActionResult { action, result } => {
                self.apply_action_result(action, result, now_ms)
            }
        }
    }

    fn apply_snapshot(&mut self, snap: Snapshot, now_ms: u64) {
        self.check_attempted = false;
        self.toast = None;
        self.daemon_online = true;
        self.daemon_missing = false;
        self.daemon_error = None;
        self.state = snap.state;
        self.settings = snap.settings;
        self.stats = snap.stats;
        self.logs = snap
            .logs
            .into_iter()
            .rev()
            .take(RECENT_LOGS)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        self.down_history.clear();
        self.up_history.clear();
        self.down_rate = 0.0;
        self.up_rate = 0.0;
        self.last_stats = Some((now_ms, self.stats.clone()));
        self.verify = None;
        self.verify_pending = false;
        self.pending_action = None;
        if self.state.is_connected() {
            self.last_time_connected_ms = now_ms;
        }
    }

    fn apply_state(&mut self, state: State, now_ms: u64) {
        let kind_changed = self.state.kind() != state.kind();
        let new_session = matches!(&state, State::Connected { since, .. } if Some(*since) != self.connected_since());
        self.state = state;
        if self.state.is_connected() {
            self.last_time_connected_ms = now_ms;
            self.pending_action = None;
        }
        if kind_changed || new_session {
            self.check_attempted = false;
            self.toast = None;
            // Any egress verification is only meaningful for the state it
            // was performed in.
            self.verify = None;
            self.verify_pending = false;
        }
    }

    fn apply_stats(&mut self, stats: Stats, now_ms: u64) {
        if let Some((prev_ms, prev)) = &self.last_stats {
            let dt = now_ms.saturating_sub(*prev_ms) as f32 / 1000.0;
            if dt >= 0.05 {
                // Counters reset when Tor restarts; saturating_sub yields 0.
                let down = stats.bytes_read.saturating_sub(prev.bytes_read) as f32 / dt;
                let up = stats.bytes_written.saturating_sub(prev.bytes_written) as f32 / dt;
                self.down_rate = down;
                self.up_rate = up;
                push_history(&mut self.down_history, down);
                push_history(&mut self.up_history, up);
            }
        } else {
            push_history(&mut self.down_history, 0.0);
            push_history(&mut self.up_history, 0.0);
        }
        self.last_stats = Some((now_ms, stats.clone()));
        self.stats = stats;
    }

    fn apply_daemon_down(&mut self, msg: String, missing: bool) {
        self.daemon_online = false;
        self.daemon_missing = missing;
        self.verify = None;
        self.toast = None;
        self.daemon_error = Some(msg);
        self.pending_action = None;
        self.verify_pending = false;
        self.down_rate = 0.0;
        self.up_rate = 0.0;
        push_history(&mut self.down_history, 0.0);
        push_history(&mut self.up_history, 0.0);
        self.last_stats = None;
    }

    fn apply_action_result(
        &mut self,
        action: ActionKind,
        result: Result<serde_json::Value, ErrorInfo>,
        now_ms: u64,
    ) {
        if matches!(&result, Err(err) if err.code == "stale") {
            return;
        }
        if self.pending_action == Some(action) {
            self.pending_action = None;
        }
        if action == ActionKind::Verify {
            self.verify_pending = false;
            self.verify = None;
            self.check_attempted = true;
        }
        match result {
            Ok(value) => match action {
                ActionKind::Verify => match serde_json::from_value::<VerifyResult>(value) {
                    Ok(res) => {
                        if !self.daemon_online
                            || (res.mode == VerifyMode::Transparent) != self.is_connected()
                        {
                            return;
                        }
                        let toast = match (res.mode, res.is_tor) {
                            (VerifyMode::Transparent, true) => Toast {
                                kind: ToastKind::Success,
                                message: format!("Verified: egress {} is a Tor exit", res.ip),
                                expires_ms: now_ms + TOAST_MS,
                            },
                            (VerifyMode::Transparent, false) => Toast {
                                kind: ToastKind::Error,
                                message: format!("WARNING: egress {} is not a Tor exit!", res.ip),
                                expires_ms: now_ms + TOAST_MS,
                            },
                            (VerifyMode::Direct, _) => Toast {
                                kind: ToastKind::Warning,
                                message: format!("Direct egress IP: {} (not protected)", res.ip),
                                expires_ms: now_ms + TOAST_MS,
                            },
                        };
                        self.toast = Some(toast);
                        self.verify = Some(res);
                    }
                    Err(e) => {
                        self.toast = Some(Toast {
                            kind: ToastKind::Error,
                            message: format!("Verify failed: invalid response ({e})"),
                            expires_ms: now_ms + TOAST_MS,
                        });
                    }
                },
                ActionKind::NewIdentity => {
                    self.verify = None;
                    self.verify_pending = false;
                    self.check_attempted = false;
                    self.newnym_ready_at_ms = now_ms + NEWNYM_COOLDOWN_SECS * 1000;
                    self.toast = Some(Toast {
                        kind: ToastKind::Success,
                        message: "New identity requested — new circuits for new connections".into(),
                        expires_ms: now_ms + TOAST_MS,
                    });
                }
                ActionKind::Disconnect => {
                    self.toast = Some(Toast {
                        kind: ToastKind::Info,
                        message: "Disconnected — direct networking restored".into(),
                        expires_ms: now_ms + TOAST_MS,
                    });
                }
                ActionKind::SetCountry => {
                    let country = value
                        .get("settings")
                        .and_then(|s| s.get("exit_country"))
                        .and_then(|c| c.as_str())
                        .map(|c| c.to_uppercase());
                    if let Some(settings) = value.get("settings").cloned()
                        && let Ok(parsed) = serde_json::from_value::<Settings>(settings)
                    {
                        self.settings = parsed;
                    }
                    self.toast = Some(Toast {
                        kind: ToastKind::Info,
                        message: match country {
                            Some(cc) => format!("Exit country set to {cc}"),
                            None => "Exit country restriction cleared (any)".into(),
                        },
                        expires_ms: now_ms + TOAST_MS,
                    });
                }
                ActionKind::Connect => {}
                ActionKind::SetSettings => {
                    if let Some(settings) = value.get("settings").cloned()
                        && let Ok(parsed) = serde_json::from_value::<Settings>(settings)
                    {
                        self.settings = parsed;
                    }
                }
            },
            Err(err) => {
                let prefix = match action {
                    ActionKind::Verify => "Verify failed",
                    ActionKind::NewIdentity => "New identity failed",
                    ActionKind::Connect => "Connect failed",
                    ActionKind::Disconnect => "Disconnect failed",
                    ActionKind::SetCountry => "Could not set exit country",
                    ActionKind::SetSettings => "Could not update settings",
                };
                let message = match err.code.as_str() {
                    "cooldown" => err.message,
                    _ => format!("{prefix}: {}", err.message),
                };
                self.toast = Some(Toast {
                    kind: ToastKind::Error,
                    message,
                    expires_ms: now_ms + TOAST_MS,
                });
            }
        }
    }

    pub fn push_log(&mut self, entry: LogEntry) {
        self.logs.push_back(entry);
        while self.logs.len() > RECENT_LOGS {
            self.logs.pop_front();
        }
    }

    /// Mark the start of a user-requested action.
    pub fn begin_action(&mut self, action: ActionKind) {
        if action == ActionKind::Verify {
            self.verify_pending = true;
            self.verify = None;
            self.check_attempted = true;
        } else {
            self.pending_action = Some(action);
        }
    }

    pub fn needs_check(&self) -> bool {
        self.daemon_online && self.is_connected() && !self.verify_pending && !self.check_attempted
    }

    pub fn verified(&self) -> bool {
        self.daemon_online
            && self.is_connected()
            && self
                .verify
                .as_ref()
                .is_some_and(|v| v.is_tor && v.mode == VerifyMode::Transparent)
    }

    /// Clear expired toasts; returns true if the UI needs to re-render now or
    /// soon. Actually removing an expired toast returns whether anything was
    /// removed.
    pub fn expire_toast(&mut self, now_ms: u64) -> bool {
        if let Some(t) = &self.toast
            && now_ms >= t.expires_ms
        {
            self.toast = None;
            return true;
        }
        false
    }

    /// Seconds remaining on the New Identity cooldown (0 when ready).
    pub fn newnym_cooldown_secs(&self, now_ms: u64) -> u64 {
        if now_ms >= self.newnym_ready_at_ms {
            0
        } else {
            (self.newnym_ready_at_ms - now_ms).div_ceil(1000)
        }
    }

    pub fn is_connecting(&self) -> bool {
        matches!(self.state, State::Connecting { .. })
    }
    pub fn is_connected(&self) -> bool {
        self.state.is_connected()
    }
    pub fn is_degraded(&self) -> bool {
        matches!(self.state, State::Degraded { .. })
    }
    pub fn is_disconnecting(&self) -> bool {
        matches!(self.state, State::Disconnecting)
    }
    pub fn is_failed(&self) -> bool {
        matches!(self.state, State::Failed { .. })
    }
    pub fn is_disconnected(&self) -> bool {
        matches!(self.state, State::Disconnected)
    }

    /// True while the firewall is expected to be armed (see `State::is_armed`).
    pub fn is_armed(&self) -> bool {
        self.state.is_armed()
    }

    /// Exit info when connected.
    pub fn exit(&self) -> Option<&ExitInfo> {
        match &self.state {
            State::Connected { exit, .. } => exit.as_ref(),
            _ => None,
        }
    }

    /// Connected-since timestamp (seconds) when connected.
    pub fn connected_since(&self) -> Option<u64> {
        match &self.state {
            State::Connected { since, .. } => Some(*since),
            _ => None,
        }
    }

    /// Best-known direct IP when disconnected/degraded, from the verify cache.
    pub fn direct_ip(&self) -> Option<&str> {
        self.verify
            .as_ref()
            .filter(|v| v.mode == VerifyMode::Direct)
            .map(|v| v.ip.as_str())
    }

    /// A short checklist state for the Protection panel.
    pub fn protection_rows(&self) -> Vec<(&'static str, bool)> {
        let armed = self.is_armed();
        vec![
            (
                "TCP routed through Tor",
                matches!(self.state, State::Connected { .. }),
            ),
            (
                "DNS routed through Tor",
                matches!(self.state, State::Connected { .. }),
            ),
            ("Non-DNS UDP blocked", armed),
            ("ICMP blocked", armed),
            ("IPv6 blocked", armed),
            #[cfg(target_os = "linux")]
            ("DHCP renew allowed", armed && self.settings.allow_dhcp),
            #[cfg(not(target_os = "linux"))]
            ("System tunnel active", armed),
        ]
    }
}

fn push_history(q: &mut VecDeque<f32>, v: f32) {
    if q.len() >= HISTORY_LEN {
        q.pop_front();
    }
    q.push_back(if v.is_finite() { v } else { 0.0 });
}

/// Human-readable state title used across the UI.
pub fn state_title(state: &State) -> &'static str {
    match state {
        State::Disconnected => "Not protected",
        State::Connecting { .. } => "Connecting…",
        State::Connected { .. } => "Protected",
        State::Degraded { .. } => "Connection lost",
        State::Disconnecting => "Disconnecting…",
        State::Failed { .. } => "Connection failed",
        State::CleanupFailed { .. } => "Retry disconnect",
    }
}

/// Subtitle under the title.
pub fn state_subtitle(state: &State, settings: &Settings) -> String {
    match state {
        State::Disconnected => "Direct connection · traffic is not routed through Tor".into(),
        State::Connecting {
            stage,
            progress,
            summary,
        } => {
            format!("{} · {progress}% · {summary}", stage.label())
        }
        State::Connected { .. } => "Tor connected · verify the system route with Check IP".into(),
        State::Degraded {
            reason, recovering, ..
        } => {
            if !cfg!(target_os = "linux") {
                format!("Tor unavailable · direct traffic possible if tunnel stops · {reason}")
            } else if *recovering {
                format!("Traffic blocked · retrying Tor · {reason}")
            } else if settings.auto_reconnect {
                format!("Traffic blocked · waiting to retry · {reason}")
            } else {
                format!("Traffic blocked · auto-reconnect is off · {reason}")
            }
        }
        State::Disconnecting => "Stopping Tor and restoring networking".into(),
        State::Failed { reason } | State::CleanupFailed { reason } => reason.clone(),
    }
}

/// Stage icon/label helper for the status checklist.
pub fn stage_label(stage: Stage) -> &'static str {
    stage.label()
}

/// Human-readable one-shot summary of the app state.
/// Used by the CLI core to verify the full bridge -> model pipeline.
pub fn summary(state: &AppState) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "daemon: {}\n",
        if state.daemon_online {
            "online"
        } else {
            "offline"
        }
    ));
    out.push_str(&format!("state: {}\n", state_title(&state.state)));
    out.push_str(&format!(
        "subtitle: {}\n",
        state_subtitle(&state.state, &state.settings)
    ));
    let rows = state.protection_rows();
    let ok = rows.iter().filter(|(_, ok)| *ok).count();
    out.push_str(&format!("protection: {}/{} active\n", ok, rows.len()));
    if let Some(e) = state.exit() {
        out.push_str(&format!(
            "exit: {} ({})\n",
            e.nickname,
            e.ip.as_deref().unwrap_or("-")
        ));
    }
    out.push_str(&format!(
        "stats: circuits={} blocked={}\n",
        state.stats.circuits, state.stats.blocked_packets
    ));
    let shown: Vec<&LogEntry> = state.logs.iter().rev().take(5).rev().collect();
    if shown.is_empty() {
        out.push_str("logs: none\n");
    } else {
        out.push_str(&format!("logs ({} shown):\n", shown.len()));
        for l in shown {
            out.push_str(&format!("  [{}] {}\n", log_level_tag(l.level), l.message));
        }
    }
    let toast_line = match &state.toast {
        Some(t) => {
            let kind = match t.kind {
                ToastKind::Info => "INFO",
                ToastKind::Success => "SUCCESS",
                ToastKind::Warning => "WARN",
                ToastKind::Error => "ERROR",
            };
            format!("toast: {kind} {}\n", t.message)
        }
        None => "toast: none\n".to_string(),
    };
    out.push_str(&toast_line);
    out
}

fn log_level_tag(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERR",
    }
}

/// Level color classification for logs.
pub fn log_is_error(level: LogLevel) -> bool {
    matches!(level, LogLevel::Error)
}

/// Unit test helpers: build synthetic events.
#[cfg(test)]
mod tests {
    use super::*;
    use thelooper_proto::{Event, ExitInfo, Stats};

    fn exit(nick: &str) -> ExitInfo {
        ExitInfo {
            nickname: nick.into(),
            fingerprint: "ABC".into(),
            ip: Some("45.1.2.3".into()),
            country: Some("de".into()),
            circuit_id: "1".into(),
            hops: vec!["guard".into(), "mid".into(), nick.into()],
        }
    }

    fn snapshot(state: State) -> Snapshot {
        Snapshot {
            state,
            settings: Settings::default(),
            stats: Stats::default(),
            logs: vec![],
        }
    }

    fn ev(event: Event) -> AppEvent {
        match event {
            Event::Snapshot { snapshot } => AppEvent::Snapshot(snapshot),
            Event::State { state } => AppEvent::State(state),
            Event::Stats { stats } => AppEvent::Stats(stats),
            Event::Settings { settings } => AppEvent::Settings(settings),
            Event::Log { entry } => AppEvent::Log(entry),
        }
    }

    #[test]
    fn verified_country_comes_from_checked_ip_instead_of_sample_circuit() {
        let mut s = AppState::default();
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: Some(exit("Dresden")),
            })),
            1,
        );
        s.apply(AppEvent::ActionResult { action: ActionKind::Verify, result: Ok(serde_json::json!({"mode":"transparent", "is_tor":true, "ip":"45.1.2.4", "country":"nl"})) }, 2);
        assert_eq!(s.verify.unwrap().country.as_deref(), Some("nl"));
    }

    #[test]
    fn verification_is_scoped_to_the_active_connection() {
        let mut s = AppState::default();
        let connected = State::Connected {
            since: 1,
            exit: None,
        };
        s.apply(AppEvent::Snapshot(snapshot(connected.clone())), 1);
        assert!(s.needs_check());
        s.begin_action(ActionKind::Verify);
        assert!(!s.needs_check());
        let verified = AppEvent::ActionResult {
            action: ActionKind::Verify,
            result: Ok(serde_json::to_value(VerifyResult {
                country: None,
                ip: "45.1.2.3".into(),
                is_tor: true,
                mode: VerifyMode::Transparent,
            })
            .unwrap()),
        };
        s.apply(verified.clone(), 2);
        assert!(s.verified());
        s.begin_action(ActionKind::Verify);
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::Verify,
                result: Err(ErrorInfo::new("failed", "timeout")),
            },
            3,
        );
        assert!(!s.verified() && !s.needs_check() && s.is_connected());
        s.apply(AppEvent::State(State::Disconnected), 4);
        s.apply(verified, 5);
        assert!(!s.verified() && s.verify.is_none());
        s.apply(AppEvent::State(connected), 6);
        assert!(s.needs_check());
        s.apply(AppEvent::DaemonUnavailable("offline".into()), 7);
        assert!(!s.needs_check() && !s.verified());
    }

    #[test]
    fn disconnected_to_connected_flow() {
        let mut s = AppState::default();
        assert!(!s.daemon_online);
        s.apply(AppEvent::Snapshot(snapshot(State::Disconnected)), 1_000);
        assert!(s.daemon_online);
        assert!(s.is_disconnected());

        s.apply(
            AppEvent::State(State::Connecting {
                stage: Stage::Firewall,
                progress: 0,
                summary: "Arming firewall".into(),
            }),
            1_100,
        );
        assert!(s.is_connecting());
        assert!(s.is_armed());

        s.apply(
            AppEvent::State(State::Connecting {
                stage: Stage::Bootstrap,
                progress: 75,
                summary: "Connecting to a relay".into(),
            }),
            2_000,
        );
        assert_eq!(
            state_subtitle(&s.state, &s.settings),
            "Bootstrapping Tor · 75% · Connecting to a relay"
        );

        s.apply(
            AppEvent::State(State::Connected {
                since: 3,
                exit: Some(exit("Dresden")),
            }),
            3_000,
        );
        assert!(s.is_connected());
        assert_eq!(s.exit().unwrap().nickname, "Dresden");
        assert_eq!(s.connected_since(), Some(3));
        assert_eq!(state_title(&s.state), "Protected");
        assert!(s.protection_rows().iter().all(|(_, ok)| *ok));
    }

    #[test]
    fn degraded_keeps_armed_and_clears_verify() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: None,
            })),
            1_000,
        );
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::Verify,
                result: Ok(serde_json::to_value(VerifyResult {
                    country: None,
                    ip: "45.1.2.3".into(),
                    is_tor: true,
                    mode: VerifyMode::Transparent,
                })
                .unwrap()),
            },
            2_000,
        );
        assert!(s.verify.is_some());
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);

        s.apply(
            AppEvent::State(State::Degraded {
                since: 5,
                reason: "tor exited".into(),
                recovering: false,
            }),
            5_000,
        );
        assert!(s.is_degraded());
        assert!(s.is_armed(), "degraded is still fail-closed");
        // Verify result was for the connected state; cleared after transition.
        assert!(s.verify.is_none());
        let rows = s.protection_rows();
        assert!(!rows[0].1 && !rows[1].1, "TCP/DNS not currently routed");
        assert!(
            rows[2].1 && rows[3].1 && rows[4].1,
            "blocking remains active"
        );
        assert_eq!(
            state_subtitle(
                &State::Degraded {
                    since: 5,
                    reason: "x".into(),
                    recovering: true
                },
                &s.settings
            )
            .contains("Traffic blocked"),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn daemon_loss_goes_offline_and_reconnect_restores() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: Some(exit("X")),
            })),
            100,
        );
        s.begin_action(ActionKind::NewIdentity);
        assert_eq!(s.pending_action, Some(ActionKind::NewIdentity));
        s.apply(
            AppEvent::DaemonUnavailable("connection refused".into()),
            200,
        );
        assert!(!s.daemon_online);
        assert!(s.daemon_error.as_deref().unwrap().contains("refused"));
        assert!(s.pending_action.is_none());
        assert!(s.down_history.len() == 1);
        // Reconnect with fresh snapshot.
        s.apply(AppEvent::Snapshot(snapshot(State::Disconnected)), 300);
        assert!(s.daemon_online);
        assert!(s.daemon_error.is_none());
        assert!(s.is_disconnected());
    }

    #[test]
    fn stats_compute_rates_and_history() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: None,
            })),
            0,
        );
        s.apply(
            AppEvent::Stats(Stats {
                bytes_read: 1_000,
                bytes_written: 500,
                circuits: 3,
                blocked_packets: 0,
            }),
            1_000,
        );
        assert!((s.down_rate - 1000.0).abs() < 0.01);
        assert!((s.up_rate - 500.0).abs() < 0.01);
        s.apply(
            AppEvent::Stats(Stats {
                bytes_read: 3_000,
                bytes_written: 1_500,
                circuits: 4,
                blocked_packets: 2,
            }),
            2_000,
        );
        assert!((s.down_rate - 2000.0).abs() < 0.01);
        assert!((s.up_rate - 1000.0).abs() < 0.01);
        assert_eq!(s.stats.blocked_packets, 2);
        assert_eq!(s.down_history.len(), 2);
        // Counter reset (Tor restarted) must not underflow.
        s.apply(
            AppEvent::Stats(Stats {
                bytes_read: 100,
                bytes_written: 50,
                circuits: 1,
                blocked_packets: 0,
            }),
            3_000,
        );
        assert_eq!(s.down_rate, 0.0);
        assert_eq!(s.up_rate, 0.0);
    }

    #[test]
    fn history_is_bounded() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: None,
            })),
            0,
        );
        let mut t = 0;
        for i in 1..=(HISTORY_LEN as u64 + 25) {
            t += 1000;
            s.apply(
                AppEvent::Stats(Stats {
                    bytes_read: i * 1000,
                    bytes_written: i * 500,
                    circuits: 1,
                    blocked_packets: 0,
                }),
                t,
            );
        }
        assert_eq!(s.down_history.len(), HISTORY_LEN);
        assert_eq!(s.up_history.len(), HISTORY_LEN);
        assert_eq!(*s.down_history.back().unwrap(), 1000.0);
    }

    #[test]
    fn newnym_cooldown_and_toast_expiry() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::Snapshot(snapshot(State::Connected {
                since: 1,
                exit: None,
            })),
            1_000,
        );
        assert_eq!(s.newnym_cooldown_secs(1_000), 0);
        s.begin_action(ActionKind::NewIdentity);
        assert_eq!(s.pending_action, Some(ActionKind::NewIdentity));
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::NewIdentity,
                result: Ok(serde_json::Value::Null),
            },
            2_000,
        );
        assert!(s.pending_action.is_none());
        assert_eq!(s.newnym_cooldown_secs(2_000), 10);
        assert_eq!(s.newnym_cooldown_secs(11_500), 1);
        assert_eq!(s.newnym_cooldown_secs(12_000), 0);
        let toast = s.toast.clone().unwrap();
        assert_eq!(toast.kind, ToastKind::Success);
        assert!(!s.expire_toast(2_000 + TOAST_MS - 1));
        assert!(s.expire_toast(2_000 + TOAST_MS));
        assert!(s.toast.is_none());
    }

    #[test]
    fn verify_result_handling_direct_and_transparent() {
        let mut s = AppState::new(0);
        s.apply(AppEvent::Snapshot(snapshot(State::Disconnected)), 0);
        s.begin_action(ActionKind::Verify);
        assert!(s.verify_pending);
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::Verify,
                result: Ok(serde_json::to_value(VerifyResult {
                    country: None,
                    ip: "104.28.239.8".into(),
                    is_tor: false,
                    mode: VerifyMode::Direct,
                })
                .unwrap()),
            },
            100,
        );
        assert!(!s.verify_pending);
        assert_eq!(s.direct_ip(), Some("104.28.239.8"));
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Warning);

        // Transparent failure to be Tor => error toast.
        s.apply(
            AppEvent::State(State::Connected {
                since: 2,
                exit: None,
            }),
            200,
        );
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::Verify,
                result: Ok(serde_json::to_value(VerifyResult {
                    country: None,
                    ip: "1.2.3.4".into(),
                    is_tor: false,
                    mode: VerifyMode::Transparent,
                })
                .unwrap()),
            },
            300,
        );
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
        assert_eq!(s.direct_ip(), None, "transparent result is not a direct IP");

        // Daemon error reply becomes an error toast.
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::Verify,
                result: Err(ErrorInfo::new("verify_failed", "timed out")),
            },
            400,
        );
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
        assert!(s.toast.as_ref().unwrap().message.contains("timed out"));
    }

    #[test]
    fn cooldown_error_message_is_shown_directly() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::NewIdentity,
                result: Err(ErrorInfo::new("cooldown", "try again in 7s")),
            },
            10,
        );
        assert_eq!(s.toast.as_ref().unwrap().message, "try again in 7s");
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
    }

    #[test]
    fn country_result_updates_settings_and_toast() {
        let mut s = AppState::new(0);
        s.apply(
            AppEvent::ActionResult {
                action: ActionKind::SetCountry,
                result: Ok(serde_json::json!({
                    "settings": { "exit_country": "de", "allow_dhcp": true, "auto_reconnect": true, "auto_connect": false }
                })),
            },
            10,
        );
        assert_eq!(s.settings.exit_country.as_deref(), Some("de"));
        assert!(s.toast.as_ref().unwrap().message.contains("DE"));
    }

    #[test]
    fn logs_are_capped_and_ordered() {
        let mut s = AppState::new(0);
        for i in 0..(RECENT_LOGS + 5) {
            s.apply(
                AppEvent::Log(LogEntry {
                    ts_ms: i as u64,
                    level: LogLevel::Info,
                    message: format!("m{i}"),
                }),
                0,
            );
        }
        assert_eq!(s.logs.len(), RECENT_LOGS);
        assert_eq!(s.logs.front().unwrap().message, "m5");
        assert_eq!(
            s.logs.back().unwrap().message,
            format!("m{}", RECENT_LOGS + 4)
        );
    }

    #[test]
    fn proto_event_conversion_compiles() {
        // Ensure the Event -> AppEvent mapping helper used in tests stays in sync.
        let _ = ev(Event::State {
            state: State::Disconnected,
        });
    }

    #[test]
    fn summary_reports_protected_state() {
        let mut s = AppState::new(0);
        s.apply(
            ev(Event::Snapshot {
                snapshot: snapshot(State::Connected {
                    since: 0,
                    exit: Some(exit("ExitNode")),
                }),
            }),
            1_000,
        );
        let text = summary(&s);
        assert!(text.contains("daemon: online"), "summary: {text}");
        assert!(text.contains("state: Protected"), "summary: {text}");
        assert!(text.contains("protection: 6/6 active"), "summary: {text}");
        assert!(text.contains("exit: ExitNode"), "summary: {text}");
    }

    #[test]
    fn summary_reports_disconnected_state() {
        let s = AppState::new(0);
        let text = summary(&s);
        assert!(text.contains("daemon: offline"), "summary: {text}");
        assert!(text.contains("state: Not protected"), "summary: {text}");
        assert!(text.contains("protection: 0/6 active"), "summary: {text}");
        assert!(text.contains("logs: none"), "summary: {text}");
    }
}
