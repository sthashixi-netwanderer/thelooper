//! Pure state machine for the daemon.
//!
//! `Machine::apply` takes an event and returns the next state plus an ordered
//! list of effects for the daemon to execute. No I/O, clocks or randomness
//! happen here, so every transition (including failure rollbacks, crashes and
//! reconnection backoff) is exhaustively unit-tested.
//!
//! Effects split into two kinds:
//! * **inline** effects are executed by the daemon in order and may feed a
//!   follow-up event straight back into the machine (`ArmFirewall`,
//!   `FlushConntrackStep`, `StartTorStep`, `RestartTor`, `Cleanup`,
//!   `Rollback`, `RearmFirewall`). This keeps multi-step sequences strictly
//!   ordered without spawning tasks.
//! * **async** effects start background work that reports back later
//!   (`StartBootstrapWatch`, `ScheduleConnectTimeout`, `ScheduleReconnect`,
//!   `ScheduleFailedDismiss`, `NewNym`).

use thelooper_proto::{
    CONNECT_TIMEOUT_SECS, ExitInfo, LogLevel, NEWNYM_COOLDOWN_SECS, RECOVERY_TIMEOUT_SECS,
    Settings, SettingsPatch, Stage, State,
};

/// Effect requested by the state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    SaveDesired(bool),
    SaveSettings,
    Log(LogLevel, String),
    /// Inline: atomically install the ruleset; reports `FirewallArmed` or
    /// `FirewallFailed`.
    ArmFirewall,
    /// Inline: flush conntrack; reports `ConntrackDone` or `ConntrackFailed`.
    FlushConntrackStep,
    /// Inline: render torrc (+ pid cleanup) and spawn Tor; reports `TorStarted`
    /// or `TorStartFailed`.
    StartTorStep,
    /// Inline: stop a running Tor (if any), then `StartTorStep`; reports
    /// `TorStarted` or `TorStartFailed`.
    RestartTor,
    /// Async: connect to the control socket, subscribe to events and watch
    /// bootstrap until ready. Reports `Bootstrap`, `TorReady`,
    /// `TorConnectFailed`, `ControlClosed` tagged with the current generation.
    StartBootstrapWatch,
    /// Async: after `secs`, report `ConnectTimeout` (used for both fresh
    /// connects and recovery attempts).
    ScheduleConnectTimeout(u64),
    /// Async: after `secs`, report `ReconnectTimerFired`.
    ScheduleReconnect(u64),
    /// Async: after `secs`, report `FailedDismiss`.
    ScheduleFailedDismiss(u64),
    /// Inline: stop Tor, remove our firewall tables, flush conntrack; reports
    /// `CleanupDone(Result)`.
    Cleanup,
    /// Inline: best-effort stop Tor, remove tables, flush conntrack after a
    /// failed connect. Errors are logged, never reported.
    Rollback,
    /// Inline: re-apply the ruleset after an `allow_dhcp` change; reports
    /// `RearmSucceeded` or `RearmFailed`.
    RearmFirewall,
    /// Inline: best-effort stop Tor (if running) before scheduling the next
    /// recovery attempt. Does not report an event.
    StopForRecovery,
    /// Inline best-effort conntrack flush (ignored result).
    FlushConntrackQuiet,
}

/// Inputs to the reducer (commands, inline/async completions, timers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum In {
    Connect,
    Disconnect,
    /// Normalized exit country (`None` = any). Validation happens before the
    /// event reaches the machine.
    SetExitCountry(Option<String>),
    SettingsPatched(SettingsPatch),
    FirewallArmed,
    FirewallFailed(String),
    ConntrackDone,
    ConntrackFailed(String),
    TorStarted,
    TorStartFailed(String),
    Bootstrap {
        progress: u8,
        summary: String,
    },
    TorReady {
        now_ms: u64,
        exit: Option<ExitInfo>,
    },
    TorConnectFailed(String),
    ControlClosed {
        now_ms: u64,
        reason: String,
    },
    TorDied {
        now_ms: u64,
        reason: String,
    },
    ConnectTimeout,
    ReconnectTimerFired {
        now_ms: u64,
    },
    FailedDismiss,
    CleanupDone(Result<(), String>),
    RearmSucceeded,
    RearmFailed(String),
    /// Stats poller discovered a new exit circuit while connected.
    ExitRefreshed(ExitInfo),
}

/// Backoff delays for automatic Tor restarts, in seconds.
pub const RECONNECT_BACKOFF_SECS: &[u64] = &[1, 2, 4, 8, 15];

/// Delay before the failure reason clears from the visible state.
pub const FAILED_DISMISS_SECS: u64 = 4;

pub fn backoff_delay(attempt: u8) -> u64 {
    let idx = (attempt as usize).min(RECONNECT_BACKOFF_SECS.len() - 1);
    RECONNECT_BACKOFF_SECS[idx]
}

#[derive(Clone, Debug)]
pub struct Machine {
    pub state: State,
    /// User intent. While `true`, a live tunnel is wanted.
    pub desired: bool,
    pub settings: Settings,
    /// Consecutive failed recovery attempts (reset on success).
    pub reconnect_attempt: u8,
    /// Timestamp (ms) of the last successful NEWNYM, for cooldown.
    pub newnym_last_ms: Option<u64>,
    /// Previous `allow_dhcp` while a rearm is pending.
    pub rearm_prev_allow_dhcp: Option<bool>,
    /// Optional error from the last settings patch (rearm failure).
    pub last_patch_error: Option<String>,
}

impl Machine {
    pub fn new(settings: Settings) -> Self {
        Self {
            state: State::Disconnected,
            desired: false,
            settings,
            reconnect_attempt: 0,
            newnym_last_ms: None,
            rearm_prev_allow_dhcp: None,
            last_patch_error: None,
        }
    }

    /// True if a NEWNYM may be requested at `now_ms`.
    pub fn newnym_available(&self, now_ms: u64) -> Result<(), u64> {
        match self.newnym_last_ms {
            Some(last) => {
                let elapsed = now_ms.saturating_sub(last);
                let cooldown_ms = NEWNYM_COOLDOWN_SECS * 1000;
                if elapsed >= cooldown_ms {
                    Ok(())
                } else {
                    Err((cooldown_ms - elapsed).div_ceil(1000))
                }
            }
            None => Ok(()),
        }
    }

    pub fn record_newnym(&mut self, now_ms: u64) {
        self.newnym_last_ms = Some(now_ms);
    }

    fn connecting(&self) -> Option<(Stage, u8)> {
        match &self.state {
            State::Connecting {
                stage, progress, ..
            } => Some((*stage, *progress)),
            _ => None,
        }
    }

    fn fail_effects(&self, reason: &str, extra_log: Option<String>) -> Vec<Effect> {
        let mut effects = vec![
            Effect::SaveDesired(false),
            Effect::Log(
                LogLevel::Error,
                extra_log.unwrap_or_else(|| reason.to_string()),
            ),
            Effect::Rollback,
            Effect::ScheduleFailedDismiss(FAILED_DISMISS_SECS),
        ];
        // Keep the compiler honest about ordering: effects are executed in order.
        effects.shrink_to_fit();
        effects
    }

    fn failed(&mut self, reason: String, extra_log: Option<String>) -> Vec<Effect> {
        self.desired = false;
        self.reconnect_attempt = 0;
        let effects = self.fail_effects(&reason, extra_log);
        self.state = State::Failed { reason };
        effects
    }

    /// Recovery attempt failed while in `Degraded`: schedule the next one with
    /// exponential backoff (if auto_reconnect is enabled).
    fn recovery_failed(&mut self, reason: String) -> Vec<Effect> {
        let attempt = self.reconnect_attempt.max(1);
        let since = match &self.state {
            State::Degraded { since, .. } => *since,
            _ => 0,
        };
        let msg = format!("Tor restart failed: {reason}");
        self.state = State::Degraded {
            since,
            reason: reason.clone(),
            recovering: false,
        };
        let mut effects = vec![Effect::Log(LogLevel::Warn, msg), Effect::StopForRecovery];
        if self.settings.auto_reconnect {
            let delay = backoff_delay(attempt);
            effects.push(Effect::ScheduleReconnect(delay));
        }
        effects
    }

    /// Enter `Degraded` after Tor died / control was lost from `Connected`.
    fn enter_degraded(&mut self, now_ms: u64, reason: String) -> Vec<Effect> {
        self.reconnect_attempt = 0;
        let since = now_ms / 1000;
        let mut effects = vec![Effect::Log(
            LogLevel::Warn,
            format!("{reason} — traffic is blocked until Tor recovers"),
        )];
        self.state = State::Degraded {
            since,
            reason,
            recovering: false,
        };
        if self.settings.auto_reconnect {
            effects.push(Effect::ScheduleReconnect(backoff_delay(0)));
        }
        effects
    }

    pub fn apply(&mut self, input: In) -> Vec<Effect> {
        use Effect as E;
        use In as I;
        match input {
            I::Connect => match &self.state {
                State::Disconnected | State::Failed { .. } => {
                    self.desired = true;
                    self.reconnect_attempt = 0;
                    self.state = State::Connecting {
                        stage: Stage::Firewall,
                        progress: 0,
                        summary: "Arming firewall".into(),
                    };
                    vec![E::SaveDesired(true), E::ArmFirewall]
                }
                State::Disconnecting => {
                    self.desired = true;
                    vec![E::SaveDesired(true)]
                }
                State::Degraded {
                    recovering,
                    since,
                    reason,
                } if !*recovering => {
                    let since = *since;
                    let reason = reason.clone();
                    self.desired = true;
                    self.reconnect_attempt = 1;
                    self.state = State::Degraded {
                        since,
                        reason,
                        recovering: true,
                    };
                    vec![
                        E::Log(LogLevel::Info, "Retrying Tor connection".into()),
                        E::RestartTor,
                    ]
                }
                _ => vec![],
            },

            I::Disconnect => match &self.state {
                State::Disconnected => {
                    self.desired = false;
                    vec![]
                }
                State::Disconnecting => {
                    self.desired = false;
                    vec![E::SaveDesired(false)]
                }
                State::Failed { .. } => {
                    self.desired = false;
                    self.state = State::Disconnected;
                    vec![E::SaveDesired(false)]
                }
                _ => {
                    self.desired = false;
                    self.state = State::Disconnecting;
                    vec![E::SaveDesired(false), E::Cleanup]
                }
            },

            I::SetExitCountry(country) => {
                if self.settings.exit_country == country {
                    return vec![];
                }
                self.settings.exit_country = country.clone();
                let label = match &country {
                    Some(cc) => format!("Exit country set to {}", cc.to_uppercase()),
                    None => "Exit country restriction cleared".to_string(),
                };
                let mut effects = vec![E::SaveSettings, E::Log(LogLevel::Info, label)];
                match &self.state {
                    State::Connected { .. } => {
                        self.state = State::Connecting {
                            stage: Stage::TorStart,
                            progress: 15,
                            summary: "Restarting Tor for new exit country".into(),
                        };
                        self.reconnect_attempt = 0;
                        effects.push(E::RestartTor);
                    }
                    State::Degraded {
                        recovering: _,
                        since,
                        reason,
                    } => {
                        self.state = State::Degraded {
                            since: *since,
                            reason: reason.clone(),
                            recovering: true,
                        };
                        effects.push(E::RestartTor);
                    }
                    State::Connecting {
                        stage, progress, ..
                    } => {
                        // Firewall not armed yet or Tor not started: just update
                        // settings; the pending flow picks them up. Once a Tor
                        // process may exist (Bootstrap stage), restart it.
                        if *stage == Stage::Bootstrap
                            || (*stage == Stage::TorStart && *progress > 15)
                        {
                            self.state = State::Connecting {
                                stage: Stage::TorStart,
                                progress: 15,
                                summary: "Restarting Tor for new exit country".into(),
                            };
                            effects.push(E::RestartTor);
                        }
                    }
                    _ => {}
                }
                effects
            }

            I::SettingsPatched(patch) => {
                let old_allow = self.settings.allow_dhcp;
                self.settings.apply(&patch);
                self.last_patch_error = None;
                let mut effects = vec![E::SaveSettings];
                if self.settings.allow_dhcp != old_allow && self.state.is_armed() {
                    self.rearm_prev_allow_dhcp = Some(old_allow);
                    effects.push(E::RearmFirewall);
                }
                effects
            }

            I::RearmSucceeded => {
                self.rearm_prev_allow_dhcp = None;
                vec![]
            }

            I::RearmFailed(err) => {
                let msg = format!("Could not update firewall rules: {err}");
                self.last_patch_error = Some(msg.clone());
                if let Some(prev) = self.rearm_prev_allow_dhcp.take() {
                    self.settings.allow_dhcp = prev;
                }
                vec![E::Log(LogLevel::Error, msg), E::SaveSettings]
            }

            I::FirewallArmed => {
                if let Some((Stage::Firewall, 0)) = self.connecting() {
                    self.state = State::Connecting {
                        stage: Stage::Firewall,
                        progress: 10,
                        summary: "Flushing connection tracking".into(),
                    };
                    vec![E::FlushConntrackStep]
                } else {
                    vec![]
                }
            }

            I::FirewallFailed(err) => {
                if matches!(self.connecting(), Some((Stage::Firewall, _))) {
                    let msg = format!("Firewall setup failed: {err}");
                    self.desired = false;
                    self.reconnect_attempt = 0;
                    self.state = State::Failed {
                        reason: msg.clone(),
                    };
                    // nftables applies atomically: nothing was installed, so no
                    // teardown/rollback is needed.
                    vec![
                        Effect::SaveDesired(false),
                        Effect::Log(LogLevel::Error, msg),
                        Effect::ScheduleFailedDismiss(FAILED_DISMISS_SECS),
                    ]
                } else {
                    vec![]
                }
            }

            I::ConntrackDone => {
                if let Some((Stage::Firewall, 10)) = self.connecting() {
                    self.state = State::Connecting {
                        stage: Stage::TorStart,
                        progress: 15,
                        summary: "Starting Tor".into(),
                    };
                    vec![E::StartTorStep]
                } else {
                    vec![]
                }
            }

            I::ConntrackFailed(err) => {
                if matches!(self.connecting(), Some((Stage::Firewall, _))) {
                    let msg = format!("Could not flush conntrack: {err}");
                    self.failed(msg.clone(), Some(msg))
                } else {
                    vec![]
                }
            }

            I::TorStarted => match &self.state {
                State::Connecting { .. } => {
                    let stage = self.connecting().map(|(s, _)| s);
                    if stage == Some(Stage::TorStart) || stage == Some(Stage::Bootstrap) {
                        self.state = State::Connecting {
                            stage: Stage::TorStart,
                            progress: 20,
                            summary: "Waiting for Tor to bootstrap".into(),
                        };
                        vec![
                            E::StartBootstrapWatch,
                            E::ScheduleConnectTimeout(CONNECT_TIMEOUT_SECS),
                        ]
                    } else {
                        vec![]
                    }
                }
                State::Degraded {
                    recovering: true,
                    since,
                    reason,
                } => {
                    let since = *since;
                    let reason = reason.clone();
                    self.state = State::Degraded {
                        since,
                        reason,
                        recovering: true,
                    };
                    vec![
                        E::StartBootstrapWatch,
                        E::ScheduleConnectTimeout(RECOVERY_TIMEOUT_SECS),
                    ]
                }
                _ => vec![],
            },

            I::TorStartFailed(err) => match &self.state {
                State::Connecting { .. } => {
                    let msg = format!("Could not start Tor: {err}");
                    self.failed(msg.clone(), Some(msg))
                }
                State::Degraded { .. } => {
                    self.recovery_failed(format!("could not start Tor: {err}"))
                }
                _ => vec![],
            },

            I::Bootstrap { progress, summary } => {
                if matches!(self.state, State::Connecting { .. }) {
                    let p = 20u16 + (progress.min(100) as u16) * 75 / 100;
                    self.state = State::Connecting {
                        stage: Stage::Bootstrap,
                        progress: p as u8,
                        summary,
                    };
                }
                // While Degraded there is no progress field to update; a
                // Bootstrap 100% + circuit established still arrives via TorReady.
                vec![]
            }

            I::TorReady { now_ms, exit } => match &self.state {
                State::Connecting { .. } => {
                    self.state = State::Connected {
                        since: now_ms / 1000,
                        exit,
                    };
                    self.reconnect_attempt = 0;
                    vec![E::Log(LogLevel::Info, "Connected to Tor".into())]
                }
                State::Degraded { .. } => {
                    self.state = State::Connected {
                        since: now_ms / 1000,
                        exit,
                    };
                    self.reconnect_attempt = 0;
                    vec![
                        E::Log(LogLevel::Info, "Tor connection restored".into()),
                        E::FlushConntrackQuiet,
                    ]
                }
                _ => vec![],
            },

            I::TorConnectFailed(err) => match &self.state {
                State::Connecting { .. } => self.failed(err.clone(), Some(err)),
                State::Degraded { .. } => self.recovery_failed(err),
                _ => vec![],
            },

            I::ControlClosed { now_ms, reason } => match &self.state {
                State::Connected { .. } => self.enter_degraded(now_ms, reason),
                State::Connecting { .. } => self.failed(reason.clone(), Some(reason)),
                State::Degraded { .. } => self.recovery_failed(reason),
                _ => vec![],
            },

            I::TorDied { now_ms, reason } => match &self.state {
                State::Connected { .. } => self.enter_degraded(now_ms, reason),
                State::Connecting { .. } => self.failed(reason.clone(), Some(reason)),
                State::Degraded { .. } => self.recovery_failed(reason),
                _ => vec![],
            },

            I::ConnectTimeout => match &self.state {
                State::Connecting { .. } => {
                    let msg = format!(
                        "Timed out after {CONNECT_TIMEOUT_SECS}s waiting for Tor to bootstrap"
                    );
                    self.failed(msg.clone(), Some(msg))
                }
                State::Degraded { .. } => {
                    self.recovery_failed(format!("timed out after {RECOVERY_TIMEOUT_SECS}s"))
                }
                _ => vec![],
            },

            I::ReconnectTimerFired { .. } => match &self.state {
                State::Degraded {
                    recovering: false,
                    since,
                    reason,
                } if self.desired && self.settings.auto_reconnect => {
                    let since = *since;
                    let reason = reason.clone();
                    self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
                    self.state = State::Degraded {
                        since,
                        reason,
                        recovering: true,
                    };
                    vec![E::RestartTor]
                }
                // If auto_reconnect was turned off while waiting, stay Degraded.
                _ => vec![],
            },

            I::FailedDismiss => {
                if matches!(self.state, State::Failed { .. }) {
                    self.state = State::Disconnected;
                }
                vec![]
            }

            I::CleanupDone(Err(err))
                if matches!(self.state, State::Failed { .. } | State::Disconnected) =>
            {
                let reason = format!("Firewall cleanup failed: {err}");
                self.state = State::CleanupFailed {
                    reason: reason.clone(),
                };
                vec![E::Log(LogLevel::Error, reason)]
            }
            I::CleanupDone(result) => match &self.state {
                State::Disconnecting => match result {
                    Ok(()) => {
                        if self.desired {
                            self.reconnect_attempt = 0;
                            self.state = State::Connecting {
                                stage: Stage::Firewall,
                                progress: 0,
                                summary: "Arming firewall".into(),
                            };
                            vec![E::ArmFirewall]
                        } else {
                            self.state = State::Disconnected;
                            vec![E::Log(
                                LogLevel::Info,
                                "Disconnected; firewall rules removed".into(),
                            )]
                        }
                    }
                    Err(err) => {
                        let msg = format!("Could not remove firewall rules: {err}");
                        self.state = State::CleanupFailed {
                            reason: msg.clone(),
                        };
                        vec![E::Log(LogLevel::Error, msg)]
                    }
                },
                _ => vec![],
            },

            I::ExitRefreshed(exit) => {
                if let State::Connected {
                    since: _,
                    exit: current,
                } = &mut self.state
                    && current.as_ref() != Some(&exit)
                {
                    *current = Some(exit);
                }
                let _ = &self.state; // no effects
                vec![]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thelooper_proto::{ExitInfo, SettingsPatch, Stage, State};

    fn exit(nick: &str) -> ExitInfo {
        ExitInfo {
            nickname: nick.into(),
            fingerprint: "A".repeat(40),
            ip: Some("1.2.3.4".into()),
            country: Some("de".into()),
            circuit_id: "1".into(),
            hops: vec!["g".into(), "m".into(), nick.into()],
        }
    }

    fn machine() -> Machine {
        Machine::new(Settings::default())
    }

    /// Drive inline effects with closures to simulate the daemon until a
    /// non-inline effect (or none) is reached.
    fn step(m: &mut Machine, input: In) -> Vec<Effect> {
        m.apply(input)
    }

    #[test]
    fn connect_happy_path() {
        let mut m = machine();
        let eff = step(&mut m, In::Connect);
        assert!(m.desired);
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::Firewall,
                progress: 0,
                summary: "Arming firewall".into()
            }
        );
        assert_eq!(eff, vec![Effect::SaveDesired(true), Effect::ArmFirewall]);

        let eff = step(&mut m, In::FirewallArmed);
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::Firewall,
                progress: 10,
                summary: "Flushing connection tracking".into()
            }
        );
        assert_eq!(eff, vec![Effect::FlushConntrackStep]);

        let eff = step(&mut m, In::ConntrackDone);
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::TorStart,
                progress: 15,
                summary: "Starting Tor".into()
            }
        );
        assert_eq!(eff, vec![Effect::StartTorStep]);

        let eff = step(&mut m, In::TorStarted);
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::TorStart,
                progress: 20,
                summary: "Waiting for Tor to bootstrap".into()
            }
        );
        assert_eq!(
            eff,
            vec![
                Effect::StartBootstrapWatch,
                Effect::ScheduleConnectTimeout(CONNECT_TIMEOUT_SECS)
            ]
        );

        let eff = step(
            &mut m,
            In::Bootstrap {
                progress: 75,
                summary: "Loading".into(),
            },
        );
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::Bootstrap,
                progress: (20u16 + 75 * 75 / 100) as u8,
                summary: "Loading".into()
            }
        );
        assert!(eff.is_empty());

        let eff = step(
            &mut m,
            In::TorReady {
                now_ms: 10_500,
                exit: Some(exit("Dresden")),
            },
        );
        assert_eq!(
            m.state,
            State::Connected {
                since: 10,
                exit: Some(exit("Dresden"))
            }
        );
        assert!(m.desired);
        assert_eq!(m.reconnect_attempt, 0);
        assert_eq!(
            eff,
            vec![Effect::Log(LogLevel::Info, "Connected to Tor".into())]
        );
    }

    #[test]
    fn connect_is_idempotent_while_busy() {
        let mut m = machine();
        step(&mut m, In::Connect);
        let snap = m.state.clone();
        for _ in 0..3 {
            assert!(step(&mut m, In::Connect).is_empty());
            assert_eq!(m.state, snap);
        }
        // And while connected.
        step(&mut m, In::FirewallArmed);
        step(&mut m, In::ConntrackDone);
        step(&mut m, In::TorStarted);
        step(
            &mut m,
            In::TorReady {
                now_ms: 1000,
                exit: None,
            },
        );
        let snap = m.state.clone();
        assert!(step(&mut m, In::Connect).is_empty());
        assert_eq!(m.state, snap);
    }

    #[test]
    fn firewall_failure_does_not_rollback_but_marks_failed() {
        let mut m = machine();
        step(&mut m, In::Connect);
        let eff = step(&mut m, In::FirewallFailed("nft missing".into()));
        assert_eq!(
            m.state,
            State::Failed {
                reason: "Firewall setup failed: nft missing".into()
            }
        );
        assert!(!m.desired);
        assert!(!eff.contains(&Effect::Rollback));
        assert!(eff.contains(&Effect::SaveDesired(false)));
        assert!(
            eff.iter()
                .any(|e| matches!(e, Effect::Log(LogLevel::Error, _)))
        );
        assert!(eff.contains(&Effect::ScheduleFailedDismiss(FAILED_DISMISS_SECS)));
        // Failed dismisses to Disconnected.
        step(&mut m, In::FailedDismiss);
        assert_eq!(m.state, State::Disconnected);
    }

    #[test]
    fn conntrack_failure_rolls_back() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallArmed);
        let eff = step(&mut m, In::ConntrackFailed("conntrack missing".into()));
        assert!(matches!(m.state, State::Failed { .. }));
        assert!(!m.desired);
        assert!(eff.contains(&Effect::Rollback));
        assert!(eff.contains(&Effect::SaveDesired(false)));
    }

    #[test]
    fn tor_start_failure_rolls_back() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallArmed);
        step(&mut m, In::ConntrackDone);
        let eff = step(&mut m, In::TorStartFailed("spawn".into()));
        assert!(matches!(m.state, State::Failed { .. }));
        assert!(eff.contains(&Effect::Rollback));
        assert!(!m.desired);
    }

    #[test]
    fn bootstrap_timeout_and_connect_failure_roll_back() {
        for input in [
            In::TorConnectFailed("auth failed".into()),
            In::ConnectTimeout,
        ] {
            let mut m = machine();
            step(&mut m, In::Connect);
            step(&mut m, In::FirewallArmed);
            step(&mut m, In::ConntrackDone);
            step(&mut m, In::TorStarted);
            let eff = step(&mut m, input);
            assert!(
                matches!(m.state, State::Failed { .. }),
                "state {:?}",
                m.state
            );
            assert!(eff.contains(&Effect::Rollback));
            assert!(!m.desired);
        }
    }

    #[test]
    fn tor_death_during_connecting_is_failure() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallArmed);
        step(&mut m, In::ConntrackDone);
        step(&mut m, In::TorStarted);
        let eff = step(
            &mut m,
            In::TorDied {
                now_ms: 1,
                reason: "exited".into(),
            },
        );
        assert!(matches!(m.state, State::Failed { .. }));
        assert!(eff.contains(&Effect::Rollback));
    }

    #[test]
    fn disconnect_from_every_state() {
        // Disconnected
        let mut m = machine();
        assert!(step(&mut m, In::Disconnect).is_empty());
        assert_eq!(m.state, State::Disconnected);

        // Failed -> immediately Disconnected
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallFailed("x".into()));
        let eff = step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnected);
        assert_eq!(eff, vec![Effect::SaveDesired(false)]);

        // Connecting -> Disconnecting + Cleanup
        let mut m = machine();
        step(&mut m, In::Connect);
        let eff = step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnecting);
        assert!(!m.desired);
        assert_eq!(eff, vec![Effect::SaveDesired(false), Effect::Cleanup]);
        let eff = step(&mut m, In::CleanupDone(Ok(())));
        assert_eq!(m.state, State::Disconnected);
        assert!(eff.contains(&Effect::Log(
            LogLevel::Info,
            "Disconnected; firewall rules removed".into()
        )));

        // Connected
        let mut m = connected_machine();
        let eff = step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnecting);
        assert_eq!(eff, vec![Effect::SaveDesired(false), Effect::Cleanup]);
        step(&mut m, In::CleanupDone(Ok(())));
        assert_eq!(m.state, State::Disconnected);

        // Degraded
        let mut m = connected_machine();
        step(
            &mut m,
            In::TorDied {
                now_ms: 2000,
                reason: "died".into(),
            },
        );
        assert!(matches!(m.state, State::Degraded { .. }));
        let eff = step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnecting);
        assert!(eff.contains(&Effect::Cleanup));

        // Disconnecting is idempotent
        let eff = step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnecting);
        assert_eq!(eff, vec![Effect::SaveDesired(false)]);
    }

    fn connected_machine() -> Machine {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallArmed);
        step(&mut m, In::ConntrackDone);
        step(&mut m, In::TorStarted);
        step(
            &mut m,
            In::TorReady {
                now_ms: 1_790_000_000_000,
                exit: Some(exit("D")),
            },
        );
        m
    }

    #[test]
    fn cleanup_failure_must_allow_an_explicit_retry() {
        let mut m = connected_machine();
        step(&mut m, In::Disconnect);
        let eff = step(&mut m, In::CleanupDone(Err("nft busy".into())));
        assert!(m.state.is_armed());
        assert!(
            eff.iter()
                .any(|e| matches!(e, Effect::Log(LogLevel::Error, _)))
        );
        step(&mut m, In::FailedDismiss);
        assert!(m.state.is_armed());
        assert!(step(&mut m, In::Disconnect).contains(&Effect::Cleanup));
        step(&mut m, In::CleanupDone(Ok(())));
        assert_eq!(m.state, State::Disconnected);
    }

    #[test]
    fn connect_during_disconnecting_resumes_after_cleanup() {
        let mut m = connected_machine();
        step(&mut m, In::Disconnect);
        let eff = step(&mut m, In::Connect);
        assert!(m.desired);
        assert_eq!(eff, vec![Effect::SaveDesired(true)]);
        assert_eq!(m.state, State::Disconnecting);
        let eff = step(&mut m, In::CleanupDone(Ok(())));
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::Firewall,
                progress: 0,
                summary: "Arming firewall".into()
            }
        );
        assert_eq!(eff, vec![Effect::ArmFirewall]);
    }

    #[test]
    fn cancel_during_connecting_cleans_up_and_ignores_late_events() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallArmed);
        step(&mut m, In::Disconnect);
        step(&mut m, In::CleanupDone(Ok(())));
        assert_eq!(m.state, State::Disconnected);
        // Late completions from the cancelled flow must not change state.
        for late in [
            In::ConntrackDone,
            In::TorStarted,
            In::Bootstrap {
                progress: 90,
                summary: "x".into(),
            },
            In::TorReady {
                now_ms: 1,
                exit: None,
            },
            In::TorConnectFailed("late".into()),
            In::FirewallArmed,
        ] {
            let eff = step(&mut m, late);
            assert_eq!(m.state, State::Disconnected);
            assert!(eff.is_empty());
        }
    }

    #[test]
    fn tor_death_degrades_and_recovers_with_backoff() {
        let mut m = connected_machine();
        let eff = step(
            &mut m,
            In::TorDied {
                now_ms: 10_000,
                reason: "tor exited".into(),
            },
        );
        assert_eq!(
            m.state,
            State::Degraded {
                since: 10,
                reason: "tor exited".into(),
                recovering: false
            }
        );
        assert!(eff.contains(&Effect::ScheduleReconnect(1)));
        assert!(m.desired);
        assert!(m.state.is_armed());

        // Timer fires -> RestartTor, recovering=true
        let eff = step(&mut m, In::ReconnectTimerFired { now_ms: 11_000 });
        assert_eq!(
            m.state,
            State::Degraded {
                since: 10,
                reason: "tor exited".into(),
                recovering: true
            }
        );
        assert_eq!(eff, vec![Effect::RestartTor]);

        // Attempt fails: backoff 2s
        let eff = step(&mut m, In::TorStartFailed("boom".into()));
        assert!(matches!(
            m.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ));
        assert!(eff.contains(&Effect::ScheduleReconnect(2)));
        assert!(eff.contains(&Effect::StopForRecovery));

        // Next timer fails again: backoff 4s
        step(&mut m, In::ReconnectTimerFired { now_ms: 13_000 });
        let eff = step(&mut m, In::TorConnectFailed("timeout".into()));
        assert!(eff.contains(&Effect::ScheduleReconnect(4)));

        // Then succeeds.
        step(&mut m, In::ReconnectTimerFired { now_ms: 17_000 });
        step(&mut m, In::TorStarted);
        let eff = step(
            &mut m,
            In::TorReady {
                now_ms: 20_000,
                exit: Some(exit("E")),
            },
        );
        assert_eq!(
            m.state,
            State::Connected {
                since: 20,
                exit: Some(exit("E"))
            }
        );
        assert_eq!(m.reconnect_attempt, 0);
        assert!(eff.contains(&Effect::FlushConntrackQuiet));
    }

    #[test]
    fn recovery_timeout_counts_as_failed_attempt() {
        let mut m = connected_machine();
        step(
            &mut m,
            In::TorDied {
                now_ms: 10_000,
                reason: "dead".into(),
            },
        );
        step(&mut m, In::ReconnectTimerFired { now_ms: 11_000 });
        let eff = step(&mut m, In::TorStarted);
        assert_eq!(
            eff,
            vec![
                Effect::StartBootstrapWatch,
                Effect::ScheduleConnectTimeout(RECOVERY_TIMEOUT_SECS)
            ]
        );
        let eff = step(&mut m, In::ConnectTimeout);
        assert!(matches!(
            m.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ));
        assert!(eff.contains(&Effect::ScheduleReconnect(2)));
    }

    #[test]
    fn backoff_saturates_at_max() {
        assert_eq!(backoff_delay(0), 1);
        assert_eq!(backoff_delay(1), 2);
        assert_eq!(backoff_delay(2), 4);
        assert_eq!(backoff_delay(3), 8);
        assert_eq!(backoff_delay(4), 15);
        assert_eq!(backoff_delay(200), 15);
    }

    #[test]
    fn auto_reconnect_disabled_stays_degraded() {
        let mut m = connected_machine();
        m.settings.auto_reconnect = false;
        let eff = step(
            &mut m,
            In::TorDied {
                now_ms: 10_000,
                reason: "dead".into(),
            },
        );
        assert_eq!(
            m.state,
            State::Degraded {
                since: 10,
                reason: "dead".into(),
                recovering: false
            }
        );
        assert!(
            !eff.iter()
                .any(|e| matches!(e, Effect::ScheduleReconnect(_)))
        );
        // A stale timer event does nothing.
        assert!(step(&mut m, In::ReconnectTimerFired { now_ms: 11_000 }).is_empty());
        assert!(matches!(
            m.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ));
        // Manual Connect triggers a recovery attempt.
        let eff = step(&mut m, In::Connect);
        assert_eq!(
            eff,
            vec![
                Effect::Log(LogLevel::Info, "Retrying Tor connection".into()),
                Effect::RestartTor
            ]
        );
        assert!(matches!(
            m.state,
            State::Degraded {
                recovering: true,
                ..
            }
        ));
    }

    #[test]
    fn control_closed_behaves_like_tor_death() {
        let mut m = connected_machine();
        let eff = step(
            &mut m,
            In::ControlClosed {
                now_ms: 5000,
                reason: "control lost".into(),
            },
        );
        assert_eq!(
            m.state,
            State::Degraded {
                since: 5,
                reason: "control lost".into(),
                recovering: false
            }
        );
        assert!(eff.contains(&Effect::ScheduleReconnect(1)));
    }

    #[test]
    fn tor_death_while_disconnected_is_ignored() {
        let mut m = machine();
        for st in [
            In::TorDied {
                now_ms: 1,
                reason: "x".into(),
            },
            In::ControlClosed {
                now_ms: 1,
                reason: "x".into(),
            },
        ] {
            assert!(step(&mut m, st).is_empty());
            assert_eq!(m.state, State::Disconnected);
        }
    }

    #[test]
    fn exit_country_change_while_connected_keeps_rules() {
        let mut m = connected_machine();
        let before = m.state.clone();
        let eff = step(&mut m, In::SetExitCountry(Some("de".into())));
        assert_eq!(m.settings.exit_country.as_deref(), Some("de"));
        assert!(eff.contains(&Effect::SaveSettings));
        assert!(eff.contains(&Effect::RestartTor));
        assert!(!eff.contains(&Effect::Rollback));
        assert!(!eff.contains(&Effect::Cleanup));
        assert_eq!(
            m.state,
            State::Connecting {
                stage: Stage::TorStart,
                progress: 15,
                summary: "Restarting Tor for new exit country".into()
            }
        );
        assert!(matches!(before, State::Connected { .. }));
        assert!(m.desired);
        // New tor bootstraps -> connected again.
        step(&mut m, In::TorStarted);
        step(
            &mut m,
            In::TorReady {
                now_ms: 2_000,
                exit: Some(exit("DE")),
            },
        );
        assert_eq!(
            m.state,
            State::Connected {
                since: 2,
                exit: Some(exit("DE"))
            }
        );

        // Setting same value is a no-op.
        assert!(step(&mut m, In::SetExitCountry(Some("de".into()))).is_empty());
        // Clearing while connected triggers restart too.
        let eff = step(&mut m, In::SetExitCountry(None));
        assert!(eff.contains(&Effect::RestartTor));
        assert_eq!(m.settings.exit_country, None);
    }

    #[test]
    fn exit_country_change_while_disconnected_just_saves() {
        let mut m = machine();
        let eff = step(&mut m, In::SetExitCountry(Some("us".into())));
        assert_eq!(m.settings.exit_country.as_deref(), Some("us"));
        assert_eq!(
            eff,
            vec![
                Effect::SaveSettings,
                Effect::Log(LogLevel::Info, "Exit country set to US".into())
            ]
        );
        assert_eq!(m.state, State::Disconnected);
    }

    #[test]
    fn settings_patch_allow_dhcp_rearms_only_when_armed() {
        let mut m = machine();
        let eff = step(
            &mut m,
            In::SettingsPatched(SettingsPatch {
                allow_dhcp: Some(false),
                ..Default::default()
            }),
        );
        assert_eq!(eff, vec![Effect::SaveSettings]);
        assert!(!m.settings.allow_dhcp);

        let mut m = connected_machine();
        let eff = step(
            &mut m,
            In::SettingsPatched(SettingsPatch {
                allow_dhcp: Some(false),
                ..Default::default()
            }),
        );
        assert_eq!(eff, vec![Effect::SaveSettings, Effect::RearmFirewall]);
        assert_eq!(m.rearm_prev_allow_dhcp, Some(true));
        step(&mut m, In::RearmSucceeded);
        assert_eq!(m.rearm_prev_allow_dhcp, None);

        // Non-DHCP patches never rearm.
        let eff = step(
            &mut m,
            In::SettingsPatched(SettingsPatch {
                auto_reconnect: Some(false),
                ..Default::default()
            }),
        );
        assert_eq!(eff, vec![Effect::SaveSettings]);
        assert!(!m.settings.auto_reconnect);
    }

    #[test]
    fn settings_rearm_failure_reverts_allow_dhcp() {
        let mut m = connected_machine();
        step(
            &mut m,
            In::SettingsPatched(SettingsPatch {
                allow_dhcp: Some(false),
                ..Default::default()
            }),
        );
        let eff = step(&mut m, In::RearmFailed("nft error".into()));
        assert!(m.settings.allow_dhcp, "must revert to last applied ruleset");
        assert!(m.last_patch_error.is_some());
        assert_eq!(
            eff[0],
            Effect::Log(
                LogLevel::Error,
                "Could not update firewall rules: nft error".into()
            )
        );
        assert_eq!(eff[1], Effect::SaveSettings);
    }

    #[test]
    fn newnym_cooldown_enforced() {
        let mut m = connected_machine();
        assert!(m.newnym_available(10_000).is_ok());
        m.record_newnym(10_000);
        assert_eq!(m.newnym_available(10_500), Err(10));
        assert_eq!(m.newnym_available(19_999), Err(1));
        assert!(m.newnym_available(20_000).is_ok());
        // State unchanged by NEWNYM.
        assert!(matches!(m.state, State::Connected { .. }));
    }

    #[test]
    fn exit_refreshed_updates_connected_exit_only() {
        let mut m = connected_machine();
        let old = m.state.clone();
        step(&mut m, In::ExitRefreshed(exit("NEW")));
        if let State::Connected { exit: Some(e), .. } = &m.state {
            assert_eq!(e.nickname, "NEW");
        } else {
            panic!("expected connected");
        }
        assert_ne!(old, m.state);
        // Ignored while disconnected.
        let mut m = machine();
        assert!(step(&mut m, In::ExitRefreshed(exit("X"))).is_empty());
        assert_eq!(m.state, State::Disconnected);
    }

    #[test]
    fn stutter_events_in_wrong_state_are_noops() {
        let mut m = machine();
        for ev in [
            In::FirewallArmed,
            In::FirewallFailed("x".into()),
            In::ConntrackDone,
            In::ConntrackFailed("x".into()),
            In::TorStarted,
            In::TorStartFailed("x".into()),
            In::Bootstrap {
                progress: 50,
                summary: "x".into(),
            },
            In::TorReady {
                now_ms: 1,
                exit: None,
            },
            In::TorConnectFailed("x".into()),
            In::ConnectTimeout,
            In::ReconnectTimerFired { now_ms: 1 },
            In::FailedDismiss,
            In::CleanupDone(Ok(())),
            In::RearmSucceeded,
            In::TorDied {
                now_ms: 1,
                reason: "x".into(),
            },
        ] {
            assert!(
                step(&mut m, ev.clone()).is_empty(),
                "event {ev:?} should be ignored"
            );
            assert_eq!(m.state, State::Disconnected);
        }
    }

    #[test]
    fn disconnect_when_failed_dismiss_timer_late_is_harmless() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallFailed("x".into()));
        step(&mut m, In::Disconnect);
        assert_eq!(m.state, State::Disconnected);
        assert!(step(&mut m, In::FailedDismiss).is_empty());
        assert_eq!(m.state, State::Disconnected);
    }

    #[test]
    fn connect_after_failed_clears_old_reason() {
        let mut m = machine();
        step(&mut m, In::Connect);
        step(&mut m, In::FirewallFailed("x".into()));
        let eff = step(&mut m, In::Connect);
        assert!(m.state.is_armed());
        assert!(m.desired);
        assert_eq!(eff, vec![Effect::SaveDesired(true), Effect::ArmFirewall]);
        // Failed-dismiss timer from the previous attempt is ignored via gen in
        // the daemon; even if it reached the machine it would be a no-op now.
        assert!(step(&mut m, In::FailedDismiss).is_empty());
        assert!(matches!(m.state, State::Connecting { .. }));
    }

    #[test]
    fn full_recovery_cycle_keeps_desired_true() {
        let mut m = connected_machine();
        step(
            &mut m,
            In::TorDied {
                now_ms: 1_000,
                reason: "crash".into(),
            },
        );
        for expected_delay in [2u64, 4, 8, 15, 15] {
            step(&mut m, In::ReconnectTimerFired { now_ms: 2_000 });
            let eff = step(&mut m, In::TorStartFailed("still broken".into()));
            assert!(
                eff.contains(&Effect::ScheduleReconnect(expected_delay)),
                "expected delay {expected_delay}, got {eff:?}"
            );
        }
        assert!(m.desired);
        assert!(matches!(
            m.state,
            State::Degraded {
                recovering: false,
                ..
            }
        ));
        step(&mut m, In::ReconnectTimerFired { now_ms: 3_000 });
        step(&mut m, In::TorStarted);
        step(
            &mut m,
            In::TorReady {
                now_ms: 4_000,
                exit: None,
            },
        );
        assert!(matches!(m.state, State::Connected { .. }));
    }
}
