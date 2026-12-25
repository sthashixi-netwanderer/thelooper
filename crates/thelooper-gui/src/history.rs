//! Local to the desktop user. Never store the direct connection or destinations.
use super::{AppCommand, Dashboard, now_ms};
use gpui::Context;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{fs, io, net::IpAddr, path::PathBuf};
use thelooper_gui::client::ActionKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Fresh,
    RepeatExit,
    RepeatDns,
    RepeatBoth,
    Unknown,
}

impl Outcome {
    pub fn description(self) -> &'static str {
        match self {
            Self::Fresh => "New exit and DNS",
            Self::RepeatExit => "Exit IP used before",
            Self::RepeatDns => "DNS used before",
            Self::RepeatBoth => "Exit IP and DNS used before",
            Self::Unknown => "DNS unconfirmed",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub at: u64,
    since: u64,
    pub ip: IpAddr,
    pub dns: Option<IpAddr>,
    pub outcome: Outcome,
}

#[derive(Default, Serialize, Deserialize)]
pub struct History {
    pub entries: Vec<Entry>,
    pub enabled: bool,
    #[serde(skip)]
    path: Option<PathBuf>,
    #[serde(skip)]
    pub storage_error: bool,
    #[serde(skip)]
    pub checking: bool,
    #[serde(skip)]
    pub retry: bool,
    #[serde(skip)]
    attempts: u8,
    #[serde(skip)]
    generation: u64,
    #[serde(skip)]
    pub new_identity: bool,
    #[serde(skip)]
    issue: Option<&'static str>,
    #[serde(skip)]
    pub confirm_clear: bool,
    #[serde(skip)]
    pub visible: usize,
}

impl History {
    pub fn load() -> Self {
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        #[cfg(target_os = "macos")]
        let base =
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"));
        #[cfg(not(any(windows, target_os = "macos")))]
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")));
        Self::open(base.map(|p| p.join("thelooper/addresses.json")))
    }

    fn open(path: Option<PathBuf>) -> Self {
        let Some(path) = path else {
            return Self {
                storage_error: true,
                ..Self::default()
            };
        };
        let result = fs::read(&path)
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).map_err(io::Error::other));
        let mut log = match result {
            Ok(log) => log,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            // Do not overwrite a file we cannot read or parse.
            Err(_) => {
                return Self {
                    storage_error: true,
                    ..Self::default()
                };
            }
        };
        log.path = Some(path);
        log
    }

    fn save(&mut self) {
        let Some(path) = &self.path else { return };
        let write = || -> io::Result<()> {
            let dir = path.parent().unwrap();
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            builder.recursive(true).create(dir)?;
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            serde_json::to_writer(&mut file, &self).map_err(io::Error::other)?;
            file.persist(path)?;
            Ok(())
        };
        self.storage_error = write().is_err();
    }

    pub fn toggle(&mut self) {
        self.enabled = !self.enabled;
        self.retry = false;
        self.attempts = 0;
        self.issue = None;
        self.save();
    }

    pub fn clear(&mut self) {
        self.reset();
        self.confirm_clear = false;
        self.entries.clear();
        self.save();
    }

    pub fn reset(&mut self) {
        self.cancel_check();
        self.attempts = 0;
        self.new_identity = false;
    }

    pub fn cancel_check(&mut self) {
        self.generation += 1;
        self.checking = false;
        self.retry = false;
        self.issue = None;
    }

    // Rechecking the active identity (including reopening the app) is not
    // a new connection. A successful NEWNYM is always a new attempt.
    fn record(
        &mut self,
        ip: IpAddr,
        dns: Option<IpAddr>,
        since: u64,
        new_identity: bool,
    ) -> Outcome {
        let same_exit = !new_identity
            && self
                .entries
                .last()
                .is_some_and(|e| e.since == since && e.ip == ip);
        if same_exit
            && let Some(last) = self.entries.last()
            && last.dns == dns
        {
            return last.outcome;
        }
        let reused_exit = if same_exit {
            self.entries
                .iter()
                .rev()
                .skip(1)
                .any(|e| e.ip == ip && e.since != since)
                || self
                    .entries
                    .last()
                    .is_some_and(|e| matches!(e.outcome, Outcome::RepeatExit | Outcome::RepeatBoth))
        } else {
            self.entries.iter().any(|e| e.ip == ip)
        };
        let outcome = if let Some(resolver) = dns {
            match (
                reused_exit,
                self.entries.iter().any(|e| e.dns == Some(resolver)),
            ) {
                (false, false) => Outcome::Fresh,
                (true, false) => Outcome::RepeatExit,
                (false, true) => Outcome::RepeatDns,
                (true, true) => Outcome::RepeatBoth,
            }
        } else {
            Outcome::Unknown
        };
        self.entries.push(Entry {
            at: now_ms(),
            since,
            ip,
            dns,
            outcome,
        });
        self.save();
        outcome
    }

    fn assess(&mut self, outcome: Outcome) {
        self.issue = (self.enabled && outcome != Outcome::Fresh).then(|| outcome.description());
        self.retry = self.issue.is_some() && self.attempts < 2 && !self.storage_error;
    }

    fn start_retry(&mut self) {
        self.retry = false;
        self.attempts += 1;
    }

    pub fn warning(&self) -> Option<&'static str> {
        if self.storage_error {
            Some("Address history unavailable")
        } else if self.retry {
            None
        } else {
            self.issue
        }
    }

    pub fn notice(&self) -> Option<String> {
        if self.retry {
            return Some(format!(
                "{} · Trying another identity ({}/2)",
                self.issue?,
                self.attempts + 1
            ));
        }
        if self.enabled && self.checking {
            return Some("Checking the DNS resolver…".into());
        }
        self.warning().map(|s| format!("{s} · Staying on Tor"))
    }
}

impl Dashboard {
    pub(super) fn observe_dns(&mut self, cx: &mut Context<Self>) {
        let Some(since) = self.state.connected_since() else {
            return;
        };
        let Some(ip) = self
            .state
            .verify
            .as_ref()
            .and_then(|v| v.ip.parse::<IpAddr>().ok())
        else {
            return;
        };
        let new_identity = std::mem::take(&mut self.history.new_identity);
        self.history.cancel_check();
        // Keep the checked IP even if the process exits or the user disconnects
        // before the slower resolver test returns. Complete this row in place.
        let old_len = self.history.entries.len();
        let same = !new_identity
            && self
                .history
                .entries
                .last()
                .is_some_and(|e| e.ip == ip && e.since == since);
        if !same {
            self.history.record(ip, None, since, new_identity);
        }
        let generation = self.history.generation;
        self.history.checking = true;
        let demo = self.demo;
        let normal = self.default_service;
        cx.spawn(async move |this, cx| {
            let dns = if demo {
                Some([192, 0, 2, 53].into())
            } else if normal {
                cx.background_executor()
                    .spawn(async { thelooper_dns::observe() })
                    .await
            } else {
                None
            };
            let _ = this.update(cx, |v, cx| {
                if generation != v.history.generation
                    || !v.state.verified()
                    || v.state.connected_since() != Some(since)
                {
                    return;
                }
                v.history.checking = false;
                v.history.entries.truncate(old_len);
                let result = v.history.record(ip, dns, since, new_identity);
                v.history.assess(result);
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn retry_identity(&mut self, cx: &mut Context<Self>) {
        if self.history.retry
            && self.state.verified()
            && self.state.pending_action.is_none()
            && self.state.newnym_cooldown_secs(now_ms()) == 0
        {
            self.history.start_retry();
            self.send(AppCommand::NewIdentity, cx);
        }
    }

    pub(super) fn identity_result(&mut self, action: ActionKind, ok: bool, cx: &mut Context<Self>) {
        if !self.state.is_connected()
            || !self.state.daemon_online
            || self.state.pending_action == Some(ActionKind::Disconnect)
        {
            return;
        }
        match action {
            ActionKind::NewIdentity if ok => self.history.new_identity = true,
            ActionKind::NewIdentity if self.history.enabled => {
                self.history.issue = Some("Couldn’t change identity")
            }
            ActionKind::Verify if ok && self.state.verified() => self.observe_dns(cx),
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn remembers_both_addresses_across_launches_and_never_assumes_missing_dns_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.json");
        let mut log = History::open(Some(path.clone()));
        assert!(!log.enabled);
        let ip = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let dns = "1.1.1.1".parse().unwrap();
        assert_eq!(log.record(ip, Some(dns), 1, false), Outcome::Fresh);
        log.toggle();
        let mut log = History::open(Some(path.clone()));
        assert!(log.enabled);
        assert_eq!(log.record(ip, Some(dns), 1, false), Outcome::Fresh);
        assert_eq!(log.record(other, Some(dns), 2, false), Outcome::RepeatDns);
        assert_eq!(
            log.record(ip, Some("8.8.8.8".parse().unwrap()), 3, false),
            Outcome::RepeatExit
        );
        assert_eq!(log.record(other, None, 4, false), Outcome::Unknown);
        assert_eq!(log.record(other, Some(dns), 4, true), Outcome::RepeatBoth);
        assert_eq!(log.entries.len(), 5);
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        log.clear();
        assert!(History::open(Some(path)).entries.is_empty());
    }

    #[test]
    fn compares_addresses_in_their_own_roles() {
        let mut h = History::default();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        h.record(a, Some(b), 1, false);
        assert_eq!(h.record(b, Some(a), 2, false), Outcome::Fresh);
    }

    #[test]
    fn retries_only_twice_and_warns_without_disconnecting() {
        let mut log = History::default();
        log.toggle();
        for _ in 0..2 {
            log.assess(Outcome::RepeatDns);
            assert!(log.retry);
            log.start_retry();
        }
        log.assess(Outcome::Unknown);
        assert!(!log.retry);
        assert!(log.warning().is_some());
        log.reset();
        assert!(log.warning().is_none());
        log.assess(Outcome::RepeatExit);
        log.toggle();
        assert!(!log.retry);
    }
}
