//! Shared types, constants and newline-delimited JSON framing for TheLooper.
//!
//! This crate is used by the privileged daemon (`thelooperd`), the CLI
//! (`thelooper`) and the GPUI desktop app (`thelooper-gui`). It contains no
//! network I/O beyond the framing helpers. Default service endpoints are platform-specific.

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::fmt;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Constants (single source of truth for every component)
// ---------------------------------------------------------------------------

/// Local, owner-restricted service endpoint.
#[cfg(windows)]
pub const DEFAULT_SOCKET_PATH: &str = r"\\.\pipe\TheLooper";
#[cfg(target_os = "macos")]
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/thelooper/ctl.sock";
#[cfg(not(any(windows, target_os = "macos")))]
pub const DEFAULT_SOCKET_PATH: &str = "/run/thelooper/ctl.sock";

/// Use only platform-supplied curl, never a program from a user's PATH.
pub fn system_curl() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .join(r"System32\curl.exe")
    }
    #[cfg(not(windows))]
    {
        "/usr/bin/curl".into()
    }
}
/// Runtime directory (tmpfs, cleared on boot).
pub const RUNTIME_DIR: &str = "/run/thelooper";
/// Runtime directory owned by the `tor` user (holds the control socket).
pub const TOR_RUNTIME_DIR: &str = "/run/thelooper-tor";
/// Tor data directory (persistent, owned by `tor`).
pub const TOR_DATA_DIR: &str = "/var/lib/thelooper/tor";
/// Generated torrc.
pub const TORRC_PATH: &str = "/run/thelooper/torrc";
/// Pid file of the Tor child process.
pub const TOR_PID_PATH: &str = "/run/thelooper/tor.pid";
/// Persisted "user wants to be connected" state.
pub const STATE_PATH: &str = "/run/thelooper/state.json";
/// Persistent settings file.
pub const CONFIG_PATH: &str = "/etc/thelooper/config.toml";
/// Tor control socket (owned by `tor`, directory mode 0700).
pub const TOR_CONTROL_SOCKET: &str = "/run/thelooper-tor/control.sock";
/// Tor binary.
pub const TOR_BINARY: &str = "/usr/bin/tor";
/// System user Tor runs as; only this uid is exempt from the firewall.
pub const TOR_USER: &str = "tor";
/// Group allowed to talk to the daemon socket.
pub const ADMIN_GROUP: &str = "thelooper";
/// Tor TransPort (TCP redirect target).
pub const DEFAULT_TRANS_PORT: u16 = 9040;
/// Tor DNSPort (DNS redirect target; deliberately not 5353 / mDNS).
pub const DEFAULT_DNS_PORT: u16 = 53053;
/// Tor SocksPort (explicit SOCKS proxy, not redirect target; not 9050/9150).
pub const DEFAULT_SOCKS_PORT: u16 = 9055;
/// Maximum accepted line length on the IPC socket.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Verification endpoint.
pub const VERIFY_URL: &str = "https://check.torproject.org/api/ip";
/// Minimum seconds between two `SIGNAL NEWNYM` requests.
pub const NEWNYM_COOLDOWN_SECS: u64 = 10;
/// Seconds a fresh connect may spend bootstrapping.
pub const CONNECT_TIMEOUT_SECS: u64 = 120;
/// Seconds a recovery attempt may spend bootstrapping.
pub const RECOVERY_TIMEOUT_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// Commands (client -> daemon)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Full snapshot of state, settings, stats and the log tail.
    GetState,
    /// Ask the daemon to bring the tunnel up (idempotent).
    Connect,
    /// Ask the daemon to tear the tunnel down and restore direct networking.
    Disconnect,
    /// Request new Tor circuits (`SIGNAL NEWNYM`). Only while connected.
    NewIdentity,
    /// Check the current egress IP (through the transparent path when connected).
    Verify,
    /// Return the most recent log entries.
    Logs { limit: Option<u32> },
    /// Set or clear the exit country. `null` / `"any"` = no restriction.
    SetExitCountry { country: Option<String> },
    /// Patch boolean settings.
    SetSettings { patch: SettingsPatch },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub cmd: Command,
}

impl Request {
    /// Keys (besides `id` and `cmd`) each command may carry.
    pub fn allowed_extra_keys(cmd: &str) -> Option<&'static [&'static str]> {
        match cmd {
            "get_state" | "connect" | "disconnect" | "new_identity" | "verify" => Some(&[]),
            "logs" => Some(&["limit"]),
            "set_exit_country" => Some(&["country"]),
            "set_settings" => Some(&["patch"]),
            _ => None,
        }
    }
}

impl Serialize for Request {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = serde_json::to_value(&self.cmd).map_err(serde::ser::Error::custom)?;
        let map = value
            .as_object()
            .ok_or_else(|| serde::ser::Error::custom("command is not an object"))?;
        let mut out = serializer.serialize_map(Some(1 + map.len()))?;
        out.serialize_entry("id", &self.id)?;
        for (k, v) in map {
            out.serialize_entry(k, v)?;
        }
        out.end()
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RequestVisitor;
        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON request object with id and cmd")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Request, A::Error> {
                // Buffer everything as a map so command-specific validation can
                // run before any typed deserialization.
                let mut fields = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if fields.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!("duplicate field `{k}`")));
                    }
                }
                let id = fields
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| de::Error::missing_field("id"))?;
                let (cmd_name, cmd_val) = match fields.get("cmd") {
                    Some(Value::String(s)) => (s.clone(), s.clone()),
                    _ => return Err(de::Error::missing_field("cmd")),
                };
                let _ = cmd_val;
                let allowed = Request::allowed_extra_keys(&cmd_name)
                    .ok_or_else(|| de::Error::custom(format!("unknown command `{cmd_name}`")))?;
                for key in fields.keys() {
                    if key != "id" && key != "cmd" && !allowed.contains(&key.as_str()) {
                        return Err(de::Error::unknown_field(key, allowed));
                    }
                }
                let value = Value::Object(fields);
                let cmd: Command = serde_json::from_value(value).map_err(de::Error::custom)?;
                Ok(Request { id, cmd })
            }
        }
        deserializer.deserialize_map(RequestVisitor)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum ServerMessage {
    Reply(Reply),
    Event { event: Event },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Reply {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
}

impl Reply {
    pub fn ok(id: u64, data: Option<Value>) -> Self {
        Self {
            id,
            ok: true,
            data,
            error: None,
        }
    }
    pub fn err(id: u64, error: ErrorInfo) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}

// Because ServerMessage is untagged, deserialize replies/events explicitly to
// avoid ambiguity: a reply always has `id`+`ok`, an event always has `event`.
impl ServerMessage {
    pub fn parse_line(line: &str) -> Result<ServerMessage, serde_json::Error> {
        let value: Value = serde_json::from_str(line)?;
        if value.get("event").is_some() && value.get("id").is_none() {
            let event: Event = serde_json::from_value(value["event"].clone())?;
            Ok(ServerMessage::Event { event })
        } else {
            serde_json::from_value::<Reply>(value).map(ServerMessage::Reply)
        }
    }
}

// Custom Serialize/Deserialize to keep JSON shapes exactly as documented:
//   reply: {"id":1,"ok":true,"data":{...}}
//   event: {"event":{"type":"state","state":{...}}}
impl From<Reply> for ServerMessage {
    fn from(r: Reply) -> Self {
        ServerMessage::Reply(r)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorInfo {
    pub code: String,
    pub message: String,
}

impl ErrorInfo {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Events (daemon -> subscribed clients)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Sent once when a client subscribes (and returned by `get_state`).
    Snapshot {
        snapshot: Snapshot,
    },
    State {
        state: State,
    },
    Stats {
        stats: Stats,
    },
    Settings {
        settings: Settings,
    },
    Log {
        entry: LogEntry,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub state: State,
    pub settings: Settings,
    pub stats: Stats,
    pub logs: Vec<LogEntry>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum State {
    Disconnected,
    Connecting {
        stage: Stage,
        /// 0..=100
        progress: u8,
        summary: String,
    },
    Connected {
        since: u64,
        exit: Option<ExitInfo>,
    },
    Degraded {
        since: u64,
        reason: String,
        /// True while a recovery attempt is in flight.
        recovering: bool,
    },
    Disconnecting,
    /// Teardown did not complete. Remain actionable until cleanup succeeds.
    CleanupFailed {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

impl State {
    pub fn kind(&self) -> &'static str {
        match self {
            State::Disconnected => "disconnected",
            State::Connecting { .. } => "connecting",
            State::Connected { .. } => "connected",
            State::Degraded { .. } => "degraded",
            State::Disconnecting => "disconnecting",
            State::CleanupFailed { .. } => "cleanup_failed",
            State::Failed { .. } => "failed",
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, State::Connected { .. })
    }

    /// True whenever the firewall is expected to be armed (fail-closed).
    pub fn is_armed(&self) -> bool {
        matches!(
            self,
            State::Connecting { .. }
                | State::Connected { .. }
                | State::Degraded { .. }
                | State::Disconnecting
                | State::CleanupFailed { .. }
        )
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Firewall,
    TorStart,
    Bootstrap,
}

impl Stage {
    pub fn label(&self) -> &'static str {
        match self {
            Stage::Firewall => "Arming firewall",
            Stage::TorStart => "Starting Tor",
            Stage::Bootstrap => "Bootstrapping Tor",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitInfo {
    /// Exit relay nickname.
    pub nickname: String,
    /// Exit relay fingerprint (uppercase hex, no `$`).
    pub fingerprint: String,
    /// Exit relay IPv4 address, when known.
    pub ip: Option<String>,
    /// Lowercase ISO-3166 alpha-2 country code, when known.
    pub country: Option<String>,
    /// Tor circuit id.
    pub circuit_id: String,
    /// Relay nicknames from guard to exit.
    pub hops: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stats {
    /// Lifetime bytes read by Tor (`GETINFO traffic/read`).
    pub bytes_read: u64,
    /// Lifetime bytes written by Tor (`GETINFO traffic/written`).
    pub bytes_written: u64,
    /// Number of BUILT circuits.
    pub circuits: u32,
    /// Packets dropped by the firewall since it was armed.
    pub blocked_packets: u64,
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    /// `None` = any exit ("fastest"). `Some("de")` = strict exit country.
    pub exit_country: Option<String>,
    /// Allow DHCP renewal (UDP 68 -> 67) while connected.
    pub allow_dhcp: bool,
    /// Automatically restart Tor when it dies while connected.
    pub auto_reconnect: bool,
    /// Connect automatically when the daemon starts after boot.
    pub auto_connect: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            exit_country: None,
            allow_dhcp: true,
            auto_reconnect: true,
            auto_connect: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_dhcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_reconnect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_connect: Option<bool>,
}

impl Settings {
    pub fn apply(&mut self, patch: &SettingsPatch) {
        if let Some(v) = patch.allow_dhcp {
            self.allow_dhcp = v;
        }
        if let Some(v) = patch.auto_reconnect {
            self.auto_reconnect = v;
        }
        if let Some(v) = patch.auto_connect {
            self.auto_connect = v;
        }
    }
}

// ---------------------------------------------------------------------------
// Logs & verification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    /// Request went out through the system-wide redirect (firewall armed).
    Transparent,
    /// No firewall armed: request went out directly (the unprotected path).
    Direct,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyResult {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub is_tor: bool,
    pub mode: VerifyMode,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Normalize a user-supplied country selector.
///
/// Empty, `any`, `auto`, `none` (case-insensitive) => `Ok(None)`.
/// Two ASCII letters => `Ok(Some(lowercase))`.
/// Anything else => `Err`.
pub fn normalize_country(input: &str) -> Result<Option<String>, String> {
    let t = input.trim();
    if t.is_empty()
        || t.eq_ignore_ascii_case("any")
        || t.eq_ignore_ascii_case("auto")
        || t.eq_ignore_ascii_case("none")
    {
        return Ok(None);
    }
    if t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(Some(t.to_ascii_lowercase()));
    }
    Err(format!(
        "invalid country code {t:?}: expected two letters (ISO 3166-1 alpha-2) or \"any\""
    ))
}

/// True if `cc` is a valid normalized exit-country code (two lowercase letters).
pub fn is_valid_country_code(cc: &str) -> bool {
    cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// NDJSON framing (newline-delimited JSON, bounded line length)
// ---------------------------------------------------------------------------

/// Reader for newline-delimited UTF-8 lines with a hard size cap.
pub struct LineReader<R> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(4096),
            pos: 0,
        }
    }

    /// Returns the next line without the trailing `\n` / `\r\n`.
    ///
    /// * `Ok(Some(line))` – a line was read.
    /// * `Ok(None)` – clean EOF.
    /// * `Err(InvalidData)` – the pending line exceeded `max` bytes.
    pub async fn next_line(&mut self, max: usize) -> io::Result<Option<String>> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + idx;
                let mut line = self.buf[self.pos..end].to_vec();
                self.pos = end + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.compact();
                return String::from_utf8(line)
                    .map(Some)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
            }
            // Pending bytes without a newline: enforce cap before reading more.
            if self.buf.len() - self.pos > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            let mut tmp = [0u8; 4096];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                if self.buf.len() == self.pos {
                    return Ok(None);
                }
                let line = self.buf[self.pos..].to_vec();
                if line.len() > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                self.pos = self.buf.len();
                self.compact();
                return String::from_utf8(line)
                    .map(Some)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }
}

/// Serialize `value` as one compact JSON line and write it (with `\n`).
pub async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    value: &T,
) -> io::Result<()> {
    let mut line =
        serde_json::to_string(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.flush().await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn roundtrip<T>(v: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        serde_json::from_str(&serde_json::to_string(v).unwrap()).unwrap()
    }

    #[test]
    fn command_wire_shapes() {
        let connect = Request {
            id: 1,
            cmd: Command::Connect,
        };
        assert_eq!(
            serde_json::to_string(&connect).unwrap(),
            r#"{"id":1,"cmd":"connect"}"#
        );
        let back: Request = serde_json::from_str(r#"{"id":1,"cmd":"connect"}"#).unwrap();
        assert_eq!(back, connect);

        let country = Request {
            id: 2,
            cmd: Command::SetExitCountry {
                country: Some("de".into()),
            },
        };
        let json = serde_json::to_string(&country).unwrap();
        assert_eq!(json, r#"{"id":2,"cmd":"set_exit_country","country":"de"}"#);
        assert_eq!(roundtrip(&country), country);

        let clear: Request =
            serde_json::from_str(r#"{"id":3,"cmd":"set_exit_country","country":null}"#).unwrap();
        assert_eq!(clear.cmd, Command::SetExitCountry { country: None });

        let patch = Request {
            id: 4,
            cmd: Command::SetSettings {
                patch: SettingsPatch {
                    allow_dhcp: Some(false),
                    ..Default::default()
                },
            },
        };
        let json = serde_json::to_string(&patch).unwrap();
        assert_eq!(
            json,
            r#"{"id":4,"cmd":"set_settings","patch":{"allow_dhcp":false}}"#
        );
        assert_eq!(roundtrip(&patch), patch);

        for cmd in [
            Command::GetState,
            Command::Disconnect,
            Command::NewIdentity,
            Command::Verify,
            Command::Logs { limit: Some(15) },
            Command::Logs { limit: None },
        ] {
            let req = Request { id: 9, cmd };
            assert_eq!(roundtrip(&req), req);
        }
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let res: Result<Request, _> =
            serde_json::from_str(r#"{"id":1,"cmd":"connect","evil":true}"#);
        assert!(res.is_err(), "unknown fields must not be silently accepted");
    }

    #[test]
    fn state_shapes() {
        let states = vec![
            State::Disconnected,
            State::Connecting {
                stage: Stage::Bootstrap,
                progress: 75,
                summary: "Connecting to a relay".into(),
            },
            State::Connected {
                since: 1_790_000_000,
                exit: Some(ExitInfo {
                    nickname: "DresdenExit".into(),
                    fingerprint: "ABCDEF0123456789ABCDEF0123456789ABCDEF01".into(),
                    ip: Some("45.12.34.56".into()),
                    country: Some("de".into()),
                    circuit_id: "42".into(),
                    hops: vec!["Guard".into(), "Middle".into(), "DresdenExit".into()],
                }),
            },
            State::Degraded {
                since: 1,
                reason: "tor exited".into(),
                recovering: true,
            },
            State::Disconnecting,
            State::Failed {
                reason: "boom".into(),
            },
        ];
        for s in &states {
            assert_eq!(&roundtrip(s), s);
        }
        assert_eq!(
            serde_json::to_string(&State::Disconnected).unwrap(),
            r#"{"type":"disconnected"}"#
        );
        let connected = serde_json::to_value(&states[2]).unwrap();
        assert_eq!(connected["type"], "connected");
        assert_eq!(connected["exit"]["country"], "de");
        assert_eq!(State::Disconnected.kind(), "disconnected");
        assert!(states[2].is_connected());
        assert!(!states[0].is_armed());
        assert!(states[3].is_armed());
    }

    #[test]
    fn server_message_shapes() {
        let reply = ServerMessage::Reply(Reply::err(
            7,
            ErrorInfo::new("not_connected", "Tor is not connected"),
        ));
        let line = serde_json::to_string(&reply).unwrap();
        assert_eq!(
            line,
            r#"{"id":7,"ok":false,"error":{"code":"not_connected","message":"Tor is not connected"}}"#
        );
        assert_eq!(ServerMessage::parse_line(&line).unwrap(), reply);

        let event = ServerMessage::Event {
            event: Event::State {
                state: State::Degraded {
                    since: 5,
                    reason: "tor exited".into(),
                    recovering: false,
                },
            },
        };
        let line = serde_json::to_string(&event).unwrap();
        assert!(line.starts_with(r#"{"event":{"type":"state","state":{"type":"degraded""#));
        assert_eq!(ServerMessage::parse_line(&line).unwrap(), event);

        let ok = ServerMessage::Reply(Reply::ok(3, None));
        assert_eq!(serde_json::to_string(&ok).unwrap(), r#"{"id":3,"ok":true}"#);

        let snapshot = Snapshot {
            state: State::Disconnected,
            settings: Settings::default(),
            stats: Stats::default(),
            logs: vec![LogEntry {
                ts_ms: 10,
                level: LogLevel::Info,
                message: "hello".into(),
            }],
        };
        let ev = ServerMessage::Event {
            event: Event::Snapshot { snapshot },
        };
        let line = serde_json::to_string(&ev).unwrap();
        assert!(line.contains(r#""type":"snapshot""#));
        assert_eq!(ServerMessage::parse_line(&line).unwrap(), ev);

        let stats = ServerMessage::Event {
            event: Event::Stats {
                stats: Stats {
                    bytes_read: 5,
                    bytes_written: 6,
                    circuits: 2,
                    blocked_packets: 1,
                },
            },
        };
        assert_eq!(
            ServerMessage::parse_line(&serde_json::to_string(&stats).unwrap()).unwrap(),
            stats
        );
    }

    #[test]
    fn settings_defaults_and_patch() {
        let mut s = Settings::default();
        assert_eq!(
            s,
            Settings {
                exit_country: None,
                allow_dhcp: true,
                auto_reconnect: true,
                auto_connect: false
            }
        );
        s.apply(&SettingsPatch {
            allow_dhcp: Some(false),
            auto_reconnect: None,
            auto_connect: Some(true),
        });
        assert!(!s.allow_dhcp && s.auto_reconnect && s.auto_connect);
        // Partial TOML/JSON documents must fill defaults.
        let partial: Settings = toml_like(r#"exit_country = "de""#);
        assert_eq!(partial.exit_country.as_deref(), Some("de"));
        assert!(partial.allow_dhcp);
        assert!(!partial.auto_connect);
    }

    fn toml_like(json: &str) -> Settings {
        // tiny conversion for the test: "key = value" -> JSON is easier to
        // avoid a dev-dependency on toml in the proto crate.
        let json = json.replace("exit_country = \"de\"", r#""exit_country":"de""#);
        serde_json::from_str(&format!("{{{json}}}")).unwrap()
    }

    #[test]
    fn country_validation() {
        assert_eq!(normalize_country("de"), Ok(Some("de".into())));
        assert_eq!(normalize_country("  DE "), Ok(Some("de".into())));
        assert_eq!(normalize_country("any"), Ok(None));
        assert_eq!(normalize_country(""), Ok(None));
        assert_eq!(normalize_country("AUTO"), Ok(None));
        assert!(normalize_country("deu").is_err());
        assert!(normalize_country("d1").is_err());
        assert!(normalize_country("de\n").is_ok()); // trimmed
        assert!(normalize_country("d\n").is_err());
        assert!(normalize_country("d3").is_err());
        assert!(is_valid_country_code("de"));
        assert!(!is_valid_country_code("DE"));
        assert!(!is_valid_country_code("d"));
    }

    #[tokio::test]
    async fn line_reader_basic_and_crlf() {
        let data = b"hello\nworld\r\n\nlast-no-newline";
        let mut r = LineReader::new(&data[..]);
        assert_eq!(
            r.next_line(MAX_LINE_BYTES).await.unwrap().as_deref(),
            Some("hello")
        );
        assert_eq!(
            r.next_line(MAX_LINE_BYTES).await.unwrap().as_deref(),
            Some("world")
        );
        assert_eq!(
            r.next_line(MAX_LINE_BYTES).await.unwrap().as_deref(),
            Some("")
        );
        assert_eq!(
            r.next_line(MAX_LINE_BYTES).await.unwrap().as_deref(),
            Some("last-no-newline")
        );
        assert_eq!(r.next_line(MAX_LINE_BYTES).await.unwrap(), None);
    }

    #[tokio::test]
    async fn line_reader_rejects_oversize() {
        let big = [b'a'; 100];
        let mut r = LineReader::new(&big[..]);
        let err = r.next_line(10).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn line_reader_over_duplex_across_reads() {
        let (mut a, b) = duplex(8);
        let task = tokio::spawn(async move {
            let mut r = LineReader::new(b);
            let l1 = r.next_line(MAX_LINE_BYTES).await.unwrap();
            let l2 = r.next_line(MAX_LINE_BYTES).await.unwrap();
            (l1, l2)
        });
        a.write_all(b"{\"id\":1,").await.unwrap();
        tokio::task::yield_now().await;
        a.write_all(b"\"cmd\":\"connect\"}\nsecond\n")
            .await
            .unwrap();
        let (l1, l2) = task.await.unwrap();
        assert_eq!(l1.as_deref(), Some(r#"{"id":1,"cmd":"connect"}"#));
        assert_eq!(l2.as_deref(), Some("second"));
    }

    #[tokio::test]
    async fn write_json_is_single_line() {
        let (mut a, b) = duplex(4096);
        let msg = ServerMessage::Event {
            event: Event::State {
                state: State::Connecting {
                    stage: Stage::TorStart,
                    progress: 15,
                    summary: "Starting Tor".into(),
                },
            },
        };
        write_json(&mut a, &msg).await.unwrap();
        let mut out = String::new();
        let mut r = LineReader::new(b);
        let line = r.next_line(MAX_LINE_BYTES).await.unwrap().unwrap();
        out.push_str(&line);
        assert!(!out.contains('\n'));
        assert_eq!(ServerMessage::parse_line(&out).unwrap(), msg);
    }
}
