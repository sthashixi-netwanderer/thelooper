//! Minimal, purpose-built Tor control-protocol client.
//!
//! Only what TheLooper needs is implemented:
//! * cookie authentication (`PROTOCOLINFO` → `AUTHENTICATE <hex>`),
//! * `SETEVENTS STATUS_CLIENT` and parsing of async `650` events,
//! * `GETINFO` for bootstrap phase, circuit-established, traffic counters,
//!   circuit-status, `ns/id/<fpr>` and `ip-to-country/<ip>`,
//! * `SIGNAL NEWNYM` / `SIGNAL SHUTDOWN`.
//!
//! Framing and parsing were written against transcripts recorded from Tor
//! 0.4.9.18 (see the tests at the bottom of this file).

use super::bootstrap::{BootstrapStatus, TorEvent, parse_bootstrap_phase, parse_event};
use super::{CONTROL_CMD_TIMEOUT, TorError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thelooper_proto::ExitInfo;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
type OwnedWriteHalf = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinHandle;

/// Hard cap for one control-protocol line (a circuit-status line is < 4 KiB;
/// this is only a memory-safety bound against a misbehaving peer).
pub const MAX_CONTROL_LINE: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Reply framing
// ---------------------------------------------------------------------------

/// One complete control-protocol reply (or async event when `code == 650`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    /// Text following `NNN-` continuation lines and the final `NNN ` line
    /// (for multiline replies the first line is e.g. `circuit-status=`).
    pub lines: Vec<String>,
    /// Lines between a `NNN+` line and the terminating `.`.
    pub data: Vec<String>,
}

impl Reply {
    pub fn is_ok(&self) -> bool {
        self.code == 250
    }

    pub fn error_message(&self) -> String {
        if self.lines.is_empty() {
            format!("status {}", self.code)
        } else {
            self.lines.join("; ")
        }
    }

    /// Extract the value for `key` from a `GETINFO` reply.
    ///
    /// Single-line replies look like `250-key=value` … `250 OK`; multiline
    /// replies look like `250+key=` + data lines + `.` + `250 OK`.
    pub fn getinfo_value(&self, key: &str) -> Result<String, TorError> {
        if self.code != 250 {
            return Err(TorError::Command {
                code: self.code,
                message: self.error_message(),
            });
        }
        let prefix = format!("{key}=");
        let Some(line) = self.lines.iter().find(|l| l.starts_with(&prefix)) else {
            return Err(TorError::Protocol(format!(
                "GETINFO reply did not contain `{key}`"
            )));
        };
        let rest = &line[prefix.len()..];
        if self.data.is_empty() {
            return Ok(rest.to_string());
        }
        if rest.is_empty() {
            Ok(self.data.join("\n"))
        } else {
            Ok(format!("{rest}\n{}", self.data.join("\n")))
        }
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Option<String>, TorError> {
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            bytes.extend_from_slice(&buf[..=pos]);
            reader.consume(pos + 1);
            break;
        } else {
            let n = buf.len();
            bytes.extend_from_slice(buf);
            reader.consume(n);
            if bytes.len() > max {
                return Err(TorError::Protocol(format!(
                    "control line exceeds {max} bytes"
                )));
            }
        }
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.len() > max {
        return Err(TorError::Protocol(format!(
            "control line exceeds {max} bytes"
        )));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| TorError::Protocol("control line is not valid UTF-8".into()))
}

/// Reader that assembles complete Tor control replies from a byte stream.
pub struct ReplyReader<R> {
    inner: R,
}

impl<R: AsyncBufRead + Unpin> ReplyReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    /// Read one complete reply. Handles `-` continuations, `+` multiline data
    /// blocks (terminated by a single `.` line), and async `650` events.
    pub async fn read_reply(&mut self) -> Result<Reply, TorError> {
        let mut lines = Vec::new();
        let mut data = Vec::new();
        let mut expected_code: Option<u16> = None;
        loop {
            let raw = read_line_bounded(&mut self.inner, MAX_CONTROL_LINE)
                .await?
                .ok_or(TorError::Closed)?;
            if raw.len() < 4 {
                return Err(TorError::Protocol(format!(
                    "short control reply line ({:?})",
                    raw
                )));
            }
            let code_str = &raw[..3];
            if !code_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TorError::Protocol(format!(
                    "invalid reply code in {:?}",
                    raw
                )));
            }
            let code: u16 = code_str
                .parse()
                .map_err(|_| TorError::Protocol("invalid reply code".into()))?;
            if let Some(ec) = expected_code {
                if ec != code {
                    return Err(TorError::Protocol(format!(
                        "reply code changed from {ec} to {code}"
                    )));
                }
            } else {
                expected_code = Some(code);
            }
            let sep = raw.as_bytes()[3] as char;
            let rest = &raw[4..];
            match sep {
                '-' => lines.push(rest.to_string()),
                '+' => {
                    lines.push(rest.to_string());
                    loop {
                        let d = read_line_bounded(&mut self.inner, MAX_CONTROL_LINE)
                            .await?
                            .ok_or(TorError::Closed)?;
                        if d == "." {
                            break;
                        }
                        data.push(d);
                    }
                }
                ' ' => {
                    lines.push(rest.to_string());
                    return Ok(Reply { code, lines, data });
                }
                other => {
                    return Err(TorError::Protocol(format!(
                        "unexpected reply separator {other:?}"
                    )));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pure parsers for control replies
// ---------------------------------------------------------------------------

/// Extract `COOKIEFILE="..."` from `PROTOCOLINFO` reply lines.
pub fn parse_cookiefile(lines: &[String]) -> Result<PathBuf, TorError> {
    for line in lines {
        let Some(pos) = line.find("COOKIEFILE=") else {
            continue;
        };
        let rest = &line[pos + "COOKIEFILE=".len()..];
        let mut chars = rest.chars();
        let value: String = match chars.next() {
            Some('"') => {
                let mut v = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                v.push(n);
                            }
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        c => v.push(c),
                    }
                }
                if !closed {
                    return Err(TorError::Protocol(
                        "unterminated COOKIEFILE in PROTOCOLINFO".into(),
                    ));
                }
                v
            }
            _ => rest.split_whitespace().next().unwrap_or("").to_string(),
        };
        if value.is_empty() {
            return Err(TorError::Protocol(
                "empty COOKIEFILE in PROTOCOLINFO".into(),
            ));
        }
        return Ok(PathBuf::from(value));
    }
    Err(TorError::Protocol(
        "PROTOCOLINFO reply has no COOKIEFILE".into(),
    ))
}

/// Parse `GETINFO circuit-status` text into circuits.
pub fn parse_circuit_status(text: &str) -> Vec<Circuit> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let (Some(id), Some(status)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        // Circuit ids are decimal numbers and statuses are uppercase tokens;
        // anything else is not a circuit line.
        if id.parse::<u64>().is_err()
            || !status.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        {
            continue;
        }
        let mut hops = Vec::new();
        let mut build_flags = Vec::new();
        let mut purpose = String::new();
        let mut time_created = String::new();
        for tok in tokens {
            if tok.starts_with('$') {
                hops = parse_path(tok);
            } else if let Some((key, value)) = tok.split_once('=') {
                match key {
                    "BUILD_FLAGS" => {
                        build_flags = value
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    }
                    "PURPOSE" => purpose = value.to_string(),
                    "TIME_CREATED" => time_created = value.to_string(),
                    _ => {}
                }
            }
        }
        out.push(Circuit {
            id: id.to_string(),
            status: status.to_string(),
            hops,
            build_flags,
            purpose,
            time_created,
        });
    }
    out
}

fn parse_path(path: &str) -> Vec<CircuitHop> {
    let mut hops = Vec::new();
    for hop in path.split(',') {
        let Some(rest) = hop.strip_prefix('$') else {
            continue;
        };
        let (fpr, nick) = match rest.split_once('~') {
            Some((f, n)) => (f, n),
            None => match rest.split_once('=') {
                Some((f, _)) => (f, ""),
                None => (rest, ""),
            },
        };
        if fpr.is_empty() {
            continue;
        }
        hops.push(CircuitHop {
            fingerprint: fpr.to_ascii_uppercase(),
            nickname: nick.to_string(),
        });
    }
    hops
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitHop {
    pub fingerprint: String,
    pub nickname: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    pub id: String,
    pub status: String,
    pub hops: Vec<CircuitHop>,
    pub build_flags: Vec<String>,
    pub purpose: String,
    pub time_created: String,
}

impl Circuit {
    /// True for a multi-hop user circuit suitable as the displayed exit.
    /// Excludes internal/one-hop directory circuits and onion-service
    /// rendezvous circuits.
    pub fn is_usable_exit(&self) -> bool {
        if self.status != "BUILT" || self.hops.len() < 2 {
            return false;
        }
        if self
            .build_flags
            .iter()
            .any(|f| f == "IS_INTERNAL" || f == "ONEHOP_TUNNEL")
        {
            return false;
        }
        matches!(
            self.purpose.as_str(),
            "GENERAL" | "CONFLUX_LINKED" | "CONFLUX_UNLINKED"
        )
    }

    pub fn exit_hop(&self) -> Option<&CircuitHop> {
        if self.hops.len() >= 2 {
            self.hops.last()
        } else {
            None
        }
    }
}

/// Pick the newest usable circuit as "the" exit for status display.
pub fn pick_exit_circuit(circuits: &[Circuit]) -> Option<&Circuit> {
    circuits
        .iter()
        .filter(|c| c.is_usable_exit())
        .max_by_key(|c| (c.id.parse::<u64>().unwrap_or(0), c.time_created.clone()))
}

/// Parsed `r` line of `GETINFO ns/id/<fingerprint>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayNs {
    pub nickname: String,
    pub fingerprint: String,
    pub ip: Option<String>,
}

/// Parse `ns/id/<fpr>` descriptor text. Returns `None` if no `r` line is found.
pub fn parse_ns_id(text: &str, fingerprint: &str) -> Option<RelayNs> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("r ") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        // r nickname identity digest publication-date publication-time ip ...
        let nickname = parts[0].to_string();
        let ip_raw = parts[5];
        let ip = ip_raw
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|_| ip_raw.to_string());
        return Some(RelayNs {
            nickname,
            fingerprint: fingerprint.to_ascii_uppercase(),
            ip,
        });
    }
    None
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Live client
// ---------------------------------------------------------------------------

struct Io {
    writer: OwnedWriteHalf,
    reply_rx: mpsc::Receiver<Reply>,
    alive: bool,
}

/// Authenticated connection to Tor's control socket.
pub struct TorControl {
    io: Mutex<Io>,
    events: broadcast::Sender<TorEvent>,
    reader: JoinHandle<()>,
}

impl Drop for TorControl {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl TorControl {
    /// Connect, authenticate with the cookie, and subscribe to STATUS_CLIENT.
    #[cfg(unix)]
    pub async fn connect(path: impl AsRef<Path>) -> Result<Arc<TorControl>, TorError> {
        let path = path.as_ref();
        let stream = UnixStream::connect(path).await?;
        let (read_half, writer) = stream.into_split();
        let mut writer: OwnedWriteHalf = Box::new(writer);
        let mut reader = ReplyReader::new(BufReader::new(read_half));

        // 1. PROTOCOLINFO to discover the cookie file.
        let reply = send_and_read(&mut writer, &mut reader, "PROTOCOLINFO 1").await?;
        if !reply.is_ok() {
            return Err(TorError::Protocol(format!(
                "PROTOCOLINFO failed ({}): {}",
                reply.code,
                reply.error_message()
            )));
        }
        let cookie_path = parse_cookiefile(&reply.lines)?;
        let cookie = tokio::fs::read(&cookie_path).await.map_err(|e| {
            TorError::Auth(format!(
                "cannot read control cookie {}: {e}",
                cookie_path.display()
            ))
        })?;
        Self::authenticate(reader, writer, cookie).await
    }

    /// Native bundles use a random loopback port and a service-owned cookie.
    /// Never accept a cookie path supplied by a TCP peer.
    pub async fn connect_local(dir: &Path) -> Result<Arc<TorControl>, TorError> {
        let port = tokio::fs::read_to_string(dir.join("control.port")).await?;
        let port = port
            .trim()
            .strip_prefix("PORT=127.0.0.1:")
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| TorError::Protocol("Invalid local control address".into()))?;
        let cookie = tokio::fs::read(dir.join("control.cookie")).await?;
        let stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        let (r, w) = stream.into_split();
        Self::authenticate(ReplyReader::new(BufReader::new(r)), Box::new(w), cookie).await
    }

    async fn authenticate<R: AsyncBufRead + Unpin + Send + 'static>(
        mut reader: ReplyReader<R>,
        mut writer: OwnedWriteHalf,
        cookie: Vec<u8>,
    ) -> Result<Arc<TorControl>, TorError> {
        if cookie.len() != 32 {
            return Err(TorError::Auth("invalid control cookie size".into()));
        }

        // 2. Cookie authentication. The cookie itself is never logged and never
        //    appears in an error message. (Quoted form would be interpreted as
        //    raw bytes by Tor; unquoted hex is the cookie form.)
        let auth_cmd = format!("AUTHENTICATE {}", hex_encode(&cookie));
        let reply = send_and_read(&mut writer, &mut reader, &auth_cmd).await?;
        if !reply.is_ok() {
            return Err(TorError::Auth(format!(
                "AUTHENTICATE failed ({}): {}",
                reply.code,
                reply.error_message()
            )));
        }

        // 3. Subscribe to status events before any are missed.
        let reply = send_and_read(&mut writer, &mut reader, "SETEVENTS STATUS_CLIENT").await?;
        if !reply.is_ok() {
            return Err(TorError::Protocol(format!(
                "SETEVENTS failed ({}): {}",
                reply.code,
                reply.error_message()
            )));
        }

        let (reply_tx, reply_rx) = mpsc::channel::<Reply>(64);
        let (event_tx, _) = broadcast::channel::<TorEvent>(256);
        let event_tx_reader = event_tx.clone();
        let reader_handle = tokio::spawn(async move {
            loop {
                match reader.read_reply().await {
                    Ok(reply) if reply.code == 650 => {
                        let payload = reply.lines.join(" ");
                        let _ = event_tx_reader.send(parse_event(&payload));
                    }
                    Ok(reply) => {
                        if reply_tx.send(reply).await.is_err() {
                            let _ = event_tx_reader.send(TorEvent::Closed);
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = event_tx_reader.send(TorEvent::Closed);
                        break;
                    }
                }
            }
        });

        Ok(Arc::new(TorControl {
            io: Mutex::new(Io {
                writer,
                reply_rx,
                alive: true,
            }),
            events: event_tx,
            reader: reader_handle,
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TorEvent> {
        self.events.subscribe()
    }

    /// Send one command and await its reply. Serialized: Tor has no request
    /// IDs, so only one command may be outstanding at a time. Any timeout or
    /// I/O failure poisons the connection (the stream position is unknown).
    async fn command(&self, cmd: &str, timeout: Duration) -> Result<Reply, TorError> {
        let mut io = self.io.lock().await;
        if !io.alive {
            return Err(TorError::Closed);
        }
        let send = async {
            io.writer.write_all(cmd.as_bytes()).await?;
            io.writer.write_all(b"\r\n").await?;
            io.writer.flush().await
        };
        if let Err(e) = send.await {
            io.alive = false;
            return Err(TorError::Io(e));
        }
        match tokio::time::timeout(timeout, io.reply_rx.recv()).await {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => {
                io.alive = false;
                Err(TorError::Closed)
            }
            Err(_) => {
                io.alive = false;
                Err(TorError::Timeout(timeout))
            }
        }
    }

    async fn getinfo(&self, key: &str) -> Result<String, TorError> {
        if key.is_empty() || key.contains(['\n', '\r', ' ', '\0']) {
            return Err(TorError::Protocol(format!("invalid GETINFO key {key:?}")));
        }
        let reply = self
            .command(&format!("GETINFO {key}"), CONTROL_CMD_TIMEOUT)
            .await?;
        reply.getinfo_value(key)
    }

    /// `GETINFO traffic/read traffic/written` → (read, written) bytes.
    pub async fn traffic(&self) -> Result<(u64, u64), TorError> {
        let reply = self
            .command("GETINFO traffic/read traffic/written", CONTROL_CMD_TIMEOUT)
            .await?;
        let read = parse_counter(&reply.getinfo_value("traffic/read")?, "traffic/read")?;
        let written = parse_counter(&reply.getinfo_value("traffic/written")?, "traffic/written")?;
        Ok((read, written))
    }

    pub async fn bootstrap_phase(&self) -> Result<BootstrapStatus, TorError> {
        let value = self.getinfo("status/bootstrap-phase").await?;
        parse_bootstrap_phase(&value)
            .ok_or_else(|| TorError::Protocol(format!("unparseable bootstrap-phase {value:?}")))
    }

    pub async fn circuit_established(&self) -> Result<bool, TorError> {
        let value = self.getinfo("status/circuit-established").await?;
        match value.trim() {
            "1" => Ok(true),
            "0" => Ok(false),
            other => Err(TorError::Protocol(format!(
                "unexpected circuit-established value {other:?}"
            ))),
        }
    }

    pub async fn circuits(&self) -> Result<Vec<Circuit>, TorError> {
        let value = self.getinfo("circuit-status").await?;
        Ok(parse_circuit_status(&value))
    }

    /// Look up the country of an IP via Tor's GeoIP database.
    pub async fn ip_to_country(&self, ip: &str) -> Result<Option<String>, TorError> {
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Ok(None);
        }
        match self.getinfo(&format!("ip-to-country/{ip}")).await {
            Ok(value) => {
                let cc = value.trim().to_ascii_lowercase();
                Ok(if thelooper_proto::is_valid_country_code(&cc) {
                    Some(cc)
                } else {
                    None
                })
            }
            Err(e @ (TorError::Closed | TorError::Timeout(_))) => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// Describe the currently selected exit from `circuit-status` + `ns/id`.
    ///
    /// Returns `Ok(None)` while no usable user circuit exists yet. Lookup
    /// failures for a single relay degrade to missing optional fields instead
    /// of failing the whole status, but a dead control connection propagates.
    pub async fn exit_info(&self) -> Result<Option<ExitInfo>, TorError> {
        let circuits = self.circuits().await?;
        let Some(circuit) = pick_exit_circuit(&circuits) else {
            return Ok(None);
        };
        let Some(exit_hop) = circuit.exit_hop() else {
            return Ok(None);
        };
        let mut nickname = exit_hop.nickname.clone();
        let mut ip: Option<String> = None;

        match self
            .getinfo(&format!("ns/id/{}", exit_hop.fingerprint))
            .await
        {
            Ok(ns) => {
                if let Some(parsed) = parse_ns_id(&ns, &exit_hop.fingerprint) {
                    if !parsed.nickname.is_empty() {
                        nickname = parsed.nickname;
                    }
                    ip = parsed.ip;
                }
            }
            Err(e @ (TorError::Closed | TorError::Timeout(_))) => return Err(e),
            Err(_) => {}
        }

        let country = match &ip {
            Some(ip) => self.ip_to_country(ip).await?,
            None => None,
        };

        let hops = circuit
            .hops
            .iter()
            .map(|h| {
                if h.nickname.is_empty() {
                    h.fingerprint.chars().take(8).collect::<String>()
                } else {
                    h.nickname.clone()
                }
            })
            .collect();

        Ok(Some(ExitInfo {
            nickname,
            fingerprint: exit_hop.fingerprint.clone(),
            ip,
            country,
            circuit_id: circuit.id.clone(),
            hops,
        }))
    }

    pub async fn signal(&self, sig: &str) -> Result<(), TorError> {
        if sig.is_empty() || !sig.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            return Err(TorError::Protocol(format!("invalid signal {sig:?}")));
        }
        let reply = self
            .command(&format!("SIGNAL {sig}"), CONTROL_CMD_TIMEOUT)
            .await?;
        if reply.is_ok() {
            Ok(())
        } else {
            Err(TorError::Command {
                code: reply.code,
                message: reply.error_message(),
            })
        }
    }

    /// `SIGNAL NEWNYM`: discard circuits and use fresh ones for new streams.
    pub async fn newnym(&self) -> Result<(), TorError> {
        self.signal("NEWNYM").await
    }

    /// Ask Tor to exit cleanly. Failures are expected if Tor is already dying.
    pub async fn shutdown(&self) -> Result<(), TorError> {
        self.signal("SHUTDOWN").await
    }
}

fn parse_counter(value: &str, key: &str) -> Result<u64, TorError> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|_| TorError::Protocol(format!("invalid {key} counter {value:?}")))
}

async fn send_and_read<R: AsyncBufRead + Unpin>(
    writer: &mut OwnedWriteHalf,
    reader: &mut ReplyReader<R>,
    cmd: &str,
) -> Result<Reply, TorError> {
    writer.write_all(cmd.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await?;
    reader.read_reply().await
}

// ---------------------------------------------------------------------------
// Tests (transcripts recorded from Tor 0.4.9.18)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PROTOCOLINFO_REPLY: &str = "250-PROTOCOLINFO 1\r\n\
250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/tmp/opencode/tor-lab/data/control_auth_cookie\"\r\n\
250-VERSION Tor=\"0.4.9.18\"\r\n\
250 OK\r\n";

    const CIRCUIT_STATUS_BODY: &str = "\
1 BUILT $A04E27AA8947129F2B37C1EB4C26BEC3ABF6D4DE~pinehollow2 BUILD_FLAGS=ONEHOP_TUNNEL,IS_INTERNAL,NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-24T15:22:57.379610
6 EXTENDED $F4B74A7FB0D043A76DEB479CE9F1E9F61EB616F4~Runaz,$0BC31B9A05EFC7589339452F6475AF92A5581410~PommespanzerDE8 BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME PURPOSE=CONFLUX_UNLINKED TIME_CREATED=2026-12-24T15:23:10.429967 CONFLUX_ID=EE8048DC518346CDAF3BEED0C41B56A2
7 BUILT $CCFFC859B12316EB20443A69D5A4164F1852B210~prsv,$0DC16FEAA5A5E27A974009CBF7748BB6FAAE6DE1~arecoque5,$639BD071518DE5B5A234AB9BB991C121C72FB518~TriplebitExitMO31B BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME PURPOSE=CONFLUX_UNLINKED TIME_CREATED=2026-12-24T15:23:10.463223 CONFLUX_ID=EE8048DC518346CDAF3BEED0C41B56A2
8 BUILT $CCFFC859B12316EB20443A69D5A4164F1852B210~prsv,$54380FE3155F1C18EBF53E2EF73BCFCF50F504EA~tornode1,$BCB7AC235A147D2BBA362ED5B0DBB7739E29636E~NTH108R5 BUILD_FLAGS=NEED_CAPACITY,NEED_UPTIME PURPOSE=CONFLUX_LINKED TIME_CREATED=2026-12-24T15:23:10.488314 CONFLUX_ID=CD4DFB5AEFC6A63E405372444B3498CC CONFLUX_RTT=478236
12 BUILT $CCFFC859B12316EB20443A69D5A4164F1852B210~prsv,$43F78AD981890ABAB79280D930C8D580641CA547~BaselStadt,$0691FB6B5113FF36F0F6BAEF93348DD8C7BDAAD7~mentoreth10 BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-24T15:23:10.541567
14 BUILT $F4B74A7FB0D043A76DEB479CE9F1E9F61EB616F4~Runaz,$7F4FDE3BDA8010E1FEE4E1AF4554D08F2003383A~prsv,$4BEB8EA1910947E9492F7C7648DD0643438DD5EB~Zensursula BUILD_FLAGS=IS_INTERNAL,NEED_CAPACITY,NEED_UPTIME PURPOSE=HS_VANGUARDS TIME_CREATED=2026-12-24T15:23:12.439718
18 BUILT $F4B74A7FB0D043A76DEB479CE9F1E9F61EB616F4~Runaz,$C4A5E202EE9F8B210214D81526020414E837C818~Aardwolf15,$2B97302BE55CA8F31415805C1CD2A479B2DD1487~bonobo BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-24T15:23:36.506794
19 BUILT $F4B74A7FB0D043A76DEB479CE9F1E9F61EB616F4~Runaz,$F24C78C37D72F787C1537160CC9EECE279852805~zcc06,$E231DA63981425B322614331F58C7A1654EAD630~lunar12 BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-24T15:23:47.540254
20 BUILT $F4B74A7FB0D043A76DEB479CE9F1E9F61EB616F4~Runaz,$3C391F7B6866EFF2720FDAE7E65CD19A80EF4947~Unnamed,$CBCC85F335E20705F791CFC8685951C90E24134D~freedomHostingByXOR BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-24T15:23:58.577347
";

    const NS_ID_REPLY: &str = "\
r bonobo K5cwK+VcqPMUFYBcHNKkebLdFIc m1gRJJv0ubY+qT4CFcy2LSAccZY 2038-01-01 00:00:00 109.70.100.12 9001 0
a [2a03:e600:100::12]:9001
s Exit Fast Running Stable Valid
w Bandwidth=59000
";

    async fn reader_for(
        transcript: &'static str,
    ) -> ReplyReader<BufReader<tokio::io::DuplexStream>> {
        let (mut tx, rx) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = tx.write_all(transcript.as_bytes()).await;
            let _ = tx.shutdown().await;
        });
        ReplyReader::new(BufReader::new(rx))
    }

    #[tokio::test]
    async fn parses_recorded_protocolinfo_transcript() {
        let mut r = reader_for(PROTOCOLINFO_REPLY).await;
        let reply = r.read_reply().await.unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines.len(), 4);
        assert_eq!(
            reply.lines[1],
            "AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/tmp/opencode/tor-lab/data/control_auth_cookie\""
        );
        assert_eq!(reply.lines[3], "OK");
        let cookie = parse_cookiefile(&reply.lines).unwrap();
        assert_eq!(
            cookie,
            PathBuf::from("/tmp/opencode/tor-lab/data/control_auth_cookie")
        );
        // EOF after transcript.
        assert!(matches!(r.read_reply().await, Err(TorError::Closed)));
    }

    #[tokio::test]
    async fn parses_recorded_getinfo_replies() {
        let transcript = "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n\
250 OK\r\n\
250-status/circuit-established=1\r\n\
250 OK\r\n\
250-version=0.4.9.18\r\n\
250 OK\r\n\
250-traffic/read=2103467\r\n\
250-traffic/written=577163\r\n\
250 OK\r\n";
        let mut r = reader_for(transcript).await;
        let reps: Vec<Reply> = {
            let mut v = Vec::new();
            while let Ok(rep) = r.read_reply().await {
                v.push(rep);
            }
            v
        };
        assert_eq!(reps.len(), 4);
        let phase = reps[0].getinfo_value("status/bootstrap-phase").unwrap();
        assert_eq!(parse_bootstrap_phase(&phase).unwrap().progress, 100);
        assert_eq!(
            reps[1].getinfo_value("status/circuit-established").unwrap(),
            "1"
        );
        assert_eq!(reps[2].getinfo_value("version").unwrap(), "0.4.9.18");
        let read = reps[3].getinfo_value("traffic/read").unwrap();
        let written = reps[3].getinfo_value("traffic/written").unwrap();
        assert_eq!(parse_counter(&read, "traffic/read").unwrap(), 2103467);
        assert_eq!(parse_counter(&written, "traffic/written").unwrap(), 577163);
    }

    #[tokio::test]
    async fn parses_recorded_multiline_circuit_status() {
        let transcript = format!("250+circuit-status=\r\n{CIRCUIT_STATUS_BODY}.\r\n250 OK\r\n");
        // Leak the boxed transcript for the 'static reader helper.
        let transcript: &'static str = Box::leak(transcript.into_boxed_str());
        let mut r = reader_for(transcript).await;
        let reply = r.read_reply().await.unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(
            reply.lines,
            vec!["circuit-status=".to_string(), "OK".to_string()]
        );
        assert_eq!(reply.data.len(), CIRCUIT_STATUS_BODY.lines().count());
        let text = reply.getinfo_value("circuit-status").unwrap();
        assert_eq!(text, CIRCUIT_STATUS_BODY.trim_end_matches('\n'));
    }

    #[tokio::test]
    async fn handles_error_reply_and_bad_auth_style_codes() {
        let transcript = "551 Invalid address family\r\n515 Authentication failed: Wrong length on authentication cookie.\r\n";
        let mut r = reader_for(transcript).await;
        let e1 = r.read_reply().await.unwrap();
        assert_eq!(e1.code, 551);
        let err = e1.getinfo_value("ip-to-country/999.1.1.1").unwrap_err();
        match err {
            TorError::Command { code, message } => {
                assert_eq!(code, 551);
                assert_eq!(message, "Invalid address family");
            }
            other => panic!("unexpected {other:?}"),
        }
        let e2 = r.read_reply().await.unwrap();
        assert_eq!(e2.code, 515);
        assert!(e2.error_message().contains("Authentication failed"));
    }

    #[tokio::test]
    async fn parses_async_650_events_interleaved_with_replies() {
        let transcript = "650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=75 TAG=enough_dirinfo SUMMARY=\"Loaded enough directory info to build circuits\"\r\n\
250 OK\r\n\
650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED\r\n";
        let mut r = reader_for(transcript).await;
        let ev = r.read_reply().await.unwrap();
        assert_eq!(ev.code, 650);
        assert_eq!(
            parse_event(&ev.lines.join(" ")),
            TorEvent::Bootstrap {
                progress: 75,
                tag: "enough_dirinfo".into(),
                summary: "Loaded enough directory info to build circuits".into()
            }
        );
        let ok = r.read_reply().await.unwrap();
        assert_eq!(ok.code, 250);
        let ev2 = r.read_reply().await.unwrap();
        assert_eq!(
            parse_event(&ev2.lines.join(" ")),
            TorEvent::CircuitEstablished
        );
    }

    #[tokio::test]
    async fn rejects_malformed_framing() {
        for bad in [
            "250OK without separator\r\n",
            "abc something\r\n",
            "250-line\r\n251 ok\r\n",
            "250+x\r\nno terminator",
        ] {
            let t: &'static str = Box::leak(bad.to_string().into_boxed_str());
            let mut r = reader_for(t).await;
            assert!(r.read_reply().await.is_err(), "should reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn rejects_oversized_line() {
        let big = format!("250-{}\r\n", "a".repeat(MAX_CONTROL_LINE + 10));
        let t: &'static str = Box::leak(big.into_boxed_str());
        let mut r = reader_for(t).await;
        assert!(r.read_reply().await.is_err());
    }

    #[test]
    fn parse_cookiefile_variants() {
        let lines = vec!["AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/run/x cookie\"".to_string()];
        // Quoted path with space is preserved.
        assert_eq!(
            parse_cookiefile(&lines).unwrap(),
            PathBuf::from("/run/x cookie")
        );
        let lines = vec!["AUTH METHODS=COOKIE COOKIEFILE=/run/cookie".to_string()];
        assert_eq!(
            parse_cookiefile(&lines).unwrap(),
            PathBuf::from("/run/cookie")
        );
        assert!(parse_cookiefile(&["AUTH METHODS=COOKIE".to_string()]).is_err());
        assert!(parse_cookiefile(&["COOKIEFILE=\"unterminated".to_string()]).is_err());
    }

    #[test]
    fn circuit_status_parser_matches_recorded_transcript() {
        let circuits = parse_circuit_status(CIRCUIT_STATUS_BODY);
        assert_eq!(circuits.len(), 9);
        let c12 = circuits.iter().find(|c| c.id == "12").unwrap();
        assert_eq!(c12.status, "BUILT");
        assert_eq!(c12.purpose, "GENERAL");
        assert_eq!(c12.build_flags, vec!["NEED_CAPACITY"]);
        assert_eq!(c12.time_created, "2026-12-24T15:23:10.541567");
        assert_eq!(c12.hops.len(), 3);
        assert_eq!(
            c12.hops[0],
            CircuitHop {
                fingerprint: "CCFFC859B12316EB20443A69D5A4164F1852B210".into(),
                nickname: "prsv".into()
            }
        );
        assert_eq!(
            c12.hops[2],
            CircuitHop {
                fingerprint: "0691FB6B5113FF36F0F6BAEF93348DD8C7BDAAD7".into(),
                nickname: "mentoreth10".into()
            }
        );

        // Internal one-hop directory circuit and HS_VANGUARDS are not usable exits.
        assert!(
            !circuits
                .iter()
                .find(|c| c.id == "1")
                .unwrap()
                .is_usable_exit()
        );
        assert!(
            !circuits
                .iter()
                .find(|c| c.id == "14")
                .unwrap()
                .is_usable_exit()
        );
        // EXTENDED is not BUILT.
        assert!(
            !circuits
                .iter()
                .find(|c| c.id == "6")
                .unwrap()
                .is_usable_exit()
        );
        // User circuits are usable.
        assert!(c12.is_usable_exit());
        assert!(
            circuits
                .iter()
                .find(|c| c.id == "8")
                .unwrap()
                .is_usable_exit()
        );

        // Newest usable circuit (highest id) is 20, exit freedomHostingByXOR.
        let picked = pick_exit_circuit(&circuits).unwrap();
        assert_eq!(picked.id, "20");
        let exit = picked.exit_hop().unwrap();
        assert_eq!(exit.nickname, "freedomHostingByXOR");
        assert_eq!(exit.fingerprint, "CBCC85F335E20705F791CFC8685951C90E24134D");
    }

    #[test]
    fn circuit_status_parser_tolerates_odd_lines() {
        assert!(parse_circuit_status("").is_empty());
        assert!(parse_circuit_status("\n\n   \n").is_empty());
        assert!(parse_circuit_status("garbage onlyoneword\n").is_empty());
        let cs = parse_circuit_status("99 LAUNCHED BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL\n");
        assert_eq!(cs.len(), 1);
        assert!(cs[0].hops.is_empty());
        assert!(!cs[0].is_usable_exit());
        assert!(pick_exit_circuit(&cs).is_none());
        // Path without nickname and with '=' form.
        let cs = parse_circuit_status(
            "5 BUILT $AAAA,$BBBB=foo,$CCCC~nick BUILD_FLAGS= PURPOSE=GENERAL\n",
        );
        assert_eq!(cs[0].hops.len(), 3);
        assert_eq!(cs[0].hops[1].fingerprint, "BBBB");
        assert_eq!(cs[0].hops[1].nickname, "");
        assert_eq!(cs[0].hops[2].nickname, "nick");
    }

    #[test]
    fn ns_id_parser_matches_recorded_transcript() {
        let ns = parse_ns_id(NS_ID_REPLY, "2b97302be55ca8f31415805c1cd2a479b2dd1487").unwrap();
        assert_eq!(ns.nickname, "bonobo");
        assert_eq!(ns.fingerprint, "2B97302BE55CA8F31415805C1CD2A479B2DD1487");
        assert_eq!(ns.ip.as_deref(), Some("109.70.100.12"));
        assert!(parse_ns_id("", "AA").is_none());
        assert!(parse_ns_id("s Exit\nv Tor 0.4.9.18\n", "AA").is_none());
        // Bad IP is dropped, nickname still parsed.
        let ns = parse_ns_id("r nick id dig 2038-01-01 00:00:00 not-an-ip 9001 0\n", "aa").unwrap();
        assert_eq!(ns.nickname, "nick");
        assert_eq!(ns.ip, None);
    }

    #[test]
    fn hex_encode_known_vector() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn reply_getinfo_errors() {
        let reply = Reply {
            code: 250,
            lines: vec!["other=1".into(), "OK".into()],
            data: vec![],
        };
        assert!(matches!(
            reply.getinfo_value("key"),
            Err(TorError::Protocol(_))
        ));
        let err = Reply {
            code: 552,
            lines: vec!["Unrecognized key".into()],
            data: vec![],
        };
        assert!(matches!(
            err.getinfo_value("x"),
            Err(TorError::Command { code: 552, .. })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_fails_cleanly_when_socket_missing() {
        match TorControl::connect("/tmp/definitely-no-such-thelooper-control.sock").await {
            Err(TorError::Io(_)) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("connect unexpectedly succeeded"),
        }
    }
}
