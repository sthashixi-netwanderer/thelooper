//! `thelooper` — command-line control for TheLooper.

use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use thelooper_cli::client::{CliError, Connection};
use thelooper_cli::format::*;
use thelooper_proto::{
    Command, DEFAULT_SOCKET_PATH, Event, LogEntry, LogLevel, NEWNYM_COOLDOWN_SECS, ServerMessage,
    Settings, Snapshot, State, VerifyMode, VerifyResult,
};

#[derive(Parser, Debug)]
#[command(
    name = "thelooper",
    version,
    about = "Control TheLooper: system Tor routing for supported TCP and DNS",
    long_about = None
)]
struct Cli {
    /// Service endpoint (default: $THELOOPER_SOCKET or platform default)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Show current state, exit node, settings and traffic counters
    Status,
    /// Connect: enable routing and bring up Tor (waits until connected)
    Up,
    /// Disconnect: stop Tor and restore direct networking
    Down,
    /// Request fresh Tor circuits (new identity); 10 s cooldown
    Newnym,
    /// Show or set exit country (2-letter code, or "any")
    Country { country: Option<String> },
    /// Check the current egress IP (through Tor when connected)
    Verify,
    /// Show daemon logs; -f follows new entries
    Logs {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(short, long)]
        follow: bool,
    },
    /// Stream state/stats/log events
    Watch,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("thelooper: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn socket_path(override_path: Option<PathBuf>) -> PathBuf {
    override_path
        .or_else(|| std::env::var_os("THELOOPER_SOCKET").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn print_json<T: serde::Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("thelooper: could not encode JSON: {e}"),
    }
}

async fn run(cli: Cli) -> Result<i32, CliError> {
    let socket = socket_path(cli.socket);
    let json = cli.json;
    let cmd = cli.command.unwrap_or(Cmd::Status);
    let mut conn = Connection::connect(&socket).await?;
    match cmd {
        Cmd::Status => cmd_status(&mut conn, json).await,
        Cmd::Up => cmd_up(&mut conn, json).await,
        Cmd::Down => cmd_down(&mut conn, json).await,
        Cmd::Newnym => cmd_newnym(&mut conn, json).await,
        Cmd::Country { country } => cmd_country(&mut conn, json, country).await,
        Cmd::Verify => cmd_verify(&mut conn, json).await,
        Cmd::Logs { limit, follow } => cmd_logs(&mut conn, json, limit, follow).await,
        Cmd::Watch => cmd_watch(&mut conn, json).await,
    }
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

fn print_log_entry(entry: &LogEntry, json: bool) {
    if json {
        println!("{}", serde_json::to_string(entry).unwrap_or_default());
        return;
    }
    let level = match entry.level {
        LogLevel::Info => dim(log_level_label(entry.level)),
        LogLevel::Warn => amber(log_level_label(entry.level)),
        LogLevel::Error => red(log_level_label(entry.level)),
    };
    println!(
        "{} {} {}",
        dim(&format_clock(entry.ts_ms)),
        level,
        entry.message
    );
}

fn print_status(snap: &Snapshot, json: bool) {
    if json {
        print_json(snap);
        return;
    }
    let st = &snap.state;
    println!("{:<12} {}", "State", colored_state_summary(st));
    match st {
        State::Disconnected => {
            println!("{:<12} direct connection (unprotected)", "");
            println!();
            println!("Run `thelooper up` to route supported TCP and DNS through Tor.");
        }
        State::Connecting {
            stage,
            progress,
            summary,
        } => {
            println!("{:<12} {} ({}%)", "Stage", stage.label(), progress);
            println!("{:<12} {}", "", summary);
        }
        State::Connected { since, exit } => {
            let now = now_secs();
            let elapsed = now.saturating_sub(*since);
            println!(
                "{:<12} {} ({} ago)",
                "Since",
                format_ts(since * 1000),
                format_duration(elapsed)
            );
            match exit {
                Some(e) => {
                    println!("{:<12} {}", "Exit", exit_line(e));
                    if !e.fingerprint.is_empty() {
                        println!("{:<12} {}", "Fingerprint", dim(&e.fingerprint));
                    }
                    if !e.hops.is_empty() {
                        println!("{:<12} {}", "Circuit", e.hops.join(" → "));
                    }
                }
                None => println!("{:<12} {}", "Exit", dim("(still selecting)")),
            }
        }
        State::Degraded {
            since,
            reason,
            recovering,
        } => {
            println!("{:<12} {}", "Since", format_ts(since * 1000));
            println!("{:<12} {}", "Reason", red(reason));
            println!(
                "{:<12} {}",
                "Recovery",
                if *recovering {
                    "restarting Tor…".to_string()
                } else if snap.settings.auto_reconnect {
                    "automatic retry pending".to_string()
                } else {
                    "auto-reconnect disabled; disconnect and reconnect to retry".to_string()
                }
            );
            println!(
                "{:<12} {}",
                "",
                amber("Tor is unavailable. Disconnect to restore direct networking.")
            );
        }
        State::Disconnecting => {}
        State::Failed { reason } | State::CleanupFailed { reason } => {
            println!("{:<12} {}", "Reason", red(reason));
        }
    }

    println!();
    let s = &snap.settings;
    println!(
        "{:<12} exit_country={}  allow_dhcp={}  auto_reconnect={}  auto_connect={}",
        "Settings",
        s.exit_country.as_deref().unwrap_or("any"),
        s.allow_dhcp,
        s.auto_reconnect,
        s.auto_connect
    );
    let st = &snap.stats;
    println!(
        "{:<12} read {} · written {} · {} circuits · {} blocked packets",
        "Traffic",
        human_bytes(st.bytes_read),
        human_bytes(st.bytes_written),
        st.circuits,
        st.blocked_packets
    );
    if let Some(last) = snap.logs.last() {
        println!(
            "{:<12} {} {}",
            "Last log",
            dim(&format_clock(last.ts_ms)),
            last.message
        );
    }
}

async fn cmd_status(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    let snap = conn.get_state().await?;
    print_status(&snap, json);
    Ok(0)
}

// ---------------------------------------------------------------------------
// up / down
// ---------------------------------------------------------------------------

/// Print a compact progress update to stderr when the state changes.
struct ProgressPrinter {
    enabled: bool,
    last: Option<String>,
}

impl ProgressPrinter {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            last: None,
        }
    }

    fn on_state(&mut self, state: &State) {
        if !self.enabled {
            return;
        }
        let line = match state {
            State::Connecting {
                stage,
                progress,
                summary,
            } => Some(format!("→ {} · {}% · {}", stage.label(), progress, summary)),
            State::Degraded {
                reason, recovering, ..
            } => Some(format!(
                "! degraded: {reason}{}",
                if *recovering { " (retrying)" } else { "" }
            )),
            State::Connected { .. } => Some("→ connected".to_string()),
            State::Failed { reason } => Some(format!("✗ failed: {reason}")),
            _ => None,
        };
        if let Some(line) = line
            && self.last.as_deref() != Some(line.as_str())
        {
            eprintln!("{line}");
            let _ = std::io::stderr().flush();
            self.last = Some(line);
        }
    }
}

async fn cmd_up(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    let mut progress = ProgressPrinter::new(!json);
    if let State::Connected { exit, .. } = conn.state.clone() {
        if json {
            print_json(&conn.state);
        } else {
            println!("{}", green("Already connected."));
            if let Some(e) = exit {
                println!("Exit: {}", exit_line(&e));
            }
        }
        return Ok(0);
    }

    let id = conn.send(Command::Connect).await?;
    let mut on_event = |event: &Event| {
        if let Event::State { state } = event {
            progress.on_state(state);
        }
    };
    conn.read_reply(id, &mut on_event).await?;
    // The reply arrives after synchronous steps complete; Tor bootstrap may
    // still be in flight.
    match &conn.state {
        State::Failed { reason } => {
            return Err(CliError::Failed(format!("connect failed: {reason}")));
        }
        State::Connected { .. } => {
            if json {
                print_json(&conn.state);
            } else {
                print_up_success(&conn.state);
            }
            return Ok(0);
        }
        _ => {}
    }

    let timeout = Duration::from_secs(thelooper_proto::CONNECT_TIMEOUT_SECS + 20);
    let mut progress2 = progress;
    let result = conn
        .wait_for_state(
            timeout,
            |event| {
                if let Event::State { state } = event {
                    progress2.on_state(state);
                }
            },
            |s| {
                matches!(
                    s,
                    State::Connected { .. }
                        | State::Failed { .. }
                        | State::CleanupFailed { .. }
                        | State::Disconnected
                )
            },
        )
        .await;
    match result {
        Ok(State::Connected { .. }) => {
            if json {
                print_json(&conn.state);
            } else {
                print_up_success(&conn.state);
            }
            Ok(0)
        }
        Ok(State::Failed { reason }) => Err(CliError::Failed(format!("connect failed: {reason}"))),
        Ok(other) => Err(CliError::Failed(format!(
            "connect did not complete: {}",
            state_summary(&other)
        ))),
        Err(CliError::Timeout(_)) => {
            let msg = format!(
                "timed out waiting for Tor to connect (state: {})",
                state_summary(&conn.state)
            );
            eprintln!("thelooper: {msg}");
            Ok(1)
        }
        Err(e) => Err(e),
    }
}

fn print_up_success(state: &State) {
    println!("{} {}", green("Connected."), state_summary(state));
    if let State::Connected {
        exit: Some(e),
        since,
    } = state
    {
        println!(
            "Exit: {}  ({})",
            exit_line(e),
            if e.hops.is_empty() {
                e.fingerprint.clone()
            } else {
                e.hops.join(" → ")
            }
        );
        let _ = since;
    }
    println!("Tor started. Use `thelooper verify` to check the system route.");
}

async fn cmd_down(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    let id = conn.send(Command::Disconnect).await?;
    let mut announced = false;
    conn.read_reply(id, &mut |event| {
        if !json
            && let Event::State { state } = event
            && matches!(state, State::Disconnecting)
            && !announced
        {
            eprintln!("→ disconnecting (stopping Tor, restoring networking)…");
            announced = true;
        }
    })
    .await?;
    let snap = conn.get_state().await?;
    if json {
        print_json(&snap);
    } else {
        match &snap.state {
            State::Disconnected => {
                println!("{}", green("Disconnected. Direct networking restored."))
            }
            State::Failed { reason } => {
                eprintln!("thelooper: disconnect failed: {reason}");
                return Ok(1);
            }
            other => println!("{}", state_summary(other)),
        }
    }
    Ok(match snap.state {
        State::Failed { .. } => 1,
        _ => 0,
    })
}

// ---------------------------------------------------------------------------
// newnym / country / verify
// ---------------------------------------------------------------------------

async fn cmd_newnym(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    let data = conn.request(Command::NewIdentity).await?;
    if json {
        if data.is_null() {
            print_json(&serde_json::json!({ "ok": true }));
        } else {
            print_json(&data);
        }
    } else {
        println!(
            "{} New identity requested; new connections will use fresh Tor circuits.",
            green("✓")
        );
        println!(
            "{}",
            dim(&format!(
                "  (next request allowed after {NEWNYM_COOLDOWN_SECS}s cooldown)"
            ))
        );
    }
    Ok(0)
}

async fn cmd_country(
    conn: &mut Connection,
    json: bool,
    country: Option<String>,
) -> Result<i32, CliError> {
    let Some(raw) = country else {
        let snap = conn.get_state().await?;
        if json {
            print_json(&snap.settings);
        } else {
            match &snap.settings.exit_country {
                Some(cc) => println!("Exit country: {}", cc.to_uppercase()),
                None => println!("Exit country: any"),
            }
        }
        return Ok(0);
    };
    let normalized = match thelooper_proto::normalize_country(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("thelooper: {e}");
            return Ok(2);
        }
    };
    let data = conn
        .request(Command::SetExitCountry {
            country: normalized.clone(),
        })
        .await?;
    let settings: Settings = data
        .get("settings")
        .cloned()
        .ok_or_else(|| CliError::Protocol("set_exit_country reply missing settings".into()))
        .and_then(|v| {
            serde_json::from_value(v)
                .map_err(|e| CliError::Protocol(format!("bad settings in reply: {e}")))
        })?;
    if json {
        print_json(&settings);
    } else {
        match &settings.exit_country {
            Some(cc) => println!("Exit country set to {}.", cc.to_uppercase()),
            None => println!("Exit country restriction cleared (any exit)."),
        }
        // If connected, the daemon automatically restarts Tor to honor the
        // new country. Report the resulting state briefly.
        let snap = conn.get_state().await?;
        match &snap.state {
            State::Connecting { .. } => println!("Reconnecting Tor with the new exit policy…"),
            State::Degraded { .. } => println!("Tor is reconnecting with the new exit policy."),
            _ => {}
        }
    }
    Ok(0)
}

async fn cmd_verify(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    let data = conn.request(Command::Verify).await?;
    let res: VerifyResult = serde_json::from_value(data)
        .map_err(|e| CliError::Protocol(format!("invalid verify result: {e}")))?;
    if json {
        print_json(&res);
        return Ok(0);
    }
    match (res.mode, res.is_tor) {
        (VerifyMode::Transparent, true) => {
            println!(
                "{} Egress IP {} is a Tor exit — transparent Tor path verified.",
                green("✓"),
                bold(&res.ip)
            );
            Ok(0)
        }
        (VerifyMode::Transparent, false) => {
            println!(
                "{} Egress IP {} is NOT recognized as Tor while connected — possible leak!",
                red("✗"),
                bold(&res.ip)
            );
            Ok(1)
        }
        (VerifyMode::Direct, _) => {
            println!(
                "{} Not connected: direct egress IP is {} (NOT protected by Tor).",
                amber("!"),
                bold(&res.ip)
            );
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// logs / watch
// ---------------------------------------------------------------------------

async fn cmd_logs(
    conn: &mut Connection,
    json: bool,
    limit: u32,
    follow: bool,
) -> Result<i32, CliError> {
    let data = conn.request(Command::Logs { limit: Some(limit) }).await?;
    let entries: Vec<LogEntry> = data
        .get("logs")
        .cloned()
        .ok_or_else(|| CliError::Protocol("logs reply missing `logs`".into()))
        .and_then(|v| {
            serde_json::from_value(v).map_err(|e| CliError::Protocol(format!("bad logs: {e}")))
        })?;
    for e in &entries {
        print_log_entry(e, json);
    }
    if !follow {
        return Ok(0);
    }
    loop {
        let msg = tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(0),
            m = conn.read_msg() => m?,
        };
        match msg {
            Some(ServerMessage::Event { event }) => {
                conn.apply(&event);
                if let Event::Log { entry } = event {
                    print_log_entry(&entry, json);
                    let _ = std::io::stdout().flush();
                }
            }
            Some(_) => {}
            None => {
                eprintln!("thelooper: daemon closed the connection");
                return Ok(1);
            }
        }
    }
}

fn print_watch_event(event: &Event, json: bool) {
    if json {
        let msg = ServerMessage::Event {
            event: event.clone(),
        };
        println!("{}", serde_json::to_string(&msg).unwrap_or_default());
        return;
    }
    match event {
        Event::Snapshot { snapshot } => {
            print_status(snapshot, false);
        }
        Event::State { state } => {
            let ts = format_clock(now_secs() * 1000);
            println!(
                "{} {} {}",
                dim(&ts),
                cyan("state"),
                colored_state_summary(state)
            );
        }
        Event::Stats { stats } => {
            let ts = format_clock(now_secs() * 1000);
            println!(
                "{} {} read {} · written {} · {} circuits · {} blocked",
                dim(&ts),
                cyan("stats"),
                human_bytes(stats.bytes_read),
                human_bytes(stats.bytes_written),
                stats.circuits,
                stats.blocked_packets
            );
        }
        Event::Settings { settings } => {
            let ts = format_clock(now_secs() * 1000);
            println!(
                "{} {} exit_country={} allow_dhcp={} auto_reconnect={} auto_connect={}",
                dim(&ts),
                cyan("settings"),
                settings.exit_country.as_deref().unwrap_or("any"),
                settings.allow_dhcp,
                settings.auto_reconnect,
                settings.auto_connect
            );
        }
        Event::Log { entry } => print_log_entry(entry, false),
    }
}

async fn cmd_watch(conn: &mut Connection, json: bool) -> Result<i32, CliError> {
    if !json {
        println!(
            "{} {}  {}",
            dim(&format_clock(now_secs() * 1000)),
            cyan("state"),
            colored_state_summary(&conn.state.clone())
        );
    } else {
        let snap = Snapshot {
            state: conn.state.clone(),
            settings: conn.settings.clone(),
            stats: conn.stats.clone(),
            logs: conn.logs.clone(),
        };
        let msg = ServerMessage::Event {
            event: Event::Snapshot { snapshot: snap },
        };
        println!("{}", serde_json::to_string(&msg).unwrap_or_default());
    }
    let _ = std::io::stdout().flush();
    loop {
        let msg = tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(0),
            m = conn.read_msg() => m?,
        };
        match msg {
            Some(ServerMessage::Event { event }) => {
                conn.apply(&event);
                print_watch_event(&event, json);
                let _ = std::io::stdout().flush();
            }
            Some(_) => {}
            None => {
                eprintln!("thelooper: daemon closed the connection");
                return Ok(1);
            }
        }
    }
}
