//! Headless CLI core for the TheLooper GUI app.
//!
//! Reuses the same bridge (`client::spawn_bridge`) and model reducer as the
//! GUI, so the whole pipeline can be exercised from the command line:
//! NDJSON IPC framing (or the built-in demo daemon), command handling and
//! state transitions.
//!
//! Usage:
//! ```text
//! thelooper-cli [--demo] [--socket <path>] [--cmds "<c1>;<c2>;..."] [--json] [--settle <secs>]
//! ```
//! Commands: `connect`, `disconnect`, `new-identity`, `verify`,
//! `set-country:<cc>` (or `set-country:auto`), `set-setting:<name>`
//! (`allow-dhcp`, `auto-reconnect`, `auto-connect` — toggles the setting).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use thelooper_gui::client::{AppCommand, AppEvent, spawn_bridge};
use thelooper_gui::model::{self, AppState};
use thelooper_proto::SettingsPatch;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut demo = false;
    let mut socket = PathBuf::from(thelooper_proto::DEFAULT_SOCKET_PATH);
    let mut cmds_raw: Option<String> = None;
    let mut as_json = false;
    let mut settle_secs: f64 = 4.0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => demo = true,
            "--socket" => {
                i += 1;
                socket = PathBuf::from(args[i].clone());
            }
            "--cmds" => {
                i += 1;
                cmds_raw = Some(args[i].clone());
            }
            "--json" => as_json = true,
            "--settle" => {
                i += 1;
                settle_secs = args[i].parse().expect("--settle needs a number");
            }
            other => panic!("unknown argument: {other}"),
        }
        i += 1;
    }

    let (event_tx, event_rx) = async_channel::unbounded::<AppEvent>();
    let (command_tx, command_rx) = async_channel::unbounded::<AppCommand>();
    spawn_bridge(socket, demo, event_tx, command_rx);

    // Shared app state, pumped from bridge events by a dedicated thread.
    let state = Arc::new(Mutex::new(AppState::new(now_ms())));
    let pump_state = Arc::clone(&state);
    thread::spawn(move || {
        loop {
            match event_rx.try_recv() {
                Ok(ev) => {
                    let mut s = pump_state.lock().unwrap();
                    s.apply(ev, now_ms());
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    // Wait for the daemon snapshot (demo sends it immediately; a real
    // daemon may take a moment or may never arrive).
    let start = Instant::now();
    loop {
        {
            let s = state.lock().unwrap();
            if s.daemon_online {
                break;
            }
        }
        if start.elapsed() > Duration::from_secs(2) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Wait for the initial connection (the demo auto-connects) to settle,
    // so script commands are not sent while the connect animation is running.
    let settle_start = Instant::now();
    loop {
        {
            let s = state.lock().unwrap();
            if s.is_connected() {
                break;
            }
        }
        if settle_start.elapsed() > Duration::from_secs(5) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Parse the command script (needs current settings for set-setting toggles).
    let commands = parse_commands(cmds_raw.as_deref(), &state.lock().unwrap());

    // Send commands in order, with a small gap so the demo can process each.
    for cmd in commands {
        let _ = command_tx.try_send(cmd);
        thread::sleep(Duration::from_millis(100));
    }

    // Let demo-driven animations (auto-connect, verify, newnym, disconnect)
    // finish.
    let settle = settle_secs.ceil();
    thread::sleep(Duration::from_secs(settle as u64));

    // Print the summary.
    let s = state.lock().unwrap();
    if as_json {
        println!("{}", json_summary(&s));
    } else {
        println!("{}", model::summary(&s));
    }
}

fn parse_commands(raw: Option<&str>, state: &AppState) -> Vec<AppCommand> {
    let Some(raw) = raw else { return Vec::new() };
    let mut out = Vec::new();
    for token in raw.split(';').map(|t| t.trim()).filter(|t| !t.is_empty()) {
        match token {
            "connect" => out.push(AppCommand::Connect),
            "disconnect" => out.push(AppCommand::Disconnect),
            "new-identity" | "newnym" => out.push(AppCommand::NewIdentity),
            "verify" => out.push(AppCommand::Verify),
            t if t.starts_with("set-country:") => {
                let cc = &t["set-country:".len()..];
                out.push(AppCommand::SetCountry(if cc.is_empty() || cc == "auto" {
                    None
                } else {
                    Some(cc.to_string())
                }));
            }
            t if t.starts_with("setcountry:") => {
                let cc = &t["setcountry:".len()..];
                out.push(AppCommand::SetCountry(if cc.is_empty() || cc == "auto" {
                    None
                } else {
                    Some(cc.to_string())
                }));
            }
            t if t.starts_with("set-setting:") => {
                let name = &t["set-setting:".len()..];
                let next = match name {
                    "allow-dhcp" => !state.settings.allow_dhcp,
                    "auto-reconnect" => !state.settings.auto_reconnect,
                    "auto-connect" => !state.settings.auto_connect,
                    other => panic!("unknown setting: {other}"),
                };
                let patch = match name {
                    "allow-dhcp" => SettingsPatch {
                        allow_dhcp: Some(next),
                        ..Default::default()
                    },
                    "auto-reconnect" => SettingsPatch {
                        auto_reconnect: Some(next),
                        ..Default::default()
                    },
                    "auto-connect" => SettingsPatch {
                        auto_connect: Some(next),
                        ..Default::default()
                    },
                    _ => unreachable!(),
                };
                out.push(AppCommand::SetSettings(patch));
            }
            other => panic!("unknown command: {other}"),
        }
    }
    out
}

fn log_level_tag(level: thelooper_proto::LogLevel) -> &'static str {
    match level {
        thelooper_proto::LogLevel::Info => "INFO",
        thelooper_proto::LogLevel::Warn => "WARN",
        thelooper_proto::LogLevel::Error => "ERR",
    }
}

fn json_summary(s: &AppState) -> serde_json::Value {
    let rows = s.protection_rows();
    let ok = rows.iter().filter(|(_, ok)| *ok).count();
    let protection: Vec<serde_json::Value> = rows
        .iter()
        .map(|(label, on)| serde_json::json!([label, on]))
        .collect();
    let exit = s.exit().map(|e| {
        serde_json::json!({
            "nickname": e.nickname,
            "ip": e.ip,
            "country": e.country,
        })
    });
    let logs: Vec<serde_json::Value> = s
        .logs
        .iter()
        .take(10)
        .map(|l| {
            serde_json::json!({
                "level": log_level_tag(l.level),
                "message": l.message,
            })
        })
        .collect();
    serde_json::json!({
        "daemon_online": s.daemon_online,
        "state": model::state_title(&s.state),
        "subtitle": model::state_subtitle(&s.state, &s.settings),
        "protection": protection,
        "protection_ok": ok,
        "exit": exit,
        "stats": {
            "circuits": s.stats.circuits,
            "blocked_packets": s.stats.blocked_packets,
        },
        "logs": logs,
        "settings": {
            "exit_country": s.settings.exit_country,
            "allow_dhcp": s.settings.allow_dhcp,
            "auto_reconnect": s.settings.auto_reconnect,
            "auto_connect": s.settings.auto_connect,
        },
    })
}
