//! Human-readable formatting helpers for the CLI.

use std::io::IsTerminal;
use thelooper_proto::{ExitInfo, LogLevel, State};

/// Whether ANSI colors should be used on stdout.
pub fn colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

pub fn paint(code: &str, text: &str) -> String {
    if colors_enabled() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn amber(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn bold(s: &str) -> String {
    paint("1", s)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a millisecond timestamp in local time as `YYYY-MM-DD HH:MM:SS`.
pub fn format_ts(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r writes into `tm` and we pass valid pointers.
    #[cfg(unix)]
    let ok = unsafe { !libc::localtime_r(&secs, &mut tm).is_null() };
    #[cfg(windows)]
    let ok = unsafe { libc::localtime_s(&mut tm, &secs) == 0 };
    if !ok {
        return format!("{ts_ms}");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year as i32 + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Format a local wall-clock time `HH:MM:SS`.
pub fn format_clock(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    let ok = unsafe { !libc::localtime_r(&secs, &mut tm).is_null() };
    #[cfg(windows)]
    let ok = unsafe { libc::localtime_s(&mut tm, &secs) == 0 };
    if !ok {
        return format!("{ts_ms}");
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// Format a duration in seconds as `HH:MM:SS`.
pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

pub fn reason_looks_bad(reason: &str) -> bool {
    let r = reason.to_ascii_lowercase();
    r.contains("failed")
        || r.contains("error")
        || r.contains("could not")
        || r.contains("timed out")
}

/// One-line description of the state (no colors).
pub fn state_summary(state: &State) -> String {
    match state {
        State::Disconnected => "disconnected".into(),
        State::Connecting {
            stage,
            progress,
            summary,
        } => {
            format!("connecting · {} · {progress}% · {summary}", stage.label())
        }
        State::Connected { exit, .. } => match exit {
            Some(e) => format!("connected · exit {}", exit_line(e)),
            None => "connected".into(),
        },
        State::Degraded {
            reason, recovering, ..
        } => {
            if *recovering {
                format!("degraded · recovering from: {reason}")
            } else {
                format!("degraded · {reason}")
            }
        }
        State::Disconnecting => "disconnecting".into(),
        State::Failed { reason } => format!("failed · {reason}"),
        State::CleanupFailed { reason } => format!("cleanup failed · {reason} · retry down"),
    }
}

/// Short exit description: `DE · Name · IP`.
pub fn exit_line(e: &ExitInfo) -> String {
    let mut parts = Vec::new();
    if let Some(cc) = &e.country {
        parts.push(cc.to_uppercase());
    }
    if !e.nickname.is_empty() {
        parts.push(e.nickname.clone());
    }
    if let Some(ip) = &e.ip {
        parts.push(ip.clone());
    }
    if parts.is_empty() {
        e.fingerprint.clone()
    } else {
        parts.join(" · ")
    }
}

pub fn log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "INFO ",
        LogLevel::Warn => "WARN ",
        LogLevel::Error => "ERROR",
    }
}

/// Colored version of a state summary for terminal output.
pub fn colored_state_summary(state: &State) -> String {
    match state {
        State::Disconnected => amber(&state_summary(state)),
        State::Connecting { .. } => cyan(&state_summary(state)),
        State::Connected { .. } => green(&state_summary(state)),
        State::Degraded { .. } | State::Failed { .. } | State::CleanupFailed { .. } => {
            red(&state_summary(state))
        }
        State::Disconnecting => amber(&state_summary(state)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_human_readable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn durations_are_hh_mm_ss() {
        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(3723), "01:02:03");
        assert_eq!(format_duration(14 * 60 + 32), "00:14:32");
    }

    #[test]
    fn timestamps_round_trip_epoch() {
        // 2026-12-24 00:00:00 UTC = 1798070400
        let s = format_ts(1_798_070_400_000);
        assert!(s.starts_with("2026-12-2"), "got {s}");
        assert_eq!(s.len(), 19);
    }

    #[test]
    fn exit_line_formats_components() {
        let e = ExitInfo {
            nickname: "Dresden".into(),
            fingerprint: "ABC".into(),
            ip: Some("45.1.2.3".into()),
            country: Some("de".into()),
            circuit_id: "1".into(),
            hops: vec![],
        };
        assert_eq!(exit_line(&e), "DE · Dresden · 45.1.2.3");
        let bare = ExitInfo {
            nickname: String::new(),
            ip: None,
            country: None,
            ..e
        };
        assert_eq!(exit_line(&bare), "ABC");
    }
}
