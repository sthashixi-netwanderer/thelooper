//! Parsers for Tor's `STATUS_CLIENT` bootstrap events and the
//! `status/bootstrap-phase` GETINFO value.
//!
//! Transcripts used by the tests were recorded from Tor 0.4.9.18.

/// Parsed `BOOTSTRAP` progress report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapStatus {
    pub severity: String,
    pub tag: String,
    pub progress: u8,
    pub summary: String,
    pub raw: String,
}

/// One whitespace-separated item from a Tor status line. Either a bare word
/// (`BOOTSTRAP`, `CIRCUIT_ESTABLISHED`) or a `KEY=value` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub key: Option<String>,
    pub value: String,
}

/// Tokenize a Tor status line, honoring double-quoted values with backslash
/// escapes (`SUMMARY="Connected to a relay"`).
pub fn tokenize(input: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        // Read a bare word or key up to whitespace / '='.
        let start = i;
        while i < chars.len() && !chars[i].is_ascii_whitespace() && chars[i] != '=' {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        if i < chars.len() && chars[i] == '=' {
            i += 1; // consume '='
            let value = if i < chars.len() && chars[i] == '"' {
                i += 1;
                let mut v = String::new();
                while i < chars.len() {
                    match chars[i] {
                        '"' => {
                            i += 1;
                            break;
                        }
                        '\\' if i + 1 < chars.len() => {
                            // Keep it simple: backslash escapes the next char.
                            v.push(chars[i + 1]);
                            i += 2;
                        }
                        c => {
                            v.push(c);
                            i += 1;
                        }
                    }
                }
                v
            } else {
                let vs = i;
                while i < chars.len() && !chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                chars[vs..i].iter().collect()
            };
            out.push(Token {
                key: Some(word),
                value,
            });
        } else {
            out.push(Token {
                key: None,
                value: word,
            });
        }
    }
    out
}

fn find_kv<'a>(tokens: &'a [Token], key: &str) -> Option<&'a str> {
    tokens
        .iter()
        .find(|t| t.key.as_deref() == Some(key))
        .map(|t| t.value.as_str())
}

fn parse_bootstrap_tokens(tokens: &[Token], raw: &str) -> Option<BootstrapStatus> {
    // Require the BOOTSTRAP bare word and a numeric PROGRESS.
    let has_bootstrap = tokens
        .iter()
        .any(|t| t.key.is_none() && t.value == "BOOTSTRAP");
    if !has_bootstrap {
        return None;
    }
    let progress: u8 = find_kv(tokens, "PROGRESS")?.parse().ok()?;
    let progress = progress.min(100);
    let severity = tokens
        .iter()
        .find(|t| {
            t.key.is_none()
                && matches!(
                    t.value.as_str(),
                    "NOTICE" | "WARN" | "ERR" | "INFO" | "DEBUG"
                )
        })
        .map(|t| t.value.clone())
        .unwrap_or_else(|| "NOTICE".to_string());
    let tag = find_kv(tokens, "TAG").unwrap_or("").to_string();
    let summary = find_kv(tokens, "SUMMARY").unwrap_or("").to_string();
    Some(BootstrapStatus {
        severity,
        tag,
        progress,
        summary,
        raw: raw.to_string(),
    })
}

/// Parse the value of `GETINFO status/bootstrap-phase`, e.g.
/// `NOTICE BOOTSTRAP PROGRESS=75 TAG=enough_dirinfo SUMMARY="Loaded enough directory info to build circuits"`.
pub fn parse_bootstrap_phase(value: &str) -> Option<BootstrapStatus> {
    let tokens = tokenize(value);
    parse_bootstrap_tokens(&tokens, value)
}

/// Progress mapping for the daemon's `Connecting` state: Tor's 0..=100 maps to
/// 15..=95, leaving 5 for firewall, 10 for Tor start and 95..100 for building
/// exit info.
pub fn connect_progress(tor_progress: u8) -> u8 {
    let p = tor_progress.min(100) as u16;
    (15 + p * 80 / 100) as u8
}

/// Async control events relevant to the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorEvent {
    Bootstrap {
        progress: u8,
        tag: String,
        summary: String,
    },
    CircuitEstablished,
    CircuitNotEstablished,
    /// Any other STATUS_CLIENT line (rate limiting, warnings, …).
    Other(String),
    /// The control connection hit EOF or a protocol error. The reader task
    /// exits after emitting this.
    Closed,
}

/// Parse the payload of a `650` async event (the text after `650 `).
pub fn parse_event(payload: &str) -> TorEvent {
    let rest = match payload.strip_prefix("STATUS_CLIENT ") {
        Some(r) => r,
        None => return TorEvent::Other(payload.to_string()),
    };
    let tokens = tokenize(rest);
    if let Some(bs) = parse_bootstrap_tokens(&tokens, rest) {
        return TorEvent::Bootstrap {
            progress: bs.progress,
            tag: bs.tag,
            summary: bs.summary,
        };
    }
    if tokens
        .iter()
        .any(|t| t.key.is_none() && t.value == "CIRCUIT_ESTABLISHED")
    {
        return TorEvent::CircuitEstablished;
    }
    if tokens
        .iter()
        .any(|t| t.key.is_none() && t.value == "CIRCUIT_NOT_ESTABLISHED")
    {
        return TorEvent::CircuitNotEstablished;
    }
    TorEvent::Other(rest.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_handles_quotes_escapes_and_bare_words() {
        let t = tokenize(
            r#"NOTICE BOOTSTRAP PROGRESS=75 TAG=conn_done SUMMARY="Loaded \"enough\" info""#,
        );
        assert_eq!(
            t[0],
            Token {
                key: None,
                value: "NOTICE".into()
            }
        );
        assert_eq!(
            t[1],
            Token {
                key: None,
                value: "BOOTSTRAP".into()
            }
        );
        assert_eq!(
            t[2],
            Token {
                key: Some("PROGRESS".into()),
                value: "75".into()
            }
        );
        assert_eq!(
            t[3],
            Token {
                key: Some("TAG".into()),
                value: "conn_done".into()
            }
        );
        assert_eq!(
            t[4],
            Token {
                key: Some("SUMMARY".into()),
                value: "Loaded \"enough\" info".into()
            }
        );
    }

    #[test]
    fn tokenize_empty_quoted_value_and_trailing_spaces() {
        let t = tokenize(r#"KEY="" OTHER=x   "#);
        assert_eq!(
            t,
            vec![
                Token {
                    key: Some("KEY".into()),
                    value: String::new()
                },
                Token {
                    key: Some("OTHER".into()),
                    value: "x".into()
                },
            ]
        );
    }

    #[test]
    fn parse_real_bootstrap_phase_transcript() {
        let raw = r#"NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""#;
        let bs = parse_bootstrap_phase(raw).unwrap();
        assert_eq!(bs.severity, "NOTICE");
        assert_eq!(bs.progress, 100);
        assert_eq!(bs.tag, "done");
        assert_eq!(bs.summary, "Done");
        assert_eq!(bs.raw, raw);
    }

    #[test]
    fn parse_bootstrap_phases_from_recorded_events() {
        let cases = [
            (
                r#"NOTICE BOOTSTRAP PROGRESS=5 TAG=conn SUMMARY="Connecting to a relay""#,
                5u8,
                "conn",
                "Connecting to a relay",
            ),
            (
                r#"NOTICE BOOTSTRAP PROGRESS=14 TAG=handshake SUMMARY="Handshaking with a relay""#,
                14,
                "handshake",
                "Handshaking with a relay",
            ),
            (
                r#"NOTICE BOOTSTRAP PROGRESS=75 TAG=enough_dirinfo SUMMARY="Loaded enough directory info to build circuits""#,
                75,
                "enough_dirinfo",
                "Loaded enough directory info to build circuits",
            ),
            (
                r#"NOTICE BOOTSTRAP PROGRESS=95 TAG=circuit_create SUMMARY="Establishing a Tor circuit""#,
                95,
                "circuit_create",
                "Establishing a Tor circuit",
            ),
        ];
        for (raw, progress, tag, summary) in cases {
            let bs = parse_bootstrap_phase(raw).unwrap();
            assert_eq!(bs.progress, progress);
            assert_eq!(bs.tag, tag);
            assert_eq!(bs.summary, summary);
        }
    }

    #[test]
    fn rejects_malformed_bootstrap() {
        assert!(parse_bootstrap_phase("").is_none());
        assert!(parse_bootstrap_phase("NOTICE BOOTSTRAP TAG=done").is_none());
        assert!(parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=abc").is_none());
        assert!(parse_bootstrap_phase("NOTICE CIRCUIT_ESTABLISHED").is_none());
    }

    #[test]
    fn progress_is_clamped() {
        assert_eq!(
            parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=250")
                .unwrap()
                .progress,
            100
        );
    }

    #[test]
    fn parse_recorded_status_client_events() {
        assert_eq!(
            parse_event(
                r#"STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=95 TAG=circuit_create SUMMARY="Establishing a Tor circuit""#
            ),
            TorEvent::Bootstrap {
                progress: 95,
                tag: "circuit_create".into(),
                summary: "Establishing a Tor circuit".into()
            }
        );
        assert_eq!(
            parse_event("STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED"),
            TorEvent::CircuitEstablished
        );
        assert_eq!(
            parse_event("STATUS_CLIENT NOTICE CIRCUIT_NOT_ESTABLISHED"),
            TorEvent::CircuitNotEstablished
        );
        assert!(matches!(
            parse_event("STATUS_CLIENT NOTICE SOMETHING_ELSE"),
            TorEvent::Other(_)
        ));
        assert!(matches!(
            parse_event("STATUS_GENERAL NOTICE SOMETHING"),
            TorEvent::Other(_)
        ));
    }

    #[test]
    fn connect_progress_range() {
        assert_eq!(connect_progress(0), 15);
        assert_eq!(connect_progress(5), 19);
        assert_eq!(connect_progress(100), 95);
        assert_eq!(connect_progress(200), 95);
    }
}
