//! Safe wrapper around the `nft` binary.
//!
//! Every invocation uses an absolute binary path, passes arguments as an
//! argv array (never through a shell), and feeds rulesets on stdin.

use super::FwError;
use super::ruleset::{COMMENT_BLOCKED_V4, COMMENT_BLOCKED_V6, TABLE};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Default location of the nft binary.
pub const NFT_BIN: &str = "/usr/bin/nft";

/// Which of our two tables currently exist in the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FwPresence {
    pub ip: bool,
    pub ip6: bool,
}

impl FwPresence {
    /// True if either table is present. A fully armed firewall has both; a
    /// partial state is still treated as "armed" (fail-closed) by recovery.
    pub fn any(&self) -> bool {
        self.ip || self.ip6
    }
    pub fn both(&self) -> bool {
        self.ip && self.ip6
    }
}

#[derive(Clone, Debug)]
pub struct Nft {
    bin: PathBuf,
}

impl Default for Nft {
    fn default() -> Self {
        Self::new()
    }
}

impl Nft {
    pub fn new() -> Self {
        Self {
            bin: PathBuf::from(NFT_BIN),
        }
    }

    pub fn with_bin(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    async fn run(
        &self,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<std::process::Output, FwError> {
        run_tool(&self.bin, "nft", args, stdin).await
    }

    /// Atomically install (or replace) the TheLooper ruleset.
    pub async fn apply(&self, ruleset: &str) -> Result<(), FwError> {
        let out = self.run(&["-f", "-"], Some(ruleset)).await?;
        if out.status.success() {
            Ok(())
        } else {
            Err(FwError::Command {
                tool: "nft",
                message: format!("nft -f - failed ({}): {}", out.status, stderr_of(&out)),
            })
        }
    }

    /// Delete both TheLooper tables. Missing tables are not an error.
    pub async fn remove(&self) -> Result<(), FwError> {
        for family in ["ip", "ip6"] {
            let out = self.run(&["delete", "table", family, TABLE], None).await?;
            if out.status.success() {
                continue;
            }
            let err = stderr_of(&out);
            // Deleting a table that does not exist is fine (idempotent disarm).
            if err.contains("No such file or directory") {
                continue;
            }
            return Err(FwError::Command {
                tool: "nft",
                message: format!(
                    "nft delete table {family} {TABLE} failed ({}): {err}",
                    out.status
                ),
            });
        }
        Ok(())
    }

    /// Check whether one of our tables exists.
    pub async fn has_table(&self, family: &str) -> Result<bool, FwError> {
        if family != "ip" && family != "ip6" {
            return Err(FwError::Parse {
                what: "nft family",
                message: format!("invalid family {family:?}"),
            });
        }
        let out = self.run(&["list", "table", family, TABLE], None).await?;
        if out.status.success() {
            return Ok(true);
        }
        let err = stderr_of(&out);
        if err.contains("No such file or directory") {
            return Ok(false);
        }
        Err(FwError::Command {
            tool: "nft",
            message: format!(
                "nft list table {family} {TABLE} failed ({}): {err}",
                out.status
            ),
        })
    }

    pub async fn presence(&self) -> Result<FwPresence, FwError> {
        let ip = self.has_table("ip").await?;
        let ip6 = self.has_table("ip6").await?;
        Ok(FwPresence { ip, ip6 })
    }

    /// Total packets dropped by our IPv4 + IPv6 catch-all rules since the
    /// ruleset was last installed.
    pub async fn blocked_packets(&self) -> Result<u64, FwError> {
        let mut total = 0u64;
        for (family, comment) in [("ip", COMMENT_BLOCKED_V4), ("ip6", COMMENT_BLOCKED_V6)] {
            let out = self
                .run(&["-j", "list", "table", family, TABLE], None)
                .await?;
            if !out.status.success() {
                return Err(FwError::Command {
                    tool: "nft",
                    message: format!(
                        "nft -j list table {family} {TABLE} failed ({}): {}",
                        out.status,
                        stderr_of(&out)
                    ),
                });
            }
            let text = String::from_utf8_lossy(&out.stdout);
            total = total.saturating_add(parse_blocked_packets(&text, family, comment)?);
        }
        Ok(total)
    }
}

/// Run a tool and capture stdout/stderr. Maps spawn errors to typed errors so
/// the daemon can distinguish "binary missing" from "command failed".
pub(crate) async fn run_tool(
    bin: &Path,
    tool: &'static str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<std::process::Output, FwError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            FwError::ToolMissing {
                tool,
                path: bin.display().to_string(),
            }
        } else {
            FwError::Exec { tool, source }
        }
    })?;
    if let Some(data) = stdin
        && let Some(mut pipe) = child.stdin.take()
    {
        pipe.write_all(data.as_bytes())
            .await
            .map_err(|source| FwError::Exec { tool, source })?;
        pipe.shutdown()
            .await
            .map_err(|source| FwError::Exec { tool, source })?;
        // Dropping closes the write end so the child sees EOF.
        drop(pipe);
    }
    child
        .wait_with_output()
        .await
        .map_err(|source| FwError::Exec { tool, source })
}

pub(crate) fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

/// Parse `nft -j list table <family> thelooper` and return the packet count of
/// the catch-all drop rule.
///
/// The rule is normally located by its `comment`; if a future nft version stops
/// including comments in JSON, we fall back to the unique rule in our table
/// with a `drop` verdict and a counter. Unknown shapes produce an error rather
/// than a silently wrong zero.
pub fn parse_blocked_packets(json: &str, family: &str, comment: &str) -> Result<u64, FwError> {
    let value: Value = serde_json::from_str(json).map_err(|e| FwError::Parse {
        what: "nft json",
        message: format!("invalid JSON: {e}"),
    })?;
    let items = value
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| FwError::Parse {
            what: "nft json",
            message: "missing `nftables` array".into(),
        })?;

    let mut by_comment: Option<u64> = None;
    let mut by_drop: Option<u64> = None;

    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        if rule.get("family").and_then(Value::as_str) != Some(family) {
            continue;
        }
        if rule.get("table").and_then(Value::as_str) != Some(TABLE) {
            continue;
        }
        let exprs = match rule.get("expr").and_then(Value::as_array) {
            Some(e) => e,
            None => continue,
        };
        let counter = exprs
            .iter()
            .find_map(|e| e.get("counter"))
            .and_then(|c| c.get("packets"))
            .and_then(Value::as_u64);
        let is_drop = exprs.iter().any(|e| e.get("drop").is_some());
        let rule_comment = rule.get("comment").and_then(Value::as_str).unwrap_or("");

        if rule_comment == comment {
            let n = counter.ok_or_else(|| FwError::Parse {
                what: "nft json",
                message: format!("drop rule {comment:?} has no counter in family {family}"),
            })?;
            by_comment = Some(by_comment.unwrap_or(0).saturating_add(n));
        }
        if is_drop && let Some(n) = counter {
            by_drop = Some(by_drop.unwrap_or(0).saturating_add(n));
        }
    }

    if let Some(n) = by_comment {
        return Ok(n);
    }
    if let Some(n) = by_drop {
        return Ok(n);
    }
    Err(FwError::Parse {
        what: "nft json",
        message: format!("no drop rule with a counter found in table {family} {TABLE}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_IP: &str = r#"{"nftables":[
        {"metainfo":{"version":"1.1.7","json_schema_version":1}},
        {"table":{"family":"ip","name":"thelooper","handle":1}},
        {"chain":{"family":"ip","table":"thelooper","name":"filter_out","handle":4,"type":"filter","hook":"output","prio":0,"policy":"drop"}},
        {"rule":{"family":"ip","table":"thelooper","chain":"filter_out","handle":5,"comment":"to-lo","expr":[{"counter":{"packets":100,"bytes":9000}},{"accept":null}]}},
        {"rule":{"family":"ip","table":"thelooper","chain":"filter_out","handle":9,"comment":"blocked-ipv4","expr":[{"counter":{"packets":7,"bytes":420}},{"drop":null}]}}
    ]}"#;

    const SAMPLE_IP6: &str = r#"{"nftables":[
        {"metainfo":{"version":"1.1.7","json_schema_version":1}},
        {"table":{"family":"ip6","name":"thelooper","handle":2}},
        {"rule":{"family":"ip6","table":"thelooper","chain":"filter_out6","handle":4,"comment":"blocked-ipv6","expr":[{"counter":{"packets":3,"bytes":180}},{"drop":null}]}}
    ]}"#;

    #[test]
    fn parses_drop_counter_by_comment() {
        assert_eq!(
            parse_blocked_packets(SAMPLE_IP, "ip", COMMENT_BLOCKED_V4).unwrap(),
            7
        );
        assert_eq!(
            parse_blocked_packets(SAMPLE_IP6, "ip6", COMMENT_BLOCKED_V6).unwrap(),
            3
        );
    }

    #[test]
    fn ignores_other_families_and_accept_counters() {
        // ip family parser must not pick up the accept rule's 100 packets.
        let n = parse_blocked_packets(SAMPLE_IP, "ip", COMMENT_BLOCKED_V4).unwrap();
        assert_eq!(n, 7);
        // Looking for the v6 comment in v4 JSON finds nothing; falls back to drop (7).
        assert_eq!(
            parse_blocked_packets(SAMPLE_IP, "ip", COMMENT_BLOCKED_V6).unwrap(),
            7
        );
        // Wrong family → error.
        assert!(parse_blocked_packets(SAMPLE_IP, "ip6", COMMENT_BLOCKED_V6).is_err());
    }

    #[test]
    fn falls_back_to_drop_verdict_without_comment() {
        let json = r#"{"nftables":[
            {"rule":{"family":"ip","table":"thelooper","chain":"filter_out","expr":[{"counter":{"packets":11,"bytes":1}},{"drop":null}]}}
        ]}"#;
        assert_eq!(
            parse_blocked_packets(json, "ip", COMMENT_BLOCKED_V4).unwrap(),
            11
        );
    }

    #[test]
    fn rejects_garbage_and_empty_tables() {
        assert!(parse_blocked_packets("not json", "ip", COMMENT_BLOCKED_V4).is_err());
        assert!(parse_blocked_packets(r#"{"foo":1}"#, "ip", COMMENT_BLOCKED_V4).is_err());
        assert!(parse_blocked_packets(r#"{"nftables":[]}"#, "ip", COMMENT_BLOCKED_V4).is_err());
        // Drop rule without any counter: cannot report a packet count.
        let no_counter =
            r#"{"nftables":[{"rule":{"family":"ip","table":"thelooper","expr":[{"drop":null}]}}]}"#;
        assert!(parse_blocked_packets(no_counter, "ip", COMMENT_BLOCKED_V4).is_err());
    }

    #[test]
    fn comment_rule_without_counter_is_an_error() {
        let json = r#"{"nftables":[{"rule":{"family":"ip","table":"thelooper","comment":"blocked-ipv4","expr":[{"drop":null}]}}]}"#;
        assert!(parse_blocked_packets(json, "ip", COMMENT_BLOCKED_V4).is_err());
    }

    #[test]
    fn unsupported_family_rejected_by_wrapper() {
        // Compile-time check that the async API exists; runtime check is in
        // the tokio test below.
        let _ = Nft::new();
    }

    #[tokio::test]
    async fn missing_binary_is_reported_as_tool_missing() {
        let nft = Nft::with_bin("/nonexistent/definitely-not-nft");
        let err = nft.apply("table ip x {}").await.unwrap_err();
        match err {
            FwError::ToolMissing { tool, .. } => assert_eq!(tool, "nft"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn invalid_family_is_rejected_without_spawning() {
        let nft = Nft::new();
        assert!(nft.has_table("inet").await.is_err());
    }
}
