//! Conntrack flushing via the `conntrack` binary (conntrack-tools).
//!
//! Why this exists: nftables NAT rules are only consulted for the *first*
//! packet of a connection. A TCP flow opened before the firewall was armed
//! keeps its conntrack entry and would continue to egress directly, bypassing
//! Tor. Flushing conntrack immediately after installing the rules closes that
//! leak window. If the tool is missing, connecting must fail rather than
//! silently leaving pre-existing flows alive.

use super::FwError;
use super::nft::{run_tool, stderr_of};
use std::path::{Path, PathBuf};

/// Default location of the conntrack binary.
pub const CONNTRACK_BIN: &str = "/usr/bin/conntrack";

#[derive(Clone, Debug)]
pub struct Conntrack {
    bin: PathBuf,
}

impl Default for Conntrack {
    fn default() -> Self {
        Self::new()
    }
}

impl Conntrack {
    pub fn new() -> Self {
        Self {
            bin: PathBuf::from(CONNTRACK_BIN),
        }
    }

    pub fn with_bin(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Flush (delete) every entry in the conntrack table.
    pub async fn flush(&self) -> Result<(), FwError> {
        let out = run_tool(&self.bin, "conntrack", &["-F"], None).await?;
        if out.status.success() {
            Ok(())
        } else {
            Err(FwError::Command {
                tool: "conntrack",
                message: format!("conntrack -F failed ({}): {}", out.status, stderr_of(&out)),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_binary_is_reported_as_tool_missing() {
        let ct = Conntrack::with_bin("/nonexistent/definitely-not-conntrack");
        match ct.flush().await.unwrap_err() {
            FwError::ToolMissing { tool, .. } => assert_eq!(tool, "conntrack"),
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
