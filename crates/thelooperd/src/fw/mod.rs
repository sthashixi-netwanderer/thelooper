//! Firewall subsystem: ruleset rendering plus thin wrappers around `nft` and
//! `conntrack`.
//!
//! All functions here are stateless; the daemon owns sequencing (arm rules →
//! flush conntrack → start Tor) so recovery and rollback stay explicit.

pub mod conntrack;
pub mod nft;
pub mod ruleset;

pub use conntrack::Conntrack;
pub use nft::{FwPresence, Nft};
pub use ruleset::{FwParams, render_ruleset};

use thiserror::Error;

fn locate(name: &str, exists: impl Fn(&str) -> bool) -> String {
    let sbin = format!("/usr/sbin/{name}");
    if exists(&sbin) {
        sbin
    } else {
        format!("/usr/bin/{name}")
    }
}

pub fn tool(name: &str) -> std::path::PathBuf {
    locate(name, |path| std::path::Path::new(path).is_file()).into()
}

#[test]
fn tool_lookup_supports_debian_sbin_and_arch_bin() {
    assert_eq!(locate("nft", |p| p == "/usr/sbin/nft"), "/usr/sbin/nft");
    assert_eq!(
        locate("conntrack", |p| p == "/usr/bin/conntrack"),
        "/usr/bin/conntrack"
    );
}

#[derive(Debug, Error)]
pub enum FwError {
    #[error("required tool `{tool}` not found at {path}")]
    ToolMissing { tool: &'static str, path: String },
    #[error("failed to execute {tool}: {source}")]
    Exec {
        tool: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{tool} failed: {message}")]
    Command { tool: &'static str, message: String },
    #[error("failed to parse {what}: {message}")]
    Parse { what: &'static str, message: String },
}

/// System firewall: owns the nftables tables `ip/ip6 thelooper` and the
/// conntrack flush. Cheap to clone (paths only).
#[derive(Clone, Debug)]
pub struct Firewall {
    pub nft: Nft,
    pub conntrack: Conntrack,
}

impl Default for Firewall {
    fn default() -> Self {
        Self::new()
    }
}

impl Firewall {
    /// Production firewall using the distribution's system binaries.
    pub fn new() -> Self {
        Self {
            nft: Nft::new(),
            conntrack: Conntrack::new(),
        }
    }

    /// Firewall with custom tool paths (tests / selftests).
    pub fn with_bins(
        nft_bin: impl Into<std::path::PathBuf>,
        conntrack_bin: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            nft: Nft::with_bin(nft_bin),
            conntrack: Conntrack::with_bin(conntrack_bin),
        }
    }

    /// Atomically install/replace the ruleset (arm the kill switch).
    pub async fn arm(&self, params: &FwParams) -> Result<(), FwError> {
        self.nft.apply(&render_ruleset(params)).await
    }

    /// Remove our tables. Idempotent.
    pub async fn disarm(&self) -> Result<(), FwError> {
        self.nft.remove().await
    }

    /// Alias for [`Firewall::disarm`].
    pub async fn remove(&self) -> Result<(), FwError> {
        self.disarm().await
    }

    /// Flush all conntrack entries so no pre-existing flow bypasses NAT.
    pub async fn flush_conntrack(&self) -> Result<(), FwError> {
        self.conntrack.flush().await
    }

    pub async fn presence(&self) -> Result<FwPresence, FwError> {
        self.nft.presence().await
    }

    pub async fn blocked_packets(&self) -> Result<u64, FwError> {
        self.nft.blocked_packets().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_is_send_sync_clone() {
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<Firewall>();
    }
}
