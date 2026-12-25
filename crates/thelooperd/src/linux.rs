//! `thelooperd` — privileged TheLooper daemon.
//!
//! Subcommands:
//! * `run` — start the daemon (production requires root; `--dev-uid` runs
//!   unprivileged against a temporary runtime directory for development/tests).
//! * `cleanup` — emergency cleanup: delete firewall tables, stop stale Tor,
//!   remove persisted state.
//! * `fw-selftest` — arm the default ruleset, check counters, remove it.
//! * `tor-selftest` — start an unprivileged Tor on alternate ports and verify
//!   bootstrap/exit lookup/NewIdentity through our control client.

#[path = "install.rs"]
mod install;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use thelooperd::daemon::{self, DaemonConfig, DaemonPaths};
use thelooperd::fw::Firewall;
use thelooperd::ipc::AuthPolicy;
use thelooperd::tor::current_uid;
use thelooperd::tor::supervisor::TorPorts;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "thelooperd", version, about = "TheLooper privileged daemon")]
struct Cli {
    /// Log filter (e.g. info, debug, thelooperd=debug)
    #[arg(long, global = true, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Install the system service for the user authenticated by pkexec.
    Install,
    /// Run the daemon (normally started by systemd)
    Run(RunArgs),
    /// Emergency cleanup: delete tables, stop stale Tor, remove state
    Cleanup,
    /// Root-only firewall selftest (arm, inspect, remove)
    FwSelftest,
    /// Unprivileged Tor engine selftest (bootstrap on alternate ports)
    TorSelftest,
}

#[derive(Parser, Debug)]
struct RunArgs {
    /// Restrict the production socket to this desktop account and root.
    #[arg(long, value_parser = install::owner, conflicts_with = "dev_uid")]
    owner_uid: Option<u32>,
    /// Stay in the foreground (the daemon always does; accepted for service files)
    #[arg(long)]
    foreground: bool,
    /// Development mode: run unprivileged, drop no privileges, allow only own UID
    #[arg(long)]
    dev_uid: bool,
    /// Runtime directory (dev mode; tests)
    #[arg(long)]
    runtime_dir: Option<PathBuf>,
    /// Override settings file path
    #[arg(long)]
    config: Option<PathBuf>,
    /// Override control socket path
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Override tor binary path (dev/tests)
    #[arg(long)]
    tor_bin: Option<PathBuf>,
    /// Override nft binary path (dev/tests)
    #[arg(long)]
    nft_bin: Option<PathBuf>,
    /// Override conntrack binary path (dev/tests)
    #[arg(long)]
    conntrack_bin: Option<PathBuf>,
    /// Override curl binary path (dev/tests)
    #[arg(long)]
    curl_bin: Option<PathBuf>,
    /// Dev/test only: UID allowed to connect (overrides own UID)
    #[arg(long)]
    allow_uid: Option<u32>,
    #[arg(long, default_value_t = thelooper_proto::DEFAULT_SOCKS_PORT)]
    socks_port: u16,
    #[arg(long, default_value_t = thelooper_proto::DEFAULT_TRANS_PORT)]
    trans_port: u16,
    #[arg(long, default_value_t = thelooper_proto::DEFAULT_DNS_PORT)]
    dns_port: u16,
    /// Exit immediately after startup checks (test helper)
    #[arg(long, hide = true)]
    exit_after_start: bool,
}

fn init_logging(filter: &str) {
    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(filter))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    let mut int = signal(SignalKind::interrupt()).ok();
    tokio::select! {
        _ = term.recv() => {}
        _ = async {
            match int.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

fn build_dev_config(args: &RunArgs) -> Result<DaemonConfig, String> {
    let root = args
        .runtime_dir
        .clone()
        .ok_or_else(|| "--dev-uid requires --runtime-dir".to_string())?;
    let mut paths = DaemonPaths::dev(&root);
    if let Some(c) = &args.config {
        paths.config_path = c.clone();
    }
    if let Some(s) = &args.socket {
        paths.socket_path = s.clone();
    }
    if let Some(t) = &args.tor_bin {
        paths.tor_bin = t.clone();
    }
    let nft = args
        .nft_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("/usr/bin/nft"));
    let conntrack = args
        .conntrack_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("/usr/bin/conntrack"));
    let curl = args
        .curl_bin
        .clone()
        .unwrap_or_else(thelooperd::verify::default_curl);
    let own_uid = current_uid();
    Ok(DaemonConfig {
        paths,
        ports: TorPorts {
            socks_port: args.socks_port,
            trans_port: args.trans_port,
            dns_port: args.dns_port,
        },
        fw: Firewall::with_bins(nft, conntrack),
        tor_user: None,
        curl_bin: curl,
        auth: AuthPolicy::DevUid(args.allow_uid.unwrap_or(own_uid)),
        production: false,
    })
}

fn build_prod_config(args: &RunArgs) -> Result<DaemonConfig, String> {
    if current_uid() != 0 {
        return Err(
            "thelooperd run must be started as root (use --dev-uid for development)".into(),
        );
    }
    let mut cfg = DaemonConfig::production()?;
    if let Some(uid) = args.owner_uid {
        cfg.auth = AuthPolicy::Owner(uid);
    }
    if let Some(c) = &args.config {
        cfg.paths.config_path = c.clone();
    }
    if let Some(s) = &args.socket {
        cfg.paths.socket_path = s.clone();
    }
    cfg.ports = TorPorts {
        socks_port: args.socks_port,
        trans_port: args.trans_port,
        dns_port: args.dns_port,
    };
    Ok(cfg)
}

#[tokio::main]
pub async fn main() {
    let cli = Cli::parse();
    init_logging(&cli.log_level);
    let code = match run(cli).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("thelooperd: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Cmd::Install => install::run(),
        Cmd::Run(args) => {
            let cfg = if args.dev_uid {
                build_dev_config(&args)?
            } else {
                build_prod_config(&args)?
            };
            if args.exit_after_start {
                // Validate that the socket can be bound, then exit.
                let l = thelooperd::ipc::bind_authorized(&cfg.paths.socket_path, &cfg.auth)?;
                drop(l);
                let _ = std::fs::remove_file(&cfg.paths.socket_path);
                return Ok(());
            }
            tracing::info!(
                socket = %cfg.paths.socket_path.display(),
                dev = !cfg.production,
                "starting thelooperd"
            );
            if cfg.production
                && let Some(user) = &cfg.tor_user
            {
                tracing::info!(tor_user = %user.name, tor_uid = user.uid, "Tor privileges resolved");
            }
            let _ = args.foreground;
            let shutdown = async {
                tokio::select! {
                    _ = shutdown_signal() => {}
                    _ = tokio::time::sleep(Duration::from_secs(3600 * 24 * 365 * 50)) => {}
                }
            };
            daemon::run(cfg, shutdown).await
        }
        Cmd::Cleanup => {
            if current_uid() != 0 {
                return Err("cleanup must be run as root".into());
            }
            daemon::emergency_cleanup().await
        }
        Cmd::FwSelftest => {
            if current_uid() != 0 {
                return Err("fw-selftest must be run as root".into());
            }
            daemon::fw_selftest().await
        }
        Cmd::TorSelftest => daemon::tor_selftest().await,
    }
}
