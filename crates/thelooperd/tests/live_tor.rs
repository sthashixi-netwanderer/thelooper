#![cfg(target_os = "linux")]
//! Live tests that exercise the real `tor` binary and the network.
//!
//! Ignored by default:
//!   cargo test -p thelooperd --test live_tor -- --ignored --nocapture
//!
//! These tests run Tor as the invoking (unprivileged) user on high ports, so
//! they need no root and never touch the system firewall.

use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use thelooperd::tor::bootstrap::TorEvent;
use thelooperd::tor::control::TorControl;
use thelooperd::tor::supervisor::{
    GEOIP_FILE, GEOIP6_FILE, TOR_BIN, TorLaunch, TorPorts, TorProcess,
};
use tokio::sync::mpsc;

fn live_launch(dir: &TempDir) -> TorLaunch {
    let root = dir.path();
    TorLaunch {
        bin: PathBuf::from(TOR_BIN),
        torrc_path: root.join("run/torrc"),
        runtime_dir: root.join("tor-run"),
        control_socket: root.join("tor-run/control.sock"),
        data_dir: root.join("tor-data"),
        pid_file: root.join("run/tor.pid"),
        geoip_file: PathBuf::from(GEOIP_FILE),
        geoip6_file: PathBuf::from(GEOIP6_FILE),
        ports: TorPorts {
            socks_port: 29055,
            trans_port: 29040,
            dns_port: 29053,
        },
        user: None,
    }
}

#[tokio::test]
#[ignore = "live: needs network and /usr/bin/tor"]
async fn real_tor_bootstraps_through_our_control_client() {
    let dir = TempDir::new().unwrap();
    let launch = live_launch(&dir);
    let socket = launch.control_socket.clone();
    let mut proc = TorProcess::new(launch);
    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    // Drain logs, keeping the last few lines for diagnostics.
    tokio::spawn(async move {
        let mut tail = Vec::new();
        while let Some(line) = log_rx.recv().await {
            tail.push(line);
            if tail.len() > 20 {
                tail.remove(0);
            }
        }
        eprintln!("tor log tail: {tail:#?}");
    });

    let pid = proc.start(None, log_tx).await.unwrap();
    assert!(pid > 1);
    assert!(proc.launch().pid_file.exists());

    // Wait for the control socket to appear.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if socket.exists() {
            break;
        }
        if let Some(status) = proc.try_wait().unwrap() {
            panic!("tor exited early with {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for control socket"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let control = loop {
        match TorControl::connect(&socket).await {
            Ok(c) => break c,
            Err(e) => {
                assert!(Instant::now() < deadline, "control connect failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let mut events = control.subscribe();

    // Track bootstrap events while polling until circuit-established.
    let mut saw_bootstrap_event = false;
    let connected = loop {
        match events.try_recv() {
            Ok(TorEvent::Bootstrap { .. }) => saw_bootstrap_event = true,
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                panic!("event stream closed")
            }
        }
        let phase = control.bootstrap_phase().await.unwrap();
        let est = control.circuit_established().await.unwrap();
        eprintln!(
            "bootstrap progress={} tag={} established={est}",
            phase.progress, phase.tag
        );
        if phase.progress >= 100 && est {
            break true;
        }
        assert!(Instant::now() < deadline, "timed out bootstrapping");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert!(connected);

    let (read, written) = control.traffic().await.unwrap();
    eprintln!("traffic read={read} written={written}");
    assert!(read > 0 && written > 0);

    // Exit info may lag until a usable circuit exists; poll briefly.
    let mut exit = None;
    for _ in 0..40 {
        match control.exit_info().await.unwrap() {
            Some(info) => {
                exit = Some(info);
                break;
            }
            None => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
    let exit = exit.expect("no usable exit circuit found");
    eprintln!("exit: {exit:?}");
    assert_eq!(exit.fingerprint.len(), 40);
    assert!(!exit.nickname.is_empty());
    assert!(!exit.hops.is_empty());
    assert!(
        exit.ip.is_some(),
        "ns/id lookup should give an IPv4 address"
    );
    if let Some(cc) = &exit.country {
        assert_eq!(cc.len(), 2);
    }

    control.newnym().await.unwrap();
    control.shutdown().await.ok();

    proc.stop().await.unwrap();
    assert!(
        !socket.exists(),
        "stop must remove the stale control socket"
    );
    assert!(
        !proc.launch().pid_file.exists(),
        "stop must remove the pid file"
    );
    eprintln!("Observed a bootstrap event: {saw_bootstrap_event}");
}
