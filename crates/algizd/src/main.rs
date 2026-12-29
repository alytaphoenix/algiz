//! `algizd` entry point (runs as root via launchd, com.algiz.daemon) —
//! shape ported from aegir's aegird main.swift.
//!
//! Rust's runtime ignores SIGPIPE by default, so a client that
//! disconnects before reading our response cannot take the daemon down
//! (write() returns EPIPE, which the response writer tolerates).

mod accounts;
mod agent;
mod command_handler;
mod context;
mod fsutil;
mod logger;
mod process;
mod profile_store;
mod sandbox_manager;
mod socket_server;
mod state_store;
mod stats_provider;
mod worktree;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use algiz_core::paths;
use algiz_core::ALGIZ_VERSION;

use accounts::Accounts;
use command_handler::{CommandHandler, SocketKind};
use context::DaemonContext;
use logger::Logger;
use profile_store::ProfileStore;
use sandbox_manager::SandboxManager;
use socket_server::SocketServer;
use state_store::StateStore;
use stats_provider::StatsProvider;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: i32) {
    // Async-signal-safe: only sets an atomic. The main loop does the
    // cleanup (unlinking socket files is not signal-handler-safe).
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn main() {
    let started = Instant::now();
    // Sane default umask: launchd may hand the daemon a restrictive umask,
    // which made git/cp create 0744 directories during worktree
    // materialization (no group/other execute — breaking traversal).
    // SAFETY: single-threaded at this point; umask is process-wide.
    unsafe { libc::umask(0o022) };
    let logger = Logger::new();
    logger.setup();

    // /var/run/algiz (root:wheel 0755) — recreated by the daemon at every
    // boot (launchd may clear /var/run).
    if let Err(e) = fsutil::ensure_dir(paths::RUN_DIR, 0o755, 0, 0) {
        logger.daemon(&format!("FATAL: cannot create {}: {e}", paths::RUN_DIR));
        std::process::exit(1);
    }

    let state = Arc::new(StateStore::load(logger.clone()));
    let accounts = Arc::new(Accounts::new(logger.clone()));
    let profiles = Arc::new(ProfileStore::new(logger.clone()));
    let sandboxes = Arc::new(SandboxManager::new(
        logger.clone(),
        Arc::clone(&state),
        Arc::clone(&profiles),
        Arc::clone(&accounts),
    ));
    let stats = Arc::new(StatsProvider::new(
        Arc::clone(&state),
        Arc::clone(&profiles),
        Arc::clone(&accounts),
        started,
    ));
    let ctx = Arc::new(DaemonContext {
        started,
        logger: logger.clone(),
        state: Arc::clone(&state),
        accounts,
        profiles,
        sandboxes: Arc::clone(&sandboxes),
        stats,
    });
    logger.daemon(&format!(
        "algizd {ALGIZ_VERSION} starting (pid {})",
        std::process::id()
    ));

    // If any sandbox was active when the daemon last ran, re-apply at
    // boot: the persisted state survives, the pf rules do not. Setup
    // scripts are not re-run at boot.
    for record in state.snapshot().active_sandboxes.clone() {
        logger.daemon(&format!(
            "persisted state says sandbox {} is ACTIVE — re-applying at boot",
            record.name
        ));
        if let Err(e) = sandboxes.activate(&record.name, false) {
            logger.daemon(&format!(
                "WARNING: failed to re-apply sandbox {} at boot: {e}",
                record.name
            ));
        }
    }

    // Start both socket accept loops.
    let handler = Arc::new(CommandHandler::new(Arc::clone(&ctx)));
    let stats_server = SocketServer::new(paths::STATS_SOCK, SocketKind::Stats, logger.clone());
    let control_server = SocketServer::new(paths::CONTROL_SOCK, SocketKind::Control, logger.clone());

    let stats_listener = match stats_server.bind() {
        Ok(l) => l,
        Err(e) => {
            logger.daemon(&format!("FATAL: stats socket setup failed: {e}"));
            std::process::exit(1);
        }
    };
    let control_listener = match control_server.bind() {
        Ok(l) => l,
        Err(e) => {
            logger.daemon(&format!("FATAL: control socket setup failed: {e}"));
            std::process::exit(1);
        }
    };

    {
        let server = SocketServer::new(paths::STATS_SOCK, SocketKind::Stats, logger.clone());
        let handler = Arc::clone(&handler);
        std::thread::spawn(move || server.accept_loop(stats_listener, handler));
    }
    {
        let server = SocketServer::new(paths::CONTROL_SOCK, SocketKind::Control, logger.clone());
        let handler = Arc::clone(&handler);
        std::thread::spawn(move || server.accept_loop(control_listener, handler));
    }
    logger.daemon(&format!(
        "listening on {} and {}",
        paths::STATS_SOCK,
        paths::CONTROL_SOCK
    ));

    // SIGTERM/SIGINT: remove the socket files and exit 0. The handler only
    // sets an atomic; this loop performs the cleanup.
    let handler: extern "C" fn(i32) = handle_signal;
    unsafe {
        libc::signal(libc::SIGTERM, handler as usize);
        libc::signal(libc::SIGINT, handler as usize);
    }
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    logger.daemon("received shutdown signal; removing sockets and exiting");
    socket_server::cleanup_sockets(&logger);
    std::process::exit(0);
}
