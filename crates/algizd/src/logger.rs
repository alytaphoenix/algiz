//! Append-only logger for the daemon's two log files (algizd.log,
//! audit.log) — shape ported from aegir's FileLogger. Writes are serialized
//! on one mutex, each line prefixed with an ISO8601 timestamp. Logging must
//! never crash the daemon, so all errors are swallowed.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Arc, Mutex};

use algiz_core::paths;

use crate::fsutil;

/// Cheap to clone: all clones share the same underlying log files.
#[derive(Clone)]
pub struct Logger {
    inner: Arc<Mutex<LoggerInner>>,
}

struct LoggerInner {
    daemon: Option<File>,
    audit: Option<File>,
}

impl Logger {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LoggerInner {
                daemon: None,
                audit: None,
            })),
        }
    }

    /// Create /var/log/algiz (root:admin 0750) if it doesn't exist.
    pub fn setup(&self) {
        let mut inner = self.inner.lock().unwrap();
        ensure_log_dir();
        inner.daemon = open_log(paths::DAEMON_LOG);
        inner.audit = open_log(paths::AUDIT_LOG);
    }

    pub fn daemon(&self, message: &str) {
        let mut inner = self.inner.lock().unwrap();
        ensure_log_dir();
        if inner.daemon.is_none() {
            inner.daemon = open_log(paths::DAEMON_LOG);
        }
        if let Some(f) = inner.daemon.as_mut() {
            let _ = writeln!(f, "{} {}", iso8601_now(), message);
            let _ = f.flush();
        }
    }

    /// Audit line: ISO8601 timestamp (added here), peer uid, command,
    /// ok/error, plus an optional detail string.
    pub fn audit(&self, peer_uid: u32, cmd: &str, ok: bool, detail: &str) {
        let mut line = format!("uid={peer_uid} cmd={cmd} ok={ok}");
        if !detail.is_empty() {
            line.push_str(&format!(" detail={detail}"));
        }
        let mut inner = self.inner.lock().unwrap();
        ensure_log_dir();
        if inner.audit.is_none() {
            inner.audit = open_log(paths::AUDIT_LOG);
        }
        if let Some(f) = inner.audit.as_mut() {
            let _ = writeln!(f, "{} {}", iso8601_now(), line);
            let _ = f.flush();
        }
    }
}

fn ensure_log_dir() {
    if !std::path::Path::new(paths::LOG_DIR).exists() {
        let _ = std::fs::create_dir_all(paths::LOG_DIR);
        // root:admin 0750 — the owning user (admin group) reads logs
        // without sudo while no sandbox is active; world gets nothing.
        // Activation tightens this to root:wheel 0700.
        let _ = fsutil::chmod(paths::LOG_DIR, 0o750);
        fsutil::chown_root_admin(paths::LOG_DIR);
    }
}

fn open_log(path: &str) -> Option<File> {
    if !std::path::Path::new(path).exists() {
        let _ = File::create(path);
        let _ = fsutil::chmod(path, 0o644);
        fsutil::chown_root_wheel(path);
    }
    OpenOptions::new().append(true).open(path).ok()
}

pub fn iso8601_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Iso8601::DEFAULT)
        .unwrap_or_default()
}

/// Format a SystemTime (e.g. a file mtime) as ISO8601.
pub fn iso8601_from(system_time: std::time::SystemTime) -> String {
    let dt: time::OffsetDateTime = system_time.into();
    dt.format(&time::format_description::well_known::Iso8601::DEFAULT)
        .unwrap_or_default()
}
