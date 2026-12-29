//! POSIX Unix domain socket server speaking NDJSON: one request line in,
//! one response line out, then close — shape ported from aegir's
//! SocketServer. The accept loop runs on its own thread and every accepted
//! connection is handled on its own thread. Transient accept errors are
//! logged and retried; only a bad listener fd is fatal.

use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::time::Duration;

use algiz_core::paths;

use crate::command_handler::{CommandHandler, SocketKind};
use crate::fsutil;
use crate::logger::Logger;

pub struct SocketServer {
    path: String,
    kind: SocketKind,
    logger: Logger,
}

impl SocketServer {
    pub fn new(path: &str, kind: SocketKind, logger: Logger) -> Self {
        Self {
            path: path.to_string(),
            kind,
            logger,
        }
    }

    /// Bind + listen. Unlinks any stale socket file first, then sets
    /// root:admin 0660 on the socket path (only root and admin-group users
    /// can connect at all).
    pub fn bind(&self) -> Result<UnixListener, String> {
        let _ = std::fs::remove_file(&self.path);
        let listener = UnixListener::bind(&self.path)
            .map_err(|e| format!("bind({}): {e}", self.path))?;
        fsutil::chmod(&self.path, 0o660).map_err(|e| format!("chmod({}): {e}", self.path))?;
        fsutil::chown_root_admin(&self.path);
        Ok(listener)
    }

    /// Run the accept loop (blocking; call on a dedicated thread).
    pub fn accept_loop(&self, listener: UnixListener, handler: Arc<CommandHandler>) {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let handler = Arc::clone(&handler);
                    let kind = self.kind;
                    std::thread::spawn(move || {
                        handler.handle_connection(stream, kind);
                    });
                }
                Err(e) => {
                    // Transient errors (EMFILE, ECONNABORTED, ENOMEM...)
                    // must not kill the accept loop — log, back off, retry.
                    self.logger.daemon(&format!(
                        "accept({}) failed: {e}; retrying",
                        self.path
                    ));
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

/// Remove both socket files (shutdown path).
pub fn cleanup_sockets(logger: &Logger) {
    for path in [paths::STATS_SOCK, paths::CONTROL_SOCK] {
        if std::fs::remove_file(path).is_ok() {
            logger.daemon(&format!("removed socket {path}"));
        }
    }
}
