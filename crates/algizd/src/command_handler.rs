//! Command handler: reads one NDJSON request from an accepted connection,
//! authenticates the peer, dispatches the command, and writes one NDJSON
//! response line — shape ported from aegir's CommandHandler.
//!
//! Auth policy:
//! - stats.sock answers only stats-safe commands (`ping`, `stats`,
//!   `profiles.list`).
//! - control.sock answers everything; mutating commands additionally
//!   require the peer uid (via `getpeereid`) to be 0 or the owner uid from
//!   /var/db/algiz/owner.
//! - Mutating commands are serialized on one mutex so pf and state can't
//!   race; every command — allowed or denied — is audit-logged with the
//!   peer uid.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use algiz_core::protocol::{Request, Response, parse_request};
use serde_json::{Value, json};

use crate::context::DaemonContext;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    Stats,
    Control,
}

pub struct CommandHandler {
    ctx: Arc<DaemonContext>,
    /// Mutating commands are serialized here so pf and state can't race.
    mutation_lock: Mutex<()>,
}

impl CommandHandler {
    pub fn new(ctx: Arc<DaemonContext>) -> Self {
        Self {
            ctx,
            mutation_lock: Mutex::new(()),
        }
    }

    pub fn handle_connection(&self, stream: UnixStream, kind: SocketKind) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let (peer_uid, has_peer) = peer_credentials(&stream);

        let line = match read_request_line(&stream) {
            Some(line) => line,
            None => {
                let _ = write_response(&stream, &Response::err("no request received"));
                return;
            }
        };

        let request = match parse_request(&line) {
            Ok(r) => r,
            Err(e) => {
                self.ctx
                    .logger
                    .audit(peer_uid, "unknown", false, &format!("undecodable request: {e}"));
                let _ = write_response(&stream, &Response::err(format!("invalid request: {e}")));
                return;
            }
        };

        let response = self.process(&request, peer_uid, has_peer, kind);
        let _ = write_response(&stream, &response);
    }

    fn process(
        &self,
        request: &Request,
        peer_uid: u32,
        has_peer: bool,
        kind: SocketKind,
    ) -> Response {
        let cmd = cmd_name(request);

        // The stats socket only answers stats-safe commands.
        if kind == SocketKind::Stats && !request.is_stats_socket_command() {
            self.ctx.logger.audit(
                peer_uid,
                cmd,
                false,
                "rejected on stats socket",
            );
            return Response::err(format!(
                "command '{cmd}' is not allowed on the stats socket"
            ));
        }

        // Mutating commands on the control socket require root or the owner.
        if kind == SocketKind::Control && request.is_mutating() {
            if !has_peer {
                self.ctx
                    .logger
                    .audit(peer_uid, cmd, false, "getpeereid failed");
                return Response::err(
                    "could not determine peer credentials (getpeereid failed)",
                );
            }
            let owner = self.ctx.owner_uid();
            if peer_uid != 0 && Some(peer_uid) != owner {
                self.ctx.logger.audit(
                    peer_uid,
                    cmd,
                    false,
                    "peer is neither root nor the owner",
                );
                return Response::err(format!(
                    "permission denied: peer uid {peer_uid} is not the owner"
                ));
            }
        }

        // Serialize mutating commands; stats may run concurrently.
        let result = if request.is_mutating() {
            let _guard = self.mutation_lock.lock().unwrap();
            self.dispatch(request)
        } else {
            self.dispatch(request)
        };

        match result {
            Ok(data) => {
                self.ctx.logger.audit(peer_uid, cmd, true, "");
                Response::ok(data)
            }
            Err(e) => {
                self.ctx.logger.audit(peer_uid, cmd, false, &e);
                Response::err(e)
            }
        }
    }

    fn dispatch(&self, request: &Request) -> Result<Value, String> {
        match request {
            Request::Ping => Ok(json!({
                "version": algiz_core::ALGIZ_VERSION,
                "uptimeSeconds": self.ctx.uptime_seconds(),
            })),
            Request::Stats => self.ctx.stats.build_stats(),
            Request::ProfilesList => {
                let summaries = self
                    .ctx
                    .profiles
                    .summaries(&self.ctx.state, &self.ctx.accounts);
                Ok(json!({ "profiles": summaries }))
            }
            Request::ProfilePut { profile } => {
                let enrolled = self
                    .ctx
                    .profiles
                    .enroll(profile, &self.ctx.accounts, &self.ctx.state)?;
                // If the profile was already active, its rules changed —
                // regenerate the ruleset so the new egress policy applies.
                if self.ctx.state.snapshot().is_active(&enrolled.name) {
                    self.ctx.sandboxes.regenerate_and_reload()?;
                }
                Ok(json!({
                    "enrolled": enrolled.name,
                    "serviceUser": enrolled.service_user(),
                }))
            }
            Request::ProfileDelete { name } => {
                let warnings = self.ctx.profiles.remove(
                    name,
                    &self.ctx.accounts,
                    &self.ctx.state,
                    &self.ctx.sandboxes.worktrees,
                )?;
                Ok(json!({ "deleted": name, "warnings": warnings }))
            }
            Request::SandboxSet { name, on } => self.ctx.sandboxes.set(name, *on),
            Request::SandboxTest { name } => self.ctx.sandboxes.test(name),
            Request::SandboxExec { name, argv } => self.ctx.sandboxes.exec(name, argv),
            Request::WorktreeExport {
                name,
                message,
                into,
            } => self
                .ctx
                .sandboxes
                .export_worktree(name, message, into.as_deref()),
            Request::AgentProvision { name } => self.ctx.sandboxes.provision_agent(name),
            Request::AgentInstallPi { prefix } => self.ctx.sandboxes.install_pi_agent(prefix),
        }
    }
}

/// The wire name of a command (for audit logs).
fn cmd_name(request: &Request) -> &'static str {
    match request {
        Request::Ping => "ping",
        Request::Stats => "stats",
        Request::ProfilesList => "profiles.list",
        Request::ProfilePut { .. } => "profile.put",
        Request::ProfileDelete { .. } => "profile.delete",
        Request::SandboxSet { .. } => "sandbox.set",
        Request::SandboxTest { .. } => "sandbox.test",
        Request::SandboxExec { .. } => "sandbox.exec",
        Request::WorktreeExport { .. } => "worktree.export",
        Request::AgentProvision { .. } => "agent.provision",
        Request::AgentInstallPi { .. } => "agent.install-pi",
    }
}

/// Peer credentials via getpeereid(2).
fn peer_credentials(stream: &UnixStream) -> (u32, bool) {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: fd is a valid open socket; the pointers are valid for writes.
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    (euid, rc == 0)
}

/// Read a single NDJSON line (up to 64 KiB), without the newline.
fn read_request_line(stream: &UnixStream) -> Option<String> {
    let reader = BufReader::new(stream);
    let mut line = String::new();
    match reader.take(64 * 1024).read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line.trim_end_matches('\n').to_string()),
        Err(_) => None,
    }
}

fn write_response(stream: &UnixStream, response: &Response) -> std::io::Result<()> {
    // If encoding ever fails, fall back to a plain error line — never
    // close the connection without writing anything (clients read that as
    // "empty response").
    let line = response.to_line();
    let mut stream = stream;
    stream.write_all(line.as_bytes())
}
