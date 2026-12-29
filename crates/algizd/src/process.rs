//! Subprocess running for the daemon — shape ported from aegir's
//! ProcessUtils: capture stdout/stderr with both pipes drained concurrently
//! (so a chatty child cannot deadlock on a full pipe buffer), with a
//! timeout that terminates then SIGKILLs the child.
//!
//! Hardening lessons (found in the field):
//! - The child is put in its **own process group** and the timeout kill
//!   uses `killpg`, so killing `sudo` also kills the probe it spawned.
//!   Killing only the direct child leaves grandchildren holding the output
//!   pipes open, which used to hang the reader-thread joins forever.
//! - Reader-thread joins are **bounded**: even if something escapes the
//!   process group and keeps a pipe open, the caller waits at most
//!   `JOIN_TIMEOUT` per pipe instead of hanging forever.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long to wait for a reader thread after the child is gone before
/// abandoning it (a detached thread that finishes late is harmless).
const JOIN_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ProcessResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ProcessResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }

    /// Best single string describing a failure.
    pub fn error_output(&self) -> String {
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            self.stdout.trim().to_string()
        } else {
            stderr.to_string()
        }
    }
}

/// Run an executable, capturing stdout/stderr, with an optional timeout.
pub fn run(executable: &str, args: &[&str], timeout: Option<Duration>) -> ProcessResult {
    run_with_env(executable, args, timeout, &[])
}

/// Same as [`run`], with extra environment variables.
pub fn run_with_env(
    executable: &str,
    args: &[&str],
    timeout: Option<Duration>,
    env: &[(&str, &str)],
) -> ProcessResult {
    let mut command = Command::new(executable);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    // Own process group: the timeout kill (killpg) then reaches
    // grandchildren like `sudo` -> probe, so no survivor holds the pipes.
    command.process_group(0);

    spawn_and_collect(command, timeout)
}

/// Run with a scrubbed environment (fixed PATH only) — used for profile
/// setup/teardown scripts, which are admin code and must not inherit the
/// daemon's environment.
pub fn run_scrubbed(executable: &str, args: &[&str], timeout: Option<Duration>) -> ProcessResult {
    let mut command = Command::new(executable);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.process_group(0);

    spawn_and_collect(command, timeout)
}

/// Run a pre-built Command (e.g. one with uid/gid dropped via CommandExt)
/// through the same capture/timeout/killpg machinery as [`run`].
pub fn run_command(command: Command, timeout: Option<Duration>) -> ProcessResult {
    spawn_and_collect(command, timeout)
}

fn spawn_and_collect(mut command: Command, timeout: Option<Duration>) -> ProcessResult {
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProcessResult {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("launch failed: {e}"),
            }
        }
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || read_all(out_pipe));
    let err_thread = std::thread::spawn(move || read_all(err_pipe));

    let status = wait_with_timeout(&mut child, timeout);
    let out = join_bounded(out_thread);
    let err = join_bounded(err_thread);

    ProcessResult {
        exit_code: status.and_then(|s| s.code()).unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    }
}

fn read_all<R: Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut p) = pipe {
        let _ = p.read_to_end(&mut buf);
    }
    buf
}

/// Join a reader thread with a bound: if the pipe somehow stays open
/// (a grandchild that escaped the process group), wait at most
/// JOIN_TIMEOUT and abandon the thread rather than hanging the handler.
fn join_bounded(handle: std::thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(handle.join().unwrap_or_default());
    });
    rx.recv_timeout(JOIN_TIMEOUT).unwrap_or_default()
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Option<Duration>,
) -> Option<std::process::ExitStatus> {
    match timeout {
        None => child.wait().ok(),
        Some(limit) => {
            let start = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => return Some(status),
                    Ok(None) => {}
                    Err(_) => kill_group(child),
                }
                if start.elapsed() > limit {
                    kill_group(child);
                    std::thread::sleep(Duration::from_millis(200));
                    // Reap; bounded retries so a wedged child cannot hang
                    // the daemon forever.
                    for _ in 0..20 {
                        match child.try_wait() {
                            Ok(Some(status)) => return Some(status),
                            _ => std::thread::sleep(Duration::from_millis(50)),
                        }
                    }
                    return child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// SIGKILL the child's whole process group (the child leads its own group
/// thanks to process_group(0)), so grandchildren die with it.
fn kill_group(child: &mut std::process::Child) {
    // SAFETY: killpg with a positive pgid and SIGKILL; the pgid equals the
    // child's pid because it leads its own process group.
    unsafe {
        libc::killpg(child.id() as i32, libc::SIGKILL);
    }
    let _ = child.kill();
}
