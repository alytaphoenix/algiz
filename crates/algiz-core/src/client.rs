//! Unix socket client for the algiz daemon (shape ported from AegirCore's
//! SocketClient): connect, write one NDJSON request line, read one response
//! line, close. Used by the CLI; the daemon side lives in algizd.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crate::protocol::{Request, Response};

/// Send one request to the daemon socket at `path` and read the response.
///
/// Timeouts apply to connect, write, and read so a wedged daemon cannot
/// hang the CLI forever.
pub fn send_request(
    path: &str,
    request: &Request,
    timeout: Duration,
) -> Result<Response, String> {
    let line = serde_json::to_string(request).map_err(|e| e.to_string())? + "\n";

    let mut stream = UnixStream::connect(path)
        .map_err(|e| format!("cannot connect to {path}: {e} (is algizd running?)"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;

    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("write to {path} failed: {e}"))?;

    // One response line, bounded at 4 MiB (stats payloads with many rule
    // counters can be large but nowhere near this).
    let reader = BufReader::new(stream);
    let mut response_line = String::new();
    let n = reader
        .take(4 * 1024 * 1024)
        .read_line(&mut response_line)
        .map_err(|e| format!("read from {path} failed: {e}"))?;
    if n == 0 {
        return Err(format!("{path}: daemon closed the connection without a response"));
    }
    serde_json::from_str(response_line.trim())
        .map_err(|e| format!("undecodable response from {path}: {e}"))
}

/// Convenience: send and unwrap the ok/data or return the daemon's error.
pub fn call(
    path: &str,
    request: &Request,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let response = send_request(path, request, timeout)?;
    if response.ok {
        Ok(response.data.unwrap_or(serde_json::Value::Null))
    } else {
        Err(response.error.unwrap_or_else(|| "unknown daemon error".into()))
    }
}
