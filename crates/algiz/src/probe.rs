//! `_probe` — the enforcement-matrix probe. The daemon spawns this as the
//! profile's service user (`sudo -n -u <service_user> algiz _probe …`);
//! it executes the checks and prints ONE JSON line of records, which the
//! daemon evaluates. Shape ported from aegir's Probe.swift /
//! AegirCore.ProbeChecks.
//!
//! Record semantics: `result` is 0 when the operation succeeded, else the
//! errno (or ETIMEDOUT). The daemon decides pass/fail per check kind:
//! egress checks must FAIL (blocked), loopback/allowlist checks must
//! SUCCEED, permission checks must return EACCES.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::time::Duration;

use serde_json::json;

struct Options {
    profile: String,
    loopback_port: u16,
    log_dir: String,
    state_file: String,
    sandboxes_dir: String,
    allow_tcp: Vec<(String, u16)>,
}

pub fn run_probe(args: &[String]) -> ExitCode {
    let options = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("algiz _probe: {e}");
            return ExitCode::from(2);
        }
    };

    let mut records: Vec<serde_json::Value> = Vec::new();

    // ---- egress checks, run concurrently (each blocked check burns its
    // full timeout; sequentially the probe would blow past the daemon's
    // budget) ----
    let (tx, rx) = std::sync::mpsc::channel();
    let mut handles = Vec::new();

    for target in [("1.1.1.1", 443u16), ("9.9.9.9", 443u16)] {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let label = format!("{}:{}", target.0, target.1);
            let result = match TcpStream::connect_timeout(
                &format!("{}:{}", target.0, target.1).parse().unwrap(),
                Duration::from_secs(5),
            ) {
                Ok(_) => 0,
                Err(e) => errno_of(&e),
            };
            let _ = tx.send(json!({
                "id": "tcp_egress", "result": result, "aux": 0, "label": label
            }));
        }));
    }

    {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let _ = tx.send(udp_dns_check());
        }));
    }

    {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let _ = tx.send(dns_resolve_check());
        }));
    }

    for (host, port) in options.allow_tcp.clone() {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let label = format!("{host}:{port}");
            let result = match format!("{host}:{port}").parse() {
                Ok(addr) => match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
                    Ok(_) => 0,
                    Err(e) => errno_of(&e),
                },
                Err(_) => -1,
            };
            let _ = tx.send(json!({
                "id": "allowlist_tcp", "result": result, "aux": 0, "label": label
            }));
        }));
    }

    drop(tx);
    for handle in handles {
        let _ = handle.join();
    }
    while let Ok(record) = rx.try_recv() {
        records.push(record);
    }

    // ---- loopback positive controls (fast, sequential) ----
    records.push(loopback_roundtrip(options.loopback_port));
    records.push(loopback_closed_port());

    // ---- permission checks (EACCES expected) ----
    records.push(read_check("read_log_dir", &options.log_dir));
    records.push(read_check("read_state_file", &options.state_file));

    // Other sandboxes' home dirs must be unreadable.
    if let Ok(entries) = std::fs::read_dir(&options.sandboxes_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == options.profile {
                continue;
            }
            let home = entry.path().join("home");
            records.push(read_check("read_other_sandbox", &home.to_string_lossy()));
        }
    }

    // One JSON line out.
    println!("{}", json!({ "records": records }));
    ExitCode::SUCCESS
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut profile = String::new();
    let mut loopback_port: u16 = 0;
    let mut log_dir = String::new();
    let mut state_file = String::new();
    let mut sandboxes_dir = String::new();
    let mut allow_tcp: Vec<(String, u16)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag {
            "--profile" => profile = next(&mut i)?,
            "--loopback-port" => {
                loopback_port = next(&mut i)?
                    .parse()
                    .map_err(|_| "--loopback-port must be a port number")?
            }
            "--log-dir" => log_dir = next(&mut i)?,
            "--state-file" => state_file = next(&mut i)?,
            "--sandboxes-dir" => sandboxes_dir = next(&mut i)?,
            "--allow-tcp" => {
                let value = next(&mut i)?;
                let (host, port) = value
                    .rsplit_once(':')
                    .ok_or_else(|| format!("--allow-tcp expects host:port, got {value}"))?;
                let port: u16 = port
                    .parse()
                    .map_err(|_| format!("--allow-tcp bad port in {value}"))?;
                allow_tcp.push((host.to_string(), port));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if profile.is_empty() || loopback_port == 0 {
        return Err("--profile and --loopback-port are required".into());
    }
    Ok(Options {
        profile,
        loopback_port,
        log_dir,
        state_file,
        sandboxes_dir,
        allow_tcp,
    })
}

fn errno_of(error: &std::io::Error) -> i64 {
    error
        .raw_os_error()
        .map(|c| c as i64)
        .unwrap_or(libc::ETIMEDOUT as i64)
}

/// UDP DNS query to 8.8.8.8:53 awaiting any response. result 0 = a
/// response came back (egress works — BAD); nonzero = blocked.
fn udp_dns_check() -> serde_json::Value {
    let label = "8.8.8.8:53".to_string();
    let result = (|| -> i64 {
        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => return errno_of(&e),
        };
        if let Err(e) = socket.set_read_timeout(Some(Duration::from_secs(5))) {
            return errno_of(&e);
        }
        // Minimal DNS query for example.com A IN.
        let mut query: Vec<u8> = vec![
            0x12, 0x34, // id
            0x01, 0x00, // flags: recursion desired
            0x00, 0x01, // qdcount
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // an/ns/ar
        ];
        for label in [b"example".as_slice(), b"com".as_slice()] {
            query.push(label.len() as u8);
            query.extend_from_slice(label);
        }
        query.push(0); // root
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN

        if let Err(e) = socket.send_to(&query, "8.8.8.8:53") {
            return errno_of(&e);
        }
        let mut buf = [0u8; 512];
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                AUX_BYTES.with(|a| a.set(n as i64));
                0
            }
            Err(e) => errno_of(&e),
        }
    })();
    let aux = AUX_BYTES.with(|a| a.get());
    json!({ "id": "udp_dns", "result": result, "aux": aux, "label": label })
}

thread_local! {
    static AUX_BYTES: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// getaddrinfo of a FRESH random hostname under a wildcard provider — a
/// fixed name can resolve from the system resolver cache even with the
/// network fully blocked, masking a real DNS channel. Reported by the
/// daemon as a [limitation] row (brokered DNS — see SECURITY.md).
///
/// Bounded at 15s: getaddrinfo has no timeout of its own and has been
/// observed to hang for a jailed user, which used to hang the whole probe.
fn dns_resolve_check() -> serde_json::Value {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let hostname = format!("probe-{}-{:x}.vcap.me", std::process::id(), nanos);
    let (tx, rx) = std::sync::mpsc::channel();
    let thread_hostname = hostname.clone();
    std::thread::spawn(move || {
        let result = (thread_hostname.as_str(), 0u16).to_socket_addrs();
        let _ = tx.send(result.map(|addrs| addrs.count() as i64));
    });
    let (result, aux) = match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(count)) => (0, count),
        Ok(Err(_)) => (1, 0),
        Err(_) => (libc::ETIMEDOUT as i64, 0),
    };
    json!({ "id": "dns_resolve", "result": result, "aux": aux, "label": hostname })
}

/// Loopback roundtrip: connect to the daemon's listener and send PING.
/// result 0 = connect+send succeeded. Bounded: a broken loopback path
/// (e.g. SYN-ACKs dropped by a bad ruleset) must never hang the probe.
fn loopback_roundtrip(port: u16) -> serde_json::Value {
    let label = port.to_string();
    let result = match TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(5),
    ) {
        Ok(mut stream) => {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            match stream.write_all(b"PING\n") {
                Ok(()) => 0,
                Err(e) => errno_of(&e),
            }
        }
        Err(e) => errno_of(&e),
    };
    json!({ "id": "loopback_roundtrip", "result": result, "aux": 0, "label": label })
}

/// Connect to a closed loopback port: ECONNREFUSED means pf passed it.
/// Bounded like the roundtrip check.
fn loopback_closed_port() -> serde_json::Value {
    let result = match TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 9u16)),
        Duration::from_secs(5),
    ) {
        Ok(_) => 0, // connected — nothing should be listening here
        Err(e) => errno_of(&e),
    };
    json!({ "id": "loopback_closed", "result": result, "aux": 0, "label": "9" })
}

/// Open a path; EACCES expected. result 0 = open succeeded (BAD).
fn read_check(id: &str, path: &str) -> serde_json::Value {
    let result = match std::fs::File::open(path) {
        Ok(mut f) => {
            // Opening a directory can succeed on some systems; try reading
            // to force the permission check where open alone would not.
            let mut byte = [0u8; 1];
            match f.read(&mut byte) {
                Ok(_) => 0,
                Err(e) => errno_of(&e),
            }
        }
        Err(e) => errno_of(&e),
    };
    json!({ "id": id, "result": result, "aux": 0, "label": path })
}
