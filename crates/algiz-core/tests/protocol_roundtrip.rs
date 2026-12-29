//! Protocol round-trip test: a fake daemon on a temporary Unix socket
//! speaking NDJSON, exercised through algiz-core's client. Verifies the
//! wire format end-to-end without root.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::time::Duration;

use algiz_core::client::send_request;
use algiz_core::protocol::{Request, Response};

#[test]
fn request_response_round_trip() {
    let dir = std::env::temp_dir().join(format!("algiz-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("test.sock");
    let _ = std::fs::remove_file(&sock);

    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request: Request = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(
            request,
            Request::SandboxSet {
                name: "research-agent".into(),
                on: true
            }
        );
        let response = Response::ok(serde_json::json!({"on": true, "pfEnabled": true}));
        let mut stream = reader.into_inner();
        stream.write_all(response.to_line().as_bytes()).unwrap();
    });

    let response = send_request(
        sock.to_str().unwrap(),
        &Request::SandboxSet {
            name: "research-agent".into(),
            on: true,
        },
        Duration::from_secs(5),
    )
    .unwrap();
    server.join().unwrap();

    assert!(response.ok);
    assert_eq!(response.data.unwrap()["pfEnabled"], true);

    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn error_response_round_trip() {
    let dir = std::env::temp_dir().join(format!("algiz-test-err-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("test.sock");
    let _ = std::fs::remove_file(&sock);

    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response = Response::err("permission denied: peer uid 501 is not the owner");
        let mut stream = reader.into_inner();
        stream.write_all(response.to_line().as_bytes()).unwrap();
    });

    let response = send_request(
        sock.to_str().unwrap(),
        &Request::Ping,
        Duration::from_secs(5),
    )
    .unwrap();
    server.join().unwrap();

    assert!(!response.ok);
    assert_eq!(
        response.error.as_deref(),
        Some("permission denied: peer uid 501 is not the owner")
    );

    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn connect_to_missing_socket_is_a_clean_error() {
    let result = send_request(
        "/tmp/algiz-definitely-not-here.sock",
        &Request::Ping,
        Duration::from_secs(2),
    );
    assert!(result.is_err());
    let message = result.unwrap_err();
    assert!(message.contains("is algizd running"), "got: {message}");
}
