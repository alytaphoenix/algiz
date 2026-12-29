//! Daemon `stats` payload types and parsing, shared by the frontends
//! (`algiz` CLI, `algiz-tui`, `algiz-gui`). The wire shape is defined by
//! algizd's StatsProvider; parsing is pure and unit-tested without a daemon.

use serde_json::Value;

use crate::client::call;
use crate::paths;
use crate::pfctl::RuleStat;
use crate::protocol::Request;
use crate::state::ProfileSummary;
use std::time::Duration;

/// Timeout for a stats-socket round trip.
pub const STATS_TIMEOUT: Duration = Duration::from_secs(5);

/// One active sandbox as reported in `stats.sandboxes`.
#[derive(Debug, Clone, Default)]
pub struct SandboxView {
    pub name: String,
    pub service_user: String,
    pub uid: u64,
    pub processes: usize,
}

/// Parsed `stats` payload.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub version: String,
    pub uptime_secs: u64,
    pub pf_enabled: bool,
    pub pf_enabled_by_us: bool,
    pub anchor_loaded: bool,
    pub anchor: String,
    pub rules: Vec<RuleStat>,
    pub profiles: Vec<ProfileSummary>,
    pub sandboxes: Vec<SandboxView>,
    pub storage_bytes: u64,
    pub logs_readable: bool,
}

/// Parse the daemon's `stats` payload. Tolerates missing fields (defaults)
/// so a newer daemon never breaks an older frontend; rejects non-objects.
pub fn parse_stats(v: &Value) -> Result<Stats, String> {
    if !v.is_object() {
        return Err("stats payload is not an object".into());
    }
    let pf = &v["pf"];
    let rules: Vec<RuleStat> = serde_json::from_value(pf["rules"].clone()).unwrap_or_default();
    let profiles: Vec<ProfileSummary> =
        serde_json::from_value(v["profiles"].clone()).unwrap_or_default();
    let sandboxes = v["sandboxes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|s| SandboxView {
                    name: s["name"].as_str().unwrap_or_default().to_string(),
                    service_user: s["serviceUser"].as_str().unwrap_or_default().to_string(),
                    uid: s["uid"].as_u64().unwrap_or(0),
                    processes: s["processes"].as_array().map(|p| p.len()).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Stats {
        version: v["daemonVersion"].as_str().unwrap_or("?").to_string(),
        uptime_secs: v["uptimeSeconds"].as_u64().unwrap_or(0),
        pf_enabled: pf["enabled"].as_bool().unwrap_or(false),
        pf_enabled_by_us: pf["enabledByUs"].as_bool().unwrap_or(false),
        anchor_loaded: pf["anchorLoaded"].as_bool().unwrap_or(false),
        anchor: pf["anchor"].as_str().unwrap_or(paths::PF_ANCHOR).to_string(),
        rules,
        profiles,
        sandboxes,
        storage_bytes: v["storage"]["sandboxesBytes"].as_u64().unwrap_or(0),
        logs_readable: v["logs"]["readableWithoutSudo"]
            .as_bool()
            .unwrap_or(false),
    })
}

/// Fetch and parse `stats` from the read-only stats socket.
pub fn fetch_stats() -> Result<Stats, String> {
    let v = call(paths::STATS_SOCK, &Request::Stats, STATS_TIMEOUT)?;
    parse_stats(&v)
}

/// Last `tail` lines of a log file.
pub fn read_tail(path: &str, tail: usize) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let start = lines.len().saturating_sub(tail);
    Ok(lines[start..].to_vec())
}

/// One frontend refresh: stats plus both log tails. Log read failures are
/// captured per file (logs are root-only while a sandbox is active) rather
/// than failing the whole snapshot.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub stats: Result<Stats, String>,
    pub activity: Result<Vec<String>, String>,
    pub daemon_log: Result<Vec<String>, String>,
}

pub const LOG_TAIL_LINES: usize = 400;

pub fn take_snapshot() -> Snapshot {
    Snapshot {
        stats: fetch_stats(),
        activity: read_tail(paths::AUDIT_LOG, LOG_TAIL_LINES),
        daemon_log: read_tail(paths::DAEMON_LOG, LOG_TAIL_LINES),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "daemonVersion": "0.1.0",
            "uptimeSeconds": 42,
            "pf": {
                "enabled": true,
                "enabledByUs": false,
                "anchorLoaded": true,
                "anchor": "com.algiz.sandboxes",
                "rules": [
                    {"rule": "block drop out proto tcp all", "evaluations": 10, "packets": 3, "bytes": 200},
                    {"rule": "pass out proto tcp all user = 501 flags S/SA keep state", "evaluations": 9, "packets": 7, "bytes": 900}
                ]
            },
            "profiles": [
                {
                    "name": "curl-test",
                    "description": "demo",
                    "service_user": "_algiz_curl_test",
                    "uid": 498,
                    "active": true,
                    "network_mode": "offline",
                    "egress_rules": 0,
                    "binary": "/usr/bin/curl"
                }
            ],
            "sandboxes": [
                {"name": "curl-test", "serviceUser": "_algiz_curl_test", "uid": 498, "processes": [{"pid": 1}, {"pid": 2}]}
            ],
            "storage": {"sandboxesBytes": 1234567},
            "logs": {"dir": "/var/log/algiz", "files": [], "readableWithoutSudo": false}
        })
    }

    #[test]
    fn parses_full_stats_payload() {
        let s = parse_stats(&sample()).expect("parses");
        assert_eq!(s.version, "0.1.0");
        assert_eq!(s.uptime_secs, 42);
        assert!(s.pf_enabled);
        assert!(s.anchor_loaded);
        assert_eq!(s.rules.len(), 2);
        assert_eq!(s.rules[0].packets, 3);
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].name, "curl-test");
        assert_eq!(s.profiles[0].uid, Some(498));
        assert!(s.profiles[0].active);
        assert_eq!(s.sandboxes.len(), 1);
        assert_eq!(s.sandboxes[0].processes, 2);
        assert_eq!(s.storage_bytes, 1234567);
        assert!(!s.logs_readable);
    }

    #[test]
    fn tolerates_missing_fields() {
        let s = parse_stats(&json!({"pf": {}, "profiles": [], "sandboxes": []})).expect("parses");
        assert_eq!(s.version, "?");
        assert!(!s.pf_enabled);
        assert!(s.profiles.is_empty());
        assert!(s.sandboxes.is_empty());
        assert_eq!(s.anchor, paths::PF_ANCHOR);
    }

    #[test]
    fn rejects_non_object() {
        assert!(parse_stats(&json!([1, 2, 3])).is_err());
    }
}
