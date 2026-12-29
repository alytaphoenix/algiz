//! Builds the `stats` payload — shape ported from aegir's StatsProvider.
//! Safe to call concurrently from multiple connection threads; all
//! subprocess calls are read-only.

use std::sync::Arc;
use std::time::Instant;

use algiz_core::paths;
use algiz_core::pfctl::parse_rule_stats;
use algiz_core::state::ProfileSummary;
use serde_json::{Value, json};

use crate::accounts::Accounts;
use crate::logger::iso8601_from;
use crate::process;
use crate::profile_store::ProfileStore;
use crate::state_store::StateStore;

pub struct StatsProvider {
    state: Arc<StateStore>,
    profiles: Arc<ProfileStore>,
    accounts: Arc<Accounts>,
    started: Instant,
}

impl StatsProvider {
    pub fn new(
        state: Arc<StateStore>,
        profiles: Arc<ProfileStore>,
        accounts: Arc<Accounts>,
        started: Instant,
    ) -> Self {
        Self {
            state,
            profiles,
            accounts,
            started,
        }
    }

    pub fn build_stats(&self) -> Result<Value, String> {
        let snapshot = self.state.snapshot();

        // ---- pf ----
        let info = process::run("/sbin/pfctl", &["-s", "info"], Some(std::time::Duration::from_secs(30)));
        let pf_enabled = info.stdout.contains("Status: Enabled");
        let rules_result = process::run(
            "/sbin/pfctl",
            &["-a", paths::PF_ANCHOR, "-v", "-s", "rules"],
            Some(std::time::Duration::from_secs(30)),
        );
        let rules = if rules_result.success() {
            parse_rule_stats(&rules_result.stdout)
        } else {
            Vec::new()
        };
        let anchor_loaded = rules_result.success() && !rules.is_empty();

        // ---- profiles ----
        let summaries: Vec<ProfileSummary> =
            self.profiles.summaries(&self.state, &self.accounts);

        // ---- sandbox processes ----
        let mut sandboxes = Vec::new();
        for record in &snapshot.active_sandboxes {
            let service_user = algiz_core::profile::service_user_name(&record.name);
            let binary_name = self
                .profiles
                .load(&record.name)
                .ok()
                .and_then(|p| {
                    std::path::Path::new(&p.program.binary)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                })
                .unwrap_or_default();
            let processes = self.sandbox_processes(&service_user, &binary_name);
            sandboxes.push(json!({
                "name": record.name,
                "serviceUser": service_user,
                "uid": record.uid,
                "processes": processes,
            }));
        }

        // ---- storage ----
        let sandboxes_bytes = du_sk(paths::SANDBOXES_DIR);

        // ---- logs ----
        let logs = self.logs_stats();

        Ok(json!({
            "daemonVersion": algiz_core::ALGIZ_VERSION,
            "uptimeSeconds": self.started.elapsed().as_secs(),
            "pf": {
                "enabled": pf_enabled,
                "enabledByUs": snapshot.pf_enabled_by_us,
                "anchorLoaded": anchor_loaded,
                "anchor": paths::PF_ANCHOR,
                "rules": rules,
            },
            "profiles": summaries,
            "sandboxes": sandboxes,
            "storage": { "sandboxesBytes": sandboxes_bytes },
            "logs": logs,
        }))
    }

    /// `ps -U <user> -o pid= -o %cpu= -o rss= -o etime= -o command=`;
    /// rss is reported in KB and converted to bytes. Only lines whose
    /// command matches the profile's binary count — the service user also
    /// owns other processes (per-uid agents etc.) that must not be
    /// reported as the sandboxed program.
    fn sandbox_processes(&self, service_user: &str, binary_name: &str) -> Vec<Value> {
        let result = process::run(
            "/bin/ps",
            &[
                "-U",
                service_user,
                "-o",
                "pid=",
                "-o",
                "%cpu=",
                "-o",
                "rss=",
                "-o",
                "etime=",
                "-o",
                "command=",
            ],
            Some(std::time::Duration::from_secs(30)),
        );
        if !result.success() {
            return Vec::new();
        }
        let mut processes = Vec::new();
        for raw_line in result.stdout.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }
            let (Ok(pid), Ok(cpu), Ok(rss_kb)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<f64>(),
                parts[2].parse::<u64>(),
            ) else {
                continue;
            };
            if !cpu.is_finite() {
                continue;
            }
            let etime = parts[3];
            let command = parts[4..].join(" ");
            if !binary_name.is_empty() && !command.contains(binary_name) {
                continue;
            }
            processes.push(json!({
                "pid": pid,
                "cpuPercent": cpu,
                "memBytes": rss_kb * 1024,
                "etime": etime,
                "command": command,
            }));
        }
        processes
    }

    fn logs_stats(&self) -> Value {
        use std::os::unix::fs::PermissionsExt;

        let mut readable_without_sudo = false;
        if let Ok(meta) = std::fs::metadata(paths::LOG_DIR) {
            readable_without_sudo = (meta.permissions().mode() & 0o077) != 0;
        }

        let mut files = Vec::new();
        if let Ok(entries) = std::fs::read_dir(paths::LOG_DIR) {
            let mut names: Vec<_> = entries.flatten().collect();
            names.sort_by_key(|e| e.file_name());
            for entry in names {
                let path = entry.path();
                if path.is_dir() {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                files.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "bytes": meta.len(),
                    "mtime": meta.modified().map(iso8601_from).ok(),
                }));
            }
        }
        json!({
            "dir": paths::LOG_DIR,
            "readableWithoutSudo": readable_without_sudo,
            "files": files,
        })
    }
}

/// `du -sk` on a path, converted from KB to bytes (0 if missing/error).
fn du_sk(path: &str) -> u64 {
    if !std::path::Path::new(path).exists() {
        return 0;
    }
    let result = process::run("/usr/bin/du", &["-sk", path], Some(std::time::Duration::from_secs(60)));
    if !result.success() {
        return 0;
    }
    result
        .stdout
        .split_whitespace()
        .next()
        .and_then(|t| t.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}
