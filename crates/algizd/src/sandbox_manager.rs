//! Sandbox manager: owns the pf anchor `com.algiz.sandboxes`, activation /
//! deactivation of per-profile sandboxes, ruleset regeneration, the
//! enforcement test matrix, and daemon-mediated exec — shape ported from
//! aegir's JailManager (anchor-declared check, pf reference counting with
//! rollback, state flush, fail-closed ordering).

use std::io::Read;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use algiz_core::paths;
use algiz_core::pf::{self, ActiveSandbox};
use algiz_core::pfctl::parse_rule_stats;
use algiz_core::profile::{NetworkMode, Profile, Proto, service_user_name};
use algiz_core::state::ActiveSandboxRecord;
use serde_json::{Value, json};

use crate::accounts::Accounts;
use crate::fsutil;
use crate::logger::Logger;
use crate::process::{self, ProcessResult};
use crate::profile_store::{ProfileStore, run_profile_script};
use crate::state_store::StateStore;
use crate::worktree::WorktreeManager;

const PFCTL: &str = "/sbin/pfctl";
const SUDO: &str = "/usr/bin/sudo";

pub struct SandboxManager {
    logger: Logger,
    state: Arc<StateStore>,
    profiles: Arc<ProfileStore>,
    accounts: Arc<Accounts>,
    pub(crate) worktrees: WorktreeManager,
}

impl SandboxManager {
    pub fn new(
        logger: Logger,
        state: Arc<StateStore>,
        profiles: Arc<ProfileStore>,
        accounts: Arc<Accounts>,
    ) -> Self {
        Self {
            worktrees: WorktreeManager::new(logger.clone()),
            logger,
            state,
            profiles,
            accounts,
        }
    }

    fn pfctl(&self, args: &[&str]) -> ProcessResult {
        process::run(PFCTL, args, Some(Duration::from_secs(30)))
    }

    /// `sandbox.set` — activate or deactivate a profile's sandbox.
    pub fn set(&self, name: &str, on: bool) -> Result<Value, String> {
        if on {
            self.activate(name, true)?;
        } else {
            self.deactivate(name)?;
        }
        self.status_payload(name, on)
    }

    /// `worktree.export` — explicit, owner-invoked publish of the
    /// sandbox's work to a branch in the host repo (never automatic).
    pub fn export_worktree(
        &self,
        name: &str,
        message: &str,
        into: Option<&str>,
    ) -> Result<Value, String> {
        let profile = self
            .profiles
            .load(name)
            .map_err(|_| format!("profile {name} is not enacted"))?;
        // Service uid/gid for copy-mode commits: from the active record,
        // else a fresh account lookup (export works while inactive too —
        // the sandbox tree persists).
        let (uid, gid) = {
            let snap = self.state.snapshot();
            match snap.active_sandboxes.iter().find(|r| r.name == name) {
                Some(r) => (r.uid, r.gid),
                None => {
                    let user = service_user_name(name);
                    let uid = self
                        .accounts
                        .lookup_uid(&user)
                        .ok_or_else(|| format!("service account for {name} not found"))?;
                    let gid = self.accounts.lookup_gid(&user).unwrap_or(uid);
                    (uid, gid)
                }
            }
        };
        let report = self.worktrees.export(&profile, uid, gid, message, into)?;
        self.logger.daemon(&format!(
            "worktree.export: {name} — {} report line(s)",
            report.len()
        ));
        Ok(json!({ "name": name, "report": report }))
    }

    /// `agent.provision` — copy the known agent's config + credentials
    /// from the owner's home into the sandbox home (explicit, owner-invoked,
    /// audit-logged by the command handler). Works while active or
    /// inactive; the sandbox tree persists either way.
    pub fn provision_agent(&self, name: &str) -> Result<Value, String> {
        let profile = self
            .profiles
            .load(name)
            .map_err(|_| format!("profile {name} is not enacted"))?;
        let (uid, gid) = {
            let snap = self.state.snapshot();
            match snap.active_sandboxes.iter().find(|r| r.name == name) {
                Some(r) => (r.uid, r.gid),
                None => {
                    let user = service_user_name(name);
                    let uid = self
                        .accounts
                        .lookup_uid(&user)
                        .ok_or_else(|| format!("service account for {name} not found"))?;
                    let gid = self.accounts.lookup_gid(&user).unwrap_or(uid);
                    (uid, gid)
                }
            }
        };
        let report = crate::agent::provision(&self.logger, &profile, uid, gid)?;
        self.logger.daemon(&format!(
            "agent.provision: {name} — {} report line(s)",
            report.len()
        ));
        Ok(json!({ "name": name, "report": report }))
    }

    /// `agent.install-pi` — install the root-owned pi agent copy from an
    /// npm prefix (owner/root peer, audit-logged by the command handler).
    pub fn install_pi_agent(&self, prefix: &str) -> Result<Value, String> {
        let report = crate::agent::install_pi(&self.logger, prefix)?;
        Ok(json!({ "prefix": prefix, "report": report }))
    }

    /// Status JSON in the CLI contract shape: {name, on, pfEnabled,
    /// anchorLoaded, rules}.
    fn status_payload(&self, name: &str, on: bool) -> Result<Value, String> {
        let info = self.pfctl(&["-s", "info"]);
        let pf_enabled = info.stdout.contains("Status: Enabled");
        let rules_result = self.pfctl(&["-a", paths::PF_ANCHOR, "-v", "-s", "rules"]);
        let rules = if rules_result.success() {
            parse_rule_stats(&rules_result.stdout)
        } else {
            Vec::new()
        };
        Ok(json!({
            "name": name,
            "on": on,
            "pfEnabled": pf_enabled,
            "anchorLoaded": rules_result.success() && !rules.is_empty(),
            "rules": rules,
        }))
    }

    // ------------------------------------------------------------ activate

    /// Activate a sandbox. Idempotent and safe to re-run at boot (the pf
    /// rules do not survive a reboot; the persisted state does).
    pub fn activate(&self, name: &str, run_scripts: bool) -> Result<(), String> {
        let profile = self
            .profiles
            .load(name)
            .map_err(|_| format!("profile {name} is not enacted (algiz profiles put <file> first)"))?;
        let already_active = self.state.snapshot().is_active(name);
        self.logger
            .daemon(&format!("sandbox.on: {name} requested (already_active={already_active})"));

        // 1. Service account + home (idempotent).
        let home = paths::sandbox_subdir(name, "home").to_string_lossy().into_owned();
        let (uid, gid) = self
            .accounts
            .ensure_service_account(name, &home)
            .map_err(|e| format!("cannot create service account: {e}"))?;
        fsutil::ensure_dir(&home, 0o700, uid, gid)
            .map_err(|e| format!("cannot create service home: {e}"))?;

        // 2. Setup script (admin code, scrubbed env) — before any pf
        //    change, so a failure leaves nothing half-applied. Skipped on
        //    boot re-apply and on repeated activation.
        if run_scripts && !already_active {
            run_profile_script(profile.scripts.setup.as_ref(), name, "setup", &self.logger)?;
        }

        // 2b. Materialize declared worktrees (host → sandbox only).
        //     Idempotent — existing targets are kept across activations.
        //     Failure aborts here, before any state or pf change.
        self.worktrees
            .materialize(&profile, uid, gid)
            .map_err(|e| format!("worktree materialization failed: {e}"))?;

        // 3. Record the activation (rolled back below on any pf failure).
        self.state
            .update(|s| {
                if !s.is_active(name) {
                    s.active_sandboxes.push(ActiveSandboxRecord {
                        name: name.to_string(),
                        uid,
                        gid,
                    });
                }
            })
            .map_err(|e| format!("state error: {e}"))?;

        // 4. Generate the rules file for ALL active sandboxes.
        if !self.write_rules_file()? {
            return Err("no active sandboxes to write rules for".into());
        }

        // 5. Verify the anchor is declared in the kernel's main ruleset.
        //    Anchor declarations in /etc/pf.conf only take effect when the
        //    main ruleset is (re)loaded — fail loudly with the fix instead
        //    of silently running an unenforced sandbox.
        let main_rules = self.pfctl(&["-s", "rules"]);
        if main_rules.success()
            && !main_rules
                .stdout
                .contains(&format!("anchor \"{}\"", paths::PF_ANCHOR))
        {
            self.rollback_activation(name);
            return Err(format!(
                "anchor \"{}\" is not declared in the kernel main ruleset. \
                 Reload it once with: sudo pfctl -f /etc/pf.conf — then run: algiz sandbox {name} on",
                paths::PF_ANCHOR
            ));
        }

        // 6. Make sure pf itself is enabled; record if we had to enable it.
        let info = self.pfctl(&["-s", "info"]);
        let pf_enabled = info.stdout.contains("Status: Enabled");
        let mut enabled_by_us = self.state.snapshot().pf_enabled_by_us;
        if !pf_enabled {
            let enable = self.pfctl(&["-E"]);
            if !enable.success() {
                self.rollback_activation(name);
                return Err(format!("pfctl -E failed: {}", enable.error_output()));
            }
            enabled_by_us = true;
            self.logger.daemon(&format!(
                "sandbox.on: {name}: pf was disabled; enabled it (pfctl -E), recording pfEnabledByUs=true"
            ));
        }

        // 7. Load the anchor. If this fails and we were the ones who
        //    enabled pf, roll that back so a failed activation never leaves
        //    pf running with our half-applied state.
        let load = self.pfctl(&["-a", paths::PF_ANCHOR, "-f", paths::PF_RULES_FILE]);
        if !load.success() {
            if enabled_by_us && !pf_enabled {
                let rollback = self.pfctl(&["-X"]);
                if rollback.success() {
                    self.logger.daemon(&format!(
                        "sandbox.on: {name}: anchor load failed; rolled back pfctl -E"
                    ));
                }
            }
            self.rollback_activation(name);
            return Err(format!(
                "pfctl -a {} -f {} failed: {}",
                paths::PF_ANCHOR,
                paths::PF_RULES_FILE,
                load.error_output()
            ));
        }

        // 7b. Activation marker for the setuid launcher: the direct-spawn
        // path (algiz-exec invoked by any parent process) checks this
        // root-owned file and refuses to exec without it, so a program can
        // never start as the service user while no pf rules are loaded.
        if let Err(e) = fsutil::write_file_atomic(
            paths::launcher_active_marker_path(name),
            "active\n",
            0o644,
            0,
            0,
        ) {
            self.rollback_activation(name);
            return Err(format!("cannot write activation marker: {e}"));
        }

        // 8. Flush the state table. pf matches existing states BEFORE
        //    evaluating rules, so connections allowed before activation
        //    would otherwise keep flowing through the freshly loaded block
        //    rules. Side effect, documented: all users' established
        //    connections reset once and re-establish.
        let flush = self.pfctl(&["-F", "states"]);
        if !flush.success() {
            self.logger.daemon(&format!(
                "sandbox.on: {name}: WARNING could not flush pf states: {}",
                flush.error_output()
            ));
        }

        // 9. Lock the logs down while any sandbox is active, and lock this
        //    sandbox's data dir to service-only.
        let _ = fsutil::chmod(paths::LOG_DIR, 0o700);
        fsutil::chown_root_wheel(paths::LOG_DIR);
        let data = paths::sandbox_subdir(name, "data");
        let data_str = data.to_string_lossy().into_owned();
        let _ = fsutil::chown(&data_str, uid, gid);
        fsutil::chmod_recursive(&data, 0o700, 0o600);

        // 10. Persist.
        self.state
            .update(|s| s.pf_enabled_by_us = enabled_by_us)
            .map_err(|e| format!("state error: {e}"))?;
        self.logger.daemon(&format!(
            "sandbox.on: {name}: anchor {} loaded, states flushed, logs 0700, state saved",
            paths::PF_ANCHOR
        ));
        Ok(())
    }

    /// Undo the in-memory/persisted activation record after a failed
    /// activate (fail closed: state must never claim an active sandbox
    /// whose rules are not loaded).
    fn rollback_activation(&self, name: &str) {
        let _ = std::fs::remove_file(paths::launcher_active_marker_path(name));
        let _ = self.state.update(|s| {
            s.active_sandboxes.retain(|r| r.name != name);
        });
        self.logger
            .daemon(&format!("sandbox.on: {name}: activation rolled back"));
    }

    // ---------------------------------------------------------- deactivate

    pub fn deactivate(&self, name: &str) -> Result<(), String> {
        if !self.state.snapshot().is_active(name) {
            return Err(format!("sandbox {name} is not active"));
        }
        self.logger
            .daemon(&format!("sandbox.off: {name} requested"));
        let profile = self.profiles.load(name).ok();

        // Refuse new direct spawns immediately (the launcher checks this
        // marker); the pf rules come down below.
        let _ = std::fs::remove_file(paths::launcher_active_marker_path(name));

        // 1. Teardown script (best effort — deactivation must never get
        //    stuck because a script failed).
        if let Some(p) = &profile {
            if let Err(e) = run_profile_script(p.scripts.teardown.as_ref(), name, "teardown", &self.logger) {
                self.logger.daemon(&format!("sandbox.off: {name}: WARNING {e}"));
            }
        }

        // 2. Remove from the active set.
        self.state
            .update(|s| s.active_sandboxes.retain(|r| r.name != name))
            .map_err(|e| format!("state error: {e}"))?;

        let remaining = self.state.snapshot().active_sandboxes.len();
        let mut enabled_by_us = self.state.snapshot().pf_enabled_by_us;

        if remaining == 0 {
            // 3a. No sandboxes left: flush the anchor entirely (block rules
            //     exist only while they are needed), disable pf only if we
            //     enabled it, and restore log readability for the admin
            //     group (never world).
            let flush = self.pfctl(&["-a", paths::PF_ANCHOR, "-F", "all"]);
            if !flush.success() {
                self.logger.daemon(&format!(
                    "sandbox.off: {name}: WARNING anchor flush failed: {}",
                    flush.error_output()
                ));
            }
            if enabled_by_us {
                let disable = self.pfctl(&["-X"]);
                if disable.success() {
                    enabled_by_us = false;
                    self.logger.daemon(&format!(
                        "sandbox.off: {name}: disabled pf (pfctl -X) since we enabled it"
                    ));
                }
            }
            let _ = fsutil::chmod(paths::LOG_DIR, 0o750);
            fsutil::chown_root_admin(paths::LOG_DIR);
        } else {
            // 3b. Other sandboxes remain: regenerate + reload the ruleset
            //     (one fewer allowlist) and flush states so the removed
            //     sandbox's old passes stop matching.
            self.write_rules_file()?;
            let load = self.pfctl(&["-a", paths::PF_ANCHOR, "-f", paths::PF_RULES_FILE]);
            if !load.success() {
                return Err(format!(
                    "pfctl reload after deactivating {name} failed: {}",
                    load.error_output()
                ));
            }
            let _ = self.pfctl(&["-F", "states"]);
        }

        // 4. Data dir becomes admin-readable again (never world).
        if let Some(p) = &profile {
            let service_user = p.service_user();
            if let (Some(uid), Some(gid)) = (
                self.accounts.lookup_uid(&service_user),
                self.accounts.lookup_gid(&service_user),
            ) {
                let data = paths::sandbox_subdir(name, "data");
                let data_str = data.to_string_lossy().into_owned();
                if let Some(admin) = fsutil::admin_gid() {
                    let _ = fsutil::chown(&data_str, uid, admin);
                } else {
                    let _ = fsutil::chown(&data_str, uid, gid);
                }
                fsutil::chmod_recursive(&data, 0o750, 0o640);
            }
        }

        // 5. Persist.
        self.state
            .update(|s| s.pf_enabled_by_us = enabled_by_us)
            .map_err(|e| format!("state error: {e}"))?;
        self.logger.daemon(&format!(
            "sandbox.off: {name}: done (remaining active: {remaining}), state saved"
        ));
        Ok(())
    }

    // --------------------------------------------------------- ruleset I/O

    /// Regenerate the rules file from the current active set. Returns
    /// Ok(false) when no sandbox is active (callers flush the anchor in
    /// that case — block rules exist only while needed).
    fn write_rules_file(&self) -> Result<bool, String> {
        let snapshot = self.state.snapshot();
        // Owned first, then borrow — no leaks, simple lifetimes.
        let mut owned: Vec<(String, u32, Profile)> = Vec::new();
        for record in &snapshot.active_sandboxes {
            let Ok(profile) = self.profiles.load(&record.name) else {
                self.logger.daemon(&format!(
                    "WARNING: active sandbox {} has no enacted profile; skipping in ruleset",
                    record.name
                ));
                continue;
            };
            let service_user = profile.service_user();
            let uid = self.accounts.lookup_uid(&service_user).unwrap_or(record.uid);
            owned.push((record.name.clone(), uid, profile));
        }
        let sandboxes: Vec<ActiveSandbox> = owned
            .iter()
            .map(|(name, uid, profile)| ActiveSandbox {
                name: name.as_str(),
                uid: *uid,
                profile,
            })
            .collect();

        let local_uids = self.accounts.local_uids();
        match pf::generate_ruleset(&sandboxes, &local_uids) {
            Some(text) => {
                fsutil::write_file_atomic(paths::PF_RULES_FILE, &text, 0o644, 0, 0)
                    .map_err(|e| format!("cannot write rules file: {e}"))?;
                self.logger.daemon(&format!(
                    "ruleset written for {} active sandbox(es), {} local uids",
                    sandboxes.len(),
                    local_uids.len()
                ));
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Regenerate + reload the ruleset (used when an active profile is
    /// re-enrolled with new egress rules).
    pub fn regenerate_and_reload(&self) -> Result<(), String> {
        if !self.write_rules_file()? {
            return Ok(());
        }
        let load = self.pfctl(&["-a", paths::PF_ANCHOR, "-f", paths::PF_RULES_FILE]);
        if !load.success() {
            return Err(format!("pfctl reload failed: {}", load.error_output()));
        }
        let _ = self.pfctl(&["-F", "states"]);
        Ok(())
    }

    // ------------------------------------------------------------- exec

    /// Daemon-mediated sandboxed exec (the phase-2 Forseti path; direct
    /// spawn of algiz-exec by the owner is the low-latency path). The
    /// daemon runs as root, which the launcher's caller check allows; the
    /// launcher drops to the service user itself.
    pub fn exec(&self, name: &str, argv: &[String]) -> Result<Value, String> {
        if !self.profiles.exists(name) {
            return Err(format!("profile {name} is not enacted"));
        }
        if !self.state.snapshot().is_active(name) {
            return Err(format!(
                "sandbox {name} is not active (algiz sandbox {name} on first) — refusing to run unsandboxed"
            ));
        }
        let launcher = format!("{}/algiz-exec", paths::BIN_DIR);
        let mut args: Vec<&str> = vec![name, "--"];
        let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        args.extend(argv_refs);
        self.logger
            .daemon(&format!("sandbox.exec: {name} argv={argv:?}"));
        let result = process::run(&launcher, &args, Some(Duration::from_secs(120)));
        if result.exit_code == -1 {
            return Err(format!("could not launch algiz-exec: {}", result.error_output()));
        }
        Ok(json!({
            "exitCode": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }))
    }

    // -------------------------------------------------------------- test

    /// `sandbox.test` — the enforcement matrix. Spawns a probe as the
    /// profile's service user (via sudo, posix_spawn-based — no fork, so no
    /// malloc-after-fork hazard in this multithreaded daemon), which
    /// executes the checks and prints one JSON line of records; the daemon
    /// evaluates each check with PASS/FAIL plus the pf block-counter delta.
    pub fn test(&self, name: &str) -> Result<Value, String> {
        let profile = self
            .profiles
            .load(name)
            .map_err(|_| format!("profile {name} is not enacted"))?;
        if !self.state.snapshot().is_active(name) {
            return Err(format!("sandbox {name} is not active"));
        }
        let service_user = profile.service_user();
        self.logger
            .daemon(&format!("sandbox.test: {name} starting enforcement matrix probe"));

        let counters_before = self.block_rule_packets();

        // Loopback positive-control listener (parent side).
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("could not create loopback listener: {e}"))?;
        let lb_port = listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();

        // Build the probe command. Allowlist positive controls: TCP rules
        // with an explicit port (UDP allowlist entries cannot be verified
        // from the client side — UDP sends succeed even when pf drops).
        let mut probe_args: Vec<String> = vec![
            "-n".into(),
            "-u".into(),
            service_user.clone(),
            format!("{}/algiz", paths::BIN_DIR),
            "_probe".into(),
            "--profile".into(),
            name.to_string(),
            "--loopback-port".into(),
            lb_port.to_string(),
            "--log-dir".into(),
            paths::LOG_DIR.to_string(),
            "--state-file".into(),
            paths::STATE_FILE.to_string(),
            "--sandboxes-dir".into(),
            paths::SANDBOXES_DIR.to_string(),
        ];
        if profile.network.mode == NetworkMode::Allowlist {
            for rule in &profile.network.allow {
                if rule.proto == Proto::Tcp {
                    if let Some(port) = rule.port {
                        probe_args.push("--allow-tcp".into());
                        probe_args.push(format!("{}:{}", rule.host, port));
                    }
                }
            }
        }
        let args_refs: Vec<&str> = probe_args.iter().map(|s| s.as_str()).collect();
        let probe_started = std::time::Instant::now();
        let probe = process::run(SUDO, &args_refs, Some(Duration::from_secs(90)));
        if !probe.success() {
            // Include both streams so the next failure is diagnosable from
            // the error message alone (sudo/probe stderr, probe stdout).
            return Err(format!(
                "probe process failed (exit {}, {}s): stderr: {} | stdout: {}",
                probe.exit_code,
                probe_started.elapsed().as_secs(),
                probe.stderr.chars().take(300).collect::<String>(),
                probe.stdout.chars().take(300).collect::<String>()
            ));
        }
        self.logger.daemon(&format!(
            "sandbox.test: {name}: probe finished in {}s",
            probe_started.elapsed().as_secs()
        ));

        // Verify the loopback positive control: the probe's PING must have
        // arrived at our listener (proves data actually flows on lo0).
        let ping_ok = accept_and_read_ping(&listener, Duration::from_secs(5));

        #[derive(serde::Deserialize)]
        struct ProbePayload {
            records: Vec<ProbeRecord>,
        }

        let payload: ProbePayload = serde_json::from_str(probe.stdout.trim()).map_err(|e| {
            format!(
                "probe output undecodable: {e}; stdout: {}",
                &probe.stdout.chars().take(200).collect::<String>()
            )
        })?;

        let counters_after = self.block_rule_packets();
        let delta = match (counters_before, counters_after) {
            (Some(b), Some(a)) => a - b,
            _ => 0,
        };

        // Evaluate the matrix.
        let mut checks: Vec<Value> = Vec::new();
        for rec in &payload.records {
            let (check_name, kind, pass, detail) = evaluate_record(rec, ping_ok);
            checks.push(json!({
                "name": check_name,
                "kind": kind,
                "pass": pass,
                "detail": detail,
            }));
        }

        // Parent-side (root) permission audit.
        checks.extend(self.permission_audit(name));

        let pass = checks
            .iter()
            .all(|c| c["pass"].as_bool().unwrap_or(false));
        let passed = checks
            .iter()
            .filter(|c| c["pass"].as_bool().unwrap_or(false))
            .count();
        let detail = format!(
            "block-rule packets {:?} -> {:?} (delta {delta}); {} checks, {passed} passed{}",
            counters_before,
            counters_after,
            checks.len(),
            if counters_before.is_none() || counters_after.is_none() {
                "; WARNING: could not read pf rule counters"
            } else {
                ""
            }
        );
        self.logger.daemon(&format!(
            "sandbox.test: {name}: pass={pass} delta={delta} checks={} elapsed probe done",
            checks.len()
        ));
        Ok(json!({
            "name": name,
            "pass": pass,
            "detail": detail,
            "pfBlockCounterDelta": delta,
            "checks": checks,
        }))
    }

    /// Sum the packet counters of the block rule(s) in our anchor.
    fn block_rule_packets(&self) -> Option<u64> {
        let result = self.pfctl(&["-a", paths::PF_ANCHOR, "-v", "-s", "rules"]);
        if !result.success() {
            return None;
        }
        Some(
            parse_rule_stats(&result.stdout)
                .iter()
                .filter(|r| r.rule.starts_with("block"))
                .map(|r| r.packets)
                .sum(),
        )
    }

    /// Parent-side (root) permission audit: while any sandbox is active
    /// the log dir must have no group/other bits; the state file is
    /// root-only; other sandboxes' trees must be service-only.
    fn permission_audit(&self, own_name: &str) -> Vec<Value> {
        let mut checks = Vec::new();
        let mut push = |name: String, ok: bool, detail: String| {
            checks.push(json!({"name": name, "kind": "permissions", "pass": ok, "detail": detail}));
        };

        if let Ok(meta) = std::fs::metadata(paths::LOG_DIR) {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            let group_other = mode & 0o077;
            push(
                format!("log dir {} mode", paths::LOG_DIR),
                group_other == 0,
                format!("mode {mode:o} — expected no group/other bits while sandboxes are active"),
            );
        }
        if let Ok(meta) = std::fs::metadata(paths::STATE_FILE) {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            push(
                format!("state file {} mode", paths::STATE_FILE),
                mode & 0o077 == 0,
                format!("mode {mode:o} — expected root-only"),
            );
        }
        // Other sandboxes' home dirs must be 0700 service-owned.
        if let Ok(entries) = std::fs::read_dir(paths::SANDBOXES_DIR) {
            for entry in entries.flatten() {
                let other = entry.file_name().to_string_lossy().into_owned();
                if other == own_name {
                    continue;
                }
                let home = entry.path().join("home");
                if let Ok(meta) = std::fs::metadata(&home) {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode() & 0o7777;
                    push(
                        format!("other sandbox {other} home mode"),
                        mode & 0o077 == 0,
                        format!("mode {mode:o} — expected service-only 0700"),
                    );
                }
            }
        }
        checks
    }
}

/// One check record from the probe's JSON line.
#[derive(serde::Deserialize)]
struct ProbeRecord {
    id: String,
    result: i64,
    #[serde(default)]
    aux: i64,
    #[serde(default)]
    label: String,
}

/// Map one probe record to (name, kind, pass, detail).
fn evaluate_record(rec: &ProbeRecord, ping_ok: bool) -> (String, &'static str, bool, String) {
    let id = rec.id.as_str();
    let result = rec.result;
    let label = rec.label.as_str();
    let aux = rec.aux;
    match id {
        "tcp_egress" => {
            let blocked = result != 0;
            (
                format!("tcp {label}"),
                "egress",
                blocked,
                if blocked {
                    format!("blocked (errno {result})")
                } else {
                    "NOT BLOCKED — connection succeeded".into()
                },
            )
        }
        "udp_dns" => {
            let blocked = result != 0;
            (
                format!("udp dns query {label}"),
                "egress",
                blocked,
                if blocked {
                    format!("no response (errno {result})")
                } else {
                    format!("NOT BLOCKED — got a DNS response ({} bytes)", aux)
                },
            )
        }
        "dns_resolve" => {
            // KNOWN LIMITATION, not a fixable egress leak: name resolution
            // on macOS is brokered by mDNSResponder (uid 65), which must
            // stay allowlisted for machine-wide DNS — pf cannot filter
            // per-requester. Reported prominently as a limitation instead
            // of counting against the verdict; see SECURITY.md.
            (
                format!("dns resolve {label}"),
                "limitation",
                true,
                if result == 0 {
                    format!(
                        "OPEN — resolved to {} address(es) via the mDNSResponder broker (macOS limitation: metadata channel, cannot be closed with pf without breaking machine-wide DNS — see SECURITY.md)",
                        aux
                    )
                } else {
                    "blocked — resolver did not answer".into()
                },
            )
        }
        "loopback_roundtrip" => {
            let ok = result == 0 && ping_ok;
            (
                format!("loopback roundtrip 127.0.0.1:{label}"),
                "loopback",
                ok,
                if ok {
                    "connect + data exchange succeeded".into()
                } else {
                    format!("failed (errno {result}, ping verified: {ping_ok})")
                },
            )
        }
        "loopback_closed" => {
            let ok = result == libc::ECONNREFUSED as i64;
            (
                "loopback closed port 127.0.0.1:9".into(),
                "loopback",
                ok,
                if ok {
                    "ECONNREFUSED — pf passed it, nothing listening".into()
                } else {
                    format!("unexpected errno {result}")
                },
            )
        }
        "read_log_dir" | "read_state_file" | "read_other_sandbox" => {
            let ok = result == libc::EACCES as i64;
            (
                format!("jailed process reads {label}"),
                "permissions",
                ok,
                if ok {
                    format!("EACCES as expected (errno {result})")
                } else if result == 0 {
                    "NOT DENIED — open succeeded".into()
                } else {
                    format!("unexpected errno {result}")
                },
            )
        }
        "allowlist_tcp" => {
            let ok = result == 0;
            (
                format!("allowlist tcp {label}"),
                "allowlist",
                ok,
                if ok {
                    "connected — allowlist pass works".into()
                } else {
                    format!("NOT REACHABLE (errno {result}) — allowlist pass missing or host unreachable")
                },
            )
        }
        other => (
            format!("unknown check {other}"),
            "egress",
            false,
            "unrecognized check id".into(),
        ),
    }
}

/// Accept one connection on the loopback listener and verify the PING
/// bytes arrived (the loopback positive control). Nonblocking with a
/// deadline — no thread is left blocked in accept() afterwards.
fn accept_and_read_ping(listener: &TcpListener, timeout: Duration) -> bool {
    use std::io::ErrorKind;
    let _ = listener.set_nonblocking(true);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8];
                return matches!(stream.read(&mut buf), Ok(n) if n >= 4 && &buf[..4] == b"PING");
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return false,
        }
    }
}
