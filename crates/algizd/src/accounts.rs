//! Service-account lifecycle via `dscl` — shape ported from aegir's
//! install.sh + JailManager. Each profile gets a dedicated hidden account
//! `_algiz_<name>`; uids/gids are scanned **from 499 down** into the
//! 200–499 range macOS reserves for hidden service accounts (aegir scans
//! from 400 down; starting at 499 avoids colliding with aegir's
//! allocations).

use std::time::{Duration, Instant};

use algiz_core::profile::service_user_name;

use crate::logger::Logger;
use crate::process;

const DSCL: &str = "/usr/bin/dscl";

pub struct Accounts {
    logger: Logger,
}

impl Accounts {
    pub fn new(logger: Logger) -> Self {
        Self { logger }
    }

    /// Run dscl without logging — for probes whose failure is the expected
    /// result (existence checks on not-yet-created records); logging those
    /// as FAILED would be noise that buries real failures.
    fn dscl_quiet(&self, args: &[&str]) -> process::ProcessResult {
        process::run(DSCL, args, Some(Duration::from_secs(20)))
    }

    /// Run dscl, logging the call when it is slow (>500 ms) or fails.
    /// Field lesson: a directory-service stall inside enroll once stretched
    /// ~16 dscl calls to 52 s total, which looked like a daemon hang from
    /// the client side; without per-call logging the stall was invisible.
    fn dscl(&self, args: &[&str]) -> process::ProcessResult {
        let start = Instant::now();
        let result = process::run(DSCL, args, Some(Duration::from_secs(20)));
        let elapsed = start.elapsed();
        if !result.success() || elapsed > Duration::from_millis(500) {
            let outcome = if result.success() {
                "ok".to_string()
            } else {
                format!("FAILED: {}", result.error_output())
            };
            self.logger.daemon(&format!("dscl {} — {} in {:?}", args.join(" "), outcome, elapsed));
        }
        result
    }

    /// The service account name for a profile.
    pub fn service_user(profile_name: &str) -> String {
        service_user_name(profile_name)
    }

    pub fn exists(&self, user: &str) -> bool {
        // Quiet: a missing record is the expected result on first enroll.
        self.dscl_quiet(&[".", "-read", &format!("/Users/{user}"), "UniqueID"])
            .success()
    }

    /// The account's numeric uid, resolved fresh (like aegir resolves
    /// `_splash` at each jail-on).
    pub fn lookup_uid(&self, user: &str) -> Option<u32> {
        let result = self.dscl(&[".", "-read", &format!("/Users/{user}"), "UniqueID"]);
        if !result.success() {
            return None;
        }
        result
            .stdout
            .split_whitespace()
            .last()
            .and_then(|t| t.parse().ok())
    }

    pub fn lookup_gid(&self, user: &str) -> Option<u32> {
        let result = self.dscl(&[".", "-read", &format!("/Users/{user}"), "PrimaryGroupID"]);
        if !result.success() {
            return None;
        }
        result
            .stdout
            .split_whitespace()
            .last()
            .and_then(|t| t.parse().ok())
    }

    /// Every local user's uid, enumerated fresh via dscl (used for the
    /// general allowlist pass). Falls back to a minimal list if dscl
    /// fails — fail-closed still holds because the block rule is
    /// unqualified.
    pub fn local_uids(&self) -> Vec<u32> {
        let result = self.dscl(&[".", "-list", "/Users", "UniqueID"]);
        let mut uids: Vec<u32> = Vec::new();
        if result.success() {
            for line in result.stdout.lines() {
                // Format: "<name> <uid>" (name may contain spaces; the uid
                // is always the last whitespace-separated token).
                if let Some(last) = line.split_whitespace().last() {
                    if let Ok(uid) = last.parse::<u32>() {
                        uids.push(uid);
                    }
                }
            }
        }
        if uids.is_empty() {
            self.logger.daemon(
                "WARNING: dscl enumeration failed; using minimal allowlist (root, mDNSResponder, owner)",
            );
            uids = vec![0, 65, owner_uid().unwrap_or(501)];
        }
        if !uids.contains(&0) {
            uids.push(0);
        }
        uids.sort_unstable();
        uids.dedup();
        uids
    }

    /// Create the hidden service account + group for a profile if they do
    /// not exist. Returns (uid, gid). Idempotent: existing accounts are
    /// returned as-is.
    pub fn ensure_service_account(
        &self,
        profile_name: &str,
        home: &str,
    ) -> Result<(u32, u32), String> {
        let user = Self::service_user(profile_name);
        if self.exists(&user) {
            let uid = self.lookup_uid(&user).ok_or("existing account has no uid")?;
            let gid = self.lookup_gid(&user).unwrap_or(uid);
            // Field lesson: a partial delete (user record survives a failed
            // delete, group record removed) left re-enrolled profiles with
            // a dangling PrimaryGroupID — the exists-path used to trust the
            // user record blindly. Verify the group record too and recreate
            // it if missing (group creation works from the daemon context).
            self.ensure_group(&user, gid, profile_name)?;
            return Ok((uid, gid));
        }

        let uid = self.pick_free_uid()?;
        let gid = self.pick_free_gid()?;

        // Group first (the user's PrimaryGroupID references it), then the
        // user. Each dscl property is a separate invocation. Every command
        // includes the "." node argument — without it dscl fails with
        // DSOpenDirServiceErr while still exiting 0 (verified on macOS),
        // so the node is mandatory and the exit code alone is never
        // trusted (see the verification re-read below).
        let steps: Vec<Vec<String>> = vec![
            vec![".".into(), "-create".into(), format!("/Groups/{user}")],
            vec![".".into(), "-create".into(), format!("/Groups/{user}"), "PrimaryGroupID".into(), gid.to_string()],
            vec![".".into(), "-create".into(), format!("/Groups/{user}"), "RealName".into(), format!("Algiz {profile_name} sandbox")],
            vec![".".into(), "-create".into(), format!("/Users/{user}")],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "UniqueID".into(), uid.to_string()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "PrimaryGroupID".into(), gid.to_string()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "NFSHomeDirectory".into(), home.to_string()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "UserShell".into(), "/usr/bin/false".into()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "IsHidden".into(), "1".into()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "Password".into(), "*".into()],
            vec![".".into(), "-create".into(), format!("/Users/{user}"), "RealName".into(), format!("Algiz {profile_name} sandbox")],
        ];
        for step in &steps {
            let args: Vec<&str> = step.iter().map(|s| s.as_str()).collect();
            let result = self.dscl(&args);
            // dscl has been observed to print "Cannot open remote host,
            // error: DSOpenDirServiceErr" and still exit 0 — so treat any
            // error text on stderr as failure, not just the exit code.
            if !result.success() || result.stderr.to_lowercase().contains("error") {
                // Best-effort rollback of a half-created account.
                let _ = self.dscl(&[".", "-delete", &format!("/Users/{user}")]);
                let _ = self.dscl(&[".", "-delete", &format!("/Groups/{user}")]);
                return Err(format!(
                    "dscl {} failed: {}",
                    step.join(" "),
                    result.error_output()
                ));
            }
        }

        // Authoritative verification: never trust dscl's exit code alone
        // (it exits 0 on some failures). Re-read the account and confirm
        // the ids are exactly what we intended; anything else rolls back
        // and fails the activation (fail closed).
        let created_uid = self.lookup_uid(&user);
        let created_gid = self.lookup_gid(&user);
        if created_uid != Some(uid) || created_gid != Some(gid) {
            let _ = self.dscl(&[".", "-delete", &format!("/Users/{user}")]);
            let _ = self.dscl(&[".", "-delete", &format!("/Groups/{user}")]);
            return Err(format!(
                "service account {user} failed verification after creation \
                 (expected uid {uid} gid {gid}, got uid {created_uid:?} gid {created_gid:?}) — \
                 dscl may have failed silently; check the daemon log"
            ));
        }
        self.logger.daemon(&format!(
            "created service account {user} (uid {uid}, gid {gid}, hidden, locked, shell /usr/bin/false)"
        ));
        Ok((uid, gid))
    }

    /// True if the service group record exists. Quiet: absence is the
    /// expected result on first enroll and on the re-enroll repair path.
    fn group_exists(&self, user: &str) -> bool {
        self.dscl_quiet(&[".", "-read", &format!("/Groups/{user}"), "PrimaryGroupID"])
            .success()
    }

    /// Verify the service group record exists with the expected gid;
    /// recreate it if missing. Used by the idempotent re-enroll path, which
    /// must not leave a dangling PrimaryGroupID behind (field lesson: a
    /// partial delete removed the group while the user record survived).
    fn ensure_group(&self, user: &str, gid: u32, profile_name: &str) -> Result<(), String> {
        if self.group_exists(user) {
            return Ok(());
        }
        self.logger
            .daemon(&format!("service group {user} missing — recreating (gid {gid})"));
        let steps: Vec<Vec<String>> = vec![
            vec![".".into(), "-create".into(), format!("/Groups/{user}")],
            vec![".".into(), "-create".into(), format!("/Groups/{user}"), "PrimaryGroupID".into(), gid.to_string()],
            vec![".".into(), "-create".into(), format!("/Groups/{user}"), "RealName".into(), format!("Algiz {profile_name} sandbox")],
        ];
        for step in &steps {
            let args: Vec<&str> = step.iter().map(|s| s.as_str()).collect();
            let result = self.dscl(&args);
            if !result.success() || result.stderr.to_lowercase().contains("error") {
                return Err(format!("dscl {} failed: {}", step.join(" "), result.error_output()));
            }
        }
        // Verify the recreated group reads back with the expected gid —
        // never trust dscl's exit code alone (see SECURITY.md).
        let read_back = self.dscl(&[".", "-read", &format!("/Groups/{user}"), "PrimaryGroupID"]);
        let gid_ok = read_back.success()
            && read_back
                .stdout
                .split_whitespace()
                .last()
                .and_then(|t| t.parse::<u32>().ok())
                == Some(gid);
        if !gid_ok {
            return Err(format!(
                "service group {user} failed verification after recreation (expected gid {gid})"
            ));
        }
        Ok(())
    }

    /// Delete a service account and its group (best effort). Returns
    /// warnings for anything that could not be removed — the caller must
    /// surface them to the user. Deleting an already-absent record is not
    /// a warning (dscl errors on absent records with eDSRecordNotFound /
    /// eDSUnknownNodeName depending on cache state).
    pub fn delete_service_account(&self, profile_name: &str) -> Vec<String> {
        let user = Self::service_user(profile_name);
        let mut warnings = Vec::new();
        if self.exists(&user) {
            let result = self.dscl(&[".", "-delete", &format!("/Users/{user}")]);
            // Re-check existence rather than trusting the exit code alone:
            // a raced or already-gone record is not a warning.
            if result.success() || !self.exists(&user) {
                self.logger.daemon(&format!("deleted user {user}"));
            } else {
                let warning = format!(
                    "service account {user} could not be deleted ({}); \
                     the profile is removed but the account is orphaned — remove it with: \
                     sudo dscl . -delete /Users/{user}",
                    result.error_output()
                );
                self.logger.daemon(&format!("WARNING: {warning}"));
                warnings.push(warning);
            }
        }
        if self.group_exists(&user) {
            let result = self.dscl(&[".", "-delete", &format!("/Groups/{user}")]);
            if result.success() || !self.group_exists(&user) {
                self.logger.daemon(&format!("deleted group {user}"));
            } else {
                let warning = format!(
                    "service group {user} could not be deleted ({}) — remove it with: \
                     sudo dscl . -delete /Groups/{user}",
                    result.error_output()
                );
                self.logger.daemon(&format!("WARNING: {warning}"));
                warnings.push(warning);
            }
        }
        warnings
    }

    /// Scan for a free uid from 499 down into 200–499.
    fn pick_free_uid(&self) -> Result<u32, String> {
        let used = self.list_ids("/Users", "UniqueID");
        for i in (200..=499).rev() {
            if !used.contains(&i) {
                return Ok(i);
            }
        }
        Err("no free uid in 200-499".into())
    }

    fn pick_free_gid(&self) -> Result<u32, String> {
        let used = self.list_ids("/Groups", "PrimaryGroupID");
        for i in (200..=499).rev() {
            if !used.contains(&i) {
                return Ok(i);
            }
        }
        Err("no free gid in 200-499".into())
    }

    fn list_ids(&self, node: &str, key: &str) -> Vec<u32> {
        let result = self.dscl(&[".", "-list", node, key]);
        if !result.success() {
            return Vec::new();
        }
        result
            .stdout
            .lines()
            .filter_map(|line| line.split_whitespace().last()?.parse().ok())
            .collect()
    }
}

/// The installing user's uid, recorded in /var/db/algiz/owner.
pub fn owner_uid() -> Option<u32> {
    std::fs::read_to_string(algiz_core::paths::OWNER_FILE)
        .ok()?
        .trim()
        .parse()
        .ok()
}
