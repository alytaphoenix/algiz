//! Enacted profile store: `/var/db/algiz/profiles/<name>.toml` (root:wheel
//! 0644). Enrollment (profile.put) validates through algiz-core, creates
//! the service account and sandbox directory tree, applies scripted
//! directory permissions, and compiles the launcher spec — all as root.

use std::path::Path;
use std::time::Duration;

use algiz_core::launcherspec::generate_launcher_spec;
use algiz_core::paths;
use algiz_core::profile::{DirOwner, Profile, validate};
use algiz_core::state::ProfileSummary;

use crate::accounts::Accounts;
use crate::fsutil;
use crate::logger::Logger;
use crate::process;
use crate::state_store::StateStore;

pub struct ProfileStore {
    logger: Logger,
}

impl ProfileStore {
    pub fn new(logger: Logger) -> Self {
        Self { logger }
    }

    /// Names of all enacted profiles.
    pub fn list_names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(paths::PROFILES_DIR)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        name.strip_suffix(".toml").map(|s| s.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    pub fn exists(&self, name: &str) -> bool {
        Path::new(&paths::profile_path(name)).exists()
    }

    pub fn load(&self, name: &str) -> Result<Profile, String> {
        let path = paths::profile_path(name);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read enacted profile {name}: {e}"))?;
        Profile::parse(&text).map_err(|e| format!("enacted profile {name} is invalid: {e}"))
    }

    /// Summaries for `profiles.list` / `stats`.
    pub fn summaries(&self, state: &StateStore, accounts: &Accounts) -> Vec<ProfileSummary> {
        let snapshot = state.snapshot();
        self.list_names()
            .iter()
            .filter_map(|name| {
                let profile = self.load(name).ok()?;
                let service_user = profile.service_user();
                Some(ProfileSummary {
                    name: name.clone(),
                    description: profile.description.clone(),
                    service_user: service_user.clone(),
                    uid: accounts.lookup_uid(&service_user),
                    active: snapshot.is_active(name),
                    network_mode: format!("{:?}", profile.network.mode).to_lowercase(),
                    egress_rules: profile.network.allow.len(),
                    binary: profile.program.binary.clone(),
                })
            })
            .collect()
    }

    /// Enroll a profile: validate, store, create the service account and
    /// directory tree, apply scripted permissions, compile the launcher
    /// spec. If the profile is currently active, the caller must
    /// regenerate the pf ruleset afterwards.
    pub fn enroll(
        &self,
        toml_text: &str,
        accounts: &Accounts,
        state: &StateStore,
    ) -> Result<Profile, String> {
        let profile = Profile::parse(toml_text)?;
        if let Err(errors) = validate(&profile) {
            return Err(format!("profile is invalid:\n  - {}", errors.join("\n  - ")));
        }
        let name = profile.name.clone();

        // 1. Store the profile root-owned (atomic).
        fsutil::write_file_atomic(&paths::profile_path(&name), toml_text, 0o644, 0, 0)
            .map_err(|e| format!("cannot store profile: {e}"))?;

        // 2. Service account (created on first enroll; idempotent).
        let home = paths::sandbox_subdir(&name, "home");
        let home_str = home.to_string_lossy().into_owned();
        let (uid, gid) = accounts
            .ensure_service_account(&name, &home_str)
            .map_err(|e| format!("cannot create service account: {e}"))?;

        // 3. Standard sandbox directory tree. home/tmp/cache/work are
        //    service-only 0700 in both states; data/ follows the active
        //    state (0700 active, 0750 inactive) — set by the sandbox
        //    manager on activation changes; at enroll time the sandbox is
        //    inactive unless it already was.
        let active = state.snapshot().is_active(&name);
        for sub in paths::SANDBOX_SUBDIRS {
            let dir = paths::sandbox_subdir(&name, sub);
            let dir_str = dir.to_string_lossy().into_owned();
            let mode = if sub == "data" && !active { 0o750 } else { 0o700 };
            fsutil::ensure_dir(&dir_str, mode, uid, gid)
                .map_err(|e| format!("cannot create sandbox dir {sub}: {e}"))?;
            if sub == "data" && !active {
                if let Some(admin) = fsutil::admin_gid() {
                    let _ = fsutil::chown(&dir_str, uid, admin);
                }
            }
        }
        // The sandbox root itself stays root-owned so the service account
        // cannot rename its own directories out from under the daemon.
        let root = paths::sandbox_dir(&name);
        let root_str = root.to_string_lossy().into_owned();
        fsutil::ensure_dir(&root_str, 0o755, 0, 0)
            .map_err(|e| format!("cannot create sandbox root: {e}"))?;

        // 4. Scripted extra directories.
        for extra in &profile.directories.extra {
            let (owner_uid, owner_gid) = match extra.owner {
                DirOwner::Service => (uid, gid),
                DirOwner::Root => (0, 0),
            };
            let mode = u32::from_str_radix(&extra.mode, 8)
                .map_err(|_| format!("invalid mode {}", extra.mode))?;
            fsutil::ensure_dir(&extra.path, mode, owner_uid, owner_gid)
                .map_err(|e| format!("cannot create extra dir {}: {e}", extra.path))?;
        }

        // 5. Launcher spec (root-generated; the setuid launcher parses
        //    only this file, never TOML).
        let spec = generate_launcher_spec(&profile);
        fsutil::write_file_atomic(&paths::launcher_spec_path(&name), &spec, 0o644, 0, 0)
            .map_err(|e| format!("cannot write launcher spec: {e}"))?;

        self.logger.daemon(&format!(
            "enrolled profile {name} (service user {}, uid {uid})",
            profile.service_user()
        ));
        Ok(profile)
    }

    /// Remove an enacted profile. Refuses while the sandbox is active.
    /// The sandbox data tree is preserved but chowned to root so no files
    /// are left owned by the deleted service account.
    pub fn remove(
        &self,
        name: &str,
        accounts: &Accounts,
        state: &StateStore,
        worktrees: &crate::worktree::WorktreeManager,
    ) -> Result<Vec<String>, String> {
        if !self.exists(name) {
            return Err(format!("profile {name} is not enacted"));
        }
        if state.snapshot().is_active(name) {
            return Err(format!(
                "profile {name} is active; deactivate it first (algiz sandbox {name} off)"
            ));
        }
        let profile = self.load(name).ok();

        let _ = std::fs::remove_file(paths::profile_path(name));
        let _ = std::fs::remove_file(paths::launcher_spec_path(name));
        let _ = std::fs::remove_file(paths::launcher_active_marker_path(name));

        let warnings = if let Some(p) = &profile {
            // Detach git worktrees from their source repos before the tree
            // is chowned to root (best effort, logged).
            worktrees.cleanup(p);
            accounts.delete_service_account(&p.name)
        } else {
            Vec::new()
        };
        let sandbox = paths::sandbox_dir(name);
        if sandbox.exists() {
            fsutil::chown_recursive(&sandbox, 0, 0);
        }
        self.logger.daemon(&format!(
            "removed enacted profile {name} (sandbox data preserved, root-owned){}",
            if warnings.is_empty() {
                String::new()
            } else {
                format!(" — {} cleanup warning(s)", warnings.len())
            }
        ));
        Ok(warnings)
    }
}

/// Run a profile's setup/teardown script as root with a scrubbed
/// environment. Scripts must live under /Library/Algiz (enforced by
/// profile validation) so no sandboxed process can plant or modify them.
pub fn run_profile_script(script: Option<&String>, profile_name: &str, which: &str, logger: &Logger) -> Result<(), String> {
    let Some(script) = script else {
        return Ok(());
    };
    logger.daemon(&format!("profile {profile_name}: running {which} script {script}"));
    let result = process::run_scrubbed(script, &[], Some(Duration::from_secs(120)));
    if result.success() {
        Ok(())
    } else {
        Err(format!(
            "profile {profile_name} {which} script failed (exit {}): {}",
            result.exit_code,
            result.error_output()
        ))
    }
}
