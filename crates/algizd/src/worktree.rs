//! Worktree materialization: host → sandbox only, on activation.
//!
//! Design (DESIGN.md "Worktree management"):
//! - Declared per profile (`[[worktree.repos]]`), materialized into the
//!   sandbox's `work/` dir when the sandbox activates. Existing targets
//!   are kept across activations; nothing is ever auto-synced back to the
//!   host — export is an explicit operator action.
//! - `mode = "copy"`: full isolated `cp -R` (also for plain data dirs),
//!   then chowned to the service account.
//! - `mode = "worktree"`: `git worktree add` run **as the source repo's
//!   owner uid** (so no root-owned files appear in the user's repo and
//!   git's safe.directory check passes), then the target is chowned to
//!   the service account. The sandbox shares the source's object store —
//!   see SECURITY.md for the tradeoffs and the sandboxed-git permission
//!   limits.
//! - A `.gitconfig` with `safe.directory` entries is written into the
//!   sandbox home so git running as the service account trusts the
//!   materialized worktrees (their gitdir lives under the source repo,
//!   owned by a different uid).
//! - Materialization failure aborts activation before any state or pf
//!   change (fail closed).

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use algiz_core::paths;
use algiz_core::profile::{Profile, WorktreeEntry, WorktreeMode};

use crate::fsutil;
use crate::logger::Logger;
use crate::process::{self, ProcessResult};

const GIT: &str = "/usr/bin/git";
const CP: &str = "/bin/cp";
const COPY_TIMEOUT: Duration = Duration::from_secs(300);
const GIT_TIMEOUT: Duration = Duration::from_secs(60);

pub struct WorktreeManager {
    logger: Logger,
}

impl WorktreeManager {
    pub fn new(logger: Logger) -> Self {
        Self { logger }
    }

    /// Materialize all of a profile's entries into `<sandbox>/work/`.
    /// Idempotent: existing targets are kept (they persist across
    /// activations). Returns the dest names materialized or kept.
    pub fn materialize(&self, profile: &Profile, uid: u32, gid: u32) -> Result<Vec<String>, String> {
        if profile.worktree.repos.is_empty() {
            return Ok(Vec::new());
        }
        let work_dir = paths::sandbox_subdir(&profile.name, "work");
        fsutil::ensure_dir(&work_dir.to_string_lossy(), 0o755, 0, 0)?;
        // The work dir itself stays root-owned so the service account
        // cannot rename entries out from under the daemon; targets inside
        // are chowned to the service account.
        let mut done = Vec::new();
        for entry in &profile.worktree.repos {
            let target = work_dir.join(&entry.dest);
            if target.exists() {
                self.logger.daemon(&format!(
                    "worktree: {} already present — keeping (persists across activations)",
                    target.display()
                ));
                done.push(entry.dest.clone());
                continue;
            }
            match entry.mode {
                WorktreeMode::Copy => self.copy_entry(entry, &target, uid, gid)?,
                WorktreeMode::Worktree => self.worktree_entry(profile, entry, &target, uid, gid)?,
            }
            done.push(entry.dest.clone());
        }
        if profile
            .worktree
            .repos
            .iter()
            .any(|e| e.mode == WorktreeMode::Worktree)
        {
            self.write_sandbox_gitconfig(profile, uid, gid)?;
        }
        Ok(done)
    }

    /// Full isolated copy: `cp -R` as root, then chown the tree to the
    /// service account so the sandboxed program can use it as a work area.
    fn copy_entry(
        &self,
        entry: &WorktreeEntry,
        target: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), String> {
        let source = Path::new(&entry.source);
        if !source.exists() {
            return Err(format!(
                "worktree source {} does not exist (profile declares mode \"copy\")",
                entry.source
            ));
        }
        self.logger.daemon(&format!(
            "worktree: copying {} -> {} (mode copy)",
            entry.source,
            target.display()
        ));
        let result = process::run(
            CP,
            &["-R", &entry.source, &target.to_string_lossy()],
            Some(COPY_TIMEOUT),
        );
        if !result.success() {
            return Err(format!(
                "worktree copy of {} failed: {}",
                entry.source,
                result.error_output()
            ));
        }
        fsutil::chown_recursive(target, uid, gid);
        self.logger
            .daemon(&format!("worktree: copied {} (mode copy)", entry.dest));
        Ok(())
    }

    /// Git worktree: run git as the source repo's owner (uid/gid taken
    /// from the source directory metadata) so the user's repo never gains
    /// root-owned files and git's safe.directory check passes. Then chown
    /// the target tree to the service account.
    fn worktree_entry(
        &self,
        profile: &Profile,
        entry: &WorktreeEntry,
        target: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), String> {
        let source = Path::new(&entry.source);
        if !source.join(".git").exists() {
            return Err(format!(
                "worktree source {} is not a git repository (no .git); \
                 use mode \"copy\" for plain directories",
                entry.source
            ));
        }
        let meta = std::fs::metadata(source)
            .map_err(|e| format!("worktree source {}: {e}", entry.source))?;
        let (src_uid, src_gid) = (meta.uid(), meta.gid());
        let branch = profile.worktree_branch(entry);
        let target_str = target.to_string_lossy().into_owned();

        self.logger.daemon(&format!(
            "worktree: git worktree add {} -> {} (branch {branch}, as uid {src_uid})",
            entry.source,
            target.display()
        ));

        // Branch exists? Then check it out; otherwise create it at HEAD.
        let verify = self.git_as(
            src_uid,
            src_gid,
            &["-C", &entry.source, "rev-parse", "--verify", "--quiet", &branch],
        );
        let add_args: Vec<String> = if verify.success() {
            vec![
                "-C".into(),
                entry.source.clone(),
                "worktree".into(),
                "add".into(),
                target_str.clone(),
                branch.clone(),
            ]
        } else {
            vec![
                "-C".into(),
                entry.source.clone(),
                "worktree".into(),
                "add".into(),
                "-b".into(),
                branch.clone(),
                target_str.clone(),
            ]
        };
        let args: Vec<&str> = add_args.iter().map(|s| s.as_str()).collect();
        let result = self.git_as(src_uid, src_gid, &args);
        if !result.success() {
            return Err(format!(
                "git worktree add for {} failed: {}",
                entry.source,
                result.error_output()
            ));
        }
        fsutil::chown_recursive(target, uid, gid);
        self.logger.daemon(&format!(
            "worktree: materialized {} (mode worktree, branch {branch})",
            entry.dest
        ));
        Ok(())
    }

    /// Run git with the child's uid/gid dropped to the given ids (the
    /// daemon is root; dropping avoids root-owned files in user repos and
    /// satisfies git's safe.directory ownership check).
    fn git_as(&self, uid: u32, gid: u32, args: &[&str]) -> ProcessResult {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(GIT);
        command
            .args(args)
            .uid(uid)
            .gid(gid)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command.env("GIT_TERMINAL_PROMPT", "0");
        process::run_command(command, Some(GIT_TIMEOUT))
    }

    /// `.gitconfig` in the sandbox home so git running as the service
    /// account trusts the materialized worktrees (their gitdir lives
    /// under the source repo, owned by a different uid). Scoped to the
    /// sandbox home only — it affects nothing outside the jail.
    fn write_sandbox_gitconfig(&self, profile: &Profile, uid: u32, gid: u32) -> Result<(), String> {
        let home = paths::sandbox_subdir(&profile.name, "home");
        let mut contents = String::from("# Written by algizd — safe.directory for materialized worktrees\n[safe]\n");
        for entry in &profile.worktree.repos {
            if entry.mode != WorktreeMode::Worktree {
                continue;
            }
            let target = paths::sandbox_subdir(&profile.name, "work").join(&entry.dest);
            contents.push_str(&format!("\tdirectory = {}\n", target.display()));
            contents.push_str(&format!("\tdirectory = {}\n", entry.source));
        }
        let path = home.join(".gitconfig");
        fsutil::write_file_atomic(&path, &contents, 0o600, uid, gid)?;
        self.logger.daemon(&format!(
            "worktree: wrote {}",
            path.display()
        ));
        Ok(())
    }

    /// Remove worktree-mode targets from the source repo's admin records
    /// before a profile is deleted (the sandbox tree itself is preserved
    /// and chowned to root by the caller). Best effort: failures are
    /// logged, not fatal — this is hygiene, not enforcement.
    pub fn cleanup(&self, profile: &Profile) {
        for entry in &profile.worktree.repos {
            if entry.mode != WorktreeMode::Worktree {
                continue;
            }
            let target = paths::sandbox_subdir(&profile.name, "work").join(&entry.dest);
            if !target.exists() {
                continue;
            }
            let source = Path::new(&entry.source);
            let Ok(meta) = std::fs::metadata(source) else {
                continue;
            };
            let target_str = target.to_string_lossy().into_owned();
            let result = self.git_as(
                meta.uid(),
                meta.gid(),
                &[
                    "-C",
                    &entry.source,
                    "worktree",
                    "remove",
                    "--force",
                    &target_str,
                ],
            );
            if result.success() {
                self.logger.daemon(&format!(
                    "worktree: removed git worktree {} from {}",
                    target.display(),
                    entry.source
                ));
            } else {
                self.logger.daemon(&format!(
                    "worktree: WARNING could not remove git worktree {}: {}",
                    target.display(),
                    result.error_output()
                ));
            }
        }
        // Prune stale admin records (e.g. from earlier manual removals).
        for entry in &profile.worktree.repos {
            if entry.mode != WorktreeMode::Worktree {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&entry.source) {
                let _ = self.git_as(meta.uid(), meta.gid(), &["-C", &entry.source, "worktree", "prune"]);
            }
        }
    }
}
