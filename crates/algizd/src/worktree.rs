//! Worktree materialization: host → sandbox only, on activation.
//!
//! Design (DESIGN.md "Worktree management"):
//! - Declared per profile (`[[worktree.repos]]`), materialized into the
//!   sandbox's `work/` dir when the sandbox activates. Existing targets
//!   are kept across activations; nothing is ever auto-synced back to the
//!   host — export is an explicit operator action.
//! - `mode = "copy"`: full isolated `cp -R` (also for plain data dirs),
//!   then chowned to the service account.
//! - `mode = "clone"`: `git clone --local` run **as the source repo's
//!   owner uid** (the service account cannot traverse a home-directory
//!   source), then chowned to the service account. Object files are
//!   hardlinks shared with the source repo — recursive chown/chmod skip
//!   multiply-linked files (fsutil) so the source repo is never
//!   re-owned through them; they stay owner-owned mode 444, readable by
//!   the service account. The clone's own `.git` is fully service-owned,
//!   so git works fully inside the jail. Export commits inside the
//!   sandbox as the service account, then fetches into the host repo.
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
use std::os::unix::fs::PermissionsExt;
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
        // Owned by the algiz owner (0755): the owner can materialize
        // targets via owner-uid git through plain owner permissions — no
        // dependence on supplementary group inheritance (CommandExt::uid/gid
        // children keep only their primary group, a field-test lesson).
        // Service accounts get traverse-only access (r-x for other) and
        // cannot create or rename entries; targets inside are chowned to
        // the service account.
        let owner = crate::accounts::owner_uid()
            .ok_or("worktree: /var/db/algiz/owner missing — cannot materialize")?;
        let dir_gid = fsutil::admin_gid().unwrap_or(0);
        fsutil::ensure_dir(&work_dir.to_string_lossy(), 0o755, owner, dir_gid)?;
        let mut done = Vec::new();
        for entry in &profile.worktree.repos {
            let target = work_dir.join(&entry.dest);
            if target.exists() {
                self.logger.daemon(&format!(
                    "worktree: {} already present — keeping (persists across activations)",
                    target.display()
                ));
            } else {
                match entry.mode {
                    WorktreeMode::Copy => self.copy_entry(entry, &target, uid, gid)?,
                    WorktreeMode::Clone => self.clone_entry(entry, &target, uid, gid)?,
                    WorktreeMode::Worktree => {
                        self.worktree_entry(profile, entry, &target, uid, gid)?
                    }
                }
            }
            // Normalize modes and re-assert ownership on every activation:
            // heals trees created under a restrictive daemon umask (0744
            // dirs blocked owner traversal) and keeps targets service-owned.
            // Never follows symlinks (fsutil helpers are link-safe).
            Self::normalize_modes(&target);
            fsutil::chown_recursive(&target, uid, gid);
            if entry.mode == WorktreeMode::Worktree {
                // The shared admin dir lives in the source repo; git created
                // it under the daemon umask, so normalize its modes too and
                // re-assert the source owner's ownership.
                let git_dir = Path::new(&entry.source).join(".git");
                let admin_parent = git_dir.join("worktrees");
                let admin = admin_parent.join(&entry.dest);
                if admin.exists() {
                    Self::normalize_modes(&admin);
                    if let Ok(m) = std::fs::metadata(&entry.source) {
                        fsutil::chown_recursive(&admin, m.uid(), m.gid());
                    }
                    let _ = fsutil::chmod(&admin_parent.to_string_lossy(), 0o755);
                }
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

    /// Git clone --local: run git as the source repo's owner (the service
    /// account cannot traverse a home-directory source), then the
    /// unconditional chown in materialize re-owns the tree to the service
    /// account. Object files are hardlinks into the source repo's object
    /// store: fsutil::chown_recursive skips multiply-linked files, so
    /// those stay owned by the source owner at mode 444 (readable by the
    /// service account) and the source repo is never re-owned through
    /// them. Everything else — the clone's own refs, index, config,
    /// working tree — becomes service-owned, so git works fully inside
    /// the jail. The clone is independent: deleting the profile or the
    /// source repo leaves the sandbox copy usable (objects persist via
    /// the hardlinks).
    fn clone_entry(
        &self,
        entry: &WorktreeEntry,
        target: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), String> {
        let source = Path::new(&entry.source);
        if !source.join(".git").exists() {
            return Err(format!(
                "worktree source {} is not a git repository (no .git); \\
                 use mode \"copy\" for plain directories",
                entry.source
            ));
        }
        let meta = std::fs::metadata(source)
            .map_err(|e| format!("worktree source {}: {e}", entry.source))?;
        let (src_uid, src_gid) = (meta.uid(), meta.gid());
        let target_str = target.to_string_lossy().into_owned();

        self.logger.daemon(&format!(
            "worktree: git clone --local {} -> {} (as uid {src_uid})",
            entry.source,
            target.display()
        ));
        let result = self.git_as_timeout(
            src_uid,
            src_gid,
            &["clone", "--local", &entry.source, &target_str],
            COPY_TIMEOUT,
        );
        if !result.success() {
            return Err(format!(
                "worktree clone of {} failed: {}",
                entry.source,
                result.error_output()
            ));
        }
        // Give the clone the source repo's git identity (read as the
        // owner) so commits made inside the jail are attributed to the
        // owner instead of failing with "Please tell me who you are".
        // Export passes -c user.name/email explicitly and overrides this.
        let name_r = self.git_as(src_uid, src_gid, &["-C", &entry.source, "config", "user.name"]);
        let email_r = self.git_as(src_uid, src_gid, &["-C", &entry.source, "config", "user.email"]);
        if !name_r.stdout.trim().is_empty() {
            let _ = self.git_as(
                src_uid,
                src_gid,
                &["-C", &target_str, "config", "user.name", name_r.stdout.trim()],
            );
        }
        if !email_r.stdout.trim().is_empty() {
            let _ = self.git_as(
                src_uid,
                src_gid,
                &["-C", &target_str, "config", "user.email", email_r.stdout.trim()],
            );
        }
        fsutil::chown_recursive(target, uid, gid);
        self.logger
            .daemon(&format!("worktree: cloned {} (mode clone)", entry.dest));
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

    /// Normalize modes after materialization: directories 0755, files keep
/// their execute bits (0644 | exec). Never follows symlinks. Heals trees
/// created under a restrictive daemon umask (0744 dirs have no group/
/// other execute, which blocked owner-uid git traversal in the field).
/// Regular files with more than one hard link are skipped: chmod on a
/// shared inode would change the mode of every link, including the
/// source repo's object files hardlinked into a mode-"clone" target.
fn normalize_modes(root: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if !meta.is_dir() && meta.nlink() > 1 {
        return;
    }
    if meta.is_dir() {
        let _ = fsutil::chmod(&root.to_string_lossy(), 0o755);
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                Self::normalize_modes(&entry.path());
            }
        }
    } else {
        let mode = meta.permissions().mode() & 0o777;
        let _ = fsutil::chmod(&root.to_string_lossy(), 0o644 | (mode & 0o111));
    }
}

/// Run git with the child's uid/gid dropped to the given ids (the
    /// daemon is root; dropping avoids root-owned files in user repos and
    /// satisfies git's safe.directory ownership check). Hooks are disabled
    /// via command-scoped core.hooksPath so a repo's hook scripts never
    /// run with daemon-invoked privileges. HOME is set to the target
    /// uid's home from the system user database — without this the child
    /// inherits the daemon's HOME and git reads the wrong global config
    /// (field finding: identity lookup always came up empty).
    fn git_as(&self, uid: u32, gid: u32, args: &[&str]) -> ProcessResult {
        self.git_as_timeout(uid, gid, args, GIT_TIMEOUT)
    }

    fn git_as_timeout(
        &self,
        uid: u32,
        gid: u32,
        args: &[&str],
        timeout: Duration,
    ) -> ProcessResult {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(GIT);
        command
            .arg("-c")
            .arg("core.hooksPath=/dev/null")
            .args(args)
            .uid(uid)
            .gid(gid)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command.env("GIT_TERMINAL_PROMPT", "0");
        if let Some(home) = home_for_uid(uid) {
            command.env("HOME", home);
        }
        process::run_command(command, Some(timeout))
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

    /// Explicit export: commit the sandbox's changes and publish them on a
    /// branch in the host repo, so the work can be merged at release time.
    /// Never automatic — this is the owner-invoked counterpart of
    /// materialization.
    ///
    /// - worktree mode: the target shares the source repo, so the commit
    ///   (made as the source's owner, with a command-scoped safe.directory
    ///   for the service-owned worktree files) lands directly on the
    ///   worktree branch in the host repo.
    /// - copy mode: the commit is made inside the isolated copy as the
    ///   service account (it owns that repo), then fetched into the host
    ///   repo as the source's owner under `algiz/<profile>--<dest>`.
    /// - clone mode: same as copy mode — the clone's own .git is fully
    ///   service-owned, so the commit is made inside the sandbox as the
    ///   service account and fetched into the host repo under
    ///   `algiz/<profile>--<dest>`. (Hardlinked object files stay owned by
    ///   the source owner; the fetch reads them as the owner.)
    /// - `into` optionally fast-forwards a host branch to the exported
    ///   ref (fetch ref-update, working tree untouched); non-FF is
    ///   reported with the manual merge command instead of forced.
    pub fn export(
        &self,
        profile: &Profile,
        uid: u32,
        gid: u32,
        message: &str,
        into: Option<&str>,
    ) -> Result<Vec<String>, String> {
        if profile.worktree.repos.is_empty() {
            return Err("profile declares no worktree entries".into());
        }
        if message.trim().is_empty() || message.contains('\n') {
            return Err("export message must be a non-empty single line".into());
        }
        let mut report = Vec::new();
        for entry in &profile.worktree.repos {
            let target = paths::sandbox_subdir(&profile.name, "work").join(&entry.dest);
            if !target.exists() {
                report.push(format!("{}: skipped (not materialized)", entry.dest));
                continue;
            }
            let target_str = target.to_string_lossy().into_owned();
            if !target.join(".git").exists() {
                report.push(format!(
                    "{}: skipped (not a git repository — data copies have nothing to export)",
                    entry.dest
                ));
                continue;
            }
            // The jail runs with a restrictive umask, so files the sandboxed
            // process created are 0600 (and any .git it initialized is 0700)
            // service-owned. Export git runs as the source owner (worktree
            // mode) or fetches as the owner (copy mode) and could not read
            // those. Heal modes first; normalize_modes never follows symlinks.
            Self::normalize_modes(&target);
            let source_meta = std::fs::metadata(&entry.source)
                .map_err(|e| format!("worktree source {}: {e}", entry.source))?;
            let (suid, sgid) = (source_meta.uid(), source_meta.gid());

            // Commit identity: the source repo's configured user, read as
            // its owner; fallback is explicit and logged.
            let name_r = self.git_as(suid, sgid, &["-C", &entry.source, "config", "user.name"]);
            let email_r = self.git_as(suid, sgid, &["-C", &entry.source, "config", "user.email"]);
            let author_name = {
                let n = name_r.stdout.trim();
                if n.is_empty() { "Algiz Export" } else { n }
            };
            let author_email = {
                let e = email_r.stdout.trim();
                if e.is_empty() { "algiz@localhost" } else { e }
            };
            if name_r.stdout.trim().is_empty() || email_r.stdout.trim().is_empty() {
                self.logger.daemon(&format!(
                    "worktree: WARNING no git identity configured in {} — exporting as {author_name} <{author_email}>",
                    entry.source
                ));
            }

            let exported_ref: String = match entry.mode {
                WorktreeMode::Worktree => {
                    let branch = profile.worktree_branch(entry);
                    let safe = format!("safe.directory={target_str}");
                    let status = self.git_as(
                        suid,
                        sgid,
                        &["-c", &safe, "-C", &target_str, "status", "--porcelain"],
                    );
                    if !status.success() {
                        return Err(format!(
                            "{}: git status failed: {}",
                            entry.dest,
                            status.error_output()
                        ));
                    }
                    if status.stdout.trim().is_empty() {
                        report.push(format!("{}: no changes to export", entry.dest));
                    } else {
                        let add = self.git_as(
                            suid,
                            sgid,
                            &["-c", &safe, "-C", &target_str, "add", "-A"],
                        );
                        if !add.success() {
                            return Err(format!("{}: git add failed: {}", entry.dest, add.error_output()));
                        }
                        let commit = self.git_as(
                            suid,
                            sgid,
                            &[
                                "-c", &safe,
                                "-c", &format!("user.name={author_name}"),
                                "-c", &format!("user.email={author_email}"),
                                "-C", &target_str,
                                "commit", "-m", message,
                            ],
                        );
                        if !commit.success() {
                            return Err(format!(
                                "{}: git commit failed: {}",
                                entry.dest,
                                commit.error_output()
                            ));
                        }
                        report.push(format!(
                            "{}: committed as {author_name} <{author_email}> on branch {branch} (shared repo — already visible on the host)",
                            entry.dest
                        ));
                    }
                    branch
                }
                WorktreeMode::Copy | WorktreeMode::Clone => {
                    // Commit inside the isolated copy/clone as the service
                    // account (it owns that repo), with the owner's
                    // identity passed explicitly.
                    let status = self.git_as(uid, gid, &["-C", &target_str, "status", "--porcelain"]);
                    if !status.success() {
                        return Err(format!(
                            "{}: git status failed: {}",
                            entry.dest,
                            status.error_output()
                        ));
                    }
                    if !status.stdout.trim().is_empty() {
                        let add = self.git_as(uid, gid, &["-C", &target_str, "add", "-A"]);
                        if !add.success() {
                            return Err(format!("{}: git add failed: {}", entry.dest, add.error_output()));
                        }
                        let commit = self.git_as(
                            uid,
                            gid,
                            &[
                                "-c", &format!("user.name={author_name}"),
                                "-c", &format!("user.email={author_email}"),
                                "-C", &target_str,
                                "commit", "-m", message,
                            ],
                        );
                        if !commit.success() {
                            return Err(format!(
                                "{}: git commit failed: {}",
                                entry.dest,
                                commit.error_output()
                            ));
                        }
                    }
                    let branch_r = self.git_as(
                        uid,
                        gid,
                        &["-C", &target_str, "rev-parse", "--abbrev-ref", "HEAD"],
                    );
                    let src_branch = branch_r.stdout.trim().to_string();
                    if src_branch.is_empty() || src_branch == "HEAD" {
                        return Err(format!(
                            "{}: cannot determine branch in sandbox copy (detached HEAD?)",
                            entry.dest
                        ));
                    }
                    // Sibling-ref naming: `algiz/<profile>--<dest>` cannot
                    // D/F-conflict with the worktree-mode default branch
                    // `algiz/<profile>` (a loose ref file blocks creating
                    // refs beneath it as a directory — field finding).
                    let export_branch = format!("algiz/{}--{}", profile.name, entry.dest);
                    let safe_t = format!("safe.directory={target_str}");
                    let fetch = self.git_as(
                        suid,
                        sgid,
                        &[
                            "-c", &safe_t,
                            "-C", &entry.source,
                            "fetch", &target_str,
                            &format!("{src_branch}:refs/heads/{export_branch}"),
                        ],
                    );
                    if !fetch.success() {
                        return Err(format!(
                            "{}: fetch into host repo failed: {}",
                            entry.dest,
                            fetch.error_output()
                        ));
                    }
                    report.push(format!(
                        "{}: exported branch {src_branch} -> host branch {export_branch}",
                        entry.dest
                    ));
                    export_branch
                }
            };

            if let Some(into_branch) = into {
                let ff = self.git_as(
                    suid,
                    sgid,
                    &[
                        "-C",
                        &entry.source,
                        "fetch",
                        ".",
                        &format!("{exported_ref}:{into_branch}"),
                    ],
                );
                if ff.success() {
                    report.push(format!(
                        "{}: fast-forwarded host branch {into_branch} to {exported_ref}",
                        entry.dest
                    ));
                } else {
                    report.push(format!(
                        "{}: could not fast-forward {into_branch} — merge manually: git -C {} merge {}",
                        entry.dest, entry.source, exported_ref
                    ));
                }
            }
        }
        Ok(report)
    }

    /// Remove worktree-mode targets from the source repo's admin records
    /// before a profile is deleted (the sandbox tree itself is preserved
    /// and chowned to root by the caller). Best effort: failures are
    /// logged, not fatal — this is hygiene, not enforcement.
    ///
    /// Runs as root with a command-scoped safe.directory: the target tree
    /// is service-owned, so the source owner could not delete its files.
    /// remove/prune only delete; hooks are disabled in git_as.
    pub fn cleanup(&self, profile: &Profile) {
        for entry in &profile.worktree.repos {
            if entry.mode != WorktreeMode::Worktree {
                continue;
            }
            let target = paths::sandbox_subdir(&profile.name, "work").join(&entry.dest);
            if !target.exists() {
                continue;
            }
            let target_str = target.to_string_lossy().into_owned();
            let result = self.git_as(
                0,
                0,
                &[
                    "-c",
                    "safe.directory=*",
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
            let _ = self.git_as(
                0,
                0,
                &[
                    "-c",
                    "safe.directory=*",
                    "-C",
                    &entry.source,
                    "worktree",
                    "prune",
                ],
            );
        }
    }
}

/// Home directory for a uid, from the system user database (getpwuid_r).
/// Used to set HOME for uid-dropped git children so git reads that
/// user's global config rather than the daemon's.
fn home_for_uid(uid: u32) -> Option<String> {
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 16384];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
            let home = std::ffi::CStr::from_ptr(pwd.pw_dir)
                .to_string_lossy()
                .into_owned();
            if home.is_empty() {
                None
            } else {
                Some(home)
            }
        } else {
            None
        }
    }
}
