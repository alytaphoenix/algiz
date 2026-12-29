//! Agent provisioning: copy a known agent's config + credentials from the
//! owner's home into the sandbox home, so the agent can run inside the
//! jail with the owner's identity and model providers.
//!
//! Design (DESIGN.md "Built-in agents", SECURITY.md "Agent provisioning"):
//! - Explicit and owner-invoked only (`agent.provision`, owner/root peer,
//!   audit-logged). Nothing is ever copied automatically.
//! - Source paths are the owner's home + fixed relative paths from
//!   `AgentKind::provision_paths()` — no user-controlled path input.
//! - The destination chain is verified symlink-free before any write: the
//!   sandboxed process controls the sandbox home's contents and could
//!   plant a symlink to redirect a root copy (fail closed — refuse).
//! - Copies run as root, then the tree is chowned to the service account
//!   and locked down (dirs 0700, files 0600) with the symlink- and
//!   hardlink-safe fsutil helpers.
//! - Re-provisioning replaces the previous copy (clean refresh).

use std::path::Path;
use std::time::Duration;

use algiz_core::paths;
use algiz_core::profile::Profile;

use crate::fsutil;
use crate::logger::Logger;
use crate::process;

const CP: &str = "/bin/cp";
const COPY_TIMEOUT: Duration = Duration::from_secs(120);

/// Copy the profile's known agent config + credentials into the sandbox
/// home. `uid`/`gid` are the profile's service account. Returns report
/// lines (one per provision path).
pub fn provision(
    logger: &Logger,
    profile: &Profile,
    uid: u32,
    gid: u32,
) -> Result<Vec<String>, String> {
    let kind = profile
        .agent
        .as_ref()
        .map(|a| a.name)
        .ok_or_else(|| format!("profile {} declares no [agent] section", profile.name))?;
    let owner = crate::accounts::owner_uid()
        .ok_or("agent provision: /var/db/algiz/owner missing — cannot resolve owner home")?;
    let home = fsutil::home_for_uid(owner)
        .ok_or_else(|| format!("agent provision: cannot resolve home dir for owner uid {owner}"))?;
    let sandbox_home = paths::sandbox_subdir(&profile.name, "home");
    if !sandbox_home.is_dir() {
        return Err(format!(
            "agent provision: sandbox home {} does not exist",
            sandbox_home.display()
        ));
    }

    logger.daemon(&format!(
        "agent.provision: {} ({:?}) from {} into {}",
        profile.name,
        kind,
        home,
        sandbox_home.display()
    ));

    let mut report = Vec::new();
    for rel in kind.provision_paths() {
        let src = Path::new(&home).join(rel);
        let dst = sandbox_home.join(rel);

        let Ok(src_meta) = std::fs::symlink_metadata(&src) else {
            report.push(format!("{rel}: skipped (not present in owner home)"));
            continue;
        };

        // Fail closed on symlinks anywhere in the destination chain.
        check_dst_chain(&sandbox_home, rel)?;

        // Back up jail-owned excluded files (in memory, size-capped) before
        // replacing the destination: exclusions are bidirectional — the
        // host's version must never enter the jail, and the jail's own
        // version (e.g. its managed-service port + password) survives
        // re-provisioning.
        let mut backups: Vec<(String, Vec<u8>)> = Vec::new();
        for exclusion in kind.provision_exclusions() {
            let p = sandbox_home.join(exclusion);
            if p.starts_with(&dst) {
                if let Ok(m) = std::fs::symlink_metadata(&p) {
                    if m.is_file() && m.len() <= 1_000_000 {
                        if let Ok(bytes) = std::fs::read(&p) {
                            backups.push((exclusion.to_string(), bytes));
                        }
                    }
                }
            }
        }

        // Clean re-provision: remove any existing real destination.
        if let Ok(m) = std::fs::symlink_metadata(&dst) {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "agent provision: {rel}: destination is a symlink — refusing (fail closed)"
                ));
            }
            if m.is_dir() {
                let _ = std::fs::remove_dir_all(&dst);
            } else {
                let _ = std::fs::remove_file(&dst);
            }
        }

        // Ensure parent directories exist, service-owned 0700.
        ensure_parents(&sandbox_home, rel, uid, gid)?;

        // Copy as root (source is the owner's own config — owner-controlled).
        let src_s = src.to_string_lossy().into_owned();
        let dst_s = dst.to_string_lossy().into_owned();
        let result = if src_meta.is_dir() {
            process::run(CP, &["-R", &src_s, &dst_s], Some(COPY_TIMEOUT))
        } else {
            process::run(CP, &[&src_s, &dst_s], Some(COPY_TIMEOUT))
        };
        if !result.success() {
            return Err(format!(
                "agent provision: {rel}: copy failed: {}",
                result.error_output()
            ));
        }

        // Remove excluded host runtime state (e.g. opencode's
        // service.json — the HOST service's password must not enter
        // the jail; see AgentKind::provision_exclusions).
        for exclusion in kind.provision_exclusions() {
            let excluded = sandbox_home.join(exclusion);
            if let Ok(m) = std::fs::symlink_metadata(&excluded) {
                if m.is_dir() {
                    let _ = std::fs::remove_dir_all(&excluded);
                } else {
                    let _ = std::fs::remove_file(&excluded);
                }
                logger.daemon(&format!("agent.provision: excluded {exclusion}"));
                report.push(format!("{exclusion}: excluded (host runtime state)"));
            }
        }

        // Restore jail-owned excluded files backed up above.
        for (excl_rel, bytes) in &backups {
            let p = sandbox_home.join(excl_rel);
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&p, bytes).is_ok() {
                logger.daemon(&format!("agent.provision: preserved jail-owned {excl_rel}"));
                report.push(format!("{excl_rel}: preserved (jail-owned state)"));
            }
        }

        // Lock down: service-owned, dirs 0700, files 0600 (credentials).
        fsutil::chown_recursive(&dst, uid, gid);
        fsutil::chmod_recursive(&dst, 0o700, 0o600);

        logger.daemon(&format!("agent.provision: {rel} provisioned"));
        report.push(format!("{rel}: provisioned"));
    }
    Ok(report)
}

/// Verify no component of the destination chain (under the sandbox home)
/// is a symlink. The sandboxed process controls the sandbox home's
/// contents; a planted symlink would redirect this root copy.
fn check_dst_chain(sandbox_home: &Path, rel: &str) -> Result<(), String> {
    let mut current = sandbox_home.to_path_buf();
    if let Ok(m) = std::fs::symlink_metadata(&current) {
        if m.file_type().is_symlink() {
            return Err(format!(
                "agent provision: sandbox home {} is a symlink — refusing (fail closed)",
                current.display()
            ));
        }
    }
    for component in rel.split('/') {
        if component.is_empty() {
            continue;
        }
        current = current.join(component);
        if let Ok(m) = std::fs::symlink_metadata(&current) {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "agent provision: {} is a symlink — refusing (fail closed)",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Create any missing parent directories of `rel` under the sandbox home,
/// service-owned 0700; re-assert 0700/service on existing ones.
fn ensure_parents(sandbox_home: &Path, rel: &str, uid: u32, gid: u32) -> Result<(), String> {
    let components: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let mut current = sandbox_home.to_path_buf();
    // All but the last component are parents.
    for component in components.iter().take(components.len().saturating_sub(1)) {
        current = current.join(component);
        if current.exists() {
            let _ = fsutil::chown(&current.to_string_lossy(), uid, gid);
            let _ = fsutil::chmod(&current.to_string_lossy(), 0o700);
        } else {
            fsutil::ensure_dir(&current.to_string_lossy(), 0o700, uid, gid)?;
        }
    }
    Ok(())
}
