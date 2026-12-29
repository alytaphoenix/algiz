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

/// Root-owned pi launcher wrapper written into /Library/Algiz/agents/pi.
const PI_WRAPPER: &str = "#!/bin/sh\n# Algiz pi agent launcher — root-owned copy installed by `algiz agent install pi`.\n# Refresh after a pi upgrade: algiz agent install pi\nexec /Library/Algiz/agents/pi/node /Library/Algiz/agents/pi/bundle/dist/bundle/cli.js \"$@\"\n";

/// Install the root-owned pi agent copy from an npm prefix
/// (`agent.install-pi`, owner/root peer, audit-logged). Used by
/// `algiz agent install pi` after the npm install, and usable directly
/// as `algiz agent install-pi <prefix>` for an existing install.
///
/// Verifies the source before copying: <prefix>/bin/node must be an
/// executable regular file, and the package's package.json must name
/// the pi coding agent ("ensure we have the right agent"). Copies node
/// + the package into /Library/Algiz/agents/pi as root:wheel (dirs 0755,
/// files 0644, node/wrapper 0755) and writes the launcher wrapper.
pub fn install_pi(logger: &Logger, prefix: &str) -> Result<Vec<String>, String> {
    use std::os::unix::fs::PermissionsExt;

    if !prefix.starts_with('/') || prefix.split('/').any(|c| c == "..") {
        return Err(format!(
            "agent install-pi: prefix {prefix:?} must be an absolute path without '..'"
        ));
    }
    let node_src = format!("{prefix}/bin/node");
    let pkg_src = format!("{prefix}/lib/node_modules/@earendil-works/pi-coding-agent");

    let node_meta = std::fs::metadata(&node_src)
        .map_err(|_| format!("agent install-pi: no node at {node_src}"))?;
    if !node_meta.is_file() || node_meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("agent install-pi: {node_src} is not an executable file"));
    }

    let pkg_json_path = format!("{pkg_src}/package.json");
    let pkg_json = std::fs::read_to_string(&pkg_json_path)
        .map_err(|_| format!("agent install-pi: no package at {pkg_src}"))?;
    let parsed = serde_json::from_str::<serde_json::Value>(&pkg_json).ok();
    let pkg_name = parsed
        .as_ref()
        .and_then(|v| v["name"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let pkg_version = parsed
        .as_ref()
        .and_then(|v| v["version"].as_str().map(str::to_owned))
        .unwrap_or_default();
    if !algiz_core::profile::pi_package_name_matches(&pkg_name) {
        return Err(format!(
            "agent install-pi: {pkg_json_path} names {pkg_name:?}, not the pi coding agent — refusing"
        ));
    }

    let agents_dir = paths::AGENTS_DIR;
    let dst_dir = Path::new(agents_dir).join("pi");
    fsutil::ensure_dir(agents_dir, 0o755, 0, 0)?;
    fsutil::ensure_dir(&dst_dir.to_string_lossy(), 0o755, 0, 0)?;

    let mut report = Vec::new();

    // node binary.
    let node_dst = dst_dir.join("node");
    let result = process::run(
        CP,
        &[&node_src, &node_dst.to_string_lossy()],
        Some(COPY_TIMEOUT),
    );
    if !result.success() {
        return Err(format!("agent install-pi: node copy failed: {}", result.error_output()));
    }
    let _ = fsutil::chown(&node_dst.to_string_lossy(), 0, 0);
    let _ = fsutil::chmod(&node_dst.to_string_lossy(), 0o755);
    report.push("node: installed".to_string());

    // Package bundle (clean refresh).
    let bundle_dst = dst_dir.join("bundle");
    if bundle_dst.exists() {
        let _ = std::fs::remove_dir_all(&bundle_dst);
    }
    let result = process::run(
        CP,
        &["-R", &pkg_src, &bundle_dst.to_string_lossy()],
        Some(COPY_TIMEOUT),
    );
    if !result.success() {
        return Err(format!("agent install-pi: bundle copy failed: {}", result.error_output()));
    }
    fsutil::chown_recursive(&bundle_dst, 0, 0);
    fsutil::chmod_recursive(&bundle_dst, 0o755, 0o644);
    // Provenance in the report: exactly what was adopted, from where.
    report.push(format!(
        "bundle: installed {pkg_name} {pkg_version} from {prefix}"
    ));

    // Launcher wrapper.
    let wrapper = dst_dir.join("pi");
    fsutil::write_file_atomic(&wrapper, PI_WRAPPER, 0o755, 0, 0)
        .map_err(|e| format!("agent install-pi: wrapper write failed: {e}"))?;
    report.push("wrapper: installed".to_string());

    logger.daemon(&format!(
        "agent.install-pi: installed pi from {prefix} into {}",
        dst_dir.display()
    ));
    Ok(report)
}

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
