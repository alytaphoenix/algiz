//! Filesystem and launchd constants (DESIGN.md "Filesystem layout").

use std::path::PathBuf;

pub const PREFIX: &str = "/Library/Algiz";
pub const BIN_DIR: &str = "/Library/Algiz/bin";
pub const APPS_DIR: &str = "/Library/Algiz/apps";
/// Root-owned copies of known agent bundles (install.sh --pi-bundle).
pub const AGENTS_DIR: &str = "/Library/Algiz/agents";
pub const SOURCE_PROFILES_DIR: &str = "/Library/Algiz/profiles";

pub const DB_DIR: &str = "/var/db/algiz";
pub const OWNER_FILE: &str = "/var/db/algiz/owner";
pub const STATE_FILE: &str = "/var/db/algiz/state.json";
pub const PROFILES_DIR: &str = "/var/db/algiz/profiles";
pub const LAUNCHER_DIR: &str = "/var/db/algiz/launcher";
pub const PF_DIR: &str = "/var/db/algiz/pf";
pub const PF_RULES_FILE: &str = "/var/db/algiz/pf/sandboxes.rules";
pub const STAGING_DIR: &str = "/var/db/algiz/staging";
pub const SANDBOXES_DIR: &str = "/var/db/algiz/sandboxes";

pub const LOG_DIR: &str = "/var/log/algiz";
pub const AUDIT_LOG: &str = "/var/log/algiz/audit.log";
pub const DAEMON_LOG: &str = "/var/log/algiz/algizd.log";

pub const RUN_DIR: &str = "/var/run/algiz";
pub const STATS_SOCK: &str = "/var/run/algiz/stats.sock";
pub const CONTROL_SOCK: &str = "/var/run/algiz/control.sock";

pub const PF_ANCHOR: &str = "com.algiz.sandboxes";
pub const DAEMON_LABEL: &str = "com.algiz.daemon";
pub const DAEMON_PLIST: &str = "/Library/LaunchDaemons/com.algiz.daemon.plist";
pub const PF_CONF: &str = "/etc/pf.conf";

/// Standard per-sandbox subdirectories (DESIGN.md). Each is created by the
/// daemon with the ownership/modes from the design; `data` additionally
/// switches mode with the sandbox's active state.
pub const SANDBOX_SUBDIRS: [&str; 5] = ["home", "tmp", "cache", "data", "work"];

pub fn profile_path(name: &str) -> PathBuf {
    PathBuf::from(PROFILES_DIR).join(format!("{name}.toml"))
}

pub fn launcher_spec_path(name: &str) -> PathBuf {
    PathBuf::from(LAUNCHER_DIR).join(format!("{name}.conf"))
}

/// Root-owned marker the daemon creates on activation and removes on
/// deactivation. The setuid launcher refuses to exec without it, so a
/// program can never start as the service user while no pf rules are
/// loaded (fail-closed on the direct-spawn path).
pub fn launcher_active_marker_path(name: &str) -> PathBuf {
    PathBuf::from(LAUNCHER_DIR).join(format!("{name}.active"))
}

pub fn sandbox_dir(name: &str) -> PathBuf {
    PathBuf::from(SANDBOXES_DIR).join(name)
}

pub fn sandbox_subdir(name: &str, sub: &str) -> PathBuf {
    sandbox_dir(name).join(sub)
}
