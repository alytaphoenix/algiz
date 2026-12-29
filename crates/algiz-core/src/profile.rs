//! Declarative sandbox profiles: types, parsing, and validation.
//!
//! A profile is a TOML file (DESIGN.md "Profiles"). Validation is pure and
//! collects *all* errors so `algiz validate` can report everything at once.
//! The daemon only enacts profiles that pass [`validate`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::paths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub program: Program,
    #[serde(default)]
    pub environment: Environment,
    pub network: Network,
    #[serde(default)]
    pub directories: Directories,
    #[serde(default)]
    pub scripts: Scripts,
    #[serde(default)]
    pub worktree: Worktree,
    /// Built-in agent support: declares which known agent this profile
    /// drives inside the jail (`algiz sandbox <name> agent`). Optional.
    #[serde(default)]
    pub agent: Option<AgentConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Program {
    /// Absolute path to the root-owned binary the launcher verifies + execs.
    pub binary: String,
    /// argv[0] shown in process listings. Defaults to the binary's file name.
    #[serde(default)]
    pub argv0: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Environment {
    /// Fixed variables the sandboxed program always receives.
    #[serde(default)]
    pub fixed: BTreeMap<String, String>,
    /// Caller variables with these prefixes pass through (DYLD_*/LD_* never).
    #[serde(default)]
    pub passthrough_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    pub mode: NetworkMode,
    #[serde(default)]
    pub allow: Vec<EgressRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// No egress beyond the global loopback pass.
    Offline,
    /// Egress only to the declared destinations.
    Allowlist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressRule {
    /// Hostname or IP literal.
    pub host: String,
    /// Destination port; `None` means any port.
    #[serde(default)]
    pub port: Option<u16>,
    pub proto: Proto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Directories {
    /// Extra directories beyond the standard tree, with scripted
    /// ownership/modes applied by the daemon as root.
    #[serde(default)]
    pub extra: Vec<ExtraDir>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtraDir {
    pub path: String,
    pub owner: DirOwner,
    /// Four-digit octal mode, e.g. "0750".
    pub mode: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirOwner {
    Service,
    Root,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scripts {
    /// Root-owned script the daemon runs on sandbox enable.
    #[serde(default)]
    pub setup: Option<String>,
    /// Root-owned script the daemon runs on sandbox disable.
    #[serde(default)]
    pub teardown: Option<String>,
}

/// `[worktree]` — repos and data materialized into the sandbox's work
/// directory when the sandbox activates. Direction is host → sandbox only:
/// changes made inside are never auto-synced back (export is an explicit
/// operator action), so materialization cannot become a write primitive
/// against the host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Worktree {
    /// `[[worktree.repos]]` entries. `mode = "worktree"` git-worktrees a
    /// repo (shares the source's .git); `mode = "clone"` makes a
    /// hardlinked but independent service-owned clone (git works fully
    /// inside the jail); `mode = "copy"` makes a full isolated copy
    /// (also used for plain data directories).
    #[serde(default)]
    pub repos: Vec<WorktreeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeEntry {
    /// Absolute host path to materialize from. Existence and (for worktree
    /// mode) git-repo-ness are checked by the daemon at activation time —
    /// validation here stays pure.
    pub source: String,
    /// Single path component, created under the sandbox's `work/` dir.
    pub dest: String,
    pub mode: WorktreeMode,
    /// Branch for worktree mode; created if missing. Defaults to
    /// `algiz/<profile-name>`.
    #[serde(default)]
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorktreeMode {
    /// `git worktree add` — fast, space-efficient, but the sandbox shares
    /// the source repo's object store and refs (documented in SECURITY.md).
    /// The shared gitdir lives under the source repo, so git inside the
    /// jail cannot reach it when the source is under a home directory the
    /// service account cannot traverse (the common case) — export does
    /// the committing from the daemon side.
    Worktree,
    /// Full isolated copy — no shared state with the host.
    Copy,
    /// `git clone --local` — hardlinked object store (space-efficient,
    /// like worktree mode) but a fully independent, service-owned `.git`
    /// inside the sandbox, so git works fully inside the jail. Hardlinked
    /// object files stay owned by the source repo's owner (recursive
    /// chown/chmod skip multiply-linked files — see fsutil); they are
    /// mode 444 and readable by the service account. Export commits
    /// inside the sandbox as the service account, then fetches the branch
    /// into the host repo under `algiz/<profile>--<dest>` (sibling-ref
    /// naming — `algiz/<profile>/<dest>` would D/F-conflict with the
    /// worktree-mode default branch `algiz/<profile>`).
    Clone,
}

/// Pure per-entry status for the CLI (presence/size are I/O added by the
/// caller).
#[derive(Debug, Clone)]
pub struct WorktreeStatusInfo {
    pub dest: String,
    pub mode: WorktreeMode,
    pub source: String,
    pub branch: Option<String>,
    pub target: PathBuf,
}

/// Built-in agent support: the known coding agents algiz knows how to
/// launch inside a jail and provision credentials for. Keep this list
/// small and explicit — each entry is a security-relevant integration
/// (binary paths, credential files) reviewed in SECURITY.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    /// pi (pi.dev) — node-based coding agent. Must be installed at a
    /// world-executable prefix (/opt/homebrew, /usr/local) so the service
    /// uid can reach it — verification enforces this (home-dir installs
    /// behind 0750 are rejected). The launcher's fixed PATH includes
    /// /opt/homebrew/bin and /usr/local/bin, so `#!/usr/bin/env node`
    /// shebangs resolve inside the jail.
    Pi,
    /// opencode (opencode.ai) — single binary, usually Homebrew.
    Opencode,
}

impl AgentKind {
    /// Parse an agent name from the command line ("pi" / "opencode").
    pub fn from_name(name: &str) -> Option<AgentKind> {
        match name {
            "pi" => Some(AgentKind::Pi),
            "opencode" => Some(AgentKind::Opencode),
            _ => None,
        }
    }

    /// The binary's file name (for disk search).
    pub fn binary_name(&self) -> &'static str {
        match self {
            AgentKind::Pi => "pi",
            AgentKind::Opencode => "opencode",
        }
    }

    /// The canonical npm package (node-distributed agents only).
    pub fn npm_package(&self) -> Option<&'static str> {
        match self {
            AgentKind::Pi => Some("@earendil-works/pi-coding-agent"),
            AgentKind::Opencode => None,
        }
    }

    /// Default binary search paths, in order. The profile's
    /// `[agent] binary` override wins over these.
    pub fn binary_candidates(&self) -> &'static [&'static str] {
        match self {
            AgentKind::Pi => &["/opt/homebrew/bin/pi", "/usr/local/bin/pi"],
            AgentKind::Opencode => &["/opt/homebrew/bin/opencode", "/usr/local/bin/opencode"],
        }
    }

    /// Credential/config paths (relative to the owner's home) that
    /// `agent provision` copies into the sandbox home. Files that do not
    /// exist are skipped; directories are copied recursively. Deliberately
    /// excludes bulk data (e.g. opencode's session database) — config and
    /// credentials only.
    pub fn provision_paths(&self) -> &'static [&'static str] {
        match self {
            AgentKind::Pi => &[".pi/agent"],
            AgentKind::Opencode => &[".config/opencode", ".local/share/opencode/auth.json"],
        }
    }

    /// Paths (relative to the owner's home) excluded from provisioning
    /// even when they live inside a copied directory. These are host
    /// runtime state whose credentials must NOT enter a jail: opencode's
    /// `service.json` holds the password of the HOST's background service
    /// — and because a pf jail shares the host's loopback, a jailed
    /// process holding that password could drive the host's unjailed
    /// service (jail escape via copied credentials). The jail's own
    /// service generates a fresh service.json on first run.
    pub fn provision_exclusions(&self) -> &'static [&'static str] {
        match self {
            AgentKind::Pi => &[],
            AgentKind::Opencode => &[".config/opencode/service.json"],
        }
    }
}

/// `[agent]` profile section: declares the known agent this profile
/// drives inside the jail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Which known agent: "pi" or "opencode".
    pub name: AgentKind,
    /// Optional binary override (absolute path). Defaults to the known
    /// candidates for the agent.
    #[serde(default)]
    pub binary: Option<String>,
}

/// Shells whose `-c` / `"$@"` semantics the agent launch wrapper relies
/// on. A profile with an `[agent]` section must use one of these as
/// `program.binary` (the launcher still verifies it is root-owned).
pub const AGENT_SHELLS: [&str; 3] = ["/bin/sh", "/bin/bash", "/bin/zsh"];

/// Does a `--version` output look like a bare semantic version
/// (e.g. pi prints "1.6.1" with no product name)?
pub fn looks_like_version(output: &str) -> bool {
    let t = output.trim().trim_start_matches('v');
    !t.is_empty()
        && t.contains('.')
        && t.chars().all(|c| c.is_ascii_digit() || c == '.')
        && t.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Does a `--version` output identify the expected agent? opencode
/// prints "opencode v2.0.20" (name-checkable); pi prints a bare version,
/// so only the shape is checkable here — the CLI additionally verifies
/// pi's package.json name when the binary resolves into a node package.
pub fn version_output_matches(kind: AgentKind, output: &str) -> bool {
    match kind {
        AgentKind::Opencode => output.to_lowercase().contains("opencode"),
        AgentKind::Pi => looks_like_version(output),
    }
}

/// Does an npm package.json `name` field identify the pi coding agent?
/// Accepts the canonical package and its legacy predecessor.
pub fn pi_package_name_matches(name: &str) -> bool {
    matches!(
        name,
        "@earendil-works/pi-coding-agent" | "@mariozechner/pi-coding-agent"
    )
}

impl Profile {
    /// Parse a profile from TOML text.
    pub fn parse(toml_text: &str) -> Result<Profile, String> {
        toml::from_str(toml_text).map_err(|e| format!("invalid TOML: {e}"))
    }

    /// Default git branch for worktree-mode entries without an explicit
    /// `branch`: `algiz/<profile-name>`.
    pub fn default_worktree_branch(&self) -> String {
        format!("algiz/{}", self.name)
    }

    /// Effective branch for a worktree entry (explicit or default).
    pub fn worktree_branch(&self, entry: &WorktreeEntry) -> String {
        entry
            .branch
            .clone()
            .unwrap_or_else(|| self.default_worktree_branch())
    }

    /// Pure status info for the CLI `worktree list` command. Presence and
    /// size are I/O the CLI adds itself.
    pub fn worktree_status(&self) -> Vec<WorktreeStatusInfo> {
        self.worktree
            .repos
            .iter()
            .map(|e| WorktreeStatusInfo {
                dest: e.dest.clone(),
                mode: e.mode,
                source: e.source.clone(),
                branch: (e.mode == WorktreeMode::Worktree).then(|| self.worktree_branch(e)),
                target: paths::sandbox_subdir(&self.name, "work").join(&e.dest),
            })
            .collect()
    }

    /// argv[0] for the exec'd program: the declared `argv0`, else the
    /// binary's file name.
    pub fn effective_argv0(&self) -> String {
        if let Some(argv0) = &self.program.argv0 {
            return argv0.clone();
        }
        std::path::Path::new(&self.program.binary)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.program.binary.clone())
    }

    /// The hidden service account this profile's program runs as.
    pub fn service_user(&self) -> String {
        service_user_name(&self.name)
    }
}

/// `_algiz_<name>` with dashes converted to underscores (dscl-safe).
pub fn service_user_name(profile_name: &str) -> String {
    format!("_algiz_{}", profile_name.replace('-', "_"))
}

/// Validate a profile, collecting every error. The daemon must refuse to
/// enact a profile with any error.
pub fn validate(profile: &Profile) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    validate_name(&profile.name, &mut errors);
    validate_program(profile, &mut errors);
    validate_environment(profile, &mut errors);
    validate_network(profile, &mut errors);
    validate_directories(profile, &mut errors);
    validate_scripts(profile, &mut errors);
    validate_worktree(profile, &mut errors);
    validate_agent(profile, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_name(name: &str, errors: &mut Vec<String>) {
    // ^[a-z][a-z0-9-]{0,31}$ — the name becomes the service user suffix,
    // pf comment tag, and path components, so it must be path- and
    // dscl-safe.
    let mut chars = name.chars();
    let valid_first = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let valid_rest = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if name.is_empty() || name.len() > 32 || !valid_first || !valid_rest {
        errors.push(format!(
            "name {name:?}: must match ^[a-z][a-z0-9-]{{0,31}}$ (lowercase, path- and dscl-safe)"
        ));
    }
}

/// Reject path traversal and require an absolute path under an allowed root.
fn check_absolute_under(path: &str, roots: &[&str], what: &str, errors: &mut Vec<String>) {
    if !path.starts_with('/') {
        errors.push(format!("{what} {path:?}: must be an absolute path"));
        return;
    }
    for component in path.split('/') {
        if component == ".." {
            errors.push(format!("{what} {path:?}: path traversal ('..') is not allowed"));
            return;
        }
    }
    if !roots.iter().any(|root| path.starts_with(root)) {
        errors.push(format!(
            "{what} {path:?}: must be under one of: {}",
            roots.join(", ")
        ));
    }
}

fn validate_program(profile: &Profile, errors: &mut Vec<String>) {
    let binary = &profile.program.binary;
    if !binary.starts_with('/') {
        errors.push(format!("program.binary {binary:?}: must be an absolute path"));
    } else if binary.split('/').any(|c| c == "..") {
        errors.push(format!("program.binary {binary:?}: path traversal ('..') is not allowed"));
    }
    if let Some(argv0) = &profile.program.argv0 {
        if argv0.is_empty() || argv0.contains('/') || argv0.chars().any(char::is_whitespace) {
            errors.push(format!(
                "program.argv0 {argv0:?}: must be a non-empty name without '/' or whitespace"
            ));
        }
    }
}

/// `[agent]` section: the agent launch wrapper relies on the profile
/// binary being a POSIX shell (`-c` / `"$@"` semantics), and the binary
/// override must be a clean absolute path.
fn validate_agent(profile: &Profile, errors: &mut Vec<String>) {
    let Some(agent) = &profile.agent else {
        return;
    };
    if !AGENT_SHELLS.contains(&profile.program.binary.as_str()) {
        errors.push(format!(
            "program.binary {:?}: profiles with an [agent] section must use a shell ({}) so the agent launch wrapper works",
            profile.program.binary,
            AGENT_SHELLS.join(", ")
        ));
    }
    if let Some(binary) = &agent.binary {
        if !binary.starts_with('/') {
            errors.push(format!("agent.binary {binary:?}: must be an absolute path"));
        } else if binary.split('/').any(|c| c == "..") {
            errors.push(format!(
                "agent.binary {binary:?}: path traversal ('..') is not allowed"
            ));
        }
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Loader variables never pass, in any direction: the exec happens after
/// the privilege drop, when dyld's setuid protections no longer apply.
fn is_loader_variable(name: &str) -> bool {
    name.starts_with("DYLD_") || name.starts_with("LD_")
}

fn validate_environment(profile: &Profile, errors: &mut Vec<String>) {
    for (key, value) in &profile.environment.fixed {
        if !valid_env_name(key) {
            errors.push(format!("environment.fixed key {key:?}: not a valid environment name"));
        }
        if is_loader_variable(key) {
            errors.push(format!(
                "environment.fixed key {key:?}: loader variables (DYLD_*/LD_*) are never set"
            ));
        }
        if value.contains('\n') || value.contains('\0') {
            errors.push(format!(
                "environment.fixed {key:?}: value must not contain newlines or NUL"
            ));
        }
    }
    for prefix in &profile.environment.passthrough_prefixes {
        if prefix.is_empty()
            || !prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            errors.push(format!(
                "environment.passthrough_prefixes entry {prefix:?}: must be [A-Za-z0-9_]+"
            ));
        }
        if is_loader_variable(prefix) {
            errors.push(format!(
                "environment.passthrough_prefixes entry {prefix:?}: loader variables (DYLD_*/LD_*) never pass through"
            ));
        }
    }
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Hostname: dot-separated non-empty alnum/hyphen labels, no leading or
    // trailing dot, no consecutive dots.
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn validate_network(profile: &Profile, errors: &mut Vec<String>) {
    if profile.network.mode == NetworkMode::Offline && !profile.network.allow.is_empty() {
        errors.push(
            "network.mode is \"offline\" but network.allow is non-empty: \
             allow rules are meaningless in offline mode"
                .to_string(),
        );
    }
    for (i, rule) in profile.network.allow.iter().enumerate() {
        let what = format!("network.allow[{i}]");
        if !valid_host(&rule.host) {
            errors.push(format!(
                "{what} host {:?}: must be a hostname or IP literal",
                rule.host
            ));
        }
        if rule.port == Some(0) {
            errors.push(format!("{what} port: must be 1-65535, not 0"));
        }
    }
}

fn valid_mode(mode: &str) -> bool {
    mode.len() == 4 && mode.chars().all(|c| ('0'..='7').contains(&c))
}

fn validate_directories(profile: &Profile, errors: &mut Vec<String>) {
    let sandbox_root = format!("{}/{}", paths::SANDBOXES_DIR, profile.name);
    let roots = [sandbox_root.as_str(), paths::PREFIX];
    for (i, dir) in profile.directories.extra.iter().enumerate() {
        let what = format!("directories.extra[{i}]");
        check_absolute_under(&dir.path, &roots, &what, errors);
        if !valid_mode(&dir.mode) {
            errors.push(format!(
                "{what} mode {:?}: must be a 4-digit octal mode like \"0750\"",
                dir.mode
            ));
        }
    }
}

fn validate_scripts(profile: &Profile, errors: &mut Vec<String>) {
    for (which, script) in [
        ("scripts.setup", &profile.scripts.setup),
        ("scripts.teardown", &profile.scripts.teardown),
    ] {
        if let Some(script) = script {
            // Scripts run as root; they must live in the root-owned tree so
            // no sandboxed program or non-root user can plant or modify them.
            check_absolute_under(script, &[paths::PREFIX], which, errors);
        }
    }
}

/// Git-ref-ish branch name: no whitespace, no `..`, no leading `-`/`/`,
/// no trailing `/` or `.`, and none of git's ref-forbidden characters.
fn valid_branch(branch: &str) -> bool {
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.contains("..")
        || branch.contains("@{")
        || branch.chars().any(|c| {
            c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return false;
    }
    true
}

fn validate_worktree(profile: &Profile, errors: &mut Vec<String>) {
    let mut seen: Vec<&str> = Vec::new();
    for (i, entry) in profile.worktree.repos.iter().enumerate() {
        let what = format!("worktree.repos[{i}]");
        // Source: absolute, no traversal. Host → sandbox is the read
        // direction, so no allowed-root restriction (the profile itself is
        // root-owned and owner-authorized); existence is checked by the
        // daemon at activation time.
        if !entry.source.starts_with('/') {
            errors.push(format!("{what}.source {:?}: must be an absolute path", entry.source));
        } else if entry.source.split('/').any(|c| c == "..") {
            errors.push(format!(
                "{what}.source {:?}: path traversal ('..') is not allowed",
                entry.source
            ));
        }
        // Dest: a single safe path component under the sandbox work dir.
        let dest_ok = !entry.dest.is_empty()
            && !entry.dest.starts_with('/')
            && !entry.dest.contains('/')
            && !entry.dest.contains("..")
            && entry
                .dest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !dest_ok {
            errors.push(format!(
                "{what}.dest {:?}: must be a single path component [A-Za-z0-9._-]+",
                entry.dest
            ));
        }
        if seen.contains(&entry.dest.as_str()) {
            errors.push(format!("{what}.dest {:?}: duplicate dest", entry.dest));
        }
        seen.push(&entry.dest);
        // Branch is only meaningful for worktree mode.
        if entry.mode != WorktreeMode::Worktree && entry.branch.is_some() {
            errors.push(format!(
                "{what}.branch: only valid with mode \"worktree\""
            ));
        }
        if let Some(branch) = &entry.branch {
            if !valid_branch(branch) {
                errors.push(format!(
                    "{what}.branch {branch:?}: not a valid git branch name"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_profile_toml() -> &'static str {
        r#"
name = "research-agent"
description = "Web research agent"

[program]
binary = "/Library/Algiz/apps/research-agent/current/agent"
argv0 = "agent"

[environment]
fixed = { MYAPP_MODE = "production" }
passthrough_prefixes = ["MYAPP_", "HF_"]

[network]
mode = "allowlist"
allow = [
  { host = "api.example.com", port = 443, proto = "tcp" },
  { host = "192.0.2.10", port = 53, proto = "udp" },
]

[directories]
extra = [
  { path = "/var/db/algiz/sandboxes/research-agent/shared", owner = "service", mode = "0750" },
]

[scripts]
setup = "/Library/Algiz/profiles/research-agent/setup.sh"
"#
    }

    #[test]
    fn valid_profile_parses_and_validates() {
        let profile = Profile::parse(valid_profile_toml()).expect("parses");
        assert!(validate(&profile).is_ok(), "{:?}", validate(&profile));
        assert_eq!(profile.service_user(), "_algiz_research_agent");
        assert_eq!(profile.effective_argv0(), "agent");
    }

    #[test]
    fn argv0_defaults_to_binary_file_name() {
        let toml = r#"
name = "x"
[program]
binary = "/Library/Algiz/apps/x/current/runner"
[network]
mode = "offline"
"#;
        let profile = Profile::parse(toml).expect("parses");
        assert_eq!(profile.effective_argv0(), "runner");
        assert!(validate(&profile).is_ok());
    }

    #[test]
    fn rejects_bad_names() {
        for name in ["", "1abc", "-abc", "Abc", "a_b", "a/b", "a..b", &"a".repeat(33)] {
            let mut p = Profile::parse(valid_profile_toml()).unwrap();
            p.name = name.to_string();
            assert!(validate(&p).is_err(), "name {name:?} should be rejected");
        }
    }

    #[test]
    fn rejects_relative_and_traversing_binary() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.program.binary = "relative/path".into();
        assert!(validate(&p).is_err());
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.program.binary = "/Library/Algiz/../etc/passwd".into();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn rejects_loader_prefixes() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.environment.passthrough_prefixes = vec!["DYLD_".into()];
        let errors = validate(&p).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("DYLD_")));

        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.environment.fixed.insert("LD_PRELOAD".into(), "x".into());
        assert!(validate(&p).is_err());
    }

    #[test]
    fn rejects_offline_with_allow_rules() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.network.mode = NetworkMode::Offline;
        assert!(validate(&p).is_err());
    }

    #[test]
    fn rejects_bad_egress_rules() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.network.allow = vec![EgressRule {
            host: "bad..host".into(),
            port: Some(443),
            proto: Proto::Tcp,
        }];
        assert!(validate(&p).is_err());

        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.network.allow = vec![EgressRule {
            host: "ok.example.com".into(),
            port: Some(0),
            proto: Proto::Tcp,
        }];
        assert!(validate(&p).is_err());
    }

    #[test]
    fn accepts_ip_literals_and_hostnames() {
        assert!(valid_host("192.0.2.10"));
        assert!(valid_host("::1"));
        assert!(valid_host("api.example.com"));
        assert!(valid_host("localhost"));
        assert!(!valid_host(""));
        assert!(!valid_host(".example.com"));
        assert!(!valid_host("example.com."));
        assert!(!valid_host("exa mple.com"));
        assert!(!valid_host("-bad-.com"));
    }

    #[test]
    fn rejects_directories_outside_allowed_roots() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.directories.extra = vec![ExtraDir {
            path: "/etc/shadow".into(),
            owner: DirOwner::Service,
            mode: "0750".into(),
        }];
        assert!(validate(&p).is_err());

        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.directories.extra = vec![ExtraDir {
            path: "/var/db/algiz/sandboxes/research-agent/../../escape".into(),
            owner: DirOwner::Service,
            mode: "0750".into(),
        }];
        assert!(validate(&p).is_err());

        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.directories.extra = vec![ExtraDir {
            path: "/var/db/algiz/sandboxes/research-agent/shared".into(),
            owner: DirOwner::Service,
            mode: "755".into(), // not 4 digits
        }];
        assert!(validate(&p).is_err());

        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.directories.extra = vec![ExtraDir {
            path: "/var/db/algiz/sandboxes/other-sandbox/secret".into(),
            owner: DirOwner::Service,
            mode: "0750".into(),
        }];
        // Another sandbox's tree is not under this profile's root.
        assert!(validate(&p).is_err());
    }

    #[test]
    fn rejects_scripts_outside_prefix() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.scripts.setup = Some("/tmp/evil.sh".into());
        assert!(validate(&p).is_err());
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.scripts.teardown = Some("/Library/Algiz/profiles/x/teardown.sh".into());
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn collects_multiple_errors() {
        let mut p = Profile::parse(valid_profile_toml()).unwrap();
        p.name = "BAD NAME".into();
        p.program.binary = "relative".into();
        let errors = validate(&p).unwrap_err();
        assert!(errors.len() >= 2, "expected multiple errors, got {errors:?}");
    }

    fn worktree_toml(extra: &str) -> String {
        format!(
            r#"{}
[[worktree.repos]]
source = "/Users/alytaphoenix/repos/demo"
dest = "demo"
mode = "worktree"
branch = "algiz-sandbox"
{extra}"#,
            valid_profile_toml()
        )
    }

    #[test]
    fn worktree_section_parses_and_validates() {
        let p = Profile::parse(&worktree_toml("")).unwrap();
        assert_eq!(p.worktree.repos.len(), 1);
        assert_eq!(p.worktree.repos[0].mode, WorktreeMode::Worktree);
        assert_eq!(p.worktree.repos[0].branch.as_deref(), Some("algiz-sandbox"));
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn worktree_copy_mode_without_branch_validates() {
        let toml = worktree_toml("").replace("mode = \"worktree\"", "mode = \"copy\"").replace(
            "branch = \"algiz-sandbox\"\n",
            "",
        );
        let p = Profile::parse(&toml).unwrap();
        assert_eq!(p.worktree.repos[0].mode, WorktreeMode::Copy);
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn worktree_clone_mode_without_branch_validates() {
        let toml = worktree_toml("").replace("mode = \"worktree\"", "mode = \"clone\"").replace(
            "branch = \"algiz-sandbox\"\n",
            "",
        );
        let p = Profile::parse(&toml).unwrap();
        assert_eq!(p.worktree.repos[0].mode, WorktreeMode::Clone);
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn worktree_rejects_bad_sources_dests_branches() {
        // Relative source.
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos[0].source = "relative/path".into();
        assert!(validate(&p).is_err());
        // Traversal in source.
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos[0].source = "/Users/x/../etc".into();
        assert!(validate(&p).is_err());
        // Dest with a slash / traversal / duplicate.
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos[0].dest = "a/b".into();
        assert!(validate(&p).is_err());
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos.push(p.worktree.repos[0].clone());
        assert!(validate(&p).is_err());
        // Branch on copy mode.
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos[0].mode = WorktreeMode::Copy;
        assert!(validate(&p).is_err());
        // Branch on clone mode.
        let mut p = Profile::parse(&worktree_toml("")).unwrap();
        p.worktree.repos[0].mode = WorktreeMode::Clone;
        assert!(validate(&p).is_err());
        // Invalid branch names.
        for bad in ["-bad", "/bad", "bad/", "bad.", "a..b", "a b", "a~b", "a:b"] {
            let mut p = Profile::parse(&worktree_toml("")).unwrap();
            p.worktree.repos[0].branch = Some(bad.into());
            assert!(validate(&p).is_err(), "branch {bad:?} should be rejected");
        }
    }

    #[test]
    fn worktree_default_branch_derives_from_profile_name() {
        let p = Profile::parse(&worktree_toml("").replace("branch = \"algiz-sandbox\"\n", "")).unwrap();
        assert_eq!(p.worktree.repos[0].branch, None);
        assert_eq!(p.default_worktree_branch(), "algiz/research-agent");
    }

    fn agent_toml(agent_section: &str) -> String {
        valid_profile_toml().replace(
            "binary = \"/Library/Algiz/apps/research-agent/current/agent\"",
            "binary = \"/bin/sh\"",
        ) + agent_section
    }

    #[test]
    fn agent_section_parses_and_validates() {
        let p = Profile::parse(&agent_toml("\n[agent]\nname = \"opencode\"\n")).unwrap();
        assert_eq!(p.agent.as_ref().unwrap().name, AgentKind::Opencode);
        assert!(validate(&p).is_ok());
        let p = Profile::parse(&agent_toml("\n[agent]\nname = \"pi\"\n")).unwrap();
        assert_eq!(p.agent.as_ref().unwrap().name, AgentKind::Pi);
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn agent_unknown_name_rejected_at_parse() {
        assert!(Profile::parse(&agent_toml("\n[agent]\nname = \"claude\"\n")).is_err());
    }

    #[test]
    fn agent_requires_shell_program_binary() {
        // valid_profile_toml uses a non-shell binary.
        let toml = valid_profile_toml().to_string() + "\n[agent]\nname = \"opencode\"\n";
        let p = Profile::parse(&toml).unwrap();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn agent_binary_override_must_be_clean_absolute() {
        let p = Profile::parse(&agent_toml(
            "\n[agent]\nname = \"opencode\"\nbinary = \"relative/path\"\n",
        ))
        .unwrap();
        assert!(validate(&p).is_err());
        let p = Profile::parse(&agent_toml(
            "\n[agent]\nname = \"opencode\"\nbinary = \"/opt/../etc/passwd\"\n",
        ))
        .unwrap();
        assert!(validate(&p).is_err());
        let p = Profile::parse(&agent_toml(
            "\n[agent]\nname = \"opencode\"\nbinary = \"/opt/custom/opencode\"\n",
        ))
        .unwrap();
        assert!(validate(&p).is_ok());
        assert_eq!(
            p.agent.as_ref().unwrap().binary.as_deref(),
            Some("/opt/custom/opencode")
        );
    }

    #[test]
    fn agent_known_integrations_are_stable() {
        // Guard rails for the security-relevant integration table:
        // binary candidates and provision paths change only deliberately.
        assert_eq!(
            AgentKind::Pi.binary_candidates(),
            &["/opt/homebrew/bin/pi", "/usr/local/bin/pi"]
        );
        assert_eq!(AgentKind::Pi.provision_paths(), &[".pi/agent"]);
        assert!(AgentKind::Opencode
            .binary_candidates()
            .contains(&"/opt/homebrew/bin/opencode"));
        assert_eq!(
            AgentKind::Opencode.provision_paths(),
            &[".config/opencode", ".local/share/opencode/auth.json"]
        );
        assert_eq!(
            AgentKind::Opencode.provision_exclusions(),
            &[".config/opencode/service.json"]
        );
        assert!(AgentKind::Pi.provision_exclusions().is_empty());
    }

    #[test]
    fn agent_kind_helpers_are_stable() {
        assert_eq!(AgentKind::from_name("pi"), Some(AgentKind::Pi));
        assert_eq!(AgentKind::from_name("opencode"), Some(AgentKind::Opencode));
        assert_eq!(AgentKind::from_name("claude"), None);
        assert_eq!(AgentKind::Pi.binary_name(), "pi");
        assert_eq!(AgentKind::Opencode.binary_name(), "opencode");
        assert_eq!(
            AgentKind::Pi.npm_package(),
            Some("@earendil-works/pi-coding-agent")
        );
        assert_eq!(AgentKind::Opencode.npm_package(), None);
    }

    #[test]
    fn version_output_matching() {
        assert!(version_output_matches(AgentKind::Opencode, "opencode v2.0.20\n"));
        assert!(!version_output_matches(AgentKind::Opencode, "1.6.1\n"));
        assert!(version_output_matches(AgentKind::Pi, "1.6.1\n"));
        assert!(version_output_matches(AgentKind::Pi, "v2.0.0"));
        assert!(!version_output_matches(AgentKind::Pi, "opencode v2.0.20"));
        assert!(!version_output_matches(AgentKind::Pi, "not a version"));
        assert!(!version_output_matches(AgentKind::Pi, ""));
        assert!(looks_like_version("0.0.1"));
        assert!(!looks_like_version("1."));
        assert!(!looks_like_version("1..2"));
        assert!(pi_package_name_matches("@earendil-works/pi-coding-agent"));
        assert!(pi_package_name_matches("@mariozechner/pi-coding-agent"));
        assert!(!pi_package_name_matches("@earendil-works/other"));
    }
}
