//! Agent discovery, verification, and install handling (CLI-side; runs
//! as the invoking user, so user-level installs need no privileges).
//!
//! Design (DESIGN.md "Built-in agents"):
//! - Every selected binary is VERIFIED ("ensure we have the right
//!   agent"): regular executable file, every path component
//!   world-executable (the service uid approaches as "other" — installs
//!   behind a 0750 home dir are rejected with a clear reason), and
//!   `--version` output identity-checked. pi additionally gets a
//!   package.json name check when the binary resolves into a node
//!   package. Verification is heuristic by nature; the profile's
//!   `[agent] binary` override remains the explicit path.
//! - Discovery order: known candidates → standard roots → npm global
//!   prefix → Spotlight (mdfind). First verified wins.
//! - Install is an explicit subcommand, never automatic on launch:
//!   `algiz agent install opencode` (brew) and `algiz agent install pi`
//!   (npm install -g into a world-executable, user-writable prefix such
//!   as /opt/homebrew — node-based agents must be reachable by the
//!   service uid, and copying node binaries is unsound: Homebrew's node
//!   is dylib-linked against its original rpath, a field finding).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use algiz_core::profile::{AgentKind, pi_package_name_matches, version_output_matches};

use crate::commands::fail;

const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
const FIND_TIMEOUT: Duration = Duration::from_secs(15);

/// Run a command capturing stdout, with a timeout. Returns
/// (stdout, exit_code); None on spawn failure or timeout.
fn run_capture(program: &str, args: &[&str], timeout: Duration) -> Option<(String, i32)> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let out = child.wait_with_output().ok()?;
                return Some((
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    status.code().unwrap_or(1),
                ));
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
}

/// Every component of an absolute path (including the file itself) must
/// be world-executable for the service uid to reach and exec it. The
/// service uid approaches owner-owned files as "other"; a 0750 home
/// directory anywhere in the chain makes the binary unreachable.
/// (Heuristic: ACL grants without mode bits are not considered.)
fn reachable_by_service_uid(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut current = PathBuf::from("/");
    for component in path.components() {
        current.push(component.as_os_str());
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            return Err(format!("{} does not exist", current.display()));
        };
        // Symlinks are followed by the kernel at exec time; check the
        // link itself is traversable and let the target's own check
        // happen when we reach it via metadata below.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.permissions().mode() & 0o001 == 0 {
            return Err(format!(
                "{} is not world-executable — the sandbox service uid cannot reach it",
                current.display()
            ));
        }
    }
    Ok(())
}

/// Verify a candidate binary is the right agent and jail-usable.
pub fn verify_agent(kind: AgentKind, path: &str) -> Result<(), String> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    reachable_by_service_uid(p)?;

    // Identity: --version output must match the agent.
    let Some((stdout, code)) = run_capture(path, &["--version"], VERSION_TIMEOUT) else {
        return Err(format!("{path}: --version failed or timed out"));
    };
    if code != 0 {
        return Err(format!("{path}: --version exited {code}"));
    }
    if !version_output_matches(kind, &stdout) {
        return Err(format!(
            "{path}: --version output {:?} does not identify {}",
            stdout.trim(),
            kind.binary_name()
        ));
    }

    // pi additionally: if the binary resolves into a node package, the
    // package.json name must be the pi coding agent.
    if kind == AgentKind::Pi {
        if let Ok(resolved) = std::fs::canonicalize(p) {
            let mut dir = resolved.parent().map(Path::to_path_buf);
            for _ in 0..4 {
                let Some(d) = dir else { break };
                let pkg = d.join("package.json");
                if let Ok(text) = std::fs::read_to_string(&pkg) {
                    let name = serde_json::from_str::<serde_json::Value>(&text)
                        .ok()
                        .and_then(|v| v["name"].as_str().map(str::to_owned))
                        .unwrap_or_default();
                    if !name.is_empty() && !pi_package_name_matches(&name) {
                        return Err(format!(
                            "{path}: package {} names {name:?}, not the pi coding agent",
                            pkg.display()
                        ));
                    }
                    break;
                }
                dir = d.parent().map(Path::to_path_buf);
            }
        }
    }
    Ok(())
}

/// Find a verified agent binary. Search order: known candidates,
/// standard roots, npm global prefix, Spotlight. First verified wins.
pub fn find_agent(kind: AgentKind) -> Option<String> {
    let name = kind.binary_name();
    let mut candidates: Vec<String> = kind.binary_candidates().iter().map(|s| s.to_string()).collect();

    // Standard roots.
    for root in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/opt/local/bin",
    ] {
        candidates.push(format!("{root}/{name}"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        for root in [".local/bin", ".cargo/bin", ".npm-global/bin"] {
            candidates.push(format!("{}/{root}/{name}", home.to_string_lossy()));
        }
    }

    // npm global prefix.
    if let Some((stdout, 0)) = run_capture("npm", &["prefix", "-g"], FIND_TIMEOUT) {
        let prefix = stdout.trim();
        if prefix.starts_with('/') {
            candidates.push(format!("{prefix}/bin/{name}"));
        }
    }

    for c in &candidates {
        if verify_agent(kind, c).is_ok() {
            return Some(c.clone());
        }
    }

    // Spotlight as the broad net (catches non-standard prefixes).
    if let Some((stdout, 0)) = run_capture("mdfind", &["-name", name], FIND_TIMEOUT) {
        for line in stdout.lines().take(40) {
            let p = Path::new(line);
            if p.file_name().and_then(|f| f.to_str()) != Some(name) {
                continue;
            }
            if let Some(s) = p.to_str() {
                if verify_agent(kind, s).is_ok() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

/// Look for a tool on PATH and the standard brew/npm locations.
fn find_tool(tool: &str) -> Option<String> {
    for root in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = format!("{root}/{tool}");
        if Path::new(&p).is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let p = format!("{dir}/{tool}");
            if Path::new(&p).is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// First prefix that is both world-executable (reachable by the service
/// uid) and writable by the invoking user. Node-based agents must live
/// at such a prefix — home-dir installs are unreachable from the jail,
/// and copying node binaries is unsound (dylib rpaths).
fn reachable_writable_prefix() -> Option<String> {
    for prefix in ["/opt/homebrew", "/usr/local"] {
        let p = Path::new(prefix);
        if reachable_by_service_uid(p).is_err() {
            continue;
        }
        let bin = p.join("bin");
        if std::fs::create_dir_all(&bin).is_err() {
            continue;
        }
        let probe = bin.join(".algiz-write-test");
        if std::fs::write(&probe, b"").is_ok() {
            let _ = std::fs::remove_file(&probe);
            return Some(prefix.to_string());
        }
    }
    None
}

fn parse_kind(name: &str) -> Result<AgentKind, std::process::ExitCode> {
    AgentKind::from_name(name).ok_or_else(|| {
        fail(&format!(
            "unknown agent {name:?} — known agents: pi, opencode"
        ))
    })
}

/// `algiz agent find <name>` — discover and verify an agent binary.
pub fn cmd_agent_find(name: &str) -> std::process::ExitCode {
    let kind = match parse_kind(name) {
        Ok(k) => k,
        Err(e) => return e,
    };
    match find_agent(kind) {
        Some(path) => {
            let version = run_capture(&path, &["--version"], VERSION_TIMEOUT)
                .map(|(out, _)| out.trim().to_string())
                .unwrap_or_default();
            println!("{name} {version}: verified at {path}");
            std::process::ExitCode::SUCCESS
        }
        None => fail(&format!(
            "no verified {name} binary found — run: algiz agent install {name}"
        )),
    }
}

/// `algiz agent install <name>` — explicit install handling.
/// opencode: brew install. pi: npm install -g into a world-executable,
/// user-writable prefix (no root copy — node binaries are dylib-linked
/// and copying them is unsound).
pub fn cmd_agent_install(name: &str) -> std::process::ExitCode {
    let kind = match parse_kind(name) {
        Ok(k) => k,
        Err(e) => return e,
    };

    // No short-circuit: an explicit install request means refresh —
    // brew/npm are idempotent, and re-running refreshes the root-owned
    // pi copy after upstream upgrades.
    match kind {
        AgentKind::Opencode => {
            let Some(brew) = find_tool("brew") else {
                return fail("brew not found — install Homebrew first, then: brew install opencode");
            };
            println!("installing opencode via brew…");
            let status = Command::new(&brew)
                .args(["install", "opencode"])
                .status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) => return fail(&format!("brew install opencode exited {s}")),
                Err(e) => return fail(&format!("could not run brew: {e}")),
            }
        }
        AgentKind::Pi => {
            let Some(npm) = find_tool("npm") else {
                return fail("npm not found — install Node.js first, then install pi at a world-executable prefix");
            };
            let Some(prefix) = reachable_writable_prefix() else {
                return fail("no world-executable writable prefix found (/opt/homebrew, /usr/local) — install manually: sudo npm install -g --prefix /usr/local --ignore-scripts @earendil-works/pi-coding-agent");
            };
            let package = kind.npm_package().unwrap_or("@earendil-works/pi-coding-agent");
            println!("installing {package} via npm into {prefix} (world-executable, jail-reachable)…");
            let status = Command::new(&npm)
                .args(["install", "-g", "--prefix", &prefix, "--ignore-scripts", package])
                .status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) => return fail(&format!("npm install exited {s}")),
                Err(e) => return fail(&format!("could not run npm: {e}")),
            }
        }
    }

    match find_agent(kind) {
        Some(path) => {
            println!("{name} installed and verified at {path}");
            std::process::ExitCode::SUCCESS
        }
        None => fail(&format!("{name} install completed but verification failed — run: algiz agent find {name}")),
    }
}
