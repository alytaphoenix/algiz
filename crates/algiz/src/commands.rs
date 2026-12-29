//! CLI commands. Daemon-backed commands go through algiz-core's socket
//! client; `sandbox run` spawns the setuid launcher directly.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use algiz_core::client::call;
use algiz_core::launcherspec::generate_launcher_spec;
use algiz_core::paths;
use algiz_core::pf::egress_pass_lines;
use algiz_core::profile::{NetworkMode, Profile, validate};
use algiz_core::protocol::Request;
use serde_json::Value;

// First-time enrolls create a service account via ~16 dscl invocations;
// during a directory-service stall that can legitimately exceed 30 s (seen
// in the field: a 52 s enroll). The daemon finishes the work server-side
// regardless, so the client timeout must be generous enough to wait for it.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const TEST_TIMEOUT: Duration = Duration::from_secs(150);
const EXEC_TIMEOUT: Duration = Duration::from_secs(150);

fn stats_call(request: &Request) -> Result<Value, String> {
    call(paths::STATS_SOCK, request, DEFAULT_TIMEOUT)
}

fn control_call(request: &Request, timeout: Duration) -> Result<Value, String> {
    call(paths::CONTROL_SOCK, request, timeout)
}

pub(crate) fn fail(message: &str) -> ExitCode {
    eprintln!("algiz: {message}");
    ExitCode::FAILURE
}

/// Print pf rule counters with per-uid expansions collapsed (pf expands
/// `user { ... }` lists into one rule per uid at load; printing them all
/// buries the signal). Wire data stays full-fidelity; this is display only.
fn print_rules(rules: &[serde_json::Value], with_evals: bool) {
    let parsed: Vec<algiz_core::pfctl::RuleStat> = rules
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    for r in algiz_core::pfctl::collapse_rule_stats(&parsed) {
        if with_evals {
            println!(
                "  {:>8} packets  {:>10} evals  {}",
                r.packets, r.evaluations, r.rule
            );
        } else {
            println!("  {:>8} packets  {}", r.packets, r.rule);
        }
    }
}

// ------------------------------------------------------------- validate

pub fn cmd_validate(path: &str) -> ExitCode {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => return fail(&format!("cannot read {path}: {e}")),
    };
    let profile = match Profile::parse(&text) {
        Ok(p) => p,
        Err(e) => return fail(&format!("{path}: {e}")),
    };
    if let Err(errors) = validate(&profile) {
        eprintln!("algiz: {path}: profile is invalid:");
        for error in &errors {
            eprintln!("  - {error}");
        }
        return ExitCode::FAILURE;
    }

    println!("profile: {} — valid", profile.name);
    if !profile.description.is_empty() {
        println!("description: {}", profile.description);
    }
    println!("service user: {}", profile.service_user());
    println!(
        "program: {} (argv0: {})",
        profile.program.binary,
        profile.effective_argv0()
    );
    match profile.network.mode {
        NetworkMode::Offline => println!("network: offline (loopback only)"),
        NetworkMode::Allowlist => println!(
            "network: allowlist ({} egress rule{})",
            profile.network.allow.len(),
            if profile.network.allow.len() == 1 { "" } else { "s" }
        ),
    }

    println!(
        "\nlauncher spec (daemon writes {}):",
        paths::launcher_spec_path(&profile.name).display()
    );
    for line in generate_launcher_spec(&profile).lines() {
        println!("  {line}");
    }

    let passes = egress_pass_lines("<uid>", &profile);
    if !passes.is_empty() {
        println!("\npf egress passes (uid assigned at enact time):");
        for line in &passes {
            println!("  {line}");
        }
    }
    println!("\nnote: full ruleset also includes the fail-closed block, loopback");
    println!("passes, and the general user allowlist — see DESIGN.md \"pf ruleset\".");
    ExitCode::SUCCESS
}

// ------------------------------------------------------------- daemon

pub fn cmd_ping() -> ExitCode {
    match stats_call(&Request::Ping) {
        Ok(data) => {
            println!(
                "algizd {} (uptime {}s)",
                data["version"].as_str().unwrap_or("?"),
                data["uptimeSeconds"].as_u64().unwrap_or(0)
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

pub fn cmd_stats() -> ExitCode {
    match stats_call(&Request::Stats) {
        Ok(data) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

pub fn cmd_status() -> ExitCode {
    let data = match stats_call(&Request::Stats) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };

    let pf = &data["pf"];
    println!(
        "pf: {} (anchor {}{})",
        if pf["enabled"].as_bool().unwrap_or(false) {
            "enabled"
        } else {
            "disabled"
        },
        pf["anchor"].as_str().unwrap_or("?"),
        if pf["anchorLoaded"].as_bool().unwrap_or(false) {
            " loaded"
        } else {
            " NOT loaded"
        }
    );
    if let Some(rules) = pf["rules"].as_array() {
        print_rules(rules, true);
    }

    println!("\nprofiles:");
    let profiles = data["profiles"].as_array().cloned().unwrap_or_default();
    if profiles.is_empty() {
        println!("  (none enacted — algiz profiles put <file.toml>)");
    }
    for p in &profiles {
        println!(
            "  {} {}{} — {} ({} egress rules){}",
            if p["active"].as_bool().unwrap_or(false) {
                "●"
            } else {
                "○"
            },
            p["name"].as_str().unwrap_or("?"),
            p["uid"]
                .as_u64()
                .map(|u| format!(" (uid {u})"))
                .unwrap_or_default(),
            p["network_mode"].as_str().unwrap_or("?"),
            p["egress_rules"].as_u64().unwrap_or(0),
            if p["active"].as_bool().unwrap_or(false) {
                "  ACTIVE"
            } else {
                ""
            }
        );
    }

    let sandboxes = data["sandboxes"].as_array().cloned().unwrap_or_default();
    if !sandboxes.is_empty() {
        println!("\nsandboxes:");
        for s in &sandboxes {
            let processes = s["processes"].as_array().cloned().unwrap_or_default();
            println!(
                "  {} (uid {}): {} process(es)",
                s["name"].as_str().unwrap_or("?"),
                s["uid"].as_u64().unwrap_or(0),
                processes.len()
            );
            for proc in &processes {
                println!(
                    "    pid {}  cpu {:.1}%  mem {} bytes  {}",
                    proc["pid"].as_u64().unwrap_or(0),
                    proc["cpuPercent"].as_f64().unwrap_or(0.0),
                    proc["memBytes"].as_u64().unwrap_or(0),
                    proc["command"].as_str().unwrap_or("")
                );
            }
        }
    }

    let logs = &data["logs"];
    println!(
        "\nlogs: {} ({})",
        logs["dir"].as_str().unwrap_or("?"),
        if logs["readableWithoutSudo"].as_bool().unwrap_or(false) {
            "readable without sudo"
        } else {
            "sudo required"
        }
    );
    ExitCode::SUCCESS
}

// ------------------------------------------------------------- profiles

pub fn cmd_profiles_list() -> ExitCode {
    match stats_call(&Request::ProfilesList) {
        Ok(data) => {
            let profiles = data["profiles"].as_array().cloned().unwrap_or_default();
            if profiles.is_empty() {
                println!("no enacted profiles");
                return ExitCode::SUCCESS;
            }
            for p in &profiles {
                println!(
                    "{} {}{} — {} ({} egress rules) — {}",
                    if p["active"].as_bool().unwrap_or(false) {
                        "●"
                    } else {
                        "○"
                    },
                    p["name"].as_str().unwrap_or("?"),
                    p["uid"]
                        .as_u64()
                        .map(|u| format!(" (uid {u})"))
                        .unwrap_or_default(),
                    p["network_mode"].as_str().unwrap_or("?"),
                    p["egress_rules"].as_u64().unwrap_or(0),
                    p["service_user"].as_str().unwrap_or("?")
                );
                if let Some(desc) = p["description"].as_str() {
                    if !desc.is_empty() {
                        println!("    {desc}");
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

pub fn cmd_profiles_put(path: &str) -> ExitCode {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return fail(&format!("cannot read {path}: {e}")),
    };
    // Validate locally first for a fast, clear error before the daemon
    // roundtrip (the daemon re-validates authoritatively).
    match Profile::parse(&text) {
        Ok(p) => {
            if let Err(errors) = validate(&p) {
                eprintln!("algiz: {path}: profile is invalid:");
                for error in &errors {
                    eprintln!("  - {error}");
                }
                return ExitCode::FAILURE;
            }
        }
        Err(e) => return fail(&format!("{path}: {e}")),
    }
    match control_call(
        &Request::ProfilePut {
            profile: text.clone(),
        },
        DEFAULT_TIMEOUT,
    ) {
        Ok(data) => {
            println!(
                "enrolled {} (service user {})",
                data["enrolled"].as_str().unwrap_or("?"),
                data["serviceUser"].as_str().unwrap_or("?")
            );
            println!("next: algiz sandbox {} on", data["enrolled"].as_str().unwrap_or("?"));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

pub fn cmd_profiles_delete(name: &str) -> ExitCode {
    match control_call(
        &Request::ProfileDelete {
            name: name.to_string(),
        },
        DEFAULT_TIMEOUT,
    ) {
        Ok(v) => {
            println!("deleted profile {name} (sandbox data preserved, root-owned)");
            if let Some(warnings) = v.get("warnings").and_then(|w| w.as_array()) {
                for w in warnings.iter().filter_map(|w| w.as_str()) {
                    eprintln!("algiz: warning: {w}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

// ------------------------------------------------------------- sandbox

pub fn cmd_sandbox_set(name: &str, on: bool) -> ExitCode {
    match control_call(
        &Request::SandboxSet {
            name: name.to_string(),
            on,
        },
        DEFAULT_TIMEOUT,
    ) {
        Ok(data) => {
            print_sandbox_status(&data);
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn print_sandbox_status(data: &Value) {
    println!(
        "sandbox {}: {}",
        data["name"].as_str().unwrap_or("?"),
        if data["on"].as_bool().unwrap_or(false) {
            "ON"
        } else {
            "OFF"
        }
    );
    println!(
        "pf: {}  anchor loaded: {}",
        if data["pfEnabled"].as_bool().unwrap_or(false) {
            "enabled"
        } else {
            "disabled"
        },
        data["anchorLoaded"].as_bool().unwrap_or(false)
    );
    if let Some(rules) = data["rules"].as_array() {
        print_rules(rules, false);
    }
}

pub fn cmd_sandbox_status(name: &str) -> ExitCode {
    // Status is read-only: pull stats and render the sandbox's slice.
    let data = match stats_call(&Request::Stats) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    let profiles = data["profiles"].as_array().cloned().unwrap_or_default();
    let Some(profile) = profiles
        .iter()
        .find(|p| p["name"].as_str() == Some(name))
    else {
        return fail(&format!("profile {name} is not enacted"));
    };
    println!(
        "profile {name}: {} (service user {}, uid {})",
        if profile["active"].as_bool().unwrap_or(false) {
            "ACTIVE"
        } else {
            "inactive"
        },
        profile["service_user"].as_str().unwrap_or("?"),
        profile["uid"]
            .as_u64()
            .map(|u| u.to_string())
            .unwrap_or_else(|| "?".into())
    );
    println!(
        "network: {} ({} egress rules)",
        profile["network_mode"].as_str().unwrap_or("?"),
        profile["egress_rules"].as_u64().unwrap_or(0)
    );
    let pf = &data["pf"];
    println!(
        "pf: {}  anchor loaded: {}",
        if pf["enabled"].as_bool().unwrap_or(false) {
            "enabled"
        } else {
            "disabled"
        },
        pf["anchorLoaded"].as_bool().unwrap_or(false)
    );
    if let Some(rules) = pf["rules"].as_array() {
        print_rules(rules, true);
    }
    if let Some(sandboxes) = data["sandboxes"].as_array() {
        if let Some(s) = sandboxes
            .iter()
            .find(|s| s["name"].as_str() == Some(name))
        {
            let processes = s["processes"].as_array().cloned().unwrap_or_default();
            println!("processes: {}", processes.len());
            for proc in &processes {
                println!(
                    "  pid {}  cpu {:.1}%  mem {} bytes  {}",
                    proc["pid"].as_u64().unwrap_or(0),
                    proc["cpuPercent"].as_f64().unwrap_or(0.0),
                    proc["memBytes"].as_u64().unwrap_or(0),
                    proc["command"].as_str().unwrap_or("")
                );
            }
        }
    }
    ExitCode::SUCCESS
}

/// `algiz sandbox <name> worktree list` — read-only: parse the enacted
/// profile and report each declared worktree entry with its materialized
/// target state. Presence/size are local I/O; the daemon is only asked
/// for the active flag via stats.
pub fn cmd_sandbox_worktree_list(name: &str) -> ExitCode {
    let path = paths::profile_path(name);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return fail(&format!("profile {name} is not enacted")),
    };
    let profile = match algiz_core::profile::Profile::parse(&text) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let entries = profile.worktree_status();
    if entries.is_empty() {
        println!("profile {name}: no worktree entries declared");
        println!("add [[worktree.repos]] sections to the profile TOML (see DESIGN.md)");
        return ExitCode::SUCCESS;
    }
    let active = stats_call(&Request::Stats)
        .ok()
        .and_then(|d| {
            d["profiles"]
                .as_array()
                .and_then(|ps| ps.iter().find(|p| p["name"].as_str() == Some(name)))
                .map(|p| p["active"].as_bool().unwrap_or(false))
        })
        .unwrap_or(false);
    println!(
        "profile {name}: {} · {} worktree entr{}",
        if active { "ACTIVE" } else { "inactive" },
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" }
    );
    for e in &entries {
        let mode = match e.mode {
            algiz_core::profile::WorktreeMode::Worktree => "worktree",
            algiz_core::profile::WorktreeMode::Copy => "copy",
            algiz_core::profile::WorktreeMode::Clone => "clone",
        };
        let branch = e.branch.as_deref().unwrap_or("-");
        println!("  {} ({mode})", e.dest);
        println!("    source:  {}", e.source);
        if e.mode == algiz_core::profile::WorktreeMode::Worktree {
            println!("    branch:  {branch}");
        }
        println!("    target:  {}", e.target.display());
        if e.target.exists() {
            println!(
                "    status:  present ({})",
                format_size(dir_size(&e.target))
            );
        } else {
            println!("    status:  NOT materialized (activates on: algiz sandbox {name} on)");
        }
    }
    ExitCode::SUCCESS
}

fn dir_size(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        total += meta.len();
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(root) {
                for entry in entries.flatten() {
                    total += dir_size(&entry.path());
                }
            }
        }
    }
    total
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1e9)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1e6)
    } else if bytes >= 1_000 {
        format!("{:.1} kB", bytes as f64 / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// `algiz sandbox <name> worktree export -m <msg> [--into <branch>]` —
/// owner-authorized explicit export: commit the sandbox's changes and
/// publish them on a host repo branch.
pub fn cmd_sandbox_worktree_export(name: &str, args: &[String]) -> ExitCode {
    let mut message: Option<String> = None;
    let mut into: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--message" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return fail("usage: worktree export -m <msg> [--into <branch>]");
                };
                message = Some(v.clone());
            }
            "--into" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return fail("usage: worktree export -m <msg> [--into <branch>]");
                };
                into = Some(v.clone());
            }
            other => return fail(&format!("unknown argument {other:?}")),
        }
        i += 1;
    }
    let Some(message) = message else {
        return fail("usage: algiz sandbox <name> worktree export -m <msg> [--into <branch>]");
    };
    match control_call(
        &Request::WorktreeExport {
            name: name.to_string(),
            message,
            into,
        },
        DEFAULT_TIMEOUT,
    ) {
        Ok(data) => {
            if let Some(report) = data["report"].as_array() {
                for line in report.iter().filter_map(|l| l.as_str()) {
                    println!("  {line}");
                }
            }
            println!("export complete for {name}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

pub fn cmd_sandbox_test(name: &str) -> ExitCode {
    match control_call(
        &Request::SandboxTest {
            name: name.to_string(),
        },
        TEST_TIMEOUT,
    ) {
        Ok(data) => {
            let pass = data["pass"].as_bool().unwrap_or(false);
            println!(
                "sandbox test {}: {}",
                name,
                if pass { "PASS" } else { "FAIL" }
            );
            println!("{}", data["detail"].as_str().unwrap_or(""));
            if let Some(checks) = data["checks"].as_array() {
                for check in checks {
                    println!(
                        "  [{}] {:<12} {:<40} {}",
                        if check["pass"].as_bool().unwrap_or(false) {
                            "PASS"
                        } else {
                            "FAIL"
                        },
                        check["kind"].as_str().unwrap_or("?"),
                        check["name"].as_str().unwrap_or("?"),
                        check["detail"].as_str().unwrap_or("")
                    );
                }
            }
            if pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => fail(&e),
    }
}

/// Run the program sandboxed by spawning the setuid launcher directly —
/// the same path any parent process (e.g. Forseti's broker in phase 4)
/// uses. stdio is inherited; the exit code passes through.
pub fn cmd_sandbox_run(name: &str, argv: &[String]) -> ExitCode {
    let launcher = format!("{}/algiz-exec", paths::BIN_DIR);
    let mut command = std::process::Command::new(&launcher);
    command.arg(name).arg("--").args(argv);
    match command.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => fail(&format!("could not spawn {launcher}: {e}")),
    }
}

/// Single-quote a string for POSIX shell embedding (`'` -> `'\''`).
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Launch the profile's known agent inside the jail. Reads the enrolled
/// profile (root-owned 0644, world-readable), resolves the agent binary
/// (profile override, else the known candidates), and execs it through
/// the profile's shell binary via the setuid launcher — stdio inherited,
/// so interactive agent TUIs work. The launcher verifies the shell
/// binary and drops to the service uid; the agent runs fully jailed.
pub fn cmd_sandbox_agent(name: &str, args: &[String]) -> ExitCode {
    let profile_path = format!("{}/{name}.toml", paths::PROFILES_DIR);
    let toml = match std::fs::read_to_string(&profile_path) {
        Ok(t) => t,
        Err(e) => return fail(&format!("could not read {profile_path}: {e}")),
    };
    let profile = match Profile::parse(&toml) {
        Ok(p) => p,
        Err(e) => return fail(&format!("could not parse {profile_path}: {e}")),
    };
    let Some(agent) = &profile.agent else {
        return fail(&format!(
            "profile {name} declares no [agent] section — add one (name = \"pi\" | \"opencode\")"
        ));
    };
    // Resolution: explicit override (verified), else discovery
    // (known candidates → standard roots → npm prefix → Spotlight,
    // each verified). "Ensure we have the right agent."
    let binary = match &agent.binary {
        Some(b) => {
            if let Err(e) = crate::agent::verify_agent(agent.name, b) {
                return fail(&format!("agent.binary override failed verification: {e}"));
            }
            b.clone()
        }
        None => match crate::agent::find_agent(agent.name) {
            Some(b) => b,
            None => {
                return fail(&format!(
                    "no verified {} binary found — run: algiz agent install {}",
                    agent.name.binary_name(),
                    agent.name.binary_name()
                ))
            }
        },
    };
    // Wrapper: <shell> -c 'exec <binary> "$@"' algiz-agent <args...>
    // "$@" forwards the user's arguments; algiz-agent becomes $0.
    let wrapper = format!("exec {} \"$@\"", shell_quote(&binary));
    let mut argv: Vec<String> = vec!["-c".into(), wrapper, "algiz-agent".into()];
    argv.extend(args.iter().cloned());
    cmd_sandbox_run(name, &argv)
}

/// `agent provision` — copy the known agent's config + credentials from
/// the owner's home into the sandbox home (daemon-side, owner-authed,
/// audit-logged). Explicit only; never automatic.
pub fn cmd_sandbox_agent_provision(name: &str) -> ExitCode {
    match control_call(
        &Request::AgentProvision {
            name: name.to_string(),
        },
        DEFAULT_TIMEOUT,
    ) {
        Ok(data) => {
            if let Some(report) = data["report"].as_array() {
                for line in report.iter().filter_map(|l| l.as_str()) {
                    println!("  {line}");
                }
            }
            println!("agent provisioned for {name}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// Daemon-mediated sandboxed exec (captured output; the phase-2 Forseti
/// path). Requires the sandbox to be active.
pub fn cmd_sandbox_exec(name: &str, argv: &[String]) -> ExitCode {
    match control_call(
        &Request::SandboxExec {
            name: name.to_string(),
            argv: argv.to_vec(),
        },
        EXEC_TIMEOUT,
    ) {
        Ok(data) => {
            let stdout = data["stdout"].as_str().unwrap_or("");
            let stderr = data["stderr"].as_str().unwrap_or("");
            print!("{stdout}");
            let _ = std::io::stdout().flush();
            eprint!("{stderr}");
            let code = data["exitCode"].as_i64().unwrap_or(1);
            ExitCode::from(code.clamp(0, 255) as u8)
        }
        Err(e) => fail(&e),
    }
}

// ------------------------------------------------------------- logs

pub fn cmd_logs(list: bool, file: Option<&str>) -> ExitCode {
    if list {
        // Metadata via the stats socket (no sudo needed).
        return match stats_call(&Request::Stats) {
            Ok(data) => {
                let logs = &data["logs"];
                println!("{}", logs["dir"].as_str().unwrap_or(paths::LOG_DIR));
                if let Some(files) = logs["files"].as_array() {
                    for f in files {
                        println!(
                            "  {:>10} bytes  {}  {}",
                            f["bytes"].as_u64().unwrap_or(0),
                            f["mtime"].as_str().unwrap_or(""),
                            f["name"].as_str().unwrap_or("")
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        };
    }

    // Contents: read the directory directly — the filesystem is the
    // access control (sudo required while any sandbox is active).
    let path = match file {
        Some(name) => {
            if name.contains('/') || name.contains("..") {
                return fail("invalid log file name");
            }
            format!("{}/{name}", paths::LOG_DIR)
        }
        None => return fail("usage: algiz logs --list | algiz logs --file NAME"),
    };
    match std::fs::read_to_string(&path) {
        Ok(contents) => {
            print!("{contents}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!(
            "cannot read {path}: {e} (sudo required while any sandbox is active)"
        )),
    }
}
