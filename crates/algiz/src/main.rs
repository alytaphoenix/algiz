//! `algiz` — user CLI. Talks to algizd over the two Unix sockets
//! (NDJSON, one request per connection); `sandbox run` spawns the setuid
//! launcher directly (any parent process may — the launcher's caller
//! check is the boundary). `_probe` is the hidden enforcement-matrix
//! probe the daemon spawns as the service user via sudo.

mod agent;
mod commands;
mod probe;

use std::process::ExitCode;

const USAGE: &str = "\
algiz — declarative pf sandboxes for macOS

usage: algiz <command> [args]

commands:
  version                     print the version
  validate <file.toml>        parse + validate a profile locally
  ping                        daemon liveness + version
  status                      human-readable status (pf, profiles, sandboxes)
  stats                       full JSON stats from the daemon
  profiles list               list enacted profiles
  profiles put <file.toml>    validate + enact a profile (creates the service
                              account, sandbox dirs, launcher spec)
  profiles delete <name>      remove an enacted profile (must be inactive)
  sandbox <name> on           activate the sandbox (pf rules + state flush)
  sandbox <name> off          deactivate it
  sandbox <name> status       sandbox status + pf rule counters
  sandbox <name> test         run the enforcement matrix
  sandbox <name> run [-- args…]    run the program sandboxed (spawns algiz-exec
                              directly; stdio inherited; exit code passthrough)
  sandbox <name> exec [args…]      run sandboxed via the daemon (captured output)
  sandbox <name> worktree list    show declared worktree entries + materialized state
  sandbox <name> agent [-- args]  launch the profile's known agent inside the jail
  sandbox <name> agent provision  copy agent config + credentials into the sandbox home
  agent find <pi|opencode>      find + verify an agent binary on disk
  agent install <pi|opencode>   install an agent (brew / npm + root copy)
  agent install-pi <prefix>     make the root-owned pi copy from a prefix
  sandbox <name> worktree export -m <msg> [--into <branch>]
                              commit the sandbox's changes and publish them on a
                              host repo branch (explicit, owner-authorized)
  logs [--list] [--file NAME] read /var/log/algiz (permissions enforce sudo)
  help                        show this help
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return ExitCode::from(2);
    };
    let rest = &args[1..];

    match command {
        "version" | "--version" | "-V" => {
            println!("algiz {}", algiz_core::ALGIZ_VERSION);
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        "validate" => match rest.first() {
            Some(path) => commands::cmd_validate(path),
            None => usage_err("validate requires a profile file path"),
        },
        "ping" => commands::cmd_ping(),
        "status" => commands::cmd_status(),
        "stats" => commands::cmd_stats(),
        "profiles" => match rest.first().map(String::as_str) {
            Some("list") => commands::cmd_profiles_list(),
            Some("put") => match rest.get(1) {
                Some(path) => commands::cmd_profiles_put(path),
                None => usage_err("profiles put requires a profile file path"),
            },
            Some("delete") => match rest.get(1) {
                Some(name) => commands::cmd_profiles_delete(name),
                None => usage_err("profiles delete requires a profile name"),
            },
            _ => usage_err("usage: algiz profiles list|put <file>|delete <name>"),
        },
        "sandbox" => {
            let Some(name) = rest.first() else {
                return usage_err(
                    "usage: algiz sandbox <name> on|off|status|test|run|exec|worktree list|agent [provision]",
                );
            };
            match rest.get(1).map(String::as_str) {
                Some("on") => commands::cmd_sandbox_set(name, true),
                Some("off") => commands::cmd_sandbox_set(name, false),
                Some("status") => commands::cmd_sandbox_status(name),
                Some("test") => commands::cmd_sandbox_test(name),
                Some("run") => {
                    let argv: Vec<String> = rest[2..]
                        .iter()
                        .skip_while(|a| a.as_str() == "--")
                        .cloned()
                        .collect();
                    commands::cmd_sandbox_run(name, &argv)
                }
                Some("exec") => {
                    let argv: Vec<String> = rest[2..]
                        .iter()
                        .skip_while(|a| a.as_str() == "--")
                        .cloned()
                        .collect();
                    commands::cmd_sandbox_exec(name, &argv)
                }
                Some("worktree") => match rest.get(2).map(String::as_str) {
                    Some("list") => commands::cmd_sandbox_worktree_list(name),
                    Some("export") => commands::cmd_sandbox_worktree_export(name, &rest[3..]),
                    _ => usage_err(
                        "usage: algiz sandbox <name> worktree list|export -m <msg> [--into <branch>]",
                    ),
                },
                Some("agent") => match rest.get(2).map(String::as_str) {
                    Some("provision") => commands::cmd_sandbox_agent_provision(name),
                    _ => {
                        let args: Vec<String> = rest[2..]
                            .iter()
                            .skip_while(|a| a.as_str() == "--")
                            .cloned()
                            .collect();
                        commands::cmd_sandbox_agent(name, &args)
                    }
                },
                _ => usage_err(
                    "usage: algiz sandbox <name> on|off|status|test|run|exec|worktree list|agent [provision]",
                ),
            }
        }
        "agent" => match rest.first().map(String::as_str) {
            Some("find") => match rest.get(1) {
                Some(name) => agent::cmd_agent_find(name),
                None => usage_err("usage: algiz agent find <pi|opencode>"),
            },
            Some("install") => match rest.get(1) {
                Some(name) => agent::cmd_agent_install(name),
                None => usage_err("usage: algiz agent install <pi|opencode>"),
            },
            Some("install-pi") => match rest.get(1) {
                Some(prefix) => agent::cmd_agent_install_pi(prefix),
                None => usage_err("usage: algiz agent install-pi <npm-prefix>"),
            },
            _ => usage_err("usage: algiz agent find|install <pi|opencode> | install-pi <prefix>"),
        },
        "logs" => {
            let mut list = false;
            let mut file: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--list" => list = true,
                    "--file" => {
                        i += 1;
                        file = rest.get(i).cloned();
                    }
                    other => return usage_err(&format!("unknown logs option: {other}")),
                }
                i += 1;
            }
            commands::cmd_logs(list, file.as_deref())
        }
        "_probe" => probe::run_probe(rest),
        other => {
            eprintln!("algiz: unknown command: {other}");
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn usage_err(message: &str) -> ExitCode {
    eprintln!("algiz: {message}");
    ExitCode::from(2)
}
