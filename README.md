# Algiz

[![Release](https://img.shields.io/github/v/release/alytaphoenix/algiz?label=release)](https://github.com/alytaphoenix/algiz/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/alytaphoenix/algiz/blob/main/LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%2014%2B%20%C2%B7%20Apple%20Silicon-blue)](https://github.com/alytaphoenix/algiz#install)

![algiz header](.github/header.gif)

ᛉ **Declarative pf sandboxes for macOS.** Describe a sandbox in a profile file; algiz builds everything around it — a hidden service account, a fail-closed pf ruleset, a locked directory tree, a scrubbed environment, and setup/teardown scripting — so the sandboxed program runs with exactly the access the profile allows and nothing else.

Algiz generalizes the jail machinery of [Aegir](https://github.com/alytaphoenix/aegir) (which sandboxes exactly one app) into a multi-profile platform, with a TUI and GUI designed after [Forseti](https://github.com/alytaphoenix/forseti). Phase 2 plugs algiz into Forseti's broker as a sandbox backend alongside its Lima containers; until then it is fully standalone.

## What you get

- **Declarative profiles**: a TOML file declares the program, its service identity, network egress policy (offline or per-destination allowlist), directory permissions, environment passthrough, and setup/teardown scripts.
- **Fail-closed pf enforcement**: an unqualified block first, credential-independent address-qualified loopback passes, per-profile egress allowlists, and an enumerated user allowlist that exempts only sandboxed accounts — every hard-won lesson from Aegir's threat model included.
- **Per-profile service accounts**: hidden `_algiz_<name>` users (uid 200–499) created and destroyed by the root daemon, so pf can attribute every packet.
- **A tiny setuid launcher** (`algiz-exec`, ~400 lines of C): verifies caller, spec, and binary; scrubs the environment; drops privileges irreversibly; execs. The only privileged code in your session.
- **Root daemon** (`algizd`): owns the pf anchor, both Unix sockets, the profile store, account lifecycle, and an audit log of every control command with the peer uid.
- **TUI + GUI** in Forseti's design language (ratatui + iced), and a CLI — all talking to the same sockets.
- **Worktree management**: declare repos/data in the profile (`[[worktree.repos]]`); the daemon materializes them into the sandbox on activation — as a git worktree, a hardlinked clone (git works fully inside the jail), or a full isolated copy — host → sandbox only, never auto-synced back; export publishes work to a host repo branch on demand.
- **Built-in agents**: profiles can declare a known coding agent (`[agent] name = "opencode" | "pi"`); `algiz sandbox <name> agent` launches it fully jailed (interactive TUI included), `agent provision` explicitly copies its config + credentials into the sandbox home (owner-invoked, audit-logged), and egress stays explicit. `algiz agent find <name>` discovers + verifies agent binaries on disk; `algiz agent install <name>` handles installation (brew for opencode; npm into a world-executable prefix for pi). See `examples/profiles/local-agent.toml` for the local-models pattern.

## Components

| Component | Runs as | Purpose |
| --- | --- | --- |
| `algizd` | root (launchd `com.algiz.daemon`) | Owns the pf anchor, both Unix sockets, profile store, service accounts, audit log |
| `algiz` | you | CLI: validate, profiles, sandbox on/off/status/test, stats, logs |
| `algiz-tui` | you | Terminal UI (ratatui), Forseti design language |
| `algiz-gui` | you | Desktop UI (iced), Forseti design language |
| `algiz-exec` | setuid root → drops to `_algiz_<name>` | Minimal C launcher: verifies caller + spec + binary, scrubs env, drops privileges, execs the program |
| pf anchor `com.algiz.sandboxes` | kernel | Fail-closed generated ruleset, per active sandbox set |

See [DESIGN.md](DESIGN.md) for the full architecture and [SECURITY.md](SECURITY.md) for the threat model.

## Profile example

```toml
name = "research-agent"
description = "Web research agent with allowlisted egress"

[program]
binary = "/Library/Algiz/apps/research-agent/current/agent"
argv0 = "agent"

[environment]
fixed = { MYAPP_MODE = "production" }
passthrough_prefixes = ["MYAPP_", "HF_"]

[network]
mode = "allowlist"                 # or "offline"
allow = [
  { host = "api.example.com", port = 443, proto = "tcp" },
]

[directories]
extra = [
  { path = "/var/db/algiz/sandboxes/research-agent/shared", owner = "service", mode = "0750" },
]

[scripts]
setup    = "/Library/Algiz/profiles/research-agent/setup.sh"
teardown = "/Library/Algiz/profiles/research-agent/teardown.sh"
```

More examples in [examples/profiles](examples/profiles).

## Status

**Phases 1–3 are in place and field-verified on a real install** (see DESIGN.md "Phases"): design docs; `algiz-core` (profile format + validation, fail-closed pf ruleset generation, launcher spec generation, socket protocol, pfctl rule-stat parsing, shared stats-payload parsing — pure functions with unit tests); the generalized `algiz-exec.c` launcher with an activation-marker fail-closed check; install/uninstall scripts; example profiles; a **working daemon + CLI** (`algizd`: NDJSON sockets with getpeereid auth, profile enactment with dscl service-account lifecycle, pf activation with anchor check / state flush / rollback, enforcement test matrix, audit log; `algiz`: `profiles put/list/delete`, `sandbox on/off/status/test/run/exec`, `stats`, `status`, `logs`); and **wired frontends** — `algiz-tui` (ratatui; pty-smoke-tested end-to-end including an activate/deactivate round trip) and `algiz-gui` (iced). The enforcement matrix passes on a live sandbox (egress blocked, loopback passes, cross-sandbox isolation, permissions), and a real program (system curl) was verified jailed: egress times out inside, loopback succeeds.

**Known limitation** (documented in SECURITY.md): `dscl -delete /Users/X` fails from the launchd daemon context (eDSPermissionError; works from a root shell), so `algiz profiles delete` prints a warning with the manual `sudo dscl . -delete /Users/_algiz_<name>` remediation; re-enroll auto-heals everything else (idempotent, recreates a missing group record).

Remaining phase (see DESIGN.md): the Forseti broker backend (phase 4).

## Develop

```bash
cargo test -p algiz-core     # profile validation, pf ruleset, launcher spec, protocol, pfctl parsing
cargo check --workspace      # all crates
cargo run -p algiz -- validate examples/profiles/research-agent.toml
./Scripts/build-launcher.sh  # compiles the setuid C launcher
sudo ./Scripts/test-pf-syntax.sh   # parse-only pf syntax checks (loads nothing)
```

## Install

```bash
sudo ./Scripts/install.sh    # builds, creates the directory tree + pf anchor, bootstraps algizd
algiz profiles put examples/profiles/research-agent.toml
algiz sandbox research-agent on
algiz sandbox research-agent test     # enforcement matrix: every check must PASS
algiz sandbox research-agent run -- --help
```

Requirements: macOS 14+ on Apple Silicon, Rust 1.96+ (edition 2024), Xcode CLT for the C launcher.

## Threat model (read before relying on this)

Algiz is an egress jail for running tools with declared network exceptions — **not** a hard boundary against a determined adversary. Field-verified: outbound TCP/UDP/ICMP to non-allowlisted destinations is dropped, loopback still works, sandboxes cannot read each other's files, and the launcher refuses to run when a sandbox is inactive. Known limitations, all documented with mitigations in [SECURITY.md](SECURITY.md):

- DNS resolves through the macOS mDNSResponder broker (a sandboxed process can resolve any name; it still cannot connect anywhere not allowlisted).
- Inbound connections are not filtered by pf.
- Protocols beyond TCP/UDP/ICMP/ICMPv6 are not user-attributable and fall through.
- The daemon runs as root; `profile.put`/`sandbox.*` are owner-or-root only via `getpeereid`.

Run one fail-closed jail at a time (algiz *or* Aegir — their pf anchors override each other).

## License

MIT — see [LICENSE](LICENSE).
