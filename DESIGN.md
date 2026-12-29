# Algiz — design

Algiz (ᛉ, the Norse rune of protection) is a **declarative pf sandbox platform for macOS**: you describe a sandbox in a profile file, and algiz builds everything around it — a hidden service account, a fail-closed pf ruleset, a locked directory tree, a scrubbed environment, and setup/teardown scripting — so the sandboxed program runs with exactly the access the profile allows and nothing else.

It generalizes the machinery of [Aegir](https://github.com/alytaphoenix/aegir/blob/main/DESIGN.md) (which jails exactly one app, the Splash inference engine) into a multi-profile platform, and takes its TUI/GUI design language from [Forseti](https://github.com/alytaphoenix/forseti) (ratatui TUI + iced GUI). Phase 2 makes algiz a sandbox backend for Forseti's broker, alongside Forseti's existing Lima container sandbox.

## Goals

1. **Declarative profiles.** A sandbox is a TOML file: program, service identity, network egress policy, directory permissions, environment scrubbing, setup/teardown scripts. `algiz validate` checks a profile locally; the root daemon enacts it.
2. **Fail-closed pf enforcement.** Every lesson from Aegir's hardened ruleset carries over: unqualified block first, credential-independent address-qualified loopback passes, enumerated user allowlists, state flush on activation. A failed credential lookup can only *lose* a pass, never gain one.
3. **Per-profile egress scripting.** Each profile declares its own egress allowlist (host/port/proto). Offline profiles get nothing beyond loopback; allowlist profiles get exactly their declared destinations.
4. **Small privileged surface.** The only privileged code running in the user's session is a tiny auditable C launcher (`algiz-exec`), generalized from `aegir-splash.c`. Everything else is Rust.
5. **Auditable.** Every control command is audit-logged with the peer uid; pf rule counters are the runtime proof the sandbox holds.
6. **Forseti interop (phase 2).** Forseti's broker can run Command Tools inside algiz sandboxes by spawning `algiz-exec` directly (same argv/env contract as any parent process) — no daemon roundtrip required for exec.

## Threat model (summary — see SECURITY.md)

- The sandboxed program (or anything it loads) must not exceed the access its profile grants: no egress beyond the allowlist, no reading outside its directories, no privilege escalation.
- The service account must not be able to escalate, read logs, or modify the program binary.
- The user CLI/TUI/GUI must not be able to make the root daemon do anything beyond the documented commands; only the installing user (or root) may issue mutating commands.
- Out of scope: kernel exploits, physical access, other users attacking the admin user's session.

## Components

```
┌──────────┐  NDJSON/Unix   ┌───────────────────────────────────┐
│  algiz   │ ──────────────▶│ algizd (root, launchd)             │
│  (CLI)   │◀─────────────── │  • owns pf anchor com.algiz.sandboxes│
└──────────┘  stats.sock     │  • stats.sock   (root:admin 0660)  │
┌──────────┐  control.sock   │  • control.sock (root:admin 0660)  │
│ algiz-tui│ ───────────────▶│    + getpeereid uid check         │
│ algiz-gui│◀─────────────── │  • service-account lifecycle (dscl)│
└──────────┘                 │  • profile store + validation      │
     │                       │  • pf ruleset generation + pfctl   │
     │ spawns                │  • setup/teardown script runner   │
     ▼                       └───────────────────────────────────┘
┌──────────────────────────────────┐                  │
│ algiz-exec (setuid root, C)      │                  ▼
│  • caller must be owner uid/root │   ┌──────────────────────┐
│  • verifies launcher spec +      │   │ pf anchor            │
│    program binary (root-owned)   │   │ com.algiz.sandboxes: │
│  • drops to _algiz_<name>        │   │  fail-closed ruleset │
│    (clear groups, irreversibly) │   │  generated per state │
│  • clean env + profile allowlist │   └──────────────────────┘
│  • execs the profile's program   │
└──────────────────────────────────┘
```

- **`algizd`** — root launchd daemon (`com.algiz.daemon`). Owns pf, both sockets, the profile store, service-account lifecycle, ruleset generation, and script execution. Never runs sandboxed code itself.
- **`algiz`** — user CLI. `validate`, `profiles list`, `sandbox on/off/status/test`, `stats`, `logs`. Talks to the daemon over the two Unix sockets.
- **`algiz-tui`** — ratatui terminal UI in Forseti's design language (panel/row widget system, tabs, modal help).
- **`algiz-gui`** — iced desktop UI after Forseti (sidebar + inspector + activity surfaces).
- **`algiz-exec`** — setuid-root C launcher. The *only* privileged code that runs in the user's context. Usage: `algiz-exec <profile> [-- <argv...>]`.
- **pf anchor `com.algiz.sandboxes`** — declared in `/etc/pf.conf` (install adds one line between markers), rules loaded dynamically with `pfctl -a com.algiz.sandboxes -f …`.

## Profiles

A profile is a TOML file. The daemon stores validated profiles root-owned in `/var/db/algiz/profiles/<name>.toml`; source copies live in `/Library/Algiz/profiles/`.

```toml
name = "research-agent"
description = "Web research agent with allowlisted egress"

[program]
# Root-owned binary the launcher verifies before exec.
binary = "/Library/Algiz/apps/research-agent/current/agent"
# argv[0] shown in process listings; caller arguments append after `--`.
argv0 = "agent"

[environment]
# Fixed variables the sandboxed program always receives (in addition to the
# launcher-computed PATH/HOME/TMPDIR/USER/LOGNAME/SHELL/LANG).
fixed = { MYAPP_MODE = "production" }
# Caller variables with these prefixes pass through (DYLD_*/LD_* never do).
passthrough_prefixes = ["MYAPP_", "HF_"]

[network]
# "offline":  no egress beyond the global loopback pass.
# "allowlist": egress only to the declared destinations.
mode = "allowlist"
allow = [
  { host = "api.example.com", port = 443, proto = "tcp" },
  { host = "192.0.2.10",      port = 53,  proto = "udp" },
]

[directories]
# Extra directories beyond the standard tree, with scripted ownership/modes.
# owner: "service" (the profile's service account) or "root".
extra = [
  { path = "/var/db/algiz/sandboxes/research-agent/shared", owner = "service", mode = "0750" },
]

[scripts]
# Root-owned scripts the daemon runs on sandbox enable/disable.
setup    = "/Library/Algiz/profiles/research-agent/setup.sh"
teardown = "/Library/Algiz/profiles/research-agent/teardown.sh"

[[worktree.repos]]
# Materialized into <sandbox>/work/<dest> when the sandbox activates.
# mode "worktree": git worktree add (shares the source's .git — see
# SECURITY.md); mode "clone": git clone --local (hardlinked objects,
# independent service-owned .git — git works fully inside the jail);
# mode "copy": full isolated copy (also for plain data dirs).
source = "/Users/you/repos/my-agent"
dest   = "my-agent"
mode   = "worktree"
branch = "algiz/research-agent"   # optional; default algiz/<profile-name>

[[worktree.repos]]
source = "/Users/you/data/models"
dest   = "models"
mode   = "copy"
```

Validation rules (enforced in `algiz-core`, tested without root):

- `name` matches `^[a-z][a-z0-9-]{0,31}$` — it becomes the service user `_algiz_<name>` (dashes → underscores), the pf rule comment tag, and path components, so it must be path- and dscl-safe.
- `program.binary` must be an absolute path; the launcher additionally verifies at exec time that it is root-owned, not group/other-writable, and executable (fail-closed).
- `passthrough_prefixes` must be `[A-Za-z0-9_]+`; `DYLD_`/`LD_` prefixes are rejected outright (the exec happens after the privilege drop, so dyld's setuid protections no longer apply — the launcher must do the scrubbing).
- Egress `host` must be a hostname or IP literal; `port` 1–65535; `proto` `tcp`/`udp` (port-qualified pf rules require a transport protocol).
- `directories.extra[].path` must be absolute, inside `/var/db/algiz/sandboxes/<name>/` or `/Library/Algiz/` — no traversal, no arbitrary system paths; `mode` must be a 4-digit octal.
- `scripts.*` must be absolute paths under `/Library/Algiz/` (root-owned tree).
- `worktree.repos[].source` must be absolute without `..` (host → sandbox is the read direction, so no allowed-root restriction; existence and git-repo-ness are checked by the daemon at activation); `dest` must be a single `[A-Za-z0-9._-]+` path component, unique per profile; `branch` only with `mode = "worktree"` and must be a valid git ref name.

## Worktree management

Declared per profile (`[[worktree.repos]]`), materialized by the daemon into `/var/db/algiz/sandboxes/<name>/work/<dest>` **when the sandbox activates** (idempotent: existing targets are kept across activations; a materialization failure aborts activation before any state or pf change — fail closed).

- **Direction is host → sandbox only, unless the operator explicitly exports.** Changes made inside are never auto-synced back; publishing happens only through `algiz sandbox <name> worktree export -m <msg> [--into <branch>]` (owner-authorized control command, audit-logged).
- **`mode = "copy"`**: `cp -R` as root, then the tree is chowned to the service account — a full isolated work area, also used for plain data directories.
- **`mode = "clone"`**: `git clone --local` run **as the source repo's owner uid/gid** (the service account cannot traverse a home-directory source), then chowned to the service account. Object files are **hardlinks** into the source repo's object store — space-efficient like worktree mode — but the clone's own `.git` (refs, index, config, working tree) is fully service-owned and independent, so **git works fully inside the jail** (status, diff, log, commit). Recursive chown/chmod **skip multiply-linked regular files** (fsutil), so the hardlinked objects stay owned by the source owner at mode 444 (readable by the service account) and the source repo is never re-owned or re-moded through them. Export behaves like copy mode (below). The clone inherits the source repo's git identity (`user.name`/`user.email`, read as the owner) so commits made inside the jail are attributed to the owner.
- **`mode = "worktree"`**: `git worktree add` run **as the source repo's owner uid/gid** (taken from the source directory metadata) so the user's repo never gains root-owned files and git's safe.directory check passes; the branch (default `algiz/<profile-name>`) is created at HEAD if missing. The target tree is then chowned to the service account. The sandbox shares the source repo's object store and refs — see SECURITY.md. **Field finding:** the shared gitdir lives under the source repo's path, so when the source is under a home directory the service account cannot traverse (the common case — macOS home dirs are typically 0750), *no* git command inside the jail can reach it, safe.directory notwithstanding; export does all the git work from the daemon side. Use `mode = "clone"` when the sandboxed agent needs git inside the jail.
- A `.gitconfig` with `safe.directory` entries (target + source) is written into the sandbox home so git running as the service account trusts the materialized worktrees; it affects nothing outside the jail.
- The `work/` dir is owned by the algiz owner (0755): the owner materializes targets via owner-uid git through plain owner permissions; service accounts get traverse-only access (r-x for other) and cannot create or rename entries; targets inside are chowned to the service account. Daemon git invocations disable hooks (`core.hooksPath=/dev/null`).
- On profile delete, worktree-mode targets are detached from their source repos (`git worktree remove --force` + `prune`, best effort, logged) before the tree is chowned to root.
- `algiz sandbox <name> worktree list` shows each entry's mode, branch, source, target, and materialized state (read-only; presence/size computed client-side).
- **Export** (`worktree.export` protocol command, owner/root peer only): commits the sandbox's changes and publishes them on a host repo branch so the work can be merged at release time:
  - *worktree mode*: the commit is made **as the source repo's owner** (command-scoped `safe.directory` for the service-owned worktree files, owner's git identity) and lands directly on the worktree branch in the shared repo — already visible on the host. Export first normalizes the target's modes (the jail's restrictive umask leaves sandboxed-created files 0600 service-owned, unreadable by the owner-uid git).
  - *copy mode*: the commit is made inside the isolated copy **as the service account** (it owns that repo) with the owner's identity passed via `-c`, then fetched into the host repo as the source's owner under `algiz/<profile>--<dest>`.
  - *clone mode*: same as copy mode — the commit is made inside the sandbox clone as the service account (its `.git` is fully service-owned), then fetched into the host repo under `algiz/<profile>--<dest>`. The fetch runs as the source owner and reads the hardlinked objects (owner-owned, mode 444) directly.
  - Export branch naming for copy/clone modes uses `--` (`algiz/<profile>--<dest>`), not `/`, so it can never D/F-conflict with the worktree-mode default branch `algiz/<profile>` (a loose ref file blocks ref creation beneath it — field finding).
  - `--into <branch>` additionally fast-forwards that host branch to the exported ref (fetch ref-update; the working tree is never touched). Non-fast-forward is reported with the manual `git merge` command rather than forced.

## Built-in agents

Algiz knows how to drive a small, explicit list of coding agents inside a jail — currently **pi** and **opencode** (`[agent] name = "pi" | "opencode"`). The list is deliberately small: each entry is a security-relevant integration (binary paths, credential files) reviewed in SECURITY.md, and unknown names are rejected at parse time.

- **Profile shape**: `[agent] name = "opencode"` plus an optional `binary = "/abs/path"` override. A profile with an `[agent]` section must use a shell as `program.binary` (`/bin/sh`, `/bin/bash`, `/bin/zsh` — validated in algiz-core): the launch wrapper execs the agent through the shell (`sh -c 'exec <binary> "$@"'`), so the setuid launcher still verifies a root-owned binary and the agent runs fully jailed as the service uid. Agent binaries themselves are typically user-owned (Homebrew, npm) and would fail the launcher's root-owned check — the shell wrapper is the deliberate answer, and the uid+pf jail contains the agent regardless of who owns its binary.
- **Launch**: `algiz sandbox <name> agent [-- <args>]` reads the enrolled profile (root-owned 0644), resolves the binary, and spawns the setuid launcher directly with inherited stdio, so interactive agent TUIs work.
- **Discovery + verification** ("ensure we have the right agent"): resolution order is the profile's `[agent] binary` override (verified), then `algiz agent find <name>` discovery — known candidates → standard roots (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, …) → `npm prefix -g` → Spotlight (`mdfind`) — first *verified* wins. Verification checks: regular executable file; every path component world-executable (the service uid approaches as "other", so installs behind a 0750 home dir are rejected with a clear reason — this is why pi must be the root-owned copy); `--version` output identity-checked (`opencode` in the output for opencode; semver shape plus package.json name `@earendil-works/pi-coding-agent` when the binary resolves into a node package, for pi). Verification is heuristic; the profile override is the explicit path. Known candidates and identity rules live in algiz-core (`AgentKind`, unit-tested).
- **Install handling** (explicit, never automatic on launch): `algiz agent install opencode` runs `brew install opencode` as the invoking user; `algiz agent install pi` runs `npm install -g --prefix <prefix> --ignore-scripts @earendil-works/pi-coding-agent` into the first world-executable, user-writable prefix (`/opt/homebrew`, then `/usr/local`) — no root copy, no daemon involvement. An explicit install request always **refreshes** (no already-installed short-circuit) — this is also the upgrade path. If no reachable writable prefix exists, the command prints the manual sudo install command. `algiz agent find <name>` prints the verified version and path.
- **pi must be installed at a world-executable prefix** (`/opt/homebrew`, `/usr/local`): pi is node-based, and the service uid cannot traverse home-dir installs (0750/0700). Verification enforces reachability — every path component must be world-executable. The launcher's fixed PATH already includes `/opt/homebrew/bin` and `/usr/local/bin`, so `#!/usr/bin/env node` shebangs resolve in-jail. (Field finding: copying node binaries into /Library/Algiz is unsound — Homebrew's node is dylib-linked against its original rpath — so algiz runs the user's reachable install in place rather than maintaining a copy.)
- **Credentials are explicit**: `algiz sandbox <name> agent provision` (protocol `agent.provision`, owner/root peer, audit-logged) copies the agent's config + credentials from the owner's home into the sandbox home — `.config/opencode` + `.local/share/opencode/auth.json` for opencode, `.pi/agent` for pi — then chowns to the service account and locks down (dirs 0700, files 0600). Nothing is copied automatically; re-running replaces the previous copy. Bulk data (e.g. opencode's session database) is deliberately excluded, as is host runtime state whose credentials must not enter a jail (`AgentKind::provision_exclusions()` — opencode's `service.json`, the host background service's password; see SECURITY.md "Shared loopback"). The destination chain is verified symlink-free before any root write (the sandboxed process controls the sandbox home's contents; a planted symlink would otherwise redirect the copy — fail closed, refuse).
- **Shared loopback**: the jail shares the host's loopback (pf filters, it does not virtualize). Agent services with fixed loopback ports collide with host counterparts — a jailed opencode needs a distinct managed-service port (`opencode service set port <port>` inside the jail; persists in the jail's own config).
- **Egress stays explicit**: agent profiles declare their model endpoints as ordinary `network.allow` rules. Loopback is always passed (local model servers need no rule); LAN hosts and cloud APIs each need a declared rule. Algiz never auto-derives egress from agent config.
- The agent works on **clone-mode worktrees** (full git inside the jail) and publishes via `worktree export` — see "Worktree management".

## Service accounts

Each profile gets a dedicated hidden service account at enact time, created by the daemon via `dscl` (same pattern as Aegir's `_splash`):

- name `_algiz_<name>` (dashes → underscores), uid/gid scanned **from 499 down into 200–499** (Aegir scans from 400 down; starting at 499 avoids colliding with Aegir's allocations),
- hidden (`IsHidden 1`), shell `/usr/bin/false`, locked password, home `/var/db/algiz/sandboxes/<name>/home`,
- primary group `_algiz_<name>`.

pf filters by **user**, not process name — this account is what makes the per-profile pf rules possible. Account creation/deletion is daemon-only; the launcher refuses a service account with uid 0.

## Filesystem layout

```
/Library/Algiz/                        root:wheel 0755
├── bin/algiz                          root:wheel 0755
├── bin/algizd                         root:wheel 0755
├── bin/algiz-tui                      root:wheel 0755
├── bin/algiz-gui                      root:wheel 0755
├── bin/algiz-exec                     root:wheel 4755  (setuid launcher)
├── apps/<profile>/...                 root-owned program binaries
└── profiles/<name>.toml               root:wheel 0644  (source profiles)

/var/db/algiz/                         root:wheel 0755
├── owner                              root:wheel 0644  (uid of installing user)
├── state.json                         root:wheel 0600  (active sandboxes, pfEnabledByUs)
├── profiles/<name>.toml               root:wheel 0644  (enacted profiles)
├── launcher/<name>.conf               root:wheel 0644  (generated launcher specs)
├── pf/sandboxes.rules                 root:wheel 0644  (generated, pure ASCII)
├── staging/                           root:wheel 0700
└── sandboxes/<name>/                  root:wheel 0755
    ├── home/                          _algiz_<name> 0700
    ├── tmp/                           _algiz_<name> 0700
    ├── cache/                         _algiz_<name> 0700
    ├── data/                          _algiz_<name> 0700 active / 0750 inactive
    └── work/                          _algiz_<name> 0700

/var/log/algiz/                        root:wheel 0700 while any sandbox is
├── algizd.log                         active, root:admin 0750 otherwise
├── audit.log                          (every control command + peer uid)

/var/run/algiz/                        root:wheel 0755 (recreated by daemon at boot)
├── stats.sock                         root:admin 0660
└── control.sock                       root:admin 0660

/Library/LaunchDaemons/com.algiz.daemon.plist
/etc/pf.conf                           + `anchor "com.algiz.sandboxes"` between
                                       # BEGIN/END ALGIZ markers
```

## pf ruleset

One anchor, one generated file (`/var/db/algiz/pf/sandboxes.rules`), regenerated by the daemon whenever the set of active sandboxes or their profiles changes. Generation lives in `algiz-core::pf` as a pure, unit-tested function. **The shape is ported from aegir's actual generator (AegirCore `jailRulesText`), not its DESIGN.md — which was stale.** The control-plane passes are load-bearing, verified in the field: with a naive "block + plain passes" ruleset, loopback TCP handshakes die on the SYN-ACK (pf auto-adds `flags S/SA` to state-creating TCP passes, so plain passes only match initial SYNs; the SYN-ACK matches nothing on lo0 because credential lookup fails there, and the unqualified block drops it).

```pf
# Algiz sandboxes - generated by algizd. Do not edit.
# Fail-closed: the unqualified block matches every outbound packet,
# credential lookup or not. Pass rules follow (last-match-wins):
# kernel control-plane packets (RSTs, loopback SYN-ACKs), loopback
# for everyone (address-qualified so own-external-IP hairpin traffic
# via lo0 stays blocked), per-sandbox egress allowlists, then outbound
# for allowlisted uids (all local users except sandboxed accounts).
block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out proto tcp all flags R/R no state
pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 flags SA/SA
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out on lo0 inet6 proto tcp from ::1 to ::1 flags SA/SA
pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
# per-sandbox egress allowlists (allowlist-mode profiles only)
pass out proto tcp from any to api.example.com port 443 user { 499 }
# SYN-ACKs for allowlisted uids (local listeners answering external clients)
pass out proto tcp all flags SA/SA user { 0, 65, 501, ... }
# normal outbound for every local user except sandboxed service accounts
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 65, 501, ... }
```

Semantics:

1. **Unqualified block first.** pf's per-packet credential lookup fails open under non-blocking + concurrent connects (proven in aegir with tcpdump); an unqualified block matches every packet regardless, so a failed lookup can only drop, never escape.
2. **Control-plane passes (load-bearing).** RSTs (`flags R/R no state`) and loopback SYN-ACKs (`flags SA/SA`) must pass for the TCP handshake/teardown to complete. The lo0 passes are credential-independent (cred lookup fails on lo0) and address-qualified, so own-external-IP hairpin traffic (which routes via lo0) stays blocked.
3. **Loopback passes** for everyone, address-qualified (127.0.0.0/8 and ::1 only).
4. **Per-sandbox egress allowlist passes** are destination- and user-qualified, placed after the lo0 passes and before the general user passes. A failed credential lookup fails to match the pass and the packet hits the block — fail-closed is preserved.
5. **SYN-ACK pass for allowlisted uids** (`flags SA/SA user …`) lets local listeners of normal users answer external clients.
6. **The general allowlist passes** restore normal outbound for every local user *except* sandboxed service accounts, enumerated fresh via `dscl` at each regeneration. Negated user lists don't parse on macOS pf, hence explicit enumeration. Accounts created while sandboxes are active get outbound after the next regeneration (documented consequence, same as aegir).
7. **State flush on any activation change** (`pfctl -F states`): pf matches existing states before rules, so connections allowed before a sandbox activated would otherwise keep flowing. All users' established connections reset once per change and re-establish.
8. When **no sandbox is active**, the daemon flushes the anchor entirely (`pfctl -a com.algiz.sandboxes -F all`) — the block rules exist only while they are needed.
9. The generated file is **pure ASCII** (pf's lexer is byte-oriented).

Known limits (carried from aegir, see SECURITY.md): brokered DNS via mDNSResponder is not per-requester filterable; protocols beyond tcp/udp/icmp/ipv6-icmp are not user-associable; inbound is unfiltered (sandboxed programs should bind loopback only).

## Launcher spec

The C launcher deliberately contains no TOML parser. On profile enact (and on any change), the daemon compiles the profile into a root-owned **launcher spec** at `/var/db/algiz/launcher/<name>.conf` — a strict `key=value` format the launcher parses fail-closed (unknown keys, malformed lines, or a non-root-owned spec file all abort). Generation lives in `algiz-core::launcherspec` as a pure, unit-tested function.

```
# Algiz launcher spec - generated by algizd from profiles/research-agent.toml.
service_user=_algiz_research_agent
binary=/Library/Algiz/apps/research-agent/current/agent
argv0=agent
home=/var/db/algiz/sandboxes/research-agent/home
tmpdir=/var/db/algiz/sandboxes/research-agent/tmp
fixed_env=MYAPP_MODE=production
passthrough_prefix=MYAPP_
passthrough_prefix=HF_
```

## algiz-exec (setuid launcher)

Generalized from `aegir-splash.c`; usage `algiz-exec <profile> [-- <argv...>]`. Security properties, in order of execution:

1. **Caller check**: real uid must be 0 or the owner uid in `/var/db/algiz/owner` (root-owned, opened `O_NOFOLLOW`, verified on the descriptor).
2. **Spec verification**: `/var/db/algiz/launcher/<profile>.conf` must be a root-owned regular file; profile name is validated against the same charset as profiles (no traversal). Unknown keys or malformed lines abort.
3. **Activation-state check (fail-closed on direct spawns)**: the daemon's root-owned marker `/var/db/algiz/launcher/<name>.active` must exist (created on activate, removed on deactivate and on rollback). Without it the launcher refuses — a program can never start as the service user while no pf rules are loaded. The daemon-mediated `sandbox.exec` path applies the same check.
4. **Program verification**: the binary must be a root-owned regular file, not group/other-writable, executable; a symlinked binary requires a root-owned link; the parent directory must be root-owned and not group/other-writable.
5. **Environment rebuilt from scratch**: fixed `PATH`/`HOME`/`TMPDIR`/`USER`/`LOGNAME`/`SHELL`/`LANG` from the spec, plus spec `fixed_env` entries, plus caller variables matching spec `passthrough_prefix` entries not already set. `DYLD_*`/`LD_*` never pass.
6. **Irreversible privilege drop** to the spec's service user: `setgroups(0, NULL)` → `setgid` → `setuid`, every return value checked, post-drop verification, `_exit(1)` on failure. `umask(077)` before exec.
7. **cwd repair**: keep the caller's cwd if the service account can still enter it, else the service home, else `/`.
8. **execve** with `argv0` from the spec and the caller's arguments after `--` unchanged — process-group semantics (watchdogs, signals) are identical to running the program directly. No `system()`, no `popen()`, no shell anywhere.

Because the launcher is setuid and caller-checked, **any parent process can spawn sandboxed programs directly** — this is the phase-2 Forseti interop path (below) and the reason no daemon roundtrip is needed for exec.

## Socket protocol

NDJSON over Unix domain sockets, one request per connection, one response, then close — same shape as Aegir.

Request (single line):
```json
{"cmd":"ping"}
{"cmd":"stats"}
{"cmd":"profiles.list"}
{"cmd":"profile.put","profile":"<toml text>"}
{"cmd":"profile.delete","name":"research-agent"}
{"cmd":"sandbox.set","name":"research-agent","on":true}
{"cmd":"sandbox.test","name":"research-agent"}
{"cmd":"sandbox.exec","name":"research-agent","argv":["--query","weather"]}
```

Response (single line):
```json
{"ok":true,"data":{...}}
{"ok":false,"error":"permission denied: peer uid 501 is not the owner"}
```

- **stats.sock** — accepts only `stats`, `profiles.list`, `ping`. Socket is `root:admin 0660`; stats are non-sensitive metadata (including pf rule counters — the proof the sandbox holds).
- **control.sock** — accepts all commands. Mutating commands (`profile.put`, `profile.delete`, `sandbox.set`, `sandbox.test`, `sandbox.exec`) require the peer uid (via `getpeereid`) to be 0 or the owner uid in `/var/db/algiz/owner`. Read-only commands are allowed for any admin-group peer.
- Every control command — allowed or denied — is appended to `audit.log` with timestamp, peer uid, command, and result.

## Sandbox enforcement test

`sandbox.test <name>` (daemon-mediated, like `aegir jail test`): the daemon spawns a probe as the profile's service user which runs an enforcement matrix and returns one JSON line; the daemon evaluates each check with PASS/FAIL plus the pf block-counter delta:

- **Egress checks (must be blocked)**: TCP/UDP to public IPs outside the profile's allowlist; a hairpin check (listener on the machine's own external IP — proves address-qualified loopback rules hold); fresh-random-hostname DNS races (reported as a `[limitation]` row — brokered DNS, see SECURITY.md).
- **Allowlist positive controls (must work, allowlist mode only)**: TCP connect to each declared allowlist destination.
- **Loopback positive controls (must work)**: TCP connect + data exchange with a daemon-side listener on 127.0.0.1; connect to a closed loopback port (expect ECONNREFUSED — pf passed it).
- **Permission checks**: open of the log dir and other profiles' sandbox directories (EACCES expected).

Exit code is 0 only when every check passes. The sandbox-inactive run is the negative control.

## Forseti interop (phase 2)

Forseti's broker currently executes Command Tools directly or inside ephemeral Lima VMs (`container.rs`). Phase 2 adds an **Algiz sandbox backend**:

- A Forseti Command Tool declaration gains an optional `sandbox = "algiz:<profile>"` field. When present, the broker spawns `/Library/Algiz/bin/algiz-exec <profile> -- <argv>` **directly** (as the owner user — the launcher's caller check permits it) instead of spawning the program itself. Same argv/env contract, same process lifecycle — the launcher `exec`s, so Forseti's timeouts, stdin piping, and output capture work unchanged.
- The algiz daemon remains the authority for profiles, pf rules, and audit; Forseti remains the authority for *whether* a call may happen (its Allow/RequireApproval/Deny policy). The two layers are complementary: Forseti governs the decision, algiz governs what the process can do once running.
- `sandbox.exec` on the control socket exists for hosts that prefer daemon mediation (central audit, stats); direct spawn is the low-latency path. **Direct spawns are fail-closed on activation state**: the launcher refuses to exec unless the daemon's activation marker exists, so a host (e.g. Forseti's broker) must activate the sandbox via `sandbox.set` before spawning `algiz-exec`.
- Standalone algiz (phase 1) needs none of this — the TUI/GUI/CLI work entirely against algizd.

## TUI/GUI design language (after Forseti)

- **`algiz-tui`** (ratatui + crossterm, matching Forseti's `forseti-tui`): Forseti's panel/row widget system (`PanelSpec`/`RowSpec` pattern from `src/tui/widgets.rs`), tab bar (Profiles / Sandboxes / Activity / Logs), modal keybinding help, live pf counter refresh.
- **`algiz-gui`** (iced 0.14, matching Forseti's GUI): sidebar (profile list with sandbox state), inspector (profile viewer/editor with validation feedback), activity surface (audit log viewer), sandbox detail with live pf rule counters — styled after `src/ui/style.rs`.

## Phases

1. **Foundation** (done): design docs, `algiz-core` (profile format + validation, pf ruleset generation, launcher spec generation, protocol types, pfctl rule-stat parsing — all pure and unit-tested), `algiz-exec.c`, install/uninstall scripts, example profiles, `algiz validate` CLI.
2. **Daemon + CLI** (done): `algizd` (NDJSON sockets with getpeereid auth, profile store + enactment, dscl account lifecycle scanning from 499 down, pfctl integration with anchor-declared check / pf reference counting / state flush / rollback, setup/teardown script runner, audit log, stats provider, enforcement test matrix via a sudo-spawned probe, daemon-mediated `sandbox.exec`), full `algiz` CLI including direct-spawn `sandbox run`. Needs root for end-to-end exercise (see README).
3. **TUI + GUI** (done): `algiz-tui` (ratatui) and `algiz-gui` (iced) in Forseti's design language, wired to the live daemon. Both refresh `stats` + log tails from the read-only stats socket every 3 s (blocking I/O off the UI thread: worker thread in the TUI, `spawn_blocking` in the GUI) and send owner-authorized mutations (`sandbox.set`, `sandbox.test`) to the control socket — the same NDJSON protocol as the CLI, so getpeereid peer-uid authorization applies unchanged. Shared payload parsing lives in `algiz-core::stats` (pure, unit-tested). The GUI ports Forseti's dark-studio design system verbatim (`crates/algiz-gui/src/style.rs` from forseti's `src/ui/style.rs`: palette, pill/ghost/selected-tab buttons, panel/card surfaces, slim scrollbars, badges, edge callouts) and its shell composition (app background, navigation sidebar with profile list, main panel region). The TUI ports Forseti's `forseti-tui` visual language (from `src/tui/render.rs` / `widgets.rs`): dense pipe-separated status header, horizontal text nav buttons (selected = bold cyan, focused = reverse-video yellow), bordered panels with `> Title` focus markers, row idioms (`> ` focus prefix, ` [selected]` / ` [disabled: reason]` suffixes, DIM muted rows, red errors), a Tab/Enter focus ring, hints + notice footer, and NO_COLOR support. The TUI is pty-smoke-tested end-to-end (navigation, live data, direct-key and Tab/Enter activate/deactivate round trips).
4. **Forseti interop**: the Algiz sandbox backend in Forseti's broker + `sandbox.exec` daemon mediation (the protocol command and daemon handler already exist).

## Project layout

```
Cargo.toml              workspace
DESIGN.md  SECURITY.md  README.md  AGENTS.md
crates/
├── algiz-core/         shared: paths, profile types + validation, pf ruleset
│                       generation, launcher spec generation, protocol types
├── algizd/             root daemon
├── algiz/              user CLI
├── algiz-tui/          ratatui TUI
└── algiz-gui/          iced GUI
Launcher/
└── algiz-exec.c        setuid launcher (built by Scripts/build-launcher.sh,
                        not part of the Cargo workspace)
Resources/
├── com.algiz.daemon.plist
└── pf.conf.snippet
Scripts/
├── install.sh
├── uninstall.sh
├── build-launcher.sh
└── test-pf-syntax.sh
examples/
└── profiles/           example profile TOMLs
```

## Version

`algiz`/`algizd` report `0.1.0` (defined once in `algiz-core` as `ALGIZ_VERSION`).
