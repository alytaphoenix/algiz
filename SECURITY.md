# Algiz — security model

Generalizes [Aegir's threat model](../aegir/SECURITY.md) from one jailed app to many declarative sandbox profiles. Read Aegir's SECURITY.md for the empirical findings (credential-lookup fail-open, state flushing, brokered DNS) — they apply here unchanged and are the reason the ruleset below looks the way it does.

## Threat model

**In scope**

- A sandboxed program (or anything it loads — libraries, model files, scripts) must not exceed the access its profile grants: no egress beyond its allowlist, no reading other sandboxes' directories, no privilege escalation.
- A service account `_algiz_<name>` must not be able to escalate, read logs, or modify the program binary or its own launcher spec.
- The user CLI/TUI/GUI must not be able to make the root daemon do anything beyond the documented commands; only the installing user (or root) may issue mutating commands.
- Profile files, launcher specs, and generated pf rules must not be modifiable by anyone but root.
- Sandbox directories must not be readable by unrelated local users or by other sandboxes' service accounts.

**Out of scope**

- Kernel exploits, physical access, compromise of the admin user's session (an admin can `sudo` anyway — that is by design).
- Inbound connections: pf cannot filter inbound by user. Sandboxed programs are expected to bind loopback only; the outbound ruleset does not prevent a malicious process from binding an external address and accepting inbound. Documented limitation, same as Aegir.

## How each requirement is enforced

### Egress confined to the profile's allowlist

- Each profile's program runs as its own hidden service account `_algiz_<name>` (uid/gid in 200–499, shell `/usr/bin/false`, locked password) — pf filters by user, so every socket the program creates is attributable.
- The generated ruleset in anchor `com.algiz.sandboxes` is **fail-closed** (see DESIGN.md):
  1. `block drop out proto { tcp, udp, icmp, ipv6-icmp } all` — unqualified, matches every outbound packet credential-lookup-or-not. Aegir proved pf's per-packet credential lookup fails open under non-blocking + concurrent connects; an unqualified block cannot be escaped by a failed lookup.
  2. Loopback passes, credential-independent and address-qualified (own-external-IP hairpin traffic via lo0 stays blocked).
  3. Per-sandbox allowlist passes, destination- and user-qualified. A failed credential lookup fails to match the pass → the packet hits the block. Fail-closed is preserved by construction: lookups can only lose passes, never gain them.
  4. A general pass enumerating every local uid *except* sandboxed service accounts, so normal users are unaffected.
- pf is last-match-wins; the block is first, passes after.
- Any activation change flushes the state table (`pfctl -F states`) — pf matches existing states before rules, so pre-existing connections would otherwise bypass newly loaded blocks (verified hole in Aegir). All users' connections reset once per change and re-establish; accepted as the cost of a real security boundary.
- pf is reference-counted on macOS: the daemon records whether *it* enabled pf (`pfctl -E`) and only disables it on full deactivate if so (`pfctl -X`), never tearing down someone else's pf usage.
- When no sandbox is active the anchor is flushed entirely — block rules exist only while needed.

### Program integrity

- `algiz-exec` verifies before exec: the launcher spec must be a root-owned regular file (opened `O_NOFOLLOW`, verified via `fstat` on the descriptor); the program binary must be root-owned, not group/other-writable, executable; a symlinked binary requires a root-owned link; the parent directory must be root-owned and not group/other-writable. Only root can create or modify any of these (they live in root-owned trees), so the code that runs is the code the admin installed.
- Profiles are validated by `algiz-core` before enact: name charset (path- and dscl-safe), absolute binary path, egress rule shape, directory paths confined to the algiz trees, script paths under `/Library/Algiz/`. The daemon stores enacted profiles root-owned `0644`; the launcher never reads TOML — only the root-generated spec.

### Environment scrubbing

- The launcher builds the environment from scratch: fixed `PATH`/`HOME`/`TMPDIR`/`USER`/`LOGNAME`/`SHELL`/`LANG` plus the spec's `fixed_env`, then passes through only caller variables matching the spec's `passthrough_prefix` entries that it did not already set.
- `DYLD_*`/`LD_*` never pass, even if a prefix would match: the exec happens *after* the privilege drop, when dyld's setuid protections no longer apply, so `DYLD_INSERT_LIBRARIES` would inject attacker-controlled code into the sandboxed process. Profile validation rejects `DYLD_`/`LD_` passthrough prefixes outright; the launcher re-checks at runtime (defense in depth).

### Privilege drop

- `setgroups(0, NULL)` → `setgid` → `setuid`, every return value checked, post-drop verification (real/effective uid+gid match, uid != 0), `_exit(1)` on any failure — nothing runs after a failed drop. Supplementary groups are cleared first so the caller's group memberships (e.g. admin) do not survive the uid change.
- The launcher refuses a service account with uid 0 and refuses to run if it is not actually setuid-root (clear error instead of a confusing setgid failure).
- `umask(077)` before exec: files the sandboxed program creates are never world-readable.

### Directory isolation

- Each sandbox tree `/var/db/algiz/sandboxes/<name>/{home,tmp,cache,work}` is `_algiz_<name>:_algiz_<name>` `0700` in both active and inactive states — never group/world readable, and other service accounts cannot read them either (different uids, no shared groups).
- `data/` is `0700` while the sandbox is active, `0750` (service account + admin group) while inactive — the daemon re-applies modes on every activation change.
- `directories.extra` entries are confined by validation to the algiz trees; the daemon applies ownership/mode exactly as declared, as root.
- `/var/log/algiz` is `root:wheel 0700` while any sandbox is active (logs need sudo), `root:admin 0750` otherwise. The stats socket serves metadata only — log file names/sizes, never contents.

### Worktree materialization (host → sandbox only)

- Declared per profile (`[[worktree.repos]]`); the profile file is root-owned and `profile.put` requires owner/root peer uid, so only the owner declares what gets copied in.
- **Direction is host → sandbox only, unless the operator explicitly exports.** Nothing is ever auto-synced back; publishing happens only through `worktree export`, an owner/root-authed, audit-logged control command. Materialization itself cannot become a write primitive against the host.
- **Export commits as the host user, not the sandbox.** worktree mode commits as the source repo's owner (command-scoped safe.directory); copy and clone modes commit inside the isolated copy/clone as the service account with the owner's identity passed via `-c`, then fetch into the host repo as the owner. The sandboxed process never gains write access to host repo state — export is the only write path back, and it is operator-invoked and audit-logged. `--into` fast-forwards a host branch ref only (never touches a working tree); non-FF is refused with manual merge instructions. Export first normalizes target modes (root-side, symlink- and hardlink-safe) because the jail's restrictive umask leaves sandboxed-created files 0600 service-owned.
- `mode = "copy"` produces a fully isolated tree chowned to the service account — no shared state with the host. Recommended for untrusted code and heavy git use inside the sandbox.
- `mode = "clone"` (`git clone --local`) hardlinks the source repo's object files into the sandbox but keeps an independent, fully service-owned `.git`, so git works fully inside the jail. **Hardlink safety:** object files share inodes with the source repo, so all recursive chown/chmod in the daemon (fsutil `chown_recursive`/`chmod_recursive`, worktree `normalize_modes`) **skip regular files with more than one link** — otherwise materializing or deleting a profile would silently re-own or re-mode the *source* repo's objects through the shared inodes. The hardlinked objects stay owned by the source owner at mode 444 (readable by the service account); everything else in the clone is service-owned. The clone shares no refs or index with the host, and deleting the profile cannot affect the source repo. Recommended when the sandboxed agent needs git inside the jail.
- `mode = "worktree"` shares the source repo's **object store and refs**: code inside the sandbox could in principle modify shared git state (commits, ref updates). Mitigations: egress is still jailed (pushes need an allowlisted remote), the service account has no access to the owner's credentials (`~/.ssh`, keychain — different uid, sandbox home), and the worktree branch defaults to `algiz/<profile>`. Treat worktree mode as convenience for trusted-ish tooling; use copy or clone mode for adversarial code.
- git runs **as the source repo's owner uid** during materialization, so the host repo never gains root-owned files; the materialized target is chowned to the service account (it becomes sandbox property — do not use that worktree from the host concurrently).
- Sandboxed git on worktree-mode entries cannot reach the shared gitdir when the source repo lives under a home directory the service account cannot traverse (field finding: macOS home dirs are typically 0750, and the gitdir path resolves under the source repo) — `safe.directory` entries are pre-written in the sandbox home but permission traversal fails first. All git work for worktree-mode entries therefore happens daemon-side at export. Clone and copy modes do not have this limitation.
- Materialized copies preserve symlinks; accessing a symlink target still requires the target's unix permissions for the service uid, so symlinks do not bypass file permissions. The `work/` dir is owned by the algiz owner (0755) — the owner materializes via owner-uid git (owner permissions, no group dependence); service accounts get traverse-only access and cannot create or rename entries; targets inside are service-owned. Daemon git invocations disable hooks (`core.hooksPath=/dev/null`) so repo hook scripts never run with daemon-invoked privileges.
- A materialization failure aborts activation before any state or pf change (fail closed).

### Agent provisioning (built-in agents)

- Algiz knows a small explicit list of agents (`pi`, `opencode`); unknown names are rejected at profile parse time. Each integration (binary candidates, credential paths) is unit-tested in algiz-core and reviewed here.
- **The agent runs fully jailed**: launched via `algiz sandbox <name> agent`, it execs as the service uid through the profile's shell binary — pf egress rules and unix permissions apply to it and all its children exactly as to any sandboxed process. Agent binaries are typically user-owned (Homebrew/npm) and would fail the launcher's root-owned check; the shell wrapper is the deliberate answer. Consequence, stated plainly: **the integrity of the agent binary is the owner's responsibility** (same as any user-installed tool) — the jail contains the blast radius regardless of who owns or modifies the binary.
- **pi's binary must be the root-owned copy** at `/Library/Algiz/agents/pi/pi` (install.sh `--pi-bundle`): upstream installs usually sit behind a 0700 home directory the service uid cannot traverse. The copy is root-owned and not group/other-writable.
- **Credentials move only on explicit command**: `agent provision` (owner/root peer, audit-logged) copies the agent's config + keys from the owner's home into the sandbox home, then locks the copy down (service-owned, dirs 0700, files 0600). Nothing is copied automatically; the owner decides when credentials enter a jail, and every copy is in the audit log. Re-provisioning replaces the previous copy.
- **Fail-closed destination checks**: before any root write, the destination chain under the sandbox home is verified symlink-free — the sandboxed process controls that directory's contents and could plant a symlink to redirect a root copy (e.g. into /etc). A symlink anywhere in the chain refuses the whole provision.
- **Egress is never auto-derived** from agent config: model endpoints must be declared as `network.allow` rules like any other profile. Loopback is always passed; everything else is denied unless declared.
- Provisioned config may reference host paths that don't exist inside the jail (e.g. pi packages loaded via relative paths) — the agent may degrade or error on those; that is a config concern, not a jail escape (unix permissions still apply).

### Control socket authentication

- Both sockets are `root:admin 0660` (only root and admin-group users can connect at all).
- On the control socket, every connection's peer credentials are checked with `getpeereid`. Mutating commands (`profile.put`, `profile.delete`, `sandbox.set`, `sandbox.test`, `sandbox.exec`) require peer uid == 0 or the owner uid recorded in `/var/db/algiz/owner` (root-owned). Everyone else gets `permission denied`.
- The stats socket refuses any command that isn't `stats`/`profiles.list`/`ping`.
- Every control command — allowed or denied — is appended to `audit.log` with timestamp, peer uid, command, and result.

### The setuid launcher

`algiz-exec` is the only privileged code running in the user's context. It is deliberately tiny and fail-closed: caller check → spec verification → program verification → environment rebuild → irreversible drop → exec. No `system()`, no `popen()`, no shell, no TOML parser (the daemon compiles profiles to a strict `key=value` spec; unknown keys or malformed lines abort). Built with `-Wall -Wextra -Werror`; installed `root:wheel 4755`.

Because the launcher is setuid and caller-checked, any parent process (including Forseti's broker in phase 4) can spawn sandboxed programs directly — the privilege boundary is the launcher binary, not the daemon. **Direct spawns are fail-closed on activation state**: the launcher refuses to exec unless the daemon's root-owned activation marker (`/var/db/algiz/launcher/<name>.active`, created on activate, removed on deactivate/rollback) exists — so a program can never start as the service user while no pf rules are loaded. (Field-verified gap: before this check, spawning while inactive ran the program as the service user with no rules loaded; the daemon-mediated path already refused.)

### Setup/teardown scripts

- Profile `scripts.setup`/`scripts.teardown` run as root **only** from paths under `/Library/Algiz/` (enforced by validation), which is root-owned — a sandboxed program or non-root user cannot plant or modify them.
- Script execution is audit-logged. Scripts run with a scrubbed environment (fixed `PATH`, no caller env) — they are admin code, not user code.

## Residual risks / notes

- **Brokered DNS (known limit).** macOS name resolution is brokered by `mDNSResponder`, which performs the queries as itself; pf `user` rules never see a jailed process's resolution traffic and cannot filter per-requester. Hostname→IP metadata (and in principle DNS-tunnel exfiltration via crafted labels) remains possible for sandboxed processes. Direct data connections — including direct DNS packets — are fully blocked by the fail-closed rules. `sandbox.test` reports this as a `[limitation]` row, not a verdict failure, so the open channel stays visible. `sandbox-exec` cannot close it either on current macOS (profiles are parsed but not enforced for third-party use — verified empirically in Aegir).
- **Protocols beyond tcp/udp/icmp/ipv6-icmp** (GRE, ESP, …) are not covered by the block and fall through to default-pass for everyone including service accounts; pf cannot associate them with users at all.
- **Inbound is unfiltered** (default pass; no `in` rules). Sandboxed programs must bind loopback only; a malicious process could bind an external address and accept inbound connections.
- **Credential-lookup fail-open (mitigated by construction).** The unqualified block means a failed lookup drops the packet; the residual risk is the reverse direction — a *successful* lookup for a sandboxed uid matching an allowlist pass is intended behavior, and a successful lookup for a non-sandbox uid matching the general pass is also intended. There is no configuration in which a failed lookup grants access.
- **Stale pf states** are flushed on every activation change (see above); the side effect — all users' established connections reset once — is accepted and documented.
- **Accounts created while sandboxes are active** are not in the enumerated general allowlist until the next ruleset regeneration, so they cannot make new outbound connections in the meantime (existing connections survive via pf states). Same documented consequence as Aegir.
- **Allowlist hostnames** in pf rules are resolved at rule-load time; if resolution fails, `pfctl` refuses the ruleset and the daemon fails closed (sandbox does not activate, error is audit-logged). IP literals are recommended for critical allowlists. Field-verified (egress-test profile): pf expanded `example.com` to 4 addresses at load and the sandboxed process reached exactly those (200) while other hosts stayed blocked. Caveat: the sandboxed process resolves DNS via the mDNSResponder broker (below), so its answer can differ from pf's load-time answer (round-robin / CDN changes) — a hostname allowlist can intermittently block a host whose address changed since load; reload the ruleset (`sandbox off`/`on`) or use IP literals when that matters.
- **dscl exits 0 on some failures (verified empirically).** Invoked without its `.` node argument, `dscl` prints `Cannot open remote host, error: DSOpenDirServiceErr` and **still exits 0** — an early version of the account-creation path trusted the exit code and silently "created" accounts that did not exist while activation reported success. Account creation now (a) includes the `.` node in every command, (b) treats error text on stderr as failure regardless of exit code, and (c) re-reads the account after creation and confirms the exact uid/gid before activation proceeds — a mismatch rolls back and aborts (fail closed). Read paths (`-read`/`-list`) exit non-zero for missing users (verified: exit 56), so existence checks are reliable.
- **`dscl -delete /Users/X` fails from the daemon context (verified empirically; root cause: daemon-context gate, not record attributes).** From the launchd daemon (root), user-record creation and group-record deletion succeed, but user-record deletion returned `eDSPermissionError` on every attempt — reproduced with the pf anchor loaded and unloaded (so pf is not involved), while the identical command succeeds from a root shell. A field experiment stripped the credential/policy attributes (`Password`, `ShadowHash`, `AuthenticationAuthority`, `accountPolicyData`) and retried: the delete still failed, so the gate is the daemon's context (audit-token/TCC attribution is suspected), not the record's attributes; the strip-and-retry was reverted because it mutated records without achieving deletion. Mitigations in place: (a) `profile.delete` checks record existence before deleting (deleting an absent record errors and must not warn) and re-checks after a failed delete rather than trusting dscl's exit code; (b) any remaining failure is surfaced to the user as an explicit warning with the manual remediation command (`sudo dscl . -delete /Users/_algiz_<name>`) instead of a silent clean-delete claim; (c) re-enroll verifies the group record and recreates it if missing, so a partial delete cannot leave a dangling `PrimaryGroupID`. An orphaned service account holds its uid and must not be silently forgotten; until the daemon-context gate is understood, plan on the manual `sudo dscl` remediation after `profile.delete`.
- **Control-plane passes are load-bearing (verified in the field).** pf auto-adds `flags S/SA` to state-creating TCP passes, so a plain pass matches only the initial SYN. SYN-ACKs (S+A set) and RSTs match nothing — and on lo0 the credential lookup fails, so user-qualified passes cannot catch them — and the unqualified block drops them, killing every loopback TCP handshake. The ruleset therefore includes explicit `flags R/R no state` (RSTs), `flags SA/SA` loopback passes (credential-independent, address-qualified), and a `flags SA/SA user` pass for allowlisted uids' local listeners. These were ported from aegir's actual generator after field verification showed the naive ruleset breaking loopback while external connects kept working. Do not remove them.
- **Coexistence with aegir (corrected after field verification): two fail-closed pf jails do NOT compose via anchors.** Each jail's ruleset is an unqualified block plus a full user allowlist; whichever anchor is declared **later** in `/etc/pf.conf` wins every packet (its block matches all outbound traffic, and only its own later passes can override it). With both `com.aegir.jail` and `com.algiz.sandboxes` loaded, algiz's anchor (declared later) completely overrides aegir's jail — aegir's allowlist decisions are ignored, and vice versa if the order were reversed. **Run at most one fail-closed jail anchor at a time.** Algiz scans uids from 499 down (aegir from 400 down) to avoid account collisions, and each activation change flushes the shared state table (all users' connections reset once) — but the anchor-override issue is the reason not to run both.
