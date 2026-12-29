# Algiz — agent instructions

Declarative pf sandbox platform for macOS. Generalizes Aegir's jail machinery into multi-profile sandboxes; TUI/GUI designed after Forseti. Read DESIGN.md and SECURITY.md before changing anything privileged.

## Build and test

```bash
cargo test -p algiz-core     # core logic: profiles, pf ruleset, launcher spec, protocol
cargo check --workspace      # all crates
cargo run -p algiz -- validate examples/profiles/research-agent.toml
./Scripts/build-launcher.sh  # setuid C launcher (cc -Wall -Wextra -Werror)
```

## Rules of the project

- **Fail-closed always.** pf rules: unqualified block first, passes after (last-match-wins). Credential lookup failures must only ever lose passes, never gain them. Never weaken the block to a user-qualified rule (Aegir proved that fails open).
- **The control-plane passes are load-bearing** (RST `flags R/R no state`, loopback SYN-ACK `flags SA/SA`, allowlisted SYN-ACK `flags SA/SA user`). pf auto-adds `flags S/SA` to TCP passes, so without these every loopback handshake dies on the SYN-ACK. Ported from aegir's actual generator after field verification; never simplify the ruleset back to "block + plain passes".
- **Direct spawns are fail-closed on activation state.** algiz-exec checks the daemon's root-owned activation marker before exec; the daemon creates/removes it on activate/deactivate/rollback. Never let a program start as a service user while no pf rules are loaded.
- **The C launcher is the only privileged code in the user's session.** Keep it tiny, no shell/system/popen, no TOML parser (daemon compiles profiles to key=value specs). Build with -Werror.
- **Pure functions in algiz-core.** Profile validation, pf ruleset generation, and launcher spec generation are pure and unit-tested without root. Keep them that way; daemon/CLI do I/O, core decides.
- **Pure ASCII** in generated pf rules (pf's lexer is byte-oriented).
- **macOS only** (pf anchors, dscl, launchd). Apple Silicon, macOS 14+.
- Security-relevant changes must update DESIGN.md/SECURITY.md in the same change.
- Service account uids scan from 499 down (Aegir scans from 400 down — do not collide).
