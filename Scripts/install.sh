#!/bin/bash
# algiz install — run as: sudo ./Scripts/install.sh [--build]
#
# Idempotent: safe to re-run. Creates the directory tree from DESIGN.md, the
# owner/state files, adds the com.algiz.sandboxes anchor to /etc/pf.conf,
# installs the binaries (the launcher setuid-root) and bootstraps the
# launchd daemon. Service accounts are NOT created here — the daemon creates
# one per profile at enact time (phase 2).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PREFIX=/Library/Algiz
DB=/var/db/algiz
LOGDIR=/var/log/algiz
RUNDIR=/var/run/algiz
PLIST_DST=/Library/LaunchDaemons/com.algiz.daemon.plist
PF_CONF=/etc/pf.conf
PF_BACKUP=/etc/pf.conf.pre-algiz
LABEL=com.algiz.daemon
ANCHOR=com.algiz.sandboxes

DO_BUILD=0
PI_BUNDLE=

usage() {
    cat <<EOF
usage: sudo $0 [--build] [--pi-bundle <prefix>]

options:
  --build              rebuild the Rust workspace even if release binaries exist
  --pi-bundle <prefix> copy node + the pi coding agent from <prefix> (which must
                       contain bin/node and lib/node_modules/@earendil-works/
                       pi-coding-agent) into /Library/Algiz/agents/pi as
                       root-owned files, so pi can run inside a jail
  -h, --help           show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)   DO_BUILD=1; shift ;;
        --pi-bundle)
            [[ $# -ge 2 ]] || { echo "error: --pi-bundle requires a path" >&2; exit 1; }
            PI_BUNDLE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

step() { printf '\n==> %s\n' "$*"; }

# --- preflight -----------------------------------------------------------

if [[ $EUID -ne 0 ]]; then
    echo "error: this script must be run as root: sudo $0" >&2
    exit 1
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: algiz supports macOS (Darwin) only" >&2
    exit 1
fi
if [[ "$(uname -m)" != "arm64" ]]; then
    echo "error: algiz supports Apple silicon (arm64) only" >&2
    exit 1
fi

# The installing user: the sudo invoker, else the console user. This uid is
# recorded in /var/db/algiz/owner and is the only non-root uid allowed to
# run the launcher and issue mutating daemon commands.
if [[ -n "${SUDO_UID:-}" ]]; then
    OWNER_UID="$SUDO_UID"
else
    OWNER_UID="$(stat -f %u /dev/console)"
fi

# --- build ---------------------------------------------------------------

step "Building binaries"
if [[ "$DO_BUILD" -eq 1 || ! -f "$REPO_ROOT/target/release/algiz" || ! -f "$REPO_ROOT/target/release/algizd" ]]; then
    (cd "$REPO_ROOT" && cargo build --release)
else
    echo "release binaries already present (pass --build to rebuild)"
fi
for b in algiz algizd; do
    if [[ ! -f "$REPO_ROOT/target/release/$b" ]]; then
        echo "error: expected build product target/release/$b is missing" >&2
        exit 1
    fi
done
"$REPO_ROOT/Scripts/build-launcher.sh"

# --- directory tree ------------------------------------------------------

step "Creating the directory tree"
# Owners/modes per DESIGN.md "Filesystem layout". install -d also fixes
# attributes on re-run, which keeps the script idempotent.
install -d -o root -g wheel -m 0755 "$PREFIX" "$PREFIX/bin" "$PREFIX/apps" "$PREFIX/profiles"
install -d -o root -g wheel -m 0755 "$DB" "$DB/profiles" "$DB/launcher" "$DB/pf" "$DB/sandboxes"
install -d -o root -g wheel -m 0700 "$DB/staging"
install -d -o root -g admin -m 0750 "$LOGDIR"
install -d -o root -g wheel -m 0755 "$RUNDIR"

# --- pi agent bundle (optional) -------------------------------------------
# pi's upstream install usually lives behind a 0700 home directory, which
# the sandbox service uid cannot traverse — so the jail needs a root-owned,
# reachable copy. Refresh after a pi upgrade by re-running with --pi-bundle.
if [[ -n "$PI_BUNDLE" ]]; then
    step "Installing the pi agent bundle from $PI_BUNDLE"
    PI_DST="$PREFIX/agents/pi"
    if [[ ! -x "$PI_BUNDLE/bin/node" ]]; then
        echo "error: $PI_BUNDLE/bin/node not found or not executable" >&2
        exit 1
    fi
    if [[ ! -d "$PI_BUNDLE/lib/node_modules/@earendil-works/pi-coding-agent" ]]; then
        echo "error: pi-coding-agent package not found under $PI_BUNDLE/lib/node_modules" >&2
        exit 1
    fi
    install -d -o root -g wheel -m 0755 "$PREFIX/agents" "$PI_DST"
    install -o root -g wheel -m 0755 "$PI_BUNDLE/bin/node" "$PI_DST/node"
    rm -rf "$PI_DST/bundle"
    cp -R "$PI_BUNDLE/lib/node_modules/@earendil-works/pi-coding-agent" "$PI_DST/bundle"
    chown -R root:wheel "$PI_DST/bundle"
    chmod -R go-w "$PI_DST/bundle"
    # Wrapper: PREFIX is the fixed constant /Library/Algiz in this script.
    cat > "$PI_DST/pi" <<'WRAPPER'
#!/bin/sh
# Algiz pi agent launcher — root-owned copy installed by install.sh --pi-bundle.
# Refresh after a pi upgrade: sudo ./Scripts/install.sh --pi-bundle <prefix>
exec /Library/Algiz/agents/pi/node /Library/Algiz/agents/pi/bundle/dist/bundle/cli.js "$@"
WRAPPER
    chown root:wheel "$PI_DST/pi"
    chmod 0755 "$PI_DST/pi"
    echo "pi agent installed at $PI_DST/pi"
fi

# --- state files ---------------------------------------------------------

step "Writing state files"

if [[ ! -e "$DB/owner" ]]; then
    printf '%s\n' "$OWNER_UID" > "$DB/owner"
    chown root:wheel "$DB/owner"
    chmod 0644 "$DB/owner"
    echo "wrote $DB/owner (owner uid $OWNER_UID)"
else
    echo "$DB/owner already exists (uid $(cat "$DB/owner")); leaving it unchanged"
fi

if [[ ! -e "$DB/state.json" ]]; then
    # Default state (see DESIGN.md): no active sandboxes, pf not enabled by us.
    # Keys must match algiz-core's DaemonState serde field names (snake_case).
    cat > "$DB/state.json" <<'EOF'
{"active_sandboxes":[],"pf_enabled_by_us":false}
EOF
    chown root:wheel "$DB/state.json"
    chmod 0600 "$DB/state.json"
    echo "wrote default $DB/state.json"
fi

# --- pf.conf anchor ------------------------------------------------------

step "Configuring $PF_CONF"

if [[ ! -e "$PF_BACKUP" ]]; then
    cp -p "$PF_CONF" "$PF_BACKUP"
    echo "backed up $PF_CONF to $PF_BACKUP"
fi

if grep -q 'BEGIN ALGIZ' "$PF_CONF"; then
    echo "$PF_CONF already contains the Algiz anchor block; leaving it alone"
else
    cat >> "$PF_CONF" <<'EOF'

# BEGIN ALGIZ
anchor "com.algiz.sandboxes"
# END ALGIZ
EOF
    echo "appended the $ANCHOR anchor to $PF_CONF (between BEGIN/END ALGIZ markers)"

    # Anchor declarations only take effect when the main ruleset is loaded.
    # Reload it once so the kernel knows the anchor point. Caveat (from
    # Apple's pf.conf header): this flushes anchors that system services
    # inserted dynamically at runtime; the com.apple anchors reload from
    # /etc/pf.anchors/com.apple, so this matches boot state.
    echo "reloading the main ruleset so the kernel picks up the anchor declaration"
    echo "(note: this flushes dynamically-inserted system anchors; file-based ones reload)"
    if pfctl -f "$PF_CONF"; then
        echo "main ruleset reloaded"
    else
        echo "warning: pfctl -f $PF_CONF failed; run it manually with sudo" >&2
    fi
fi

# --- install binaries ----------------------------------------------------

step "Installing binaries to $PREFIX/bin"
install -o root -g wheel -m 0755 "$REPO_ROOT/target/release/algiz" "$PREFIX/bin/algiz"
install -o root -g wheel -m 0755 "$REPO_ROOT/target/release/algizd" "$PREFIX/bin/algizd"
for b in algiz-tui algiz-gui; do
    if [[ -f "$REPO_ROOT/target/release/$b" ]]; then
        install -o root -g wheel -m 0755 "$REPO_ROOT/target/release/$b" "$PREFIX/bin/$b"
    fi
done
# The launcher is the only setuid binary in the system: root:wheel 4755.
install -o root -g wheel -m 4755 "$REPO_ROOT/Launcher/algiz-exec" "$PREFIX/bin/algiz-exec"

# Put the CLI on the default PATH.
mkdir -p /usr/local/bin
ln -sfn "$PREFIX/bin/algiz" /usr/local/bin/algiz
ln -sfn "$PREFIX/bin/algiz-exec" /usr/local/bin/algiz-exec
for b in algiz-tui algiz-gui; do
    if [[ -f "$PREFIX/bin/$b" ]]; then
        ln -sfn "$PREFIX/bin/$b" "/usr/local/bin/$b"
    fi
done
echo "linked algiz, algiz-exec and frontends into /usr/local/bin"

# --- example profiles ----------------------------------------------------

step "Installing example profiles (source copies)"
for f in "$REPO_ROOT"/examples/profiles/*.toml; do
    [[ -e "$f" ]] || continue
    install -o root -g wheel -m 0644 "$f" "$PREFIX/profiles/$(basename "$f")"
done
echo "example profiles installed to $PREFIX/profiles (validate with: algiz validate <file>)"

# --- launchd -------------------------------------------------------------

step "Installing and bootstrapping the launchd daemon"
install -o root -g wheel -m 0644 "$REPO_ROOT/Resources/com.algiz.daemon.plist" "$PLIST_DST"

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    launchctl kickstart -k "system/$LABEL"
    echo "system/$LABEL was already bootstrapped; kicked it"
else
    launchctl bootstrap system "$PLIST_DST"
    echo "bootstrapped system/$LABEL"
fi

# Wait until the daemon actually answers on the stats socket — not just
# until the socket file exists. kickstart -k hands off between the old
# daemon (which unlinks the sockets on shutdown) and the new one (which
# binds them); commands run in that gap get ENOENT. Poll until ping works.
daemon_up=0
for ((i = 0; i < 100; i++)); do
    if [[ -S "$RUNDIR/stats.sock" ]] && "$PREFIX/bin/algiz" ping >/dev/null 2>&1; then
        daemon_up=1
        break
    fi
    sleep 0.1
done
if [[ "$daemon_up" == "1" ]]; then
    echo "daemon is up and answering on $RUNDIR/stats.sock"
else
    echo "warning: daemon did not answer on $RUNDIR/stats.sock within ~10s;" >&2
    echo "         check $LOGDIR/algizd.log and 'sudo launchctl print system/$LABEL'" >&2
fi

cat <<EOF

Install complete. Next steps:

  1. Enact a profile:   algiz profiles put $PREFIX/profiles/offline-inference.toml
  2. Activate it:       algiz sandbox offline-inference on
  3. Verify the jail:   algiz sandbox offline-inference test
  4. Run sandboxed:     algiz sandbox offline-inference run -- <args...>

Note: run at most one fail-closed pf jail at a time (algiz or aegir) —
the later-declared anchor in /etc/pf.conf overrides the earlier one.

EOF
