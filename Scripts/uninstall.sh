#!/bin/bash
# algiz uninstall — run as: sudo ./Scripts/uninstall.sh [--keep-sandboxes]
#
# Reverses Scripts/install.sh: boots out and removes the launchd job,
# flushes and removes the pf anchor, disables pf if algiz enabled it,
# removes the directory tree, and deletes any _algiz_* service accounts
# the daemon created. Idempotent: missing pieces are reported and skipped
# rather than fatal.
set -euo pipefail

PREFIX=/Library/Algiz
DB=/var/db/algiz
LOGDIR=/var/log/algiz
RUNDIR=/var/run/algiz
PLIST=/Library/LaunchDaemons/com.algiz.daemon.plist
PF_CONF=/etc/pf.conf
PF_BACKUP=/etc/pf.conf.pre-algiz
LABEL=com.algiz.daemon
ANCHOR=com.algiz.sandboxes

KEEP_SANDBOXES=0

usage() {
    cat <<EOF
usage: sudo $0 [--keep-sandboxes]

options:
  --keep-sandboxes  preserve the sandbox data trees at $DB/sandboxes
  -h, --help        show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep-sandboxes) KEEP_SANDBOXES=1; shift ;;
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

# --- launchd -------------------------------------------------------------

step "Removing the launchd daemon"
if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    echo "booted out system/$LABEL"
else
    echo "system/$LABEL is not loaded"
fi
rm -f "$PLIST"
echo "removed $PLIST"

# --- pf ------------------------------------------------------------------

step "Removing the pf sandbox rules"
# Flush the anchor even if pf is disabled or the anchor was never loaded.
pfctl -a "$ANCHOR" -F all 2>/dev/null || true
echo "flushed anchor $ANCHOR (if it existed)"

if [[ -f "$PF_CONF" ]] && grep -q '# BEGIN ALGIZ' "$PF_CONF"; then
    # Delete the whole marked block, markers included.
    sed -i '' '/# BEGIN ALGIZ/,/# END ALGIZ/d' "$PF_CONF"
    echo "removed the Algiz block from $PF_CONF"
fi

# If the daemon enabled pf itself (recorded in state.json), disable it
# again. Read this BEFORE removing $DB below.
pf_enabled_by_us=false
if [[ -f "$DB/state.json" ]]; then
    pf_enabled_by_us="$(python3 -c '
import json
try:
    with open("/var/db/algiz/state.json") as f:
        s = json.load(f)
    print("true" if s.get("pfEnabledByUs") else "false")
except Exception:
    print("false")
' 2>/dev/null || echo false)"
fi
if [[ "$pf_enabled_by_us" == "true" ]]; then
    pfctl -X 2>/dev/null || true
    echo "disabled pf (algiz had enabled it)"
fi

# --- files ---------------------------------------------------------------

step "Removing algiz files"

rm -f /usr/local/bin/algiz /usr/local/bin/algiz-exec
echo "removed /usr/local/bin symlinks"

rm -rf "$PREFIX"
echo "removed $PREFIX"

rm -rf "$LOGDIR"
echo "removed $LOGDIR"

rm -rf "$RUNDIR"
echo "removed $RUNDIR"

SANDBOXES_NOTE="removed $DB"
if [[ -d "$DB" ]]; then
    if [[ "$KEEP_SANDBOXES" -eq 1 && -d "$DB/sandboxes" ]]; then
        find "$DB" -mindepth 1 -maxdepth 1 ! -name sandboxes -exec rm -rf {} +
        SANDBOXES_NOTE="removed $DB except sandboxes/ (--keep-sandboxes: sandbox data preserved at $DB/sandboxes)"
    else
        rm -rf "$DB"
    fi
fi
echo "$SANDBOXES_NOTE"

# --- service accounts ----------------------------------------------------

step "Removing _algiz_* service accounts"
for user in $(dscl . -list /Users | grep '^_algiz_' || true); do
    dscl . -delete "/Users/$user"
    echo "deleted user $user"
done
for group in $(dscl . -list /Groups | grep '^_algiz_' || true); do
    dscl . -delete "/Groups/$group"
    echo "deleted group $group"
done

# --- summary -------------------------------------------------------------

cat <<EOF

Uninstall complete. Removed:
  - launchd job system/$LABEL and $PLIST
  - pf anchor $ANCHOR and the Algiz block in $PF_CONF
  - $PREFIX, $LOGDIR, $RUNDIR
  - $SANDBOXES_NOTE
  - any _algiz_* users and groups

Note: a backup of the original pf.conf may remain at $PF_BACKUP
(created by install.sh). Remove it manually if you no longer want it.
EOF
