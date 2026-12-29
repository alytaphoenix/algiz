#!/bin/bash
# Build the setuid-root launcher: Launcher/algiz-exec.c -> Launcher/algiz-exec.
#
# The launcher is deliberately NOT part of the Cargo workspace (it must be a
# tiny, auditable C binary). install.sh invokes this script, then installs
# the result setuid-root (root:wheel 4755) into /Library/Algiz/bin/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# -Werror: this binary is security-critical; any compiler warning fails the
# build rather than shipping a launcher that was not fully reviewed.
cc -O2 -Wall -Wextra -Werror -o Launcher/algiz-exec Launcher/algiz-exec.c

echo "Built Launcher/algiz-exec (install as root:wheel mode 4755)"
