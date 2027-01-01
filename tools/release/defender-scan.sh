#!/bin/bash
# Scans the Windows programs of a built release with Microsoft Defender.
# Nothing is published while the scan reports something or could not be done.
#   bash tools/release/defender-scan.sh 0.33.0
set -euo pipefail
V=${1:?version}
cd "$(dirname "$0")/../.."
SCAN=${DEFENDER_SCAN:-../qa-lab/defender-scan.ps1}
[ -f "$SCAN" ] || { echo "the Defender scan script is missing: $SCAN" >&2; exit 1; }
shopt -s nullglob
FILES=("dist/release-$V"/*.msi "dist/release-$V"/*.exe)
[ ${#FILES[@]} -ge 2 ] || { echo "no Windows programs in dist/release-$V" >&2; exit 1; }
# The tray program is inside the MSI; scanned alone too while it is here.
[ -f bin/msi/rmmzit-tray.exe ] && FILES+=(bin/msi/rmmzit-tray.exe)
WIN=(); for f in "${FILES[@]}"; do WIN+=("$(cygpath -m "$PWD/$f")"); done
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w "$SCAN")" "${WIN[@]}"
