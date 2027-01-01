#!/bin/bash
# Makes an approved release candidate the official release: the same signed
# files become the newest release, which consoles on the official channel
# install. Then main gets the tested commit.
#
#   bash tools/release/promote.sh 0.12.1
set -euo pipefail
V=${1:?version}
REPO=Max-Zit/rmmzit
cd "$(dirname "$0")/../.."
gh release view "v$V" --repo "$REPO" --json isPrerelease --jq .isPrerelease | grep -q true ||
    { echo "v$V is not a release candidate" >&2; exit 1; }
# Once more: the signatures of Defender have changed since the candidate. The
# local files must be the published ones.
(cd "dist/release-$V" && gh release download "v$V" --repo "$REPO" --pattern SHA256SUMS --output - | tr -d '\r' | sha256sum -c --quiet --ignore-missing -)
bash tools/release/defender-scan.sh "$V"
gh release edit "v$V" --repo "$REPO" --prerelease=false --latest --title "RMMZit $V"
git fetch -q origin
git switch -q main
git merge -q --ff-only "v$V"
git push -q origin main
git switch -q develop
echo "v$V is the official release; main is at v$V"
# Release checklist after promotion (things outside this repository).
echo "check: does v$V change anything the TrueNAS catalog package (truenas/apps ix-dev/community/rmmzit) must know: ports, environment variables, volumes, database migration, a new service? Only then a PR there (never just for a new version: their bot follows versions; first an issue by their template, linked in the PR; tick the LLM box)"
