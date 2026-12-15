#!/usr/bin/env bash
# Prints the MESHGUARD_CHANGELOG.md section of one MeshGuard version.
# usage: scripts/meshguard-release-notes.sh <version, e.g. mg2> [changelog]
# Exits non-zero when the version has no section, so a build cannot ship
# without notes.
set -euo pipefail
version="${1:?usage: $0 <version> [changelog]}"
changelog="${2:-MESHGUARD_CHANGELOG.md}"
awk -v v="$version" '
  /^## \[/ { if (found) exit; if (index($0, "## [" v "]") == 1) found = 1 }
  found { print }
  END { if (!found) exit 1 }
' "$changelog"
