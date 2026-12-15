#!/usr/bin/env bash
# Prints the PQMESH_CHANGELOG.md section of one PQ-mesh version.
# usage: scripts/pqmesh-release-notes.sh <version, e.g. pq3> [changelog]
# Exits non-zero when the version has no section, so a build cannot ship
# without notes.
set -euo pipefail
version="${1:?usage: $0 <version> [changelog]}"
changelog="${2:-PQMESH_CHANGELOG.md}"
awk -v v="$version" '
  /^## \[/ { if (found) exit; if (index($0, "## [" v "]") == 1) found = 1 }
  found { print }
  END { if (!found) exit 1 }
' "$changelog"
