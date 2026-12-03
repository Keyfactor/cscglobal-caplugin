#!/usr/bin/env bash
# Regenerates, or checks, everything that must agree with the code, with the toolkit's caplugin-manifest tool:
# cscglobal-caplugin/manifest.json, docsource/reference/configuration.md, and the about.carest block and gateway_framework of
# integration-manifest.json, which is also validated against Keyfactor's published schema (tools/integration-manifest-schema.json).
# compatibility.json is checked against the project file. README.md is not touched: Keyfactor's doctool writes it.
#
#   tools/generate-manifests.sh           write the files
#   tools/generate-manifests.sh check     fail if a file is stale or a check fails
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

MODE="${1:-generate}"
case "$MODE" in generate|check) ;; *) echo "usage: $0 [generate|check]" >&2; exit 2 ;; esac

dotnet tool restore
dotnet build cscglobal-caplugin/CSCGlobalCAPlugin.csproj -c Release --nologo -p:AnycaManifest="$MODE"
