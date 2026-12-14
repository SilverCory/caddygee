#!/usr/bin/env bash
# Fails when govulncheck finds a vulnerability our code reaches that isn't
# listed, with a reason, in .github/govulncheck-exceptions.
set -euo pipefail

version=v1.11.0
exceptions=.github/govulncheck-exceptions
found=$(mktemp)
trap 'rm -f "$found"' EXIT

for tags in "" integration; do
  go run "golang.org/x/vuln/cmd/govulncheck@$version" -format json -tags "$tags" ./... |
    jq -r 'select(.finding) | select(.finding.trace[0].function != null) | .finding.osv' >>"$found"
done

allowed=$(grep -oE '^GO-[0-9]+-[0-9]+' "$exceptions" || true)
status=0
for id in $(sort -u "$found"); do
  if grep -qx "$id" <<<"$allowed"; then
    echo "allowed: $id ($(grep "^$id " "$exceptions" | cut -d' ' -f2-))"
  else
    echo "::error::reachable vulnerability $id (https://pkg.go.dev/vuln/$id)"
    status=1
  fi
done
for id in $allowed; do
  grep -qx "$id" <(sort -u "$found") || echo "::warning::$id in $exceptions is no longer reported; remove it"
done
exit "$status"
