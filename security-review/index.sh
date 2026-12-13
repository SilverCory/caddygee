#!/usr/bin/env bash
# Rebuilds the severity counts and findings table in README.md from the
# finding files, so the index can't drift from them. Run from anywhere.
set -euo pipefail
cd "$(dirname "$0")"

field() { awk -F' \\| ' -v k="| $2" 'index($0, k " |") == 1 { sub(/ \|$/, "", $2); print $2; exit }' "$1"; }

rows=$(for f in findings/*.md; do
	id=$(basename "$f" .md | cut -d- -f1-2)
	title=$(head -1 "$f" | sed -E 's/^# [A-Z]+-[0-9]+: //')
	sev=$(field "$f" Severity)
	sev=${sev%% *}
	case "$sev" in Critical) r=0 ;; High) r=1 ;; Medium) r=2 ;; Low) r=3 ;; *) r=4 ;; esac
	printf '%s\t%s\t| [%s](%s) | %s | %s | %s | %s |\n' "$r" "$id" "$id" "$f" "$sev" "$title" "$(field "$f" Affects)" "$(field "$f" Status)"
done | sort -t$'\t' -k1,1n -k2,2 | cut -f3)

counts=$(for s in Critical High Medium Low Informational; do
	printf '| %s | %s |\n' "$s" "$(printf '%s\n' "$rows" | awk -F' \\| ' -v s="$s" '$2 == s' | wc -l | tr -d ' ')"
done)

ROWS="$rows" COUNTS="$counts" awk '
	/^\| Severity \| Count \|$/ { print; getline; print; print ENVIRON["COUNTS"]; skip = 1; next }
	/^\| ID \| Severity \| Title \| Affects \| Status \|$/ { print; getline; print; print ENVIRON["ROWS"]; skip = 1; next }
	skip && /^\|/ { next }
	{ skip = 0; print }
' README.md > README.md.tmp
mv README.md.tmp README.md
