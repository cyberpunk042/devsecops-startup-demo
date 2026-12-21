#!/usr/bin/env bash
# Compare two OSV-Scanner JSON reports and fail on vulnerabilities that the
# HEAD report has and the BASE report doesn't.
#
#   scripts/osv-new-vulns.sh BASE.json HEAD.json
#
# A finding is identified by ecosystem + package name + any of its aliases
# (CVE, GHSA, PYSEC…). It is "new" only when none of its aliases was already
# reported for that package on the base branch, so a version bump that keeps
# a known vulnerability, or a re-identified advisory, is not a new finding.
# Pre-existing vulnerabilities are left to Dependabot and the weekly scan.
#
# Exit: 0 no new vulnerabilities · 1 new vulnerabilities · 2 unreadable input
set -euo pipefail

base="${1:?usage: osv-new-vulns.sh BASE.json HEAD.json}"
head="${2:?usage: osv-new-vulns.sh BASE.json HEAD.json}"
for f in "$base" "$head"; do
  jq -e '.results | type == "array"' "$f" >/dev/null 2>&1 \
    || { echo "::error::${f} is not an OSV-Scanner JSON report"; exit 2; }
done

# OSV reports absolute manifest paths; annotations need repository-relative ones.
workspace="${GITHUB_WORKSPACE:-$PWD}"

new="$(jq -n --slurpfile b "$base" --slurpfile h "$head" --arg ws "${workspace%/}/" '
  def findings($r):
    [ $r.results[]? as $src | $src.packages[]? as $p | $p.groups[]?
      | { source: ($src.source.path | ltrimstr($ws)),
          ecosystem: $p.package.ecosystem, name: $p.package.name,
          version: $p.package.version,
          ids: .ids, aliases: ((.aliases // []) + .ids | unique),
          severity: (.max_severity // "") } ];
  ( [ findings($b[0])[] | .ecosystem + "|" + .name + "|" + .aliases[] ] | unique ) as $known
  | [ findings($h[0])[]
      | select(. as $f | [ $f.aliases[] | $f.ecosystem + "|" + $f.name + "|" + . ]
                         | any(. as $k | $known | index($k)) | not) ]
  | unique_by(.ecosystem, .name, .ids)')"

count="$(jq length <<<"$new")"
if ((count == 0)); then
  echo "No new known vulnerabilities introduced."
  exit 0
fi

jq -r '.[] | "::error file=\(.source),title=New vulnerability \(.ids[0])::\(.ecosystem) \(.name)@\(.version) — \(.ids | join(", "))\(if .severity != "" then " (CVSS \(.severity))" else "" end)"' <<<"$new"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### ${count} new known vulnerabilit$( ((count == 1)) && echo y || echo ies)"
    echo "| Package | Version | IDs | CVSS | Manifest |"
    echo "|---|---|---|---|---|"
    jq -r '.[] | "| \(.ecosystem)/\(.name) | \(.version) | \(.ids | join(", ")) | \(.severity) | `\(.source)` |"' <<<"$new"
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit 1
