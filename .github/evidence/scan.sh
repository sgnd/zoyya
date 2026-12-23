#!/usr/bin/env bash
# Secret scan of the reduced file, used by evidence.yml before the upload.
# A token prefix, a key block, a cloud key id, user:pass@, or a long run of
# key-like characters fails it. The job log is public, so it prints only how
# many lines match and their numbers, never the text that matched.
#
#   scan.sh FILE
set -euo pipefail
{ [ $# = 1 ] && [ -r "$1" ]; } || { echo "usage: scan.sh FILE" >&2; exit 2; }
pattern='gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|glpat-|xox[abpr]-|AKIA[0-9A-Z]{16}|-----BEGIN|[A-Za-z0-9._%-]+:[^@/ "]+@|[A-Za-z0-9+/_=-]{40,}'
lines=$(grep -nEi -- "$pattern" "$1" | cut -d: -f1 | paste -sd, -) || true
if [ -n "$lines" ]; then
	n=$(tr ',' '\n' <<<"$lines" | wc -l | tr -d ' ')
	echo "::error::$n lines look like a secret; not uploaded (lines $lines)"
	exit 1
fi
echo "scan: no line looks like a secret"
