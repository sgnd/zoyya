#!/usr/bin/env bash
# scan.sh must fail on a token-like line and print none of its text, on
# stdout or stderr; a clean file passes. Run by evidence.yml before the scan.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "scan_test: $*" >&2; exit 1; }

token=ghp_$(printf 'Q%.0s' {1..36})
printf '{\n  "a": 1,\n  "b": "%s"\n}\n' "$token" >"$tmp/bad.json"
if "$here/scan.sh" "$tmp/bad.json" >"$tmp/out" 2>"$tmp/err"; then fail "token passed"; fi
for f in out err; do
	if grep -q -e ghp_ -e QQQQ "$tmp/$f"; then fail "token text on std$f"; fi
done
grep -qF '1 lines look like a secret; not uploaded (lines 3)' "$tmp/out" || fail "no count or line number"

printf '{"program": "/tmp/go-build*/…/govulncheck"}\n' >"$tmp/ok.json"
"$here/scan.sh" "$tmp/ok.json" >/dev/null || fail "clean file failed"
echo "scan_test: ok"
