#!/usr/bin/env bash
# Prints the package version of a release tag, then "release" or
# "prerelease", then the version in the release's file names, one per
# line, or exits 2 for a tag that is neither:
#   v0.5.0       -> 0.5.0       release     0.5.0
#   v0.5.0-rc.1  -> 0.5.0~rc1   prerelease  0.5.0-rc.1
# The file names have no "~", which GitHub may rename (packaging/build.sh).
# With "~", dpkg and rpm both order 0.5.0~rc1 before 0.5.0, so the release
# upgrades its candidates. release.yml builds with the first line.
# Usage: packaging/tag-version.sh TAG
set -euo pipefail

tag=${1-}
n='(0|[1-9][0-9]*)'
if [[ $tag =~ ^v$n\.$n\.$n$ ]]; then
	printf '%s\nrelease\n%s\n' "${tag#v}" "${tag#v}"
elif [[ $tag =~ ^v($n\.$n\.$n)-rc\.([1-9][0-9]*)$ ]]; then
	printf '%s~rc%s\nprerelease\n%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[5]}" "${tag#v}"
else
	echo "tag-version.sh: $tag is not a tag such as v0.5.0 or v0.5.0-rc.1" >&2
	exit 2
fi
