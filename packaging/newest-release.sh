#!/usr/bin/env bash
# Prints the version (without v) of the newest published stable release of
# Zoyya, which the GitHub API names as Latest: prereleases and drafts are
# never Latest. When the API cannot be read it prints the pinned FALLBACK
# and says so on stderr, as a CI warning, so the log shows which release
# the rehearsal upgraded from.
#
#   packaging/newest-release.sh FALLBACK
#
# It needs gh and GH_TOKEN.
set -uo pipefail

fallback=${1:?usage: newest-release.sh FALLBACK}
repo=sgnd/zoyya
tag=$(gh api "repos/$repo/releases/latest" --jq .tag_name 2>/dev/null)
if [[ $tag =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
	echo "the newest published release of $repo is $tag" >&2
	echo "${BASH_REMATCH[1]}"
else
	echo "::warning::the GitHub API did not name the newest release of $repo (got '${tag}'); using the pinned v$fallback" >&2
	echo "$fallback"
fi
