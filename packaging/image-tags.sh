#!/usr/bin/env bash
# Prints the tags the container image of a release gets, one per line: its
# version, and `latest` when the tag is a release and no published release is
# newer. A release candidate never moves `latest`, and neither does a patch
# of an older minor.
# Usage: packaging/image-tags.sh TAG NEWEST
# TAG is the release's tag (v0.5.0, v0.5.0-rc.1), NEWEST the tag GitHub names
# as the latest published release. Exits 2 when either has another form.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=$("$here/tag-version.sh" "${1-}")
newest=$("$here/tag-version.sh" "${2-}")
{ read -r _; read -r kind; read -r version; } <<<"$out"
{ read -r _; read -r newest_kind; read -r newest_version; } <<<"$newest"
if [ "$newest_kind" != release ]; then
	echo "image-tags.sh: $2 is a release candidate, never the latest release" >&2
	exit 2
fi
echo "$version"
if [ "$kind" = release ] && [ "$(printf '%s\n%s\n' "$version" "$newest_version" | sort -V | tail -n 1)" = "$version" ]; then
	echo latest
fi
