#!/usr/bin/env bash
# Says whether the container image of a published release becomes `latest`:
# prints "yes" when the tag is a release and no published release is newer,
# else "no". A release candidate never moves `latest`, and neither does a
# patch of an older minor.
# Usage: packaging/image-latest.sh TAG <PUBLISHED
# TAG is the release's tag (v0.5.0, v0.5.0-rc.1). Standard input holds the
# tags of the published releases, TAG among them, one per line. Exits 2 when
# TAG has another form or is not published.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tag=${1-}
kind=$("$here/tag-version.sh" "$tag" | sed -n 2p)
published=$(cat)
if ! grep -qxF -- "$tag" <<<"$published"; then
	echo "image-latest.sh: $tag is not a published release" >&2
	exit 2
fi
newest=$(grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+' <<<"$published" | sort -V | tail -n 1) || true
if [ "$kind" = release ] && [ "$tag" = "$newest" ]; then echo yes; else echo no; fi
