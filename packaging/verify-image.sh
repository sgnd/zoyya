#!/usr/bin/env bash
# Checks the image packaging/image.sh built, without publishing it: its two
# architectures, labels and account; then this machine's architecture in
# Docker: alone, and with the socket folder of the zoyyad that runs here, by
# the README's line. It needs Docker, skopeo, jq and a running zoyyad, and
# runs as a person's account, not as root.
# Usage: packaging/verify-image.sh IMAGE.tar VERSION
set -euo pipefail

image=${1:?usage: verify-image.sh IMAGE.tar VERSION}
version=${2:?usage: verify-image.sh IMAGE.tar VERSION}
file=${version/\~rc/-rc.}
top=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" != 0 ] || { echo "verify-image.sh runs as a person's account, not root" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# answers CODE CMD...: run CMD, print it with its output, and stop unless it
# exits CODE. The output is kept in $got.
answers() {
	local want=$1 rc=0
	shift
	printf '$ %s\n' "$*"
	got=$("$@" 2>&1) || rc=$?
	printf '%s\n(exit %d)\n' "$got" "$rc"
	[ "$rc" = "$want" ] || fail "exit $rc, want $want: $*"
}
has() { grep -qF -- "$1" <<<"$got" || fail "the output does not say: $1"; }

echo "## The index and both images"
platforms=$(skopeo inspect --raw "oci-archive:$image" | jq -r '.manifests[].platform | .os + "/" + .architecture' | sort | xargs)
[ "$platforms" = "linux/amd64 linux/arm64" ] || fail "the image is for: $platforms"
for arch in amd64 arm64; do
	skopeo --override-os linux --override-arch "$arch" inspect --config "oci-archive:$image" |
		jq -e --arg arch "$arch" --arg version "$file" '
			.architecture == $arch and .config.User == "65532:65532"
			and .config.Entrypoint == ["/usr/bin/zoyya"]
			and .config.Labels["org.opencontainers.image.version"] == $version
			and .config.Labels["org.opencontainers.image.source"] == "https://github.com/sgnd/zoyya"
			and .config.Labels["org.opencontainers.image.licenses"] == "AGPL-3.0-only"
			and (.config.Labels["org.opencontainers.image.revision"] | test("^[0-9a-f]{40}$"))' >/dev/null ||
		fail "the config of linux/$arch"
	echo "ok: linux/$arch"
done

echo "## Alone: no zoyyad to read"
name=ghcr.io/sgnd/zoyya:${file//\~/-} # a tag holds no "~", as a CI build's version does
skopeo copy "oci-archive:$image" "docker-daemon:$name"
answers 0 docker run --rm "$name" version -o text
has "zoyya $version"
answers 4 docker run --rm "$name" status -o text

echo "## With the socket of this machine's zoyyad, by the README's line"
line=$(awk '/^### /{on = ($0 == "### In a container")} on && /^docker run /' "$top/README.md")
[ "$(grep -c . <<<"$line")" -eq 1 ] || fail "the README has no single docker run line"
args=${line%% ghcr.io/sgnd/zoyya*}
[ "$args" != "$line" ] || fail "the README's line does not name the image"
# The README's own text, so what a person pastes is what runs here.
read_with() { bash -c "$args \"\$@\"" _ "$name" "$@"; }
answers 0 read_with status -o text
has silent-allow
answers 0 read_with connection list -o text
answers 0 read_with rule list -o text
# It is this account there, not root: a change needs admin rights.
answers 6 read_with config set retention 60d -o json
has ADMIN_REQUIRED
echo "image check passed"
