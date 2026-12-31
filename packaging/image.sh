#!/usr/bin/env bash
# Builds the container image of the command line for amd64 and arm64 from the
# archives packaging/build.sh made, into one OCI archive, and prints the
# digest of its index. The zoyya in the image is the file of the release
# archive, checked against SHA256SUMS. Nothing is run in the image, so one
# machine builds both architectures. Nothing is pushed.
# Usage: packaging/image.sh VERSION DIST OUT.tar
# VERSION is the package version (0.5.0, 0.5.0~rc1, 0.0.0~ci2). Needs
# buildah and skopeo.
set -euo pipefail

version=${1:?usage: packaging/image.sh VERSION DIST OUT.tar}
dist=$(cd "${2:?usage: packaging/image.sh VERSION DIST OUT.tar}" && pwd)
out=${3:?usage: packaging/image.sh VERSION DIST OUT.tar}
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(~[a-z0-9]+)?$ ]]; then
	echo "image.sh: $version is not a version such as 0.1.0 or 0.0.0~ci1" >&2
	exit 2
fi
for tool in buildah skopeo sha256sum tar; do
	command -v "$tool" >/dev/null || { echo "image.sh: $tool is missing" >&2; exit 2; }
done
[ ! -e "$out" ] || { echo "image.sh: $out is already there" >&2; exit 2; }

top=$(cd "$(dirname "$0")/.." && pwd)
file=${version/\~rc/-rc.} # the version in the file names (build.sh)
revision=$(git -C "$top" rev-parse HEAD)
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$top" log -1 --format=%ct)}
work=$(mktemp -d)
list=zoyya-image-$$
trap 'rm -rf "$work"; buildah manifest rm "$list" >/dev/null 2>&1 || true' EXIT

buildah manifest create "$list" >/dev/null
for arch in amd64 arm64; do
	archive=zoyya_${file}_linux_${arch}.tar.gz
	# exactly one line of SHA256SUMS names the archive, and it holds
	awk -v f="$archive" '$2 == f' "$dist/SHA256SUMS" >"$work/sum"
	[ "$(wc -l <"$work/sum")" -eq 1 ] || { echo "image.sh: SHA256SUMS does not name $archive once" >&2; exit 1; }
	(cd "$dist" && sha256sum -c --strict "$work/sum") >&2
	mkdir "$work/$arch.unpacked"
	tar -xzf "$dist/$archive" --strip-components=1 -C "$work/$arch.unpacked"
	root=$work/context/$arch
	install -D -m 0755 "$work/$arch.unpacked/zoyya" "$root/usr/bin/zoyya"
	for f in LICENSE THIRD_PARTY_NOTICES; do
		install -D -m 0644 "$work/$arch.unpacked/$f" "$root/usr/share/doc/zoyya/$f"
	done
	buildah build --platform "linux/$arch" --format oci --timestamp "$epoch" \
		--label "org.opencontainers.image.version=$file" \
		--label "org.opencontainers.image.revision=$revision" \
		--manifest "$list" -f "$top/packaging/image/Containerfile" "$work/context" >&2
done
buildah manifest push --all --format oci "$list" "oci-archive:$out" >&2
printf 'sha256:%s\n' "$(skopeo inspect --raw "oci-archive:$out" | sha256sum | cut -d' ' -f1)"
