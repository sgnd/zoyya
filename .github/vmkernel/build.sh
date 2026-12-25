#!/bin/sh
# build.sh VERSION SHA256 OUT: builds the x86_64 kernel VERSION from
# kernel.org, checked against SHA256, with the options of ./config, and
# writes its bzImage to OUT. The CI job kernel-queue boots it with vimto.
# Every option of ./config that is set to y and that this version has must
# come out as y, or the build stops: a kernel without the queue would make
# its tests skip. An option a version does not have (CONFIG_FPROBE before
# 5.18) is named and left.
set -eu
version=$1 sum=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
major=${version%%.*}
curl -fsSL --retry 3 -o "$work/linux.tar.xz" "https://cdn.kernel.org/pub/linux/kernel/v$major.x/linux-$version.tar.xz"
echo "$sum  $work/linux.tar.xz" | sha256sum -c -
tar -xJf "$work/linux.tar.xz" -C "$work"
cd "$work/linux-$version"
make -s defconfig
# Modules off: the VM loads none.
sed -i 's/=m$/=n/' .config
grep -E '^CONFIG_[A-Z0-9_]+=[yn]$' "$here/config" | while IFS='=' read -r opt val; do
	if [ "$val" = y ]; then
		scripts/config --enable "$opt"
	else
		scripts/config --disable "$opt"
	fi
done
make -s olddefconfig
missing=0
for opt in $(grep -E '^CONFIG_[A-Z0-9_]+=y$' "$here/config" | cut -d= -f1); do
	if ! grep -rqxE --include='Kconfig*' "(menu)?config ${opt#CONFIG_}" .; then
		echo "$opt: not in this version"
		continue
	fi
	if ! grep -qx "$opt=y" .config; then
		echo "$opt is not y in the built config" >&2
		missing=1
	fi
done
[ "$missing" = 0 ]
make -s -j"$(nproc)" bzImage
cp arch/x86/boot/bzImage "$out"
