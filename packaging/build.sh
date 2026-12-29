#!/usr/bin/env bash
# Builds the Linux packages of zoyya for amd64 and arm64 into OUT:
#   zoyya_VERSION_linux_ARCH.tar.gz   zoyya and zoyyad, for `sudo ./zoyya service install`
#   zoyya_VERSION_ARCH.deb            Debian and Ubuntu
#   zoyya-VERSION-1.RPMARCH.rpm       Fedora, RHEL and the like
#   SHA256SUMS
# The deb and rpm carry the country database packaging/country.lock pins,
# downloaded once by packaging/country.sh (network, or its cache).
# Usage: packaging/build.sh VERSION OUT
# VERSION is a release's number without the v (0.1.0), or a CI build's
# (0.0.0~ci2). Needs Go, GNU tar, dpkg-deb and rpmbuild; Ubuntu's packages
# dpkg and rpm give the last two. A release candidate's version X.Y.Z~rcN
# names its files X.Y.Z-rc.N. Nothing is signed: the release carries the
# checksums.
set -euo pipefail

version=${1:?usage: packaging/build.sh VERSION OUT}
out=${2:?usage: packaging/build.sh VERSION OUT}
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(~[a-z0-9]+)?$ ]]; then
	echo "build.sh: $version is not a version such as 0.1.0 or 0.0.0~ci1" >&2
	exit 2
fi
for tool in go tar dpkg-deb rpmbuild sha256sum curl gzip; do
	command -v "$tool" >/dev/null || { echo "build.sh: $tool is missing" >&2; exit 2; }
done

top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"
# The packages are built with the Go that go.mod's toolchain line names, and
# no other: an older one may carry fixed bugs, and another one gives other
# bytes.
want=$(sed -n 's/^toolchain //p' go.mod)
have=$(go env GOVERSION)
if [[ -z $want || $have != "$want" ]]; then
	echo "build.sh: go.mod names toolchain ${want:-(none)}, this Go is $have" >&2
	exit 2
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Every file gets the time of the commit, so a build of the same commit
# gives the same archive.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
packaging/country.sh fetch "$work/dbip-country-lite.mmdb"

for arch in amd64 arm64; do
	case $arch in
	amd64) rpmarch=x86_64 ;;
	arm64) rpmarch=aarch64 ;;
	esac
	bin=$work/bin-$arch
	mkdir -p "$bin"
	for cmd in zoyya zoyyad; do
		CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false \
			-ldflags "-s -w -X main.version=$version" -o "$bin/$cmd" "./cmd/$cmd"
	done

	# The archive: the two programs and the licences, in one folder.
	name=zoyya_${version}_linux_${arch}
	mkdir -p "$work/$name"
	install -m 0755 "$bin/zoyya" "$bin/zoyyad" "$work/$name/"
	install -m 0644 LICENSE THIRD_PARTY_NOTICES "$work/$name/"
	install -m 0644 bpf/LICENSE "$work/$name/LICENSE-bpf"
	install -m 0644 bpf/LINKING.md "$work/$name/LINKING-bpf.md"
	tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
		-C "$work" -czf "$out/$name.tar.gz" "$name"

	# The file tree both packages install.
	root=$work/root-$arch
	install -D -m 0755 "$bin/zoyya" "$root/usr/bin/zoyya"
	install -D -m 0755 "$bin/zoyyad" "$root/usr/libexec/zoyya/zoyyad"
	install -D -m 0644 packaging/zoyyad.service "$root/usr/lib/systemd/system/zoyyad.service"
	install -D -m 0644 packaging/io.github.sgnd.zoyya.confirm.policy \
		"$root/usr/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy"
	install -D -m 0644 LICENSE "$root/usr/share/doc/zoyya/LICENSE"
	install -D -m 0644 THIRD_PARTY_NOTICES "$root/usr/share/doc/zoyya/THIRD_PARTY_NOTICES"
	install -D -m 0644 bpf/LICENSE "$root/usr/share/doc/zoyya/LICENSE-bpf"
	install -D -m 0644 bpf/LINKING.md "$root/usr/share/doc/zoyya/LINKING-bpf.md"
	install -D -m 0644 "$work/dbip-country-lite.mmdb" "$root/usr/share/zoyya/dbip-country-lite.mmdb"
	install -D -m 0644 third_party/db-ip/LICENSE "$root/usr/share/doc/zoyya/LICENSE-db-ip"
	install -D -m 0644 third_party/db-ip/ATTRIBUTION.md "$root/usr/share/doc/zoyya/ATTRIBUTION-db-ip.md"

	# deb
	deb=$work/deb-$arch
	cp -a "$root" "$deb"
	mkdir -p "$deb/DEBIAN"
	sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" packaging/deb/control >"$deb/DEBIAN/control"
	for script in postinst prerm postrm; do
		install -m 0755 "packaging/deb/$script" "$deb/DEBIAN/$script"
	done
	dpkg-deb --root-owner-group --build "$deb" "$out/zoyya_${version}_${arch}.deb" >/dev/null

	# rpm
	rpmbuild -bb --quiet --target "$rpmarch" \
		--define "_topdir $work/rpm-$arch" \
		--define "_rpmdir $out" \
		--define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
		--define "zoyya_version $version" \
		--define "zoyya_root $root" \
		packaging/rpm/zoyya.spec
done

cd "$out"
# GitHub may rename "~" in a release file's name, so a release candidate's
# files are named X.Y.Z-rc.N; the version inside the packages stays X.Y.Z~rcN.
if [[ $version == *~rc* ]]; then
	for f in *"$version"*; do mv -- "$f" "${f/"$version"/"${version/\~rc/-rc.}"}"; done
fi
sha256sum -- *.tar.gz *.deb *.rpm >SHA256SUMS
ls -l
