#!/usr/bin/env bash
# The walk of a published release: one version, downloaded from GitHub and
# already checked (sums and attestations), installed by the README's lines on
# a clean machine, run, and removed by the README's lines. It runs as root on
# a machine that is thrown away after (.github/workflows/verify-release.yml).
# packaging/rehearse.sh walks an upgrade between two builds; this walks the
# one release a person downloads.
#
#   packaging/verify-walk.sh deb|rpm|archive DIR VERSION
# VERSION is the package version: 0.5.0, or 0.5.0~rc1 for a release
# candidate (packaging/tag-version.sh), whose files are named 0.5.0-rc.1.
set -uo pipefail

kind=${1:?usage: verify-walk.sh deb|rpm|archive DIR VERSION}
dir=$(cd "${2:?}" && pwd)
version=${3:?}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(~rc[1-9][0-9]*)?$ ]] || { echo "verify-walk.sh: bad version" >&2; exit 2; }
file=${version/\~rc/-rc.}
[ "$(id -u)" = 0 ] || { echo "verify-walk.sh runs as root" >&2; exit 2; }
case $(uname -m) in
x86_64) arch=amd64 rpmarch=x86_64 ;;
aarch64) arch=arm64 rpmarch=aarch64 ;;
*) echo "verify-walk.sh: no package for $(uname -m)" >&2; exit 2 ;;
esac
failures=0

say() { printf '\n## %s\n' "$*"; }
ok() { printf 'ok: %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*"
	failures=$((failures + 1))
}
# expect CODE CMD...: run CMD, print it, its output and exit code; fail
# unless the code is CODE.
expect() {
	local want=$1
	shift
	printf '$ %s\n' "$*"
	got=$("$@" 2>&1)
	local rc=$?
	printf '%s\n(exit %d)\n' "$got" "$rc"
	if [ "$rc" = "$want" ]; then ok "exit $rc"; else fail "$* exited $rc, want $want"; fi
}
has() { case $got in *"$1"*) ok "has: $1" ;; *) fail "missing: $1" ;; esac; }
gone() { if [ -e "$1" ]; then fail "$1 is still there"; else ok "$1 is gone"; fi; }

say "Install by the README's line"
case $kind in
deb)
	cd "$dir" || exit 1
	expect 0 apt install -y "./zoyya_${file}_${arch}.deb"
	;;
rpm)
	cd "$dir" || exit 1
	expect 0 dnf install -y "./zoyya-${file}-1.${rpmarch}.rpm"
	;;
archive)
	# The runner's image ships these folders writable by every account, and
	# the archive install rightly refuses them; a person's machine has 0755.
	chmod 0755 /usr/local/bin /usr/local/share
	work=$(mktemp -d)
	chmod 0755 "$work"
	expect 0 tar -xzf "$dir/zoyya_${file}_linux_${arch}.tar.gz" -C "$work"
	cd "$work/zoyya_${version}_linux_${arch}" || exit 1
	;;
*) echo "verify-walk.sh: kind is deb, rpm or archive" >&2; exit 2 ;;
esac
if [ "$kind" = archive ]; then z=./zoyya; else z=zoyya; fi
expect 0 "$z" version -o text
has "zoyya $version"

say "First run, before the service is installed"
expect 4 "$z" doctor -o text
has "zoyyad does not answer"

say "Install the service"
expect 0 "$z" service install -o text
has "enabled at boot and running"
if [ "$kind" = archive ]; then z=/usr/local/bin/zoyya; fi
if systemctl is-active --quiet zoyyad.service; then ok "zoyyad runs"; else fail "zoyyad does not run"; fi

say "status, doctor, connection list"
expect 0 "$z" status -o text
has "silent-allow"
expect 0 "$z" doctor -o text
getent hosts example.com >/dev/null 2>&1 || true
expect 0 "$z" connection list -o text

say "Uninstall and removal by the README's lines"
case $kind in
deb)
	expect 0 systemctl stop zoyyad
	expect 0 apt purge -y zoyya
	gone /usr/bin/zoyya
	gone /etc/zoyya
	gone /var/lib/zoyya
	;;
rpm)
	expect 0 dnf remove -y zoyya
	gone /usr/bin/zoyya
	;;
archive)
	cd / || exit 1
	expect 0 systemctl disable --now zoyyad
	expect 0 rm -rf /etc/systemd/system/zoyyad.service /usr/local/bin/zoyya /usr/local/libexec/zoyya \
		/usr/local/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy
	expect 0 rm -rf /etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya
	expect 0 systemctl daemon-reload
	gone /usr/local/bin/zoyya
	rm -rf "$work"
	;;
esac
gone /usr/libexec/zoyya/zoyyad
if systemctl is-active --quiet zoyyad.service; then fail "zoyyad still runs"; else ok "zoyyad is stopped"; fi

say "Result"
if [ "$failures" = 0 ]; then echo "walk passed"; else echo "walk failed: $failures checks"; exit 1; fi
