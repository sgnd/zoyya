#!/usr/bin/env bash
# The upgrade from a published release and the rollback to it: the published
# package installed and given a setting, the candidate installed over it, the
# service, the setting and a new rule checked, then the published package
# installed again by the steps of the changelog's Rollback line, and checked
# again. Each command is printed with its output and exit code. It runs as
# root, on a machine that is thrown away after (CI: a fresh runner for the
# deb, a Fedora VM for the rpm).
#
#   packaging/rehearse-published.sh deb|rpm DIR PUBLISHED CANDIDATE
#
# DIR holds the published package with its SHA256SUMS, checked here, and the
# candidate package that packaging/build.sh made.
set -uo pipefail

kind=${1:?usage: rehearse-published.sh deb|rpm DIR PUBLISHED CANDIDATE}
dir=$(cd "${2:?}" && pwd)
pub=${3:?}
cand=${4:?}
[ "$(id -u)" = 0 ] || { echo "rehearse-published.sh runs as root" >&2; exit 2; }
case $(uname -m) in
x86_64) arch=amd64 rpmarch=x86_64 ;;
aarch64) arch=arm64 rpmarch=aarch64 ;;
*) echo "rehearse-published.sh: no package for $(uname -m)" >&2; exit 2 ;;
esac
unit=zoyyad.service
failures=0

say() { printf '\n## %s\n' "$*"; }
ok() { printf 'ok: %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*"
	failures=$((failures + 1))
}
# expect CODE CMD...: run CMD, print it, its output and its exit code, and
# fail unless the code is CODE. The output is kept in $got.
expect() {
	local want=$1
	shift
	printf '$ %s\n' "$*"
	got=$("$@" 2>&1)
	local rc=$?
	[ -n "$got" ] && printf '%s\n' "$got"
	printf '(exit %d)\n' "$rc"
	if [ "$rc" = "$want" ]; then ok "exit $rc"; else fail "exit $rc, want $want: $*"; fi
}
has() {
	if grep -qF -- "$1" <<<"$got"; then ok "the output says: $1"; else fail "the output does not say: $1"; fi
}
active() { systemctl is-active --quiet "$unit"; }
until_active() {
	for _ in $(seq 300); do
		if active; then
			ok "zoyyad runs"
			return 0
		fi
		sleep 0.1
	done
	fail "zoyyad does not run after 30s"
}
deb_of() { echo "$dir/zoyya_${1}_${arch}.deb"; }
rpm_of() { echo "$dir/zoyya-${1}-1.${rpmarch}.rpm"; }
# healthy: the service answers, runs the installed file, and keeps the
# setting and, once made, the rule.
healthy() {
	local version=$1 rule=$2
	until_active
	expect 0 zoyya version -o text
	has "zoyya $version"
	expect 0 zoyya status -o text
	expect 0 zoyya config get retention
	has 60d
	if [ "$rule" = yes ]; then
		expect 0 grep -F -- /usr/bin/curl /etc/zoyya/rules.toml
	fi
}

say "The published packages are the ones the release lists"
expect 0 bash -c "cd '$dir' && sha256sum --check --ignore-missing SHA256SUMS"
case $kind in
deb) has "$(basename "$(deb_of "$pub")"): OK" ;;
rpm) has "$(basename "$(rpm_of "$pub")"): OK" ;;
esac
# Nothing is installed from a file that was not proven.
if [ "$failures" != 0 ]; then
	echo "STOP: the published package does not match SHA256SUMS; nothing was installed"
	exit 1
fi

say "Install the published release ($pub) and give it a setting"
case $kind in
deb) expect 0 apt-get install -y "$(deb_of "$pub")" ;;
rpm) expect 0 dnf --disablerepo='*' install -y "$(rpm_of "$pub")" ;;
esac
expect 0 zoyya service install -o text
until_active
expect 0 zoyya config set retention 60d -o text
healthy "$pub" no

say "Upgrade to the candidate ($cand) while zoyyad runs"
case $kind in
deb) expect 0 apt-get install -y "$(deb_of "$cand")" ;;
rpm) expect 0 dnf --disablerepo='*' install -y "$(rpm_of "$cand")" ;;
esac
healthy "$cand" no
expect 0 zoyya rule create --program /usr/bin/curl --host example.com --action deny -o text
healthy "$cand" yes
expect 0 zoyya rule list -o text
has example.com

say "Roll back to $pub by the changelog's steps"
expect 0 zoyya config set mode silent-allow -o text
case $kind in
deb) expect 0 apt-get install -y --allow-downgrades "$(deb_of "$pub")" ;;
rpm) expect 0 dnf --disablerepo='*' downgrade -y "$(rpm_of "$pub")" ;;
esac
expect 0 rm -r /sys/fs/bpf/zoyya
expect 0 systemctl restart "$unit"
healthy "$pub" yes
expect 0 journalctl -u "$unit" -b --no-pager -o cat -n 50

say "Result"
if [ "$failures" = 0 ]; then
	echo "rehearsal of $pub -> $cand -> $pub: every check passed"
else
	echo "rehearsal of $pub -> $cand -> $pub: $failures checks failed"
	exit 1
fi
