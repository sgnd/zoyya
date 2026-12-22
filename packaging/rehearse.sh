#!/usr/bin/env bash
# The release rehearsal: zoyya installed, run, upgraded and removed on a
# clean Linux machine the way a person does it, with a check after each
# step. Each command is printed with its output and exit code, so the log of
# the run is the record of the walk. It runs as root, on a machine that is
# thrown away after: CI runs it on a fresh GitHub runner (deb, archive) and
# in a Fedora VM (rpm).
#
#   packaging/rehearse.sh deb|rpm|archive DIR PREVIOUS CANDIDATE
#
# DIR holds the packages packaging/build.sh made of both versions. The
# machine is left as it was found; the last step checks that.
set -uo pipefail

kind=${1:?usage: rehearse.sh deb|rpm|archive DIR PREVIOUS CANDIDATE}
dir=$(cd "${2:?}" && pwd)
prev=${3:?}
cand=${4:?}
[ "$(id -u)" = 0 ] || { echo "rehearse.sh runs as root" >&2; exit 2; }
case $(uname -m) in
x86_64) arch=amd64 rpmarch=x86_64 other=arm64 otherrpm=aarch64 ;;
aarch64) arch=arm64 rpmarch=aarch64 other=amd64 otherrpm=x86_64 ;;
*) echo "rehearse.sh: no package for $(uname -m)" >&2; exit 2 ;;
esac
unit=zoyyad.service
failures=0

say() { printf '\n## %s\n' "$*"; }
# ok WHAT: a check passed; the log shows each one.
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
# has TEXT: the output of the last expect holds TEXT.
has() {
	if grep -qF -- "$1" <<<"$got"; then ok "the output says: $1"; else fail "the output does not say: $1"; fi
}
# until SECONDS CMD...: wait until CMD succeeds, or fail after SECONDS.
until_ok() {
	local secs=$1
	shift
	for _ in $(seq $((secs * 10))); do
		if "$@" >/dev/null 2>&1; then
			ok "true within ${secs}s: $*"
			return 0
		fi
		sleep 0.1
	done
	fail "not true after ${secs}s: $*"
	return 1
}
mainpid() { systemctl show -p MainPID --value "$unit"; }
restarts() { systemctl show -p NRestarts --value "$unit"; }
prop() { systemctl show -p "$1" --value "$unit"; }
active() { systemctl is-active --quiet "$unit"; }
# json EXPR: evaluate a Python expression over the JSON envelope in $got.
json() { python3 -c "import json,sys; e=json.load(sys.stdin); print($1)" <<<"$got"; }
as_user() { runuser -u nobody -- "$@"; }

install_version() {
	local v=$1
	case $kind in
	deb) expect 0 apt-get install -y "$dir/zoyya_${v}_${arch}.deb" ;;
	rpm) expect 0 dnf --disablerepo='*' install -y "$dir/zoyya-${v}-1.${rpmarch}.rpm" ;;
	archive)
		rm -rf "/tmp/zoyya_${v}"
		mkdir -p "/tmp/zoyya_${v}"
		expect 0 tar -xzf "$dir/zoyya_${v}_linux_${arch}.tar.gz" -C "/tmp/zoyya_${v}"
		;;
	esac
}
# The zoyya that a person runs right after the install: the one on $PATH
# from a package, the one in the unpacked folder from an archive.
zoyya_of() {
	case $kind in
	archive) echo "/tmp/zoyya_$1/zoyya_$1_linux_${arch}/zoyya" ;;
	*) echo zoyya ;;
	esac
}

say "The machine"
expect 0 uname -srm
expect 0 cat /etc/os-release
expect 0 findmnt /sys/fs/bpf
expect 0 stat -fc %T /sys/fs/cgroup /
# The GitHub runner's image ships /usr/local/bin with mode 0777; a machine
# a person sets up has it 0755, root's. The rehearsal sets it so, and puts
# the mode back at the end.
localbin_mode=$(stat -c %a /usr/local/bin)
# The folders an install from an archive writes into, and those above them.
printf '$ %s\n' "stat of the install's folders"
stat -c '%a %U %n' / /usr /usr/local /usr/local/bin /usr/local/libexec /etc /etc/systemd /etc/systemd/system 2>&1
expect 0 chmod 0755 /usr/local/bin

say "Edge: the package of another architecture is refused, and nothing is installed"
case $kind in
deb) expect 1 dpkg -i "$dir/zoyya_${prev}_${other}.deb" ;;
rpm)
	expect 1 dnf --disablerepo='*' install -y "$dir/zoyya-${prev}-1.${otherrpm}.rpm"
	;;
archive)
	mkdir -p /tmp/zoyya-other
	tar -xzf "$dir/zoyya_${prev}_linux_${other}.tar.gz" -C /tmp/zoyya-other
	# The kernel refuses the program (exit 126), unless the runner emulates
	# the other architecture; either way nothing is installed.
	printf '$ %s\n' "zoyya of $other version"
	"/tmp/zoyya-other/zoyya_${prev}_linux_${other}/zoyya" version
	printf '(exit %d)\n' "$?"
	rm -rf /tmp/zoyya-other
	;;
esac
if [ -e /usr/bin/zoyya ]; then fail "a refused package left /usr/bin/zoyya"; else ok "the refused package left nothing"; fi

say "Install the previous build ($prev)"
install_version "$prev"
z=$(zoyya_of "$prev")
expect 0 "$z" version -o text
has "zoyya $prev"

say "First run, before the service is installed"
case $kind in
archive) expect 3 "$z" service start ;;
*) expect 4 "$z" status ;;
esac
expect 4 "$z" doctor -o text
has "zoyyad does not answer"
expect 0 "$z" service install --dry-run -o text
has "would"
if active; then fail "a dry run started zoyyad"; else ok "the dry run started nothing"; fi

if [ "$kind" = archive ]; then
	say "Edge: an install into a /usr/local/bin other accounts can write is refused, and nothing is installed"
	chmod 0777 /usr/local/bin
	expect 5 "$z" service install
	has SERVICE_DENIED
	has "/usr/local/bin, where the install puts zoyya, can be written by every account"
	for p in /usr/local/bin/zoyya /usr/local/libexec/zoyya /etc/systemd/system/zoyyad.service; do
		if [ -e "$p" ]; then fail "the refused install wrote $p"; else ok "the refused install wrote no $p"; fi
	done
	if active; then fail "the refused install started zoyyad"; else ok "the refused install started nothing"; fi
	chmod 0755 /usr/local/bin
fi

say "Edge: service install without admin rights"
expect 6 as_user "$z" service install
has ADMIN_REQUIRED

say "Install the service"
expect 0 "$z" service install -o text
has "enabled at boot and running"
z=zoyya # from here the installed zoyya, on $PATH for every kind
expect 0 command -v zoyya
expect 0 zoyya service install -o text # a second run changes nothing
if active; then ok "zoyyad runs after service install"; else fail "zoyyad does not run after service install"; fi

say "The unit, line by line, on the running zoyyad"
unitfile=$(prop FragmentPath)
expect 0 systemd-analyze verify "$unitfile"
pid=$(mainpid)
expect 0 cat "$unitfile"
for p in Type=notify NotifyAccess=main Restart=on-failure WatchdogUSec=10s LimitMEMLOCK=infinity \
	NoNewPrivileges=yes ProtectSystem=strict ProtectHome=read-only UnitFileState=enabled; do
	if [ "$(prop "${p%%=*}")" = "${p#*=}" ]; then ok "$p"; else fail "$p: systemd says $(prop "${p%%=*}")"; fi
done
for want in network-pre.target shutdown.target; do
	if prop Before | grep -qw "$want"; then ok "Before= names $want"; else fail "Before= lacks $want"; fi
done
for want in local-fs.target sys-fs-bpf.mount; do
	if prop After | grep -qw "$want"; then ok "After= names $want"; else fail "After= lacks $want"; fi
done
if prop Conflicts | grep -qw shutdown.target; then ok "Conflicts= names shutdown.target"; else fail "Conflicts= lacks shutdown.target"; fi
if prop After | grep -qw sysinit.target; then fail "DefaultDependencies=no: After= names sysinit.target"; else ok "After= names no sysinit.target"; fi
expect 0 grep -E '^(Uid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs)' "/proc/$pid/status"
# CAP_DAC_READ_SEARCH 2, CAP_NET_ADMIN 12, CAP_SYS_PTRACE 19, CAP_PERFMON 38, CAP_BPF 39
for c in CapPrm CapEff CapBnd; do
	if grep -q "^$c:[[:space:]]*000000c000081004$" "/proc/$pid/status"; then ok "$c is the five capabilities"; else fail "$c is not the five capabilities"; fi
done
if grep -q '^CapAmb:[[:space:]]*0000000000000000$' "/proc/$pid/status"; then ok "zoyyad has no ambient capabilities"; else fail "zoyyad has ambient capabilities"; fi
if grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"; then ok "NoNewPrivs is set"; else fail "NoNewPrivs is not set"; fi
if grep -q '^Uid:[[:space:]]*0[[:space:]]' "/proc/$pid/status"; then ok "zoyyad runs as root"; else fail "zoyyad does not run as root"; fi
expect 0 grep 'Max locked memory' "/proc/$pid/limits"
has unlimited
# ProtectSystem=strict and ProtectHome=read-only, seen from zoyyad's own
# mount namespace: its three folders and /sys are writable, nothing else.
# A folder, not a file: the bpf file system takes folders and pins only.
# No dot in the name: the bpf file system refuses one with EPERM, as dots
# are reserved there (bpf_lookup, kernel/bpf/inode.c).
probe=zoyya-rehearsal
for p in /etc/zoyya /var/lib/zoyya /run/zoyya /sys/fs/bpf/zoyya; do
	if nsenter -t "$pid" -m -- sh -c "mkdir $p/$probe && rmdir $p/$probe"; then ok "zoyyad can write $p"; else fail "zoyyad cannot write $p"; fi
done
# Each must fail because the mount is read-only, not for another reason.
for p in /usr /etc /var /root /home; do
	if why=$(nsenter -t "$pid" -m -- mkdir "$p/$probe" 2>&1); then
		rmdir "$p/$probe"
		fail "zoyyad can write $p"
	elif grep -q 'Read-only file system' <<<"$why"; then
		ok "$p is read-only to zoyyad"
	else
		fail "$p is not read-only to zoyyad, it fails otherwise: $why"
	fi
done
for p in /etc/zoyya:755 /var/lib/zoyya:700 /run/zoyya:755 /sys/fs/bpf/zoyya:700; do
	f=${p%%:*} mode=${p#*:}
	if [ "$(stat -c '%a %U' "$f")" = "$mode root" ]; then ok "$f is $mode root"; else fail "$f is $(stat -c '%a %U' "$f"), want $mode root"; fi
done

say "status and doctor, as root and as another account"
expect 0 zoyya status -o text
has "silent-allow"
expect 0 as_user zoyya status -o text
expect 0 zoyya doctor -o text
expect 0 zoyya doctor -o json
if [ "$(json "e['data']['healthy']")" = True ]; then ok "doctor is healthy on a clean install"; else fail "doctor finds a fault on a clean install"; fi
for check in "sensor: programs" "sensor: pin folder" "state folder" "audit chain"; do
	if [ "$(json "[c['status'] for c in e['data']['checks'] if c['name']=='$check']")" = "['ok']" ]; then ok "doctor: $check is ok"; else fail "doctor: $check is not ok"; fi
done

say "Commands of v0.1.0 that come later"
expect 1 zoyya connection list
has NOT_BUILT

say "A tightening change, kept across the upgrade"
expect 0 zoyya config set retention 60d -o text

say "Edge: a thousand connects in a row; zoyyad keeps up and stays healthy"
for _ in $(seq 1000); do (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; done
if [ "$(mainpid)" = "$pid" ]; then ok "zoyyad is the same process after a thousand connects"; else fail "zoyyad restarted under a thousand connects"; fi
expect 0 zoyya doctor -o json
if [ "$(json "e['data']['healthy']")" = True ]; then ok "doctor is healthy after a thousand connects"; else fail "doctor finds a fault after a thousand connects"; fi

say "service read"
expect 0 zoyya service read --since 15m -o text
if [ -n "$got" ]; then ok "service read shows lines"; else fail "service read shows no line"; fi
expect 0 zoyya service read --since 15m -o json
expect 0 as_user zoyya service read -o text
expect 2 zoyya service read --since soon
expect 1 zoyya service read --debug dns

say "service stop is for a person: with no person check yet, zoyyad refuses it and runs on"
expect 6 zoyya service stop
has NEEDS_PERSON
if active; then ok "zoyyad runs on after the refused stop"; else fail "a refused stop stopped zoyyad"; fi
expect 0 zoyya service stop --dry-run -o text

say "A killed zoyyad comes back (Restart=on-failure)"
n=$(restarts)
kill -KILL "$pid"
until_ok 20 sh -c "[ \"\$(systemctl show -p MainPID --value $unit)\" != $pid ] && systemctl is-active --quiet $unit"
if [ "$(restarts)" -gt "$n" ]; then ok "NRestarts grew"; else fail "NRestarts did not grow"; fi
pid=$(mainpid)

say "A zoyyad that stops answering the watchdog is restarted (WatchdogSec=10s)"
sleep 25
if [ "$(mainpid)" = "$pid" ]; then ok "a healthy zoyyad was not restarted: its pings reach systemd"; else fail "a healthy zoyyad was restarted: its pings do not reach systemd"; fi
n=$(restarts)
kill -STOP "$pid"
until_ok 60 sh -c "[ \"\$(systemctl show -p MainPID --value $unit)\" != $pid ] && systemctl is-active --quiet $unit"
if [ "$(restarts)" -gt "$n" ]; then ok "NRestarts grew after the watchdog"; else fail "NRestarts did not grow after the watchdog"; fi
pid=$(mainpid)

say "A clean exit is not restarted: SIGTERM ends zoyyad with status 0, and it stays stopped"
n=$(restarts)
expect 0 systemctl kill --kill-whom=main --signal=SIGTERM "$unit"
until_ok 20 sh -c "! systemctl is-active --quiet $unit"
sleep 5
if active; then fail "zoyyad came back after a clean exit"; else ok "zoyyad stayed stopped after a clean exit"; fi
if [ "$(prop Result)" = success ]; then ok "Result is success"; else fail "Result is $(prop Result), want success"; fi
if [ "$(prop ExecMainStatus)" = 0 ]; then ok "zoyyad exited with status 0"; else fail "zoyyad exited with $(prop ExecMainStatus), want 0"; fi
if [ "$(restarts)" = "$n" ]; then ok "NRestarts stayed $n after the clean exit"; else fail "NRestarts grew after a clean exit"; fi
if [ -e /run/zoyya ]; then fail "/run/zoyya is left after the stop"; else ok "/run/zoyya is gone after the stop"; fi
expect 4 zoyya status
expect 0 zoyya service stop -o text
has "nothing to stop"

say "service start, twice"
expect 6 as_user zoyya service start
expect 0 zoyya service start -o text
has started
expect 0 zoyya service start -o text
has "runs already"
pid=$(mainpid)

say "Edge: a pin folder another account could change stops zoyyad from starting"
expect 0 systemctl stop "$unit"
chmod 0755 /sys/fs/bpf/zoyya
expect 1 systemctl start "$unit"
expect 0 journalctl -u "$unit" -n 20 --no-pager -o cat
has "not 0700"
chmod 0700 /sys/fs/bpf/zoyya
systemctl reset-failed "$unit"
expect 0 zoyya service start -o text
if active; then ok "zoyyad runs with the pin folder put right"; else fail "zoyyad does not run with the pin folder put right"; fi

say "Upgrade to the candidate ($cand) while zoyyad runs"
pid=$(mainpid)
install_version "$cand"
[ "$kind" = archive ] && expect 0 "$(zoyya_of "$cand")" service install -o text
until_ok 30 active
expect 0 zoyya version -o text
has "zoyya $cand"
if [ "$(mainpid)" != "$pid" ]; then ok "the upgrade restarted zoyyad"; else fail "the upgrade did not restart zoyyad on the new files"; fi
expect 0 ls -l "/proc/$(mainpid)/exe"
if grep -q deleted <<<"$got"; then fail "zoyyad runs a file the upgrade replaced"; else ok "zoyyad runs the file the upgrade put in place"; fi
expect 0 zoyya config get retention
has 60d
expect 0 zoyya doctor -o json
if [ "$(json "e['data']['healthy']")" = True ]; then ok "doctor is healthy after the upgrade"; else fail "doctor finds a fault after the upgrade"; fi

say "service uninstall is for a person: with no person check yet, zoyyad refuses it, and nothing is removed"
expect 6 zoyya service uninstall
has NEEDS_PERSON
expect 6 zoyya service uninstall --keep-data
expect 0 zoyya service uninstall --dry-run -o text
if active; then ok "zoyyad runs on after the refused uninstall"; else fail "a refused uninstall stopped zoyyad"; fi
if [ -d /var/lib/zoyya ]; then ok "the log is still there"; else fail "a refused uninstall removed the log"; fi

say "Remove zoyya the way root can without the person check"
case $kind in
deb) expect 0 apt-get purge -y zoyya ;;
rpm)
	expect 0 dnf --disablerepo='*' remove -y zoyya
	# An rpm removal keeps the rules, settings and log, as rpm packages do.
	for p in /etc/zoyya /var/lib/zoyya; do
		if [ -d "$p" ]; then ok "the rpm removal kept $p"; else fail "the rpm removal took $p"; fi
	done
	expect 0 rm -rf /etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya
	;;
archive)
	expect 0 systemctl disable --now "$unit"
	expect 0 rm -rf /etc/systemd/system/zoyyad.service /usr/local/bin/zoyya /usr/local/libexec/zoyya \
		/etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya
	expect 0 systemctl daemon-reload
	rm -rf "/tmp/zoyya_$prev" "/tmp/zoyya_$cand"
	;;
esac

say "The machine is left as it was found"
expect 0 chmod "$localbin_mode" /usr/local/bin
if [ "$(stat -c %a /usr/local/bin)" = "$localbin_mode" ]; then ok "/usr/local/bin has its mode $localbin_mode again"; else fail "/usr/local/bin is not back to $localbin_mode"; fi
for p in /usr/bin/zoyya /usr/libexec/zoyya /usr/lib/systemd/system/zoyyad.service /etc/systemd/system/zoyyad.service \
	/etc/systemd/system/multi-user.target.wants/zoyyad.service /usr/local/bin/zoyya /usr/local/libexec/zoyya \
	/etc/zoyya /var/lib/zoyya /run/zoyya /sys/fs/bpf/zoyya; do
	if [ -e "$p" ]; then fail "$p is left"; else ok "$p is gone"; fi
done
if pgrep -x zoyyad >/dev/null; then fail "a zoyyad still runs"; else ok "no zoyyad runs"; fi
if systemctl list-unit-files "$unit" --no-legend | grep -q .; then fail "systemd still knows $unit"; else ok "systemd knows no $unit"; fi
case $kind in
deb) if dpkg -s zoyya >/dev/null 2>&1; then fail "dpkg still lists zoyya"; else ok "dpkg lists no zoyya"; fi ;;
rpm) if rpm -q zoyya >/dev/null 2>&1; then fail "rpm still lists zoyya"; else ok "rpm lists no zoyya"; fi ;;
esac

say "Result"
if [ "$failures" -gt 0 ]; then
	echo "$failures check(s) failed"
	exit 1
fi
echo "every check passed"
