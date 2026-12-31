#!/usr/bin/env bash
# The release rehearsal: zoyya installed, run, upgraded and removed on a
# clean Linux machine the way a person does it, with a check after each
# step. Each command is printed with its output and exit code, so the log of
# the run is the record of the walk. It runs as root, on a machine that is
# thrown away after: CI runs it on a fresh GitHub runner (deb, archive), in a
# Fedora VM (rpm), and on a fresh arm64 runner (all three). The arm64 runner
# is Ubuntu, so its rpm walk uses Ubuntu's dnf and a stand-in package for the
# rpm's dependencies: it does not cover those or a Fedora system on arm64.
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
	# A long answer is summed up: GitHub's job log stops showing a step's
	# output after a line of a few hundred KB, and the rest of the walk
	# would be hidden there (the uploaded walk log keeps every line).
	if [ "${#got}" -gt 65536 ]; then
		printf '(%d bytes of output, the first 2000 shown)\n%s...\n' "${#got}" "${got:0:2000}"
	elif [ -n "$got" ]; then
		printf '%s\n' "$got"
	fi
	printf '(exit %d)\n' "$rc"
	if [ "$rc" = "$want" ]; then ok "exit $rc"; else fail "exit $rc, want $want: $*"; fi
}
# has TEXT: the output of the last expect holds TEXT.
has() {
	if grep -qF -- "$1" <<<"$got"; then ok "the output says: $1"; else fail "the output does not say: $1"; fi
}
# lacks TEXT: the output of the last expect does not hold TEXT.
lacks() {
	if grep -qF -- "$1" <<<"$got"; then fail "the output says: $1"; else ok "the output does not say: $1"; fi
}
# in_pty KEYS THEN CMD...: run CMD in a new pseudo-terminal, as a person at a
# terminal runs it, 80 columns wide (PTY_COLS changes that). Half a second
# after the picker shows its choice line it types KEYS; once a choice prints "Running:", it
# waits two seconds and types THEN, if any. KEYS and THEN take \r, \x1b and
# the like. PTY_AHEAD is typed at once, before the menu exists, as a paste
# does. It prints what the terminal showed (a redraw in place as <CR>, at
# most 3000 bytes, as the job log hides what follows a huge line), then a line
# with the widest line, the bytes outside ASCII and the redraws, and exits
# with CMD's exit code; after 30 seconds it stops CMD and exits 124.
in_pty() {
	python3 - "$@" <<'PY'
import codecs, fcntl, os, pty, select, signal, struct, sys, termios, time
keys, then, cmd = sys.argv[1], sys.argv[2], sys.argv[3:]
dec = lambda s: codecs.decode(s, "unicode_escape").encode("latin-1")
cols = int(os.environ.get("PTY_COLS", "80"))
pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, cols, 0, 0))
    os.execvp(cmd[0], cmd)
if os.environ.get("PTY_AHEAD"):
    os.write(fd, dec(os.environ["PTY_AHEAD"]))
out, sent_keys, sent_then, ran_at = b"", False, False, None
deadline = time.time() + 30
while True:
    if time.time() > deadline:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        print(out[:3000].decode("latin-1"))
        sys.exit(124)
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            break
        out += data
    if not sent_keys and b"\n> " in out:
        time.sleep(0.5)  # zoyya drops what comes in its first 150 ms
        os.write(fd, dec(keys))
        sent_keys = True
    if then and not sent_then and b"Running:" in out:
        ran_at = ran_at or time.time()
        if time.time() - ran_at > 2:
            os.write(fd, dec(then))
            sent_then = True
_, status = os.waitpid(pid, 0)
text = out.replace(b"\r\n", b"\n")
print(text[:3000].decode("latin-1").replace("\r", "<CR>"))
lines = text.replace(b"\r", b"\n").split(b"\n")
print("pty: widest line %d, bytes outside ASCII %d, redraws %d" % (
    max(len(l) for l in lines), sum(b > 127 for b in out), text.count(b"\r")))
sys.exit(os.waitstatus_to_exitcode(status) % 256)
PY
}
# confirm_in_pty ANSWER PASSWORD CMD...: run CMD in a new pseudo-terminal,
# as a person at a terminal runs it, and answer the person check there.
# When zoyya prints "Type this code ...: CODE", it types the code (ANSWER
# @code) or ANSWER; when polkit's pkttyagent asks to choose an identity, it
# picks the account named in WALK_USER; when it asks for a password, it
# types PASSWORD, or the value of WALK_PASSWORD for PASSWORD @walk, so the
# walk's password never shows in the log. It prints what the terminal showed (at most 3000 bytes,
# as the job log hides what follows a huge line) and exits with CMD's exit
# code; after 90 seconds it stops CMD and exits 124.
confirm_in_pty() {
	python3 - "$@" <<'PY'
import os, pty, re, select, signal, sys, time
answer, password, cmd = sys.argv[1], sys.argv[2], sys.argv[3:]
if password == "@walk":
    password = os.environ.get("WALK_PASSWORD", "")
user = os.environ.get("WALK_USER", "")
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
out, seen_code, seen_choose, seen_pass = b"", False, False, False
deadline = time.time() + 90
while True:
    if time.time() > deadline:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        print(out[:3000].decode("latin-1"))
        sys.exit(124)
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            break
        out += data
    m = re.search(rb"press Enter: ([a-z0-9]+)", out)
    if m and not seen_code:
        seen_code = True
        time.sleep(0.3)
        typed = m.group(1) if answer == "@code" else answer.encode()
        os.write(fd, typed + b"\n")
    if not seen_choose and b"Choose identity" in out:
        seen_choose = True
        pick = b"1"
        for n, line in re.findall(rb"\n\s*(\d+)\.\s*([^\n]*)", out):
            if user and user.encode() in line:
                pick = n
        time.sleep(0.3)
        os.write(fd, pick + b"\n")
    if not seen_pass and re.search(rb"Password: *$", out):
        seen_pass = True
        time.sleep(0.3)
        os.write(fd, password.encode() + b"\n")
_, status = os.waitpid(pid, 0)
print(out.replace(b"\r\n", b"\n")[:3000].decode("latin-1").replace("\r", "<CR>"))
sys.exit(os.waitstatus_to_exitcode(status) % 256)
PY
}
# widest_at_most N: the widest line in_pty saw is N columns or fewer.
widest_at_most() {
	local w
	w=$(sed -n 's/^pty: widest line \([0-9]*\),.*/\1/p' <<<"$got")
	if [ -n "$w" ] && [ "$w" -le "$1" ]; then ok "every line fits $1 columns (widest $w)"; else fail "a line is wider than $1 columns (widest ${w:-unknown})"; fi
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
# one_generation prints the number of the one generation of links in the
# one layout of the pin folder, and fails when there is not exactly one of
# each: a stale layout or generation left beside the new one.
one_generation() {
	local layouts gens
	layouts=(/sys/fs/bpf/zoyya/layout-*)
	[ ${#layouts[@]} = 1 ] && [ -d "${layouts[0]}" ] || return 1
	gens=("${layouts[0]}"/links/*)
	[ ${#gens[@]} = 1 ] && [ -d "${gens[0]}" ] || return 1
	echo "${gens[0]##*/}"
}
# newer_generation N: one layout with one generation, newer than N.
newer_generation() {
	local g
	g=$(one_generation) && [ "$g" -gt "$1" ]
}
# json EXPR: evaluate a Python expression over the JSON envelope in $got.
json() { python3 -c "import json,sys; e=json.load(sys.stdin); print($1)" <<<"$got"; }
as_user() { runuser -u nobody -- "$@"; }
# A TCP connect and a UDP send, from bash; the port is closed, the connect
# and the send are seen all the same. These processes end at once: one
# that ended before zoyyad read /proc shows as `unknown (bash)`, as it
# should, since the path is proven from the running process.
tcp_to() { bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; true; }
udp_to() { bash -c "echo zoyya-walk >/dev/udp/$1/$2" 2>/dev/null; true; }
# The same, from a bash that lives a second after it, so zoyyad proves its
# path. A failed redirection that is not on exec does not end the shell.
tcp_to_held() { bash -c "{ : 3<>/dev/tcp/$1/$2; } 2>/dev/null; sleep 1"; true; }
udp_to_held() { bash -c "echo zoyya-walk 2>/dev/null >/dev/udp/$1/$2; sleep 1"; true; }
# dns_then_connect NAME: one process asks the machine's resolver for NAME
# over UDP, as a program with its own DNS code does, then connects over TCP
# to the first address of the answer, port 80. It prints that address.
dns_then_connect() {
	python3 - "$1" <<'PY'
import random, socket, struct, sys
name = sys.argv[1]
ns = [l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")][0]
qid = random.randrange(65536)
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET6 if ":" in ns else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(10)
s.sendto(q, (ns, 53))
a = s.recv(1500)
_, _, _, an, _, _ = struct.unpack(">HHHHHH", a[:12])
i = 12 + len(q) - 12
addr = None
for _ in range(an):
    i = i + 2 if a[i] & 0xC0 == 0xC0 else a.index(b"\0", i) + 1
    t, _, _, n = struct.unpack(">HHIH", a[i:i + 10])
    if t == 1 and n == 4:
        addr = socket.inet_ntoa(a[i + 10:i + 14])
        break
    i += 10 + n
if addr is None:
    sys.exit("no address in the answer")
print(addr)
c = socket.create_connection((addr, 80), timeout=10)
c.close()
PY
}
# lines_json EXPR: evaluate a Python expression over the list of JSON
# envelopes, one per line, in $got.
lines_json() { python3 -c "import json,sys; es=[json.loads(l) for l in sys.stdin if l.strip()]; print($1)" <<<"$got"; }
# check WHAT CMD...: a check that passes when CMD succeeds.
check() {
	local what=$1
	shift
	if "$@"; then ok "$what"; else fail "$what"; fi
}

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
# The same for the folder of the polkit action an archive install writes.
localshare_mode=$(stat -c %a /usr/local/share)
stat -c '%a %U %n' /usr/local/share /usr/share/polkit-1/actions /usr/local/share/polkit-1 2>&1
expect 0 chmod 0755 /usr/local/share
local_policy=/usr/local/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy

say "polkit on this machine, and the account whose password the walk types"
# The rpm walk on amd64 runs in a Fedora VM; its cloud image may come
# without polkit, which a person's machine has.
if [ "$kind" = rpm ] && ! [ -x /usr/bin/pkttyagent ]; then
	expect 0 dnf install -y polkit
fi
polkit_version=$(busctl --system --json=short get-property org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
	org.freedesktop.PolicyKit1.Authority BackendVersion 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"])' 2>/dev/null)
echo "polkit: ${polkit_version:-not on this machine}; pkttyagent: $(command -v pkttyagent || echo none)"
polkit_ok=no
if [ -n "$polkit_version" ] && [ "${polkit_version%%.*}" -ge 125 ] 2>/dev/null && [ -x /usr/bin/pkttyagent ]; then
	polkit_ok=yes
fi
echo "the person check expected here: $([ $polkit_ok = yes ] && echo polkit || echo 'a typed code')"
# An admin of polkit: a member of the group its default rule names (wheel
# on Fedora, sudo on Debian and Ubuntu), with a password only the walk
# knows.
WALK_USER=zoyyawalk
export WALK_USER
WALK_PASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
export WALK_PASSWORD
admin_group=wheel
getent group wheel >/dev/null || admin_group=sudo
expect 0 useradd -m -G "$admin_group" "$WALK_USER"
printf '%s:%s\n' "$WALK_USER" "$WALK_PASSWORD" | chpasswd
ok "the walk's account $WALK_USER is in $admin_group, with a password"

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

say "zoyya alone, before the service is installed"
expect 4 in_pty '\r' '' "$z" # a person: the picker, Enter runs the first choice
has "What do you want to do?"
has "Running: zoyya status"
has SERVICE_UNREACHABLE
expect 6 in_pty '2\r' '' runuser -u nobody -- "$z" # the install, without admin rights
has "Install the service (needs admin rights)"
has "Running: zoyya service install"
has ADMIN_REQUIRED
expect 4 "$z" # from a pipe: status, as JSON
check "zoyya from a pipe runs status" [ "$(json "e['command']")" = status ]
expect 4 in_pty '' '' env ZOYYA_AGENT=1 "$z" # an AI agent at a terminal: status
has SERVICE_UNREACHABLE
lacks "What do you want to do?"
expect 0 "$z" service install --dry-run -o text
has "would"
if active; then fail "a dry run started zoyyad"; else ok "the dry run started nothing"; fi

if [ "$kind" = archive ]; then
	say "Edge: an install into a /usr/local/bin other accounts can write is refused, and nothing is installed"
	chmod 0777 /usr/local/bin
	expect 5 "$z" service install
	has SERVICE_DENIED
	has "/usr/local/bin, where the install puts Zoyya, can be written by every account"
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
for p in Type=notify NotifyAccess=main Restart=on-failure TimeoutStartUSec=1min WatchdogUSec=10s LimitMEMLOCK=infinity \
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

say "Boot order: ready only once the fail state is in force (end-to-end check 9)"
for gap in "strict modes" "way out" "queue full" boot "failed start" crash hang containers; do
	check="sensor: fail state: $gap"
	if [ "$(json "[c['status'] for c in e['data']['checks'] if c['name']=='$check']")" = "['ok']" ]; then ok "doctor: $check is named"; else fail "doctor: $check is missing"; fi
done
expect 0 journalctl -u "$unit" -b --no-pager -o cat
lacks "did not hold the fail state"
# A restart arms again, inside the wait.
expect 0 systemctl restart "$unit"
until_ok 30 active
expect 0 journalctl -u "$unit" -b --no-pager -o cat
lacks "did not hold the fail state"
pid=$(mainpid) # the steps below compare with the restarted zoyyad

say "The first-time person, after the service is installed"
expect 0 zoyya config get mode -o text
has silent-allow
expect 0 zoyya --help -o text
check "zoyya --help starts with Start here" [ "$(sed -n 5p <<<"$got")" = "Start here:" ]
for c in "sudo zoyya service install" "zoyya status" "zoyya connection list --follow" "zoyya connection list --group program" "zoyya doctor"; do has "  $c"; done
lacks "zoyya config set mode"
expect 0 in_pty '\r' '' zoyya # root: Enter runs the state of zoyya
has "Running: zoyya status"
has "mode     silent-allow"
expect 0 in_pty '1\r' '' runuser -u nobody -- zoyya # another account
has "Running: zoyya status"
expect 0 in_pty '2\r' '' zoyya # the install again, as root: it changes nothing
has "Running: zoyya service install"
expect 0 in_pty '3\r' '\x03' zoyya # following connections, ended with Ctrl-C
has "Running: zoyya connection list --follow"
expect 0 in_pty '4\r' '' zoyya
has "Running: zoyya connection list --group program"
expect 0 in_pty '5\r' '' zoyya
has "Running: zoyya doctor"
expect 0 in_pty '6\r' '' zoyya
has "Start here:"
expect 0 in_pty '\x1b[A\r' '' zoyya # Up from the first choice goes round to the last
has "<CR>> 6  Show every command"
has "Running: zoyya --help"
for k in '\x1b' q '\x03' '\x04'; do
	expect 0 in_pty "$k" '' zoyya # Escape, q, Ctrl-C, Ctrl-D leave
	has "Nothing was run."
	lacks "Running:"
done
# A paste of two lines, "zoyya" and a line with a 2 in it: the 2 and the
# newline come before the menu, and are dropped, not run.
PTY_AHEAD='ping -c 2 example.com\r' expect 0 in_pty q '' zoyya
has "Nothing was run."
lacks "Running:"
PTY_COLS=40 LANG=C LC_ALL=C expect 0 in_pty '\x1b[B\x1b[B\x1b' '' zoyya # 40 columns, no UTF-8
widest_at_most 39 # the code keeps every line to the width minus one
has "bytes outside ASCII 0"
expect 0 zoyya # from a pipe: status, as JSON
check "zoyya from a pipe runs status" [ "$(json "e['command']")" = status ]
expect 0 in_pty '' '' env ZOYYA_AGENT=1 zoyya # an AI agent at a terminal: status
has "silent-allow"
lacks "What do you want to do?"

say "Connections: the list before the walk makes any of its own"
expect 0 zoyya connection list --find zoyya-walk.invalid -o text
has "No connection matches."
expect 0 zoyya connection list -n 10 -o text

say "Connections: real ones over TCP and UDP, and a DNS lookup, as root and as another account"
tcp_to_held 127.0.0.1 9
udp_to_held 127.0.0.1 9
expect 0 dns_then_connect example.com
example_ip=$(tail -n 1 <<<"$got")
as_user bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null
sleep 2 # rows reach the log in batches, and a row may wait 500 ms for a lookup
expect 0 zoyya connection list --since 15m --focus 127.0.0.1 -o json
local_list=$got
check "bash's TCP connect and UDP send are listed" \
	[ "$(json "sorted(set(r['protocol'] for r in e['data']['connections'] if r['program'].endswith('/bash') and r['port']==9))")" = "['tcp', 'udp']" ]
check "root sees the connect of the account nobody" \
	[ "$(json "any(r['account']=='65534' for r in e['data']['connections'])")" = True ]
check "root reads every account's connections" [ "$(json "e['data']['accounts']")" = all ]
check "bash's path is proven" \
	[ "$(json "all(r['proof']=='proven' for r in e['data']['connections'] if r['program'].endswith('/bash'))")" = True ]
# python3 is a link (to python3.12 on Ubuntu 24.04, python3.14 on Fedora
# 44): the row names the file the kernel ran, so the walk focuses on that.
python=$(readlink -f "$(command -v python3)")
expect 0 zoyya connection list --since 15m --focus "$python" -o json
python_list=$got
check "the DNS query is listed: UDP to port 53" \
	[ "$(json "any(r['protocol']=='udp' and r['port']==53 for r in e['data']['connections'])")" = True ]
check "the connect after it has the host name from the DNS answer" \
	[ "$(json "any(r['protocol']=='tcp' and r['port']==80 and r['ip']=='$example_ip' and r['host']=='example.com' and r['host_source'] in ('dns','unconfirmed') for r in e['data']['connections'])")" = True ]
expect 0 zoyya connection list --since 15m -o text
has PROGRAM
expect 0 zoyya connection list --since 15m --group program -o text
has /bash
expect 0 zoyya connection list --since 15m --group domain -o text
has example.com
expect 0 zoyya connection list --since 15m --group server -o text
has 127.0.0.1
expect 0 zoyya connection list --since 15m --direction outgoing --find 127.0.0.1 -n 5 -o text
expect 0 zoyya connection list --since 15m --direction incoming -o text
has "No connection matches."
expect 0 zoyya connection list --since 15m --hide-self=false -n 5 -o text

say "Edge: a program started through a link, by the name a person types"
expect 0 zoyya connection list --since 15m --focus python3 -o text
if [ "$python" = "$(dirname "$python")/python3" ]; then
	ok "python3 is no link here"
else
	has "listed under the file it runs"
fi
expect 0 zoyya connection list --since 15m --find python3 -o json
check "--find python3 finds the rows of $python" \
	[ "$(json "any(r['program']=='$python' for r in e['data']['connections'])")" = True ]
expect 0 zoyya connection show "$(basename "$python")" -o text
has "proof        proven"

say "The country database: the pinned file, and the country view with its credit"
db=/usr/share/zoyya/dbip-country-lite.mmdb
case $kind in
archive)
	expect 0 zoyya connection list --group country -o text
	has "unknown"
	has "IP Geolocation by DB-IP"
	expect 0 zoyya doctor -o text
	has "the country database is missing"
	;;
*)
	# The lock travels beside this script (CI copies it into the rpm VM).
	lock=$(dirname "$0")/country.lock
	want=$(sed -n 's/^mmdb_sha256=//p' "$lock")
	have=$(sha256sum "$db" | cut -d' ' -f1)
	if [ -n "$want" ] && [ "$have" = "$want" ]; then ok "$db is the file country.lock pins"; else fail "$db has sum ${have:-none}, country.lock pins ${want:-none}"; fi
	expect 0 zoyya connection list --group country -o text
	has "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0."
	has "not where a person is"
	expect 0 zoyya doctor -o text
	has "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0"
	;;
esac

say "Denied connections are counted per program and server"
expect 0 zoyya connection list --denied -o json
check "the denied view groups by program and server" [ "$(json "e['data']['group']")" = program-server ]
expect 0 zoyya connection list --denied --find zoyya-walk.invalid -o text
has "No denied connection matches."

say "Edge: bad input"
expect 2 zoyya connection list --since soon
expect 2 zoyya connection list --direction sideways
expect 2 zoyya connection list --follow --group program

say "connection show, on one connection and on a program"
got=$python_list
python_id=$(json "([r['id'] for r in e['data']['connections'] if r['port']==80] or [''])[-1]")
# No id means the walk found no row to show: say so, never run show with
# an empty name.
check "the walk has the id of the connect to example.com" [ -n "$python_id" ]
python_id=${python_id:-0}
expect 0 zoyya connection show "$python_id" -o text
has example.com
has "proof        proven"
expect 0 zoyya connection show "$python_id" -o json
check "show gives the connection, its program's proof and its counts" \
	[ "$(json "(e['data']['connection']['id'], e['data']['program']['proof'], e['data']['program']['connections'] >= 2)")" = "($python_id, 'proven', True)" ]
expect 0 zoyya connection show bash -o text
has "proof        proven"
expect 3 zoyya connection show 999999999
has CONNECTION_NOT_FOUND

say "A plain account sees only its own connections"
got=$local_list
root_id=$(json "[r['id'] for r in e['data']['connections'] if r['account']=='0'][-1]")
expect 0 as_user zoyya connection list --since 15m -o json
check "nobody reads its own account only" [ "$(json "e['data']['accounts']")" = own ]
check "nobody's list holds its connect and no other account's" \
	[ "$(json "len(e['data']['connections']) >= 1 and all(r['account']=='65534' for r in e['data']['connections'])")" = True ]
expect 3 as_user zoyya connection show "$root_id"
has CONNECTION_NOT_FOUND
expect 0 as_user zoyya connection list -o text
has "Only your account's connections are shown"

say "--follow while connections happen, ended by Ctrl-C"
(
	sleep 2
	# Three ports: the same connect again within a minute folds into its
	# row and is not printed again.
	for port in 9 10 11; do
		tcp_to 127.0.0.1 "$port"
		sleep 0.5
	done
) &
feeder=$!
expect 0 timeout --preserve-status -s INT 8 zoyya connection list --follow --focus 127.0.0.1 -n 1 -o json
wait "$feeder"
check "the follower printed the newest row, three new ones and its end" \
	[ "$(lines_json "len(es) >= 5 and all(x['ok'] for x in es) and es[-1]['data']['connections'] == [] and len(set(x['data']['id'] for x in es[:-1])) == len(es) - 1")" = True ]
expect 0 timeout --preserve-status -s INT 3 zoyya connection list --follow -n 3 -o text
has PROGRAM

say "Edge: --follow into a reader that goes away (a closed pipe)"
(
	# Each connect to its own port, so none folds into a row already
	# written: the follower writes again and finds its reader gone.
	for i in $(seq 30); do
		tcp_to 127.0.0.1 $((20000 + i))
		sleep 0.3
	done
) &
feeder=$!
expect 0 timeout 20 bash -c 'zoyya connection list --follow --focus 127.0.0.1 -n 1 -o json | head -n 1 >/dev/null'
kill "$feeder" 2>/dev/null
wait "$feeder" 2>/dev/null
if pgrep -f 'zoyya connection list --follow' >/dev/null; then fail "a follower runs on after its reader went away"; else ok "the follower ended with its reader"; fi

say "A tightening change, kept across the upgrade"
expect 0 zoyya config set retention 60d -o text

say "The mode that asks is not built: refused, and the mode in force stays"
for m in ask; do
	expect 1 zoyya config set mode "$m" -o text
	has "NOT_BUILT"
	expect 1 zoyya config set mode "$m" --dry-run -o text
	has "NOT_BUILT"
done
expect 0 zoyya config set mode -o text
has "Coming soon"
expect 0 zoyya status -o text
has "mode     silent-allow"
lacks "set:"

say "Edge: a thousand connects in a row; zoyyad keeps up and stays healthy"
for _ in $(seq 1000); do (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; done
if [ "$(mainpid)" = "$pid" ]; then ok "zoyyad is the same process after a thousand connects"; else fail "zoyyad restarted under a thousand connects"; fi
expect 0 zoyya doctor -o json
if [ "$(json "e['data']['healthy']")" = True ]; then ok "doctor is healthy after a thousand connects"; else fail "doctor finds a fault after a thousand connects"; fi
sleep 2
start=$(date +%s%N)
expect 0 zoyya connection list --since 15m --focus 127.0.0.1 -n 0 -o json
took=$((($(date +%s%N) - start) / 1000000))
# Each of these bash processes ends right after its connect; one that ended
# before zoyyad read /proc is `unknown (bash)`, the reason not_known. Both
# forms count; the log says how many were not proven.
# The same connect within a minute folds into one row; the rows of the
# thousand are fewer, and their repeats count every connect.
check "connection list has the thousand connects in fewer rows, read in ${took} ms" \
	[ "$(json "1 <= sum(1 for r in e['data']['connections'] if r['account']=='0' and r['protocol']=='tcp' and r['port']==9 and (r['program'].endswith('/bash') or r['program']=='unknown (bash)')) < 1000")" = True ]
check "a connect not proven says the process had ended" \
	[ "$(json "all(r['reason']=='not_known' for r in e['data']['connections'] if r['program']=='unknown (bash)')")" = True ]
ok "of them, $(json "sum(1 for r in e['data']['connections'] if r['program']=='unknown (bash)')") ended before zoyyad read /proc"
expect 0 zoyya connection list --since 15m --focus 127.0.0.1 --group server -o json
check "the repeats of the folded rows count every connect to 127.0.0.1, the thousand among them" \
	[ "$(json "sum(g['count'] for g in e['data']['groups']) >= 1000")" = True ]
start=$(date +%s%N)
expect 0 zoyya connection list --since 15m --group program -o text
took=$((($(date +%s%N) - start) / 1000000))
ok "grouped by program in ${took} ms"

say "service read"
expect 0 zoyya service read --since 15m -o text
if [ -n "$got" ]; then ok "service read shows lines"; else fail "service read shows no line"; fi
expect 0 zoyya service read --since 15m -o json
expect 0 as_user zoyya service read -o text
expect 2 zoyya service read --since soon
expect 1 zoyya service read --debug dns

say "The person check of this machine"
expect 0 zoyya status -o json
person_kind=$(json "e['data']['person']['kind']")
ok "status names the person check: $person_kind"
expect 0 zoyya status -o text
has "person check:"
expect 0 zoyya doctor -o text
has "person check"
# polkit asks an admin's password each time where it is 125 or newer and
# its terminal agent is there; elsewhere zoyyad asks for a typed code.
want_kind=terminal
if [ "$polkit_ok" = yes ]; then want_kind=polkit; fi
if [ "$person_kind" = "$want_kind" ]; then ok "the person check is $want_kind here"; else fail "the person check is $person_kind, want $want_kind"; fi

say "service stop is for a person: refused for a caller with no terminal, an AI agent above the caller, and sudo from it"
zbin=$(command -v zoyya)
expect 6 zoyya service stop
has NEEDS_PERSON
# A code on standard input is never read: the code comes from the terminal.
expect 6 bash -c "echo abcdef | $zbin service stop"
has NEEDS_PERSON
# The agent's mark is on a process above the caller; sudo clears the
# variable for zoyya itself, not for the processes above it.
expect 6 env ZOYYA_AGENT=1 bash -c "sudo -n $zbin service stop"
has NEEDS_PERSON
has "could not rule out an AI agent"
if active; then ok "zoyyad runs on after the refused stops"; else fail "a refused stop stopped zoyyad"; fi
expect 0 zoyya service stop --dry-run -o text
has "a person's yes at the person check"

say "service stop with the wrong answer at the person check is refused"
if [ "$want_kind" = polkit ]; then
	expect 6 confirm_in_pty @code "not-the-password" "$zbin" service stop -o text
	has "AUTHENTICATING FOR io.github.sgnd.zoyya.confirm"
else
	expect 6 confirm_in_pty zzzzzz "" "$zbin" service stop -o text
	has "Type this code on this terminal"
fi
has NEEDS_PERSON
if active; then ok "zoyyad runs on after a wrong answer"; else fail "a wrong answer stopped zoyyad"; fi

say "A code piped to zoyya at a terminal is not taken: zoyyad reads only the terminal"
# zoyya runs in a pseudo-terminal with its standard input from a pipe: no
# prompt is shown, the piped text is never read as an answer, and the stop
# is refused.
expect 6 confirm_in_pty zzzzzz "" bash -c "echo zzzzzz | $zbin service stop -o text"
has NEEDS_PERSON
lacks "zoyyad stopped"
if active; then ok "zoyyad runs on after a piped code"; else fail "a piped code stopped zoyyad"; fi

say "service stop confirmed by a person at a terminal"
if [ "$want_kind" = polkit ]; then
	expect 0 confirm_in_pty @code @walk "$zbin" service stop -o text
	has "AUTHENTICATION COMPLETE"
else
	expect 0 confirm_in_pty @code "" "$zbin" service stop -o text
	has "Type this code on this terminal"
fi
has "zoyyad stopped"
until_ok 20 sh -c "! systemctl is-active --quiet $unit"
if [ "$(prop Result)" = success ]; then ok "the confirmed stop is a clean exit"; else fail "Result is $(prop Result) after the confirmed stop"; fi
expect 0 zoyya service start -o text
until_ok 30 active
pid=$(mainpid)

say "The audit holds every answer of the person tier"
# The rows of service stop, from zoyya audit list: every row, the oldest
# first, kept to those of service stop for the counts below.
expect 0 zoyya audit list --limit 0 -o json
all_rows=$got
got=$(python3 -c "import json,sys; e=json.load(sys.stdin); e['data']['entries']=[r for r in e['data']['entries'] if r['command']=='service stop']; print(json.dumps(e))" <<<"$all_rows")
# Five refusals of three kinds: no check could run (no terminal, a code on
# standard input, a piped code at a terminal), the agent above sudo, the
# wrong answer. Repeats of a kind within a minute fold into one row, so
# three rows when the walk takes under a minute, at most five, and every
# kind has its row; the wrong answer is written with the kind of check
# asked.
refused=$(json "sum(1 for r in e['data']['entries'] if r['outcome']=='NEEDS_PERSON' and 'person-check' in r['args'])")
kinds=$(json "' '.join(sorted(set(r['args'].get('refusal','') for r in e['data']['entries'] if r['outcome']=='NEEDS_PERSON')))")
said_no=$(json "[r['args'].get('person-check') for r in e['data']['entries'] if r['args'].get('refusal')=='said-no']")
if [ "$kinds" = "agent check-not-run said-no" ]; then ok "the refusals are written by kind: $kinds"; else fail "refusal kinds $kinds, want agent check-not-run said-no"; fi
if [ "$said_no" = "['$want_kind']" ]; then ok "the wrong answer is written as the $want_kind check"; else fail "the wrong answer is written as $said_no, want $want_kind"; fi
confirmed=$(json "sum(1 for r in e['data']['entries'] if r['outcome']=='ok' and r['who']=='person' and r['args'].get('person-check')=='$want_kind')")
agents=$(json "sum(1 for r in e['data']['entries'] if r['outcome']=='NEEDS_PERSON' and r['who']=='agent' and r.get('agent_name')=='An AI agent')")
if [ "$refused" -ge 3 ] && [ "$refused" -le 5 ]; then ok "$refused rows hold the 5 refusals of service stop"; else fail "$refused rows of refusals of service stop, want 3 to 5"; fi
if [ "$confirmed" = 1 ]; then ok "the yes is written, by a person, with the $want_kind check"; else fail "$confirmed yeses with the $want_kind check are written, want 1"; fi
if [ "$agents" -ge 1 ]; then ok "the refusal of the agent names it"; else fail "no refusal names the agent"; fi
expect 0 zoyya doctor -o json
if [ "$(json "[c['status'] for c in e['data']['checks'] if c['name']=='audit chain'][0]")" = ok ]; then
	ok "doctor: the audit chain checks with the rows of the person check"
else
	fail "doctor: the audit chain does not check"
fi

say "audit list and audit check, as root, as another account and for an AI agent"
got=$all_rows
last_seq=$(json "e['data']['entries'][-1]['seq']")
check "audit list is every account's to root, the oldest first" \
	[ "$(json "e['data']['accounts']=='all' and [r['seq'] for r in e['data']['entries']]==sorted(r['seq'] for r in e['data']['entries'])")" = True ]
check "audit list holds the retention set earlier in the walk, and outcome rows" \
	[ "$(json "any(r['command']=='config set' and r['args'].get('key')=='retention' for r in e['data']['entries']) and any(r.get('ref') for r in e['data']['entries'])")" = True ]
expect 0 zoyya audit list -o text
has "ROW"
has "service stop"
has "outcome of row"
expect 0 zoyya audit list --who person -o json
check "--who person keeps the person's rows only" [ "$(json "len(e['data']['entries'])>=1 and all(r['who']=='person' for r in e['data']['entries'])")" = True ]
expect 0 zoyya audit list --since 1h --limit 2 -o json
check "--limit 2 shows the newest two and says more" [ "$(json "len(e['data']['entries'])==2 and e['data']['more'] and e['data']['entries'][-1]['seq']>=$last_seq")" = True ]
expect 2 zoyya audit list --who root
has USAGE
expect 0 zoyya audit check -o json
check "audit check walks every row up to the last" [ "$(json "e['data']['rows']>=$last_seq and e['data']['head']['seq']>=$last_seq and e['data']['from']['seq']==0")" = True ]
expect 0 zoyya audit check -o text
has "The record of changes checks"
expect 0 as_user zoyya audit list -o json
check "another account reads its own rows only" \
	[ "$(json "e['data']['accounts']=='own' and all(r['account']=='65534' for r in e['data']['entries'])")" = True ]
expect 0 as_user zoyya audit list -o text
has "Only your account's rows are shown"
expect 0 as_user zoyya audit check -o text
has "The record of changes checks"
# An AI agent above the caller reads while agent-read is on (the default):
# as root, every account's rows.
expect 0 env ZOYYA_AGENT=1 zoyya audit list -o json
check "an agent running as root reads every account's rows" [ "$(json "e['data']['accounts']")" = all ]
# agent-read off tightens: root sets it without the person check. Then an
# agent reads no row, and a person turns it on again.
expect 0 zoyya config set agent-read off -o text
expect 5 env ZOYYA_AGENT=1 zoyya audit list
has SERVICE_DENIED
has "agent-read is off"
expect 5 env ZOYYA_AGENT=1 runuser -u nobody -- zoyya audit list
has "agent-read is off"
expect 0 env ZOYYA_AGENT=1 zoyya audit check -o text
has "The record of changes checks"
expect 0 zoyya audit list -n 1 -o json
check "a caller that is not an agent still reads with agent-read off" [ "$(json "len(e['data']['entries'])")" = 1 ]
if [ "$want_kind" = polkit ]; then
	expect 0 confirm_in_pty @code @walk "$zbin" config set agent-read on -o text
else
	expect 0 confirm_in_pty @code "" "$zbin" config set agent-read on -o text
fi
expect 0 zoyya config get agent-read
has on

say "An AI agent's reads are rows of the audit: who, the command and whose rows, never what it read"
# agent_reads COMMAND: how many read rows of an AI agent for COMMAND the
# audit holds now.
agent_reads() {
	zoyya audit list --who agent --limit 0 -o json |
		python3 -c "import json,sys; e=json.load(sys.stdin); print(sum(1 for r in e['data']['entries'] if r['command']==sys.argv[1] and 'accounts' in r['args']))" "$1"
}
expect 0 zoyya audit list --who agent -o json
check "the agent's audit list above is a row, with accounts all and nothing of what it read" \
	[ "$(json "any(r['command']=='audit list' and r.get('agent_name')=='An AI agent' and r['account']=='0' and r['args']=={'accounts':'all'} and r['outcome']=='ok' for r in e['data']['entries'])")" = True ]
before=$(agent_reads "connection list")
# A follower asks zoyyad every second: four reads or more, one row (two
# when a minute turns between them).
expect 0 timeout --preserve-status -s INT 4 env ZOYYA_AGENT=1 zoyya connection list --follow --find zoyya-walk-secret -n 1 -o json
after=$(agent_reads "connection list")
if [ $((after - before)) -ge 1 ] && [ $((after - before)) -le 2 ]; then ok "a following agent wrote $((after - before)) read row(s)"; else fail "a following agent wrote $((after - before)) read rows, want 1 or 2"; fi
expect 0 zoyya audit list --who agent -o text
lacks "zoyya-walk-secret"
before=$(agent_reads "connection list")
expect 0 zoyya connection list -n 1 -o json
after=$(agent_reads "connection list")
check "a read by a caller that is not an agent writes no row" [ "$after" = "$before" ]

say "Edge: audit check finds a row edited in a copy of the log"
# zoyyad stops; the log is kept as it is, a copy has its first refusal
# turned into a yes, and the copy takes the log's place. zoyyad starts on
# it, and audit check names that row; then the kept log goes back.
expect 0 systemctl stop "$unit"
walkdb=$(mktemp -d)
mkdir -p "$walkdb/keep" "$walkdb/edit"
cp -a /var/lib/zoyya/zoyya.db* "$walkdb/keep/"
cp -a /var/lib/zoyya/zoyya.db* "$walkdb/edit/"
edit_row='
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
seq = db.execute("SELECT min(seq) FROM audit WHERE outcome = ?", ("NEEDS_PERSON",)).fetchone()[0]
db.execute("DROP TRIGGER audit_rows_stay")
db.execute("UPDATE audit SET outcome = ? WHERE seq = ?", ("ok", seq))
db.commit()
db.close()
print(seq)
'
edited=$(python3 -c "$edit_row" "$walkdb/edit/zoyya.db")
ok "row $edited of the copy says ok instead of NEEDS_PERSON"
rm -f /var/lib/zoyya/zoyya.db*
cp -a "$walkdb/edit/zoyya.db" /var/lib/zoyya/zoyya.db
chmod 0600 /var/lib/zoyya/zoyya.db
expect 0 systemctl start "$unit"
until_ok 30 active
expect 2 zoyya audit check
has AUDIT_INVALID
has "does not check from row $edited"
expect 2 zoyya audit list
has AUDIT_INVALID
expect 0 zoyya status -o json
check "status says the log does not check" [ "$(json "e['data']['log']['state']")" = invalid ]
expect 0 systemctl stop "$unit"
rm -f /var/lib/zoyya/zoyya.db*
cp -a "$walkdb/keep/." /var/lib/zoyya/
rm -rf "$walkdb"
expect 0 systemctl start "$unit"
until_ok 30 active
expect 0 zoyya audit check -o text
has "The record of changes checks"
# The stop above came after the agent's follower: the reads it counted and
# wrote in no row are a row of the stop, for root's account.
expect 0 zoyya audit list --who daemon --limit 0 -o json
check "the clean stop wrote the agent's counted reads" \
	[ "$(json "any(r['command']=='agent reads' and r['account']=='0' and int(r['args'].get('folded','0'))>=1 for r in e['data']['entries'])")" = True ]
pid=$(mainpid)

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

# The strict modes cut the machine's new outgoing connections, so they run
# only where the walk owns the whole machine: the VM (ZOYYA_REHEARSE_STRICT=1).
# On the GitHub runner they would cut the runner's own connections.
if [ "${ZOYYA_REHEARSE_STRICT:-}" = 1 ]; then
	say "Strict modes: silent-deny closes, its allow list passes, and every closed state has a way back"
	# A destination that is not loopback, on this machine: 192.0.2.1 on lo.
	expect 0 ip addr add 192.0.2.1/32 dev lo
	python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("192.0.2.1", 8443)); s.listen(64); [s.accept()[0].close() for _ in iter(int, 1)]' &
	strict_listener=$!
	reach() { timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/8443' 2>/dev/null; }
	# The probes read the connect's message; pipefail would take the failed
	# connect for the result, so the message is read into a variable first.
	connect_says() { timeout 3 bash -c "exec 3<>/dev/tcp/$1" 2>&1 || true; }
	refused_now() { local m; m=$(connect_says 192.0.2.1/8443); grep -q "Operation not permitted" <<<"$m"; }
	# loopback: a closed port answers at once, refused by the peer, not by the hook.
	loopback() { local m; m=$(connect_says 127.0.0.1/9); grep -q "Connection refused" <<<"$m"; }
	# say_connects prints how each probe went, for the log.
	say_connects() {
		echo "192.0.2.1: $(timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/8443' 2>&1 | tail -1)"
		echo "127.0.0.1: $(timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>&1 | tail -1)"
		nft list tables 2>&1 | head -5 || true
	}
	until_ok 5 reach
	confirm() {
		if [ "$want_kind" = polkit ]; then confirm_in_pty @code @walk "$zbin" "$@"; else confirm_in_pty @code "" "$zbin" "$@"; fi
	}
	# silent-deny cuts the network for every program: an agent is refused, a person sets it.
	expect 6 env ZOYYA_AGENT=1 zoyya config set mode silent-deny -o text
	has NEEDS_PERSON
	expect 0 confirm config set mode silent-deny -o text
	expect 0 zoyya status -o text
	has "mode     silent-deny (if zoyyad stops, only DNS and localhost pass"
	if reach; then fail "silent-deny let a connection no rule allows pass"; else ok "silent-deny blocks a connection no rule allows"; fi
	expect 0 getent ahosts fedoraproject.org
	ok "a name lookup passes in silent-deny (allow-dns)"
	# zoyyad gone in silent-deny: after 3 seconds the kernel refuses at once.
	expect 0 systemctl stop "$unit"
	sleep 4
	until_ok 5 refused_now
	say_connects
	expect 0 getent ahosts fedoraproject.org
	ok "a name lookup passes while zoyyad is gone in silent-deny"
	if loopback; then ok "loopback passes while zoyyad is gone"; else fail "loopback is refused while zoyyad is gone"; fi
	expect 0 systemctl start "$unit"
	until_ok 30 active
	# The way back by command: a person sets silent-allow.
	expect 0 confirm config set mode silent-allow -o text
	until_ok 5 reach

	say "block-all goes back by itself after 60 seconds unless it is confirmed"
	expect 0 confirm config set mode block-all -o text
	has "60 seconds"
	expect 0 zoyya status -o json
	check "status says block-all waits and the fail action is the one that comes back" \
		[ "$(json "e['data']['mode']=='block-all' and e['data']['fail_action']=='open' and e['data']['waits']['to']=='silent-allow'")" = True ]
	if reach; then fail "block-all let a connection pass"; else ok "block-all blocks"; fi
	# A crash while it waits: the wait starts again, and the network does not stay closed.
	kill -KILL "$(mainpid)"
	until_ok 20 active
	until_ok 30 zoyya status
	expect 0 zoyya status -o json
	check "after a crash block-all waits again" [ "$(json "e['data']['waits']['to']=='silent-allow'")" = True ]
	until_ok 75 sh -c "zoyya status -o json | grep -q '\"mode\": *\"silent-allow\"'"
	until_ok 5 reach
	expect 0 zoyya audit list --who daemon --limit 0 -o json
	check "the rollback is a row by daemon" [ "$(json "any(r['command']=='block-all rollback' for r in e['data']['entries'])")" = True ]
	expect 0 zoyya status -o text
	has ROLLBACK_TIMEOUT

	say "A crash loop up to systemd's start limit in block-all leaves the machine reachable"
	expect 0 confirm config set mode block-all -o text
	for _ in 1 2 3 4 5 6 7; do
		p=$(mainpid)
		if [ "$p" != 0 ]; then kill -KILL "$p"; fi
		sleep 1
	done
	until_ok 20 sh -c "systemctl is-failed --quiet $unit || ! systemctl is-active --quiet $unit"
	expect 0 systemctl show -p NRestarts -p ActiveState -p Result "$unit"
	sleep 4
	until_ok 5 reach
	ok "with zoyyad stopped by the start limit, the fail state of the mode that comes back holds: open"
	expect 0 systemctl reset-failed "$unit"
	expect 0 systemctl start "$unit"
	until_ok 30 active
	until_ok 30 zoyya status
	expect 0 confirm config set mode silent-allow -o text
	until_ok 5 reach

	say "A confirmed block-all stays; a person ends it at the console"
	expect 0 confirm config set mode block-all -o text
	expect 0 confirm config set mode block-all -o text
	expect 0 zoyya status -o json
	check "a confirmed block-all no longer waits and fails closed" \
		[ "$(json "e['data']['mode']=='block-all' and e['data']['fail_action']=='closed' and 'waits' not in e['data']")" = True ]
	sleep 65
	if reach; then
		# What the queue, the table and zoyyad did, for the log.
		date -u +%H:%M:%S
		cat /proc/net/netfilter/nfnetlink_queue 2>&1 || true
		nft list table inet zoyya 2>&1 | head -20 || true
		zoyya status -o json 2>&1 | python3 -c 'import json,sys; d=json.load(sys.stdin).get("data") or {}; print("service", d.get("service"), "mode", d.get("mode"), "fail_action", d.get("fail_action"), "waits", d.get("waits"))' || true
		zoyya doctor -o text 2>&1 | grep -F 'sensor:' | cut -c1-260 || true
		journalctl -u "$unit" -n 40 --no-pager -o short-precise 2>&1 | tail -40 || true
		journalctl -u "$unit" -b --no-pager -o cat 2>&1 | grep -F 'zoyyad: queue:' | tail -20 || true
		fail "a confirmed block-all went back by itself"
	else ok "a confirmed block-all stays"; fi
	# The console way out without zoyyad: remove the pins and the table.
	expect 0 systemctl stop "$unit"
	until_ok 8 refused_now
	say_connects
	check "the stopped block-all keeps its table, which holds" nft list table inet zoyya
	expect 0 rm -r /sys/fs/bpf/zoyya
	if reach; then fail "the table of block-all let a connection pass with the pins gone"; else ok "the table holds block-all with the pins gone"; fi
	expect 0 nft delete table inet zoyya
	until_ok 5 reach
	ok "removing the pin folder and the table opened the network with zoyyad gone"
	expect 0 systemctl start "$unit"
	until_ok 30 active
	expect 0 confirm config set mode silent-allow -o text
	until_ok 5 reach
	kill "$strict_listener" 2>/dev/null
	wait "$strict_listener" 2>/dev/null
	expect 0 ip addr del 192.0.2.1/32 dev lo
	pid=$(mainpid)
fi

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
expect 4 zoyya connection list
has SERVICE_UNREACHABLE
expect 4 zoyya connection show 1
expect 4 zoyya audit list
has SERVICE_UNREACHABLE
expect 4 zoyya audit check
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

say "The candidate pins its programs; a restart attaches its own, then removes the older ones"
# Earlier steps restarted zoyyad, so the number of the generation is not
# known here, only that a restart leaves one layout with one generation,
# newer than the one before. A start that is still pinning its links
# (the archive's `service install` restarts zoyyad just before) shows two
# generations for a moment, so wait for one.
until_ok 30 one_generation
before=$(one_generation)
if [ -n "$before" ]; then ok "one layout with one generation of links ($before)"; else fail "not one layout with one generation: $(ls -R /sys/fs/bpf/zoyya)"; fi
expect 0 systemctl restart "$unit"
until_ok 30 newer_generation "${before:-0}"

say "service uninstall is for a person: refused for a caller with no terminal and for an AI agent, and nothing is removed"
zbin=$(command -v zoyya)
expect 6 zoyya service uninstall
has NEEDS_PERSON
expect 6 zoyya service uninstall --keep-data
expect 6 env ZOYYA_AGENT=1 bash -c "sudo -n $zbin service uninstall --keep-data"
has "could not rule out an AI agent"
expect 0 zoyya service uninstall --dry-run -o text
if active; then ok "zoyyad runs on after the refused uninstall"; else fail "a refused uninstall stopped zoyyad"; fi
if [ -d /var/lib/zoyya ]; then ok "the log is still there"; else fail "a refused uninstall removed the log"; fi

say "service uninstall --keep-data confirmed by a person at a terminal"
if [ "$want_kind" = polkit ]; then
	expect 0 confirm_in_pty @code @walk "$zbin" service uninstall --keep-data -o text
else
	expect 0 confirm_in_pty @code "" "$zbin" service uninstall --keep-data -o text
fi
has "zoyyad is stopped and off the boot"
if active; then fail "zoyyad runs after the confirmed uninstall"; else ok "zoyyad is stopped"; fi
if [ -d /var/lib/zoyya ]; then ok "--keep-data kept the log"; else fail "--keep-data removed the log"; fi
# The pins keep the sensor's programs attached: they go also with --keep-data.
if [ -e /sys/fs/bpf/zoyya ]; then fail "--keep-data left the pins, so the programs stay attached"; else ok "the uninstall removed the pins"; fi

say "Removing the package while zoyyad runs with pins removes the pins"
# The uninstall above took the pins; the package's unit is still there, so
# zoyyad starts again, pins its programs, and the package removal must take
# them with it.
case $kind in
deb | rpm)
	expect 0 systemctl start "$unit"
	until_ok 30 one_generation
	;;
esac

# A crash leaves the queue's table behind; the package removal takes it.
has_table() { nft list table inet zoyya >/dev/null 2>&1; }
if ! command -v nft >/dev/null; then
	case $kind in
	deb) expect 0 apt-get install -y nftables ;;
	rpm) expect 0 dnf install -y nftables ;;
	esac
fi
case $kind in
deb | rpm)
	expect 0 systemctl stop "$unit"
	expect 0 nft add table inet zoyya
	;;
esac

say "Remove what the uninstall leaves"
case $kind in
deb)
	expect 0 apt-get purge -y zoyya
	if [ -e /sys/fs/bpf/zoyya ]; then fail "the package removal left the pins"; else ok "the package removal removed the pins"; fi
	;;
rpm)
	expect 0 dnf --disablerepo='*' remove -y zoyya
	if [ -e /sys/fs/bpf/zoyya ]; then fail "the package removal left the pins"; else ok "the package removal removed the pins"; fi
	# An rpm removal keeps the rules, settings and log, as rpm packages do.
	for p in /etc/zoyya /var/lib/zoyya; do
		if [ -d "$p" ]; then ok "the rpm removal kept $p"; else fail "the rpm removal took $p"; fi
	done
	expect 0 rm -rf /etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya
	;;
archive)
	# The uninstall took the archive's files away; the data stayed.
	for p in /etc/systemd/system/zoyyad.service /usr/local/bin/zoyya /usr/local/libexec/zoyya/zoyyad "$local_policy"; do
		if [ -e "$p" ]; then fail "the uninstall left $p"; else ok "the uninstall removed $p"; fi
	done
	expect 0 rm -rf /etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya
	expect 0 systemctl daemon-reload
	rm -rf "/tmp/zoyya_$prev" "/tmp/zoyya_$cand"
	;;
esac

say "The machine is left as it was found"
expect 0 chmod "$localbin_mode" /usr/local/bin
if [ "$(stat -c %a /usr/local/bin)" = "$localbin_mode" ]; then ok "/usr/local/bin has its mode $localbin_mode again"; else fail "/usr/local/bin is not back to $localbin_mode"; fi
expect 0 chmod "$localshare_mode" /usr/local/share
expect 0 userdel -r "$WALK_USER"
for p in /usr/bin/zoyya /usr/libexec/zoyya /usr/lib/systemd/system/zoyyad.service /etc/systemd/system/zoyyad.service \
	/etc/systemd/system/multi-user.target.wants/zoyyad.service /usr/local/bin/zoyya /usr/local/libexec/zoyya \
	/usr/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy "$local_policy" /usr/share/zoyya \
	/etc/zoyya /var/lib/zoyya /run/zoyya /sys/fs/bpf/zoyya; do
	if [ -e "$p" ]; then fail "$p is left"; else ok "$p is gone"; fi
done
if has_table; then fail "nft table inet zoyya is left"; else ok "nft table inet zoyya is gone"; fi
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
