#!/usr/bin/env bash
# Tests of compare.sh tie on made-up tcpdump and ss text: one connection
# seen by ss, one that closed between two snapshots, one repeated SYN, one
# address with a DNS answer and one without, an IPv6 connection tied by ss
# and named by an AAAA answer, an incoming SYN and a SYN to loopback (both
# not counted). Then compare.sh measure on sample values, each one also
# empty and not a number; the same for capture;
# pkgbytes with a stand-in dpkg.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

cat >"$t/syns.txt" <<'EOF'
10:00:00.000001 eth0  Out IP 10.1.0.5.40000 > 192.0.2.10.443: Flags [S], seq 1, win 64240, length 0
10:00:01.000001 eth0  Out IP 10.1.0.5.40000 > 192.0.2.10.443: Flags [S], seq 1, win 64240, length 0
10:00:02.000001 eth0  Out IP 10.1.0.5.40001 > 198.51.100.7.80: Flags [S], seq 1, win 64240, length 0
10:00:03.000001 eth0  Out IP6 2001:db8::5.40002 > 2001:db8::9.443: Flags [S], seq 1, win 64800, length 0
10:00:04.000001 eth0  In  IP 203.0.113.4.50000 > 10.1.0.5.22: Flags [S], seq 1, win 64240, length 0
10:00:05.000001 lo    Out IP 127.0.0.1.40003 > 127.0.0.1.8080: Flags [S], seq 1, win 65495, length 0
EOF
cat >"$t/dns.txt" <<'EOF'
10:00:00.000000 lo    In  IP 127.0.0.53.53 > 127.0.0.1.50000: 1234 2/0/0 A? example.org. 1/0/0 A 192.0.2.10 (45)
10:00:00.000000 eth0  In  IP 10.1.0.1.53 > 10.1.0.5.50001: 99 q: A? example.org. 1/0/0 A 192.0.2.10, A 192.0.2.11 (61)
10:00:00.000000 eth0  In  IP 10.1.0.1.53 > 10.1.0.5.50002: 98 1/0/0 AAAA? example.net. 1/0/0 AAAA 2001:db8::9 (73)
EOF
cat >"$t/ss.txt" <<'EOF'
ESTAB 0 0 10.1.0.5:40000 192.0.2.10:443 users:(("go",pid=10,fd=7))
ESTAB 0 0 10.1.0.5:40000 192.0.2.10:443 users:(("go",pid=10,fd=7))
ESTAB 0 0 [2001:db8::5]:40002 [2001:db8::9]:443 users:(("curl",pid=11,fd=5))
ESTAB 0 0 127.0.0.1:40003 127.0.0.1:8080 users:(("x",pid=12,fd=5))
short
EOF

got=$("$here/compare.sh" tie "$t/syns.txt" "$t/dns.txt" "$t/ss.txt")
want='{"connections":3,"tied_to_program":2,"programs":2,"connections_with_host_name":2,"hosts_named":2,"hosts_bare_address":1}'
[ "$got" = "$want" ] || { echo "tie: got $got, want $want" >&2; exit 1; }

if "$here/compare.sh" tie "$t/none" "$t/dns.txt" "$t/ss.txt" 2>/dev/null; then
	echo "tie: a missing file must fail" >&2; exit 1
fi
# measure: the zoyya side, from sample values.
echo '{"programs":["a","b"],"hosts":["h"]}' >"$t/ev.json"
m() { "$here/compare.sh" measure "$t/ev.json" "$@"; }
got=$(m 0.1.2 AGPL-3.0 2048 4096 7 9 121 0 | jq -c '[.tools[0].version, .tools[0].licence, .tool_bytes,
	.data_bytes, .connections, .setup_seconds, .build_seconds, .read_seconds, .programs, .hosts]')
want='["0.1.2","AGPL-3.0",2048,4096,7,9,121,0,2,1]'
[ "$got" = "$want" ] || { echo "measure: got $got, want $want" >&2; exit 1; }

# Each value empty or not a number must fail and name the value.
ok=(0.1.2 AGPL-3.0 2048 4096 7 9 121 0)
names=(version licence tool_bytes data_bytes connections setup_seconds build_seconds read_seconds)
for i in "${!ok[@]}"; do
	for bad in "" "4.0K"; do
		[ "$bad" = "4.0K" ] && [ "$i" -lt 2 ] && continue
		args=("${ok[@]}"); args[i]=$bad
		if err=$(m "${args[@]}" 2>&1 >/dev/null); then
			echo "measure: ${names[i]}='$bad' must fail" >&2; exit 1
		fi
		case $err in *"${names[i]}"*) ;; *) echo "measure: ${names[i]}='$bad' gave: $err" >&2; exit 1 ;; esac
	done
done
if "$here/compare.sh" measure "$t/none" "${ok[@]}" 2>/dev/null; then
	echo "measure: a missing evidence file must fail" >&2; exit 1
fi
if "$here/compare.sh" measure "$t/ev.json" "${ok[@]:0:7}" 2>/dev/null; then
	echo "measure: a missing value must fail" >&2; exit 1
fi
# capture: the capture side, from sample values.
echo '{"connections":3}' >"$t/tie.json"
tools='[{"name":"tcpdump","version":"4.99","licence":"BSD"}]'
c() { "$here/compare.sh" capture "$t/tie.json" "$@"; }
got=$(c "$tools" 100 200 1 2 3 | jq -c '[.connections, .tools[0].name, .tool_bytes, .data_bytes,
	.setup_seconds, .build_seconds, .read_seconds]')
want='[3,"tcpdump",100,200,1,2,3]'
[ "$got" = "$want" ] || { echo "capture: got $got, want $want" >&2; exit 1; }
cok=("$tools" 100 200 1 2 3)
cnames=(tools tool_bytes data_bytes setup_seconds build_seconds read_seconds)
for i in "${!cok[@]}"; do
	for bad in "" "4.0K"; do
		args=("${cok[@]}"); args[i]=$bad
		if err=$(c "${args[@]}" 2>&1 >/dev/null); then
			echo "capture: ${cnames[i]}='$bad' must fail" >&2; exit 1
		fi
		case $err in *"${cnames[i]}"*) ;; *) echo "capture: ${cnames[i]}='$bad' gave: $err" >&2; exit 1 ;; esac
	done
done
if "$here/compare.sh" capture "$t/none" "${cok[@]}" 2>/dev/null; then
	echo "capture: a missing tie file must fail" >&2; exit 1
fi

# pkgbytes: a stand-in dpkg lists a file, a folder, a link and a gone file.
mkdir -p "$t/bin" "$t/pkg/dir"
printf 'abc' >"$t/pkg/a"; printf '12345' >"$t/pkg/b"; ln -s a "$t/pkg/l"
cat >"$t/bin/dpkg" <<EOF
#!/bin/sh
case \$2 in
p1) printf '%s\n' "$t/pkg/dir" "$t/pkg/a" "$t/pkg/l" "$t/pkg/gone" ;;
p2) echo "$t/pkg/b" ;;
*) exit 1 ;;
esac
EOF
chmod +x "$t/bin/dpkg"
got=$(PATH="$t/bin:$PATH" "$here/compare.sh" pkgbytes p1 p2)
[ "$got" = 8 ] || { echo "pkgbytes: got $got, want 8" >&2; exit 1; }
if PATH="$t/bin:$PATH" "$here/compare.sh" pkgbytes nope 2>/dev/null; then
	echo "pkgbytes: an unknown package must fail" >&2; exit 1
fi
echo "compare_test: ok"
