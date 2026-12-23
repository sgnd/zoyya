#!/usr/bin/env bash
# Tests of compare.sh tie on made-up tcpdump and ss text: one connection
# seen by ss, one that closed between two snapshots, one repeated SYN, one
# address with a DNS answer and one without.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

cat >"$t/syns.txt" <<'EOF'
10:00:00.000001 eth0  Out IP 10.1.0.5.40000 > 192.0.2.10.443: Flags [S], seq 1, win 64240, length 0
10:00:01.000001 eth0  Out IP 10.1.0.5.40000 > 192.0.2.10.443: Flags [S], seq 1, win 64240, length 0
10:00:02.000001 eth0  Out IP 10.1.0.5.40001 > 198.51.100.7.80: Flags [S], seq 1, win 64240, length 0
EOF
cat >"$t/dns.txt" <<'EOF'
10:00:00.000000 lo    In  IP 127.0.0.53.53 > 127.0.0.1.50000: 1234 2/0/0 A? example.org. 1/0/0 A 192.0.2.10 (45)
10:00:00.000000 eth0  In  IP 10.1.0.1.53 > 10.1.0.5.50001: 99 q: A? example.org. 1/0/0 A 192.0.2.10, A 192.0.2.11 (61)
EOF
cat >"$t/ss.txt" <<'EOF'
ESTAB 0 0 10.1.0.5:40000 192.0.2.10:443 users:(("go",pid=10,fd=7))
ESTAB 0 0 10.1.0.5:40000 192.0.2.10:443 users:(("go",pid=10,fd=7))
short
EOF

got=$("$here/compare.sh" tie "$t/syns.txt" "$t/dns.txt" "$t/ss.txt")
want='{"connections":2,"tied_to_program":1,"programs":1,"connections_with_host_name":1,"hosts_named":1,"hosts_bare_address":1}'
[ "$got" = "$want" ] || { echo "tie: got $got, want $want" >&2; exit 1; }

if "$here/compare.sh" tie "$t/none" "$t/dns.txt" "$t/ss.txt" 2>/dev/null; then
	echo "tie: a missing file must fail" >&2; exit 1
fi
echo "compare_test: ok"
