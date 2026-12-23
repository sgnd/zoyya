#!/usr/bin/env bash
# Hostile inputs for reduce.sh: nothing key-like, no account and no
# user:pass@ may reach its output. Run by evidence.yml before the reduce.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
programs='{"data":{"accounts":"all","groups":[{"key":"/usr/local/go/bin/go","count":5},{"key":"curl -u bob:pw http://x","count":1},
{"key":"/tmp/go-build2306337655/b001/exe/govulncheck","count":2},{"key":"/tmp/go-build99/b002/exe/govulncheck","count":1},{"key":"/tmp/tmp123456/vet","count":1}]}}'
domains='{"data":{"groups":[{"key":"proxy.golang.org","count":4},{"key":"productionresultssa0.blob.core.windows.net","count":1},
{"key":"ghp_abc.evil.example","count":1},{"key":"u:p@x.com","count":1},{"key":"deadbeefcafe1234.evil.example","count":1},
{"key":"a1b2c3d4e5f6g7h8.evil.example","count":1},{"key":"blob.core.windows.net","count":1},
{"key":"evilstore.blob.core.windows.net","count":1},{"key":"productionresultssa1.blob.core.windows.net","count":1},
{"key":"productionresultssa12.blob.core.windows.net","count":1},{"key":"productionresultssaevil.blob.core.windows.net","count":1},
{"key":"productionresultssa1x.blob.core.windows.net","count":1},{"key":"abcdefghijklmnopqrstuvwxyz.evil.example","count":1}]}}'
rows='{"data":{"connections":[{"program":"/usr/local/go/bin/go","host":"proxy.golang.org","port":443,"direction":"out","account":"secretuser","parents":["bash -c x"]},
{"program":"/usr/bin/curl","host":"deadbeefcafe1234.evil.example","port":443,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"","host_source":"unknown","ip":"127.0.0.53","port":40001,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"","host_source":"unknown","ip":"168.63.129.16","port":51234,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"","host_source":"unknown","ip":"1.1.1.1","port":853,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"","host_source":"unknown","ip":"168.63.129.16","port":853,"direction":"out","account":"1001"},
{"program":"/usr/bin/curl","host":"","host_source":"unknown","ip":"8.8.8.8","port":53,"direction":"out","account":"1001"},
{"program":"/usr/local/go/bin/go","host":"","host_source":"unknown","ip":"127.0.0.53","port":53,"direction":"out","account":"1001"},
{"program":"/usr/bin/runner","host":"productionresultssa0.blob.core.windows.net","port":0,"direction":"out","account":"1001"},
{"program":"/usr/bin/runner","host":"productionresultssa0.blob.core.windows.net","direction":"out","account":"1001"}]}}'
empty='{"data":{}}'

out=$("$here/reduce.sh" <(echo "$programs") <(echo "$domains") <(echo "$rows") "$here/hosts.txt")
fail() {
	echo "reduce_test: $*" >&2
	echo "$out" >&2
	exit 1
}
for bad in secretuser 1001 bob ghp_ 'u:p@' deadbeef a1b2c3 abcdefghijklmnop '"accounts"' 'bash -c'; do
	case $out in *"$bad"*) fail "output holds $bad" ;; esac
done
[ "$(jq -c '[.hosts[].host]' <<<"$out")" = '["blob.core.windows.net","evilstore.blob.core.windows.net","other","productionresultssa0.blob.core.windows.net","productionresultssa1.blob.core.windows.net","productionresultssa12.blob.core.windows.net","productionresultssa1x.blob.core.windows.net","productionresultssaevil.blob.core.windows.net","proxy.golang.org"]' ] || fail "hosts"
[ "$(jq -c '[.programs[] | [.program, .count]]' <<<"$out")" = '[["/tmp/go-build*/…/govulncheck",3],["/tmp/tmp*/…/vet",1],["/usr/local/go/bin/go",5],["other",1]]' ] || fail "programs"
case $out in *go-build2306337655*) fail "build folder digits kept" ;; esac
"$here/scan.sh" <(echo "$out") >/dev/null || fail "scan"
# Only the runner's own result-storage accounts are expected, not any blob
# account and not the bare domain.
[ "$(jq -c '.unexpected' <<<"$out")" = '["blob.core.windows.net","evilstore.blob.core.windows.net","other","productionresultssa1x.blob.core.windows.net","productionresultssaevil.blob.core.windows.net"]' ] || fail "unexpected"
# The rows below follow api.ConnectionRow: a DNS row has no host name
# (host "", host_source "unknown") and the resolver in ip.
# DNS replies come from random local ports: one row per program, port 53.
[ "$(jq -c '[.host_ports[] | select(.port == 53 and .host == null) | [.program, .host, .count]]' <<<"$out")" = '[["/usr/lib/systemd/systemd-resolved",null,2],["/usr/local/go/bin/go",null,1]]' ] || fail "dns rows"
# DNS to an outside server and DNS over TLS keep their own rows, without
# the IP: a row with no host name shows host "other".
[ "$(jq -c '[.host_ports[] | select(.host == "other" and .port != 443) | [.program, .port]]' <<<"$out")" = '[["/usr/bin/curl",53],["/usr/lib/systemd/systemd-resolved",853]]' ] || fail "outside dns"
[ "$(jq -c '[.host_ports[] | select(.program == "/usr/lib/systemd/systemd-resolved" and .port == 853) | .count] | add' <<<"$out")" = 2 ] || fail "dns over tls to the runner resolver keeps port 853"
case $out in *8.8.8.8* | *1.1.1.1* | *127.0.0.53*) fail "output holds an IP" ;; esac
# Port 0 and no port join the host's row as null.
[ "$(jq -c '[.host_ports[] | select(.program == "/usr/bin/runner") | [.host, .port, .count]]' <<<"$out")" = '[["productionresultssa0.blob.core.windows.net",null,2]]' ] || fail "port 0 rows"
[ "$(jq '.account_count' <<<"$out")" = 2 ] || fail "account_count"
out=$("$here/reduce.sh" <(echo "$empty") <(echo "$empty") <(echo "$empty") "$here/hosts.txt")
[ "$(jq -c '[.hosts, .unexpected, .account_count]' <<<"$out")" = '[[],[],0]' ] || fail "empty"
# The second runner image: resolver 10.0.0.2, time source 169.254.169.123,
# and chronyd's NTP to public time servers by bare address.
ntp_domains='{"data":{"groups":[{"key":"203.0.113.5","count":1},{"key":"169.254.169.123","count":2},{"key":"10.0.0.2","count":1},
{"key":"198.51.100.7","count":1},{"key":"198.51.100.8","count":1},{"key":"192.0.2.9","count":1},{"key":"203.0.113.6","count":2}]}}'
ntp_rows='{"data":{"connections":[{"program":"/usr/sbin/chronyd","host":"","host_source":"unknown","ip":"203.0.113.5","port":123,"direction":"out","account":"1001"},
{"program":"/usr/sbin/chronyd","host":"","host_source":"unknown","ip":"169.254.169.123","port":123,"direction":"out","account":"1001"},
{"program":"/usr/sbin/chronyd","host":"","host_source":"unknown","ip":"169.254.169.123","port":123,"direction":"out","account":"1001"},
{"program":"/usr/sbin/chronyd","host":"","host_source":"unknown","ip":"203.0.113.6","port":123,"direction":"out","account":"1001"},
{"program":"/usr/bin/curl","host":"","host_source":"unknown","ip":"203.0.113.6","port":443,"direction":"out","account":"1001"},
{"program":"/tmp/x/chronyd","host":"","host_source":"unknown","ip":"198.51.100.8","port":123,"direction":"out","account":"1001"},
{"program":"/tmp/x/systemd-resolved","host":"","host_source":"unknown","ip":"127.0.0.53","port":40001,"direction":"out","account":"1001"},
{"program":"/usr/bin/evil","host":"","host_source":"unknown","ip":"198.51.100.7","port":123,"direction":"out","account":"1001"},
{"program":"/usr/sbin/chronyd","host":"","host_source":"unknown","ip":"192.0.2.9","port":4460,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"","host_source":"unknown","ip":"10.0.0.2","port":53,"direction":"out","account":"1001"}]}}'
out=$("$here/reduce.sh" <(echo "$empty") <(echo "$ntp_domains") <(echo "$ntp_rows") "$here/hosts.txt")
# chronyd on port 123: one row, its servers expected and counted.
[ "$(jq -c '[.host_ports[] | select(.host == "time servers (NTP)") | [.program, .port, .count]]' <<<"$out")" = '[["/usr/sbin/chronyd",123,4]]' ] || fail "ntp row"
[ "$(jq '.ntp_servers' <<<"$out")" = 2 ] || fail "ntp_servers"
# Another program on 123, chronyd on another port, and a time server that
# other traffic also reached still show.
[ "$(jq -c '.unexpected' <<<"$out")" = '["192.0.2.9","198.51.100.7","198.51.100.8","203.0.113.6"]' ] || fail "ntp unexpected"
[ "$(jq -c '[.host_ports[] | select(.program == "/usr/bin/evil" or .port == 4460) | [.program, .host, .port]]' <<<"$out")" = '[["/usr/bin/evil","other",123],["/usr/sbin/chronyd","other",4460]]' ] || fail "ntp other rows"
# A fake chronyd or systemd-resolved outside the system folders is not grouped.
[ "$(jq -c '[.host_ports[] | select(.program | startswith("/tmp/")) | [.program, .host, .port]]' <<<"$out")" = '[["/tmp/x/chronyd","other",123],["/tmp/x/systemd-resolved","other",40001]]' ] || fail "fake daemons"
# DNS to the second image's resolver joins the DNS row.
[ "$(jq -c '[.host_ports[] | select(.port == 53) | [.program, .host]]' <<<"$out")" = '[["/usr/lib/systemd/systemd-resolved",null]]' ] || fail "second resolver"
echo "reduce_test: ok"
