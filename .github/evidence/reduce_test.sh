#!/usr/bin/env bash
# Hostile inputs for reduce.sh: nothing key-like, no account and no
# user:pass@ may reach its output. Run by evidence.yml before the reduce.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
programs='{"data":{"accounts":"all","groups":[{"key":"/usr/local/go/bin/go","count":5},{"key":"curl -u bob:pw http://x","count":1},
{"key":"/tmp/go-build2306337655/b001/exe/govulncheck","count":2},{"key":"/tmp/go-build99/b002/exe/govulncheck","count":1},{"key":"/tmp/tmp123456/vet","count":1}]}}'
domains='{"data":{"groups":[{"key":"proxy.golang.org","count":4},{"key":"productionresultssa0.blob.core.windows.net","count":1},
{"key":"ghp_abc.evil.example","count":1},{"key":"u:p@x.com","count":1},{"key":"deadbeefcafe1234.evil.example","count":1},
{"key":"a1b2c3d4e5f6g7h8.evil.example","count":1},{"key":"blob.core.windows.net","count":1},{"key":"abcdefghijklmnopqrstuvwxyz.evil.example","count":1}]}}'
rows='{"data":{"connections":[{"program":"/usr/local/go/bin/go","host":"proxy.golang.org","port":443,"direction":"out","account":"secretuser","parents":["bash -c x"]},
{"program":"/usr/bin/curl","host":"deadbeefcafe1234.evil.example","port":443,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"other","port":40001,"direction":"out","account":"1001"},
{"program":"/usr/lib/systemd/systemd-resolved","host":"other","port":51234,"direction":"out","account":"1001"},
{"program":"/usr/local/go/bin/go","host":"127.0.0.53","port":53,"direction":"out","account":"1001"},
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
[ "$(jq -c '[.hosts[].host]' <<<"$out")" = '["blob.core.windows.net","other","productionresultssa0.blob.core.windows.net","proxy.golang.org"]' ] || fail "hosts"
[ "$(jq -c '[.programs[] | [.program, .count]]' <<<"$out")" = '[["/tmp/go-build*/…/govulncheck",3],["/tmp/tmp*/…/vet",1],["/usr/local/go/bin/go",5],["other",1]]' ] || fail "programs"
case $out in *go-build2306337655*) fail "build folder digits kept" ;; esac
"$here/scan.sh" <(echo "$out") >/dev/null || fail "scan"
# "*.blob.core.windows.net" covers a subdomain, not the bare domain.
[ "$(jq -c '.unexpected' <<<"$out")" = '["blob.core.windows.net","other"]' ] || fail "unexpected"
# DNS replies come from random local ports: one row per program, port 53.
[ "$(jq -c '[.host_ports[] | select(.port == 53) | [.program, .host, .count]]' <<<"$out")" = '[["/usr/lib/systemd/systemd-resolved",null,2],["/usr/local/go/bin/go",null,1]]' ] || fail "dns rows"
[ "$(jq '[.host_ports[] | select(.program | endswith("systemd-resolved"))] | length' <<<"$out")" = 1 ] || fail "dns rows: other ports"
# Port 0 and no port join the host's row as null.
[ "$(jq -c '[.host_ports[] | select(.program == "/usr/bin/runner") | [.host, .port, .count]]' <<<"$out")" = '[["productionresultssa0.blob.core.windows.net",null,2]]' ] || fail "port 0 rows"
[ "$(jq '.account_count' <<<"$out")" = 2 ] || fail "account_count"
out=$("$here/reduce.sh" <(echo "$empty") <(echo "$empty") <(echo "$empty") "$here/hosts.txt")
[ "$(jq -c '[.hosts, .unexpected, .account_count]' <<<"$out")" = '[[],[],0]' ] || fail "empty"
echo "reduce_test: ok"
