#!/usr/bin/env bash
# Reduces zoyya's records of one build to what may be public: the program
# path, the host name and port, counts, and the AI-agent mark. No command
# line, no URL, no account, no IP, no parent chain. Used by evidence.yml.
#
#   reduce.sh PROGRAMS.json DOMAINS.json ROWS.json HOSTS.txt >reduced.json
#
# PROGRAMS and DOMAINS are `zoyya connection list --group program|domain -o
# json`, ROWS is `zoyya connection list -o json` over the same window.
set -euo pipefail
[ $# = 4 ] || { echo "usage: reduce.sh PROGRAMS.json DOMAINS.json ROWS.json HOSTS.txt" >&2; exit 2; }
for f in "$@"; do [ -r "$f" ] || { echo "reduce.sh: cannot read $f" >&2; exit 2; }; done

# A program under a temporary build folder (/tmp/go-build2306337655/b001/
# exe/govulncheck) becomes /tmp/go-build*/…/govulncheck: the random digits
# look like a key to the secret scan and say nothing.
#
# A name is kept only when it looks like a path or a host name: anything
# else (spaces, "user:pass@", query text) becomes "other". So does a host
# with a label that looks like a key: longer than 24 characters, 12 or more
# hex digits, or 16 or more characters that mix letters and 4 or more digits.
#
# In host_ports a DNS row to the runner's own resolvers (ip 127.0.0.53,
# 127.0.0.1, 168.63.129.16, 10.0.0.2) becomes one row per program with host null and
# port 53: port 53, or a row of /usr/lib or /lib/systemd/systemd-resolved (full path), whose replies come from random
# local ports. DNS to any other host, and other systemd-resolved traffic (853
# for DNS over TLS), keep their own rows. The resolver is read from ip,
# before the name is reduced: a DNS row has no host name (host ""). Port 0 or no port becomes null.
# NTP: a row of /usr/sbin/chronyd, /usr/sbin/ntpd or systemd-timesyncd
# (/usr/lib or /lib/systemd), full path, to port 123 joins one
# row per program with host "time servers (NTP)" and port 123. The time
# servers are reached by bare address and are expected; an address that only
# that traffic reached is left out of hosts and counted in ntp_servers. Any
# other program on port 123, and those daemons on another port, keep their
# own rows and show in hosts.
# In HOSTS.txt a leading "*." matches one or more subdomain labels, not the
# bare domain; a "#" matches one or more digits.
jq -n \
	--slurpfile p "$1" --slurpfile d "$2" --slurpfile r "$3" \
	--rawfile allow "$4" '
	def path: if type == "string" and test("^/[A-Za-z0-9._+/-]{0,255}$")
		then sub("^/tmp/(?<w>[A-Za-z._-]*[A-Za-z._-])[0-9]+/(.*/)?"; "/tmp/\(.w)*/…/") else "other" end;
	def keylike: length > 24 or test("^[0-9a-fA-F]{12,}$")
		or (length >= 16 and ([scan("[0-9]")] | length) >= 4 and test("[A-Za-z]"));
	def host: if type == "string" and test("^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$")
		and (split(".") | any(keylike) | not) then ascii_downcase else "other" end;
	($allow | split("\n") | map(select(length > 0 and (startswith("#") | not)))) as $ok
	| [$r[0].data.connections[]? | select(.direction == "out")] as $rows
	| def ntp: (.program | type == "string" and IN("/usr/sbin/chronyd", "/usr/sbin/ntpd", "/usr/lib/systemd/systemd-timesyncd", "/lib/systemd/systemd-timesyncd"))
		and ((.port | tonumber? // null) == 123);
	([$rows[] | select(ntp) | .ip, .host] | map(select(type == "string" and length > 0)) | unique) as $ntp_in
	| ([$rows[] | select(ntp | not) | .ip, .host] | map(select(type == "string" and length > 0)) | unique) as $other_in
	| ($ntp_in - $other_in) as $ntp_only
	| {
		account_count: ([$rows[].account] | unique | length),
		more: (($p[0].data.more // false) or ($d[0].data.more // false) or ($r[0].data.more // false)),
		ai_agent_mark: "not recorded in this version",
		programs: [$p[0].data.groups[]? | {program: (.key | path), count}]
			| group_by(.program) | map({program: .[0].program, count: (map(.count) | add)}),
		ntp_servers: ([$d[0].data.groups[]? | select(.key | IN($ntp_only[]))] | length),
		hosts: [$d[0].data.groups[]? | select(.key | IN($ntp_only[]) | not) | {host: (.key | host), count}]
			| group_by(.host) | map({host: .[0].host, count: (map(.count) | add)}),
		host_ports: [$rows[] | (ntp) as $t | {program: (.program | path), ip, host: (.host | host), port: (.port | tonumber? // null)}
			| if .port == 0 then .port = null end
			| if $t then .host = "time servers (NTP)" end
			| if (.ip | IN("127.0.0.53", "127.0.0.1", "168.63.129.16", "10.0.0.2"))
				and (.port == 53 or ((.program | IN("/usr/lib/systemd/systemd-resolved", "/lib/systemd/systemd-resolved")) and (.port == null or .port > 1023)))
				then .host = null | .port = 53 end
			| del(.ip)]
			| group_by([.program, .host, .port]) | map(.[0] + {count: length}),
	}
	| ($ok | map("^" + (ascii_downcase | gsub("\\."; "\\.") | sub("^\\*\\\\\\."; "([a-z0-9-]+\\.)+")
		| gsub("#"; "[0-9]+")) + "$")) as $re
	| .unexpected = [.hosts[].host | select(. as $h | $re | any(. as $r | $h | test($r)) | not)]
'
