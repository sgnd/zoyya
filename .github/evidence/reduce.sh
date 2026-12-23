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

# A name is kept only when it looks like a path or a host name: anything
# else (spaces, "user:pass@", query text) becomes "other".
jq -n \
	--slurpfile p "$1" --slurpfile d "$2" --slurpfile r "$3" \
	--rawfile allow "$4" '
	def path: if type == "string" and test("^/[A-Za-z0-9._+/-]{0,255}$") then . else "other" end;
	def host: if type == "string" and test("^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$") then ascii_downcase else "other" end;
	($allow | split("\n") | map(select(length > 0 and (startswith("#") | not)))) as $ok
	| [$r[0].data.connections[]? | select(.direction == "out")] as $rows
	| {
		accounts: ($p[0].data.accounts // "unknown"),
		more: (($p[0].data.more // false) or ($d[0].data.more // false) or ($r[0].data.more // false)),
		# The connection rows of this version carry no AI-agent mark; the
		# field stays so a later version can fill it.
		ai_agent_mark: "not recorded by this version",
		programs: [$p[0].data.groups[]? | {program: (.key | path), count}]
			| group_by(.program) | map({program: .[0].program, count: (map(.count) | add)}),
		hosts: [$d[0].data.groups[]? | {host: (.key | host), count}]
			| group_by(.host) | map({host: .[0].host, count: (map(.count) | add)}),
		host_ports: [$rows[] | {program: (.program | path), host: (.host | host), port: (.port | tonumber? // 0)}]
			| group_by([.program, .host, .port]) | map(.[0] + {count: length}),
	}
	| .unexpected = ([.hosts[].host] - $ok)
'
