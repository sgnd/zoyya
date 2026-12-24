#!/usr/bin/env bash
# The two ways of answering "which program talks to which host" in a build,
# used by compare.yml. Only counts leave this script: no address, no host
# name, no program name, no payload.
#
#   compare.sh tie SYNS.txt DNS.txt SS.txt >capture.json
#   compare.sh measure EVIDENCE.json VERSION LICENCE TOOL_BYTES DATA_BYTES \
#     CONNECTIONS SETUP_S BUILD_S READ_S >zoyya.json
#   compare.sh capture TIE.json TOOLS_JSON TOOL_BYTES DATA_BYTES \
#     SETUP_S BUILD_S READ_S >capture.json
#   compare.sh pkgbytes PKG... (bytes of the files dpkg -L lists)
#   compare.sh table ZOYYA.json CAPTURE.json >table.md
#
# tie does the part of the usual way that a script can do. SYNS.txt is
# `tcpdump -nn -r CAP` with a filter for a SYN without ACK, IPv4 and IPv6;
# only lines marked "Out" and not to loopback count. DNS.txt is `tcpdump -nn -r CAP 'udp
# src port 53'`, whose answers give a name to an address. SS.txt is the
# output of `ss -tnpH` taken once a second during the build. A connection is
# tied to a program when a snapshot shows the same local port and remote
# address and port. One that opened and closed between two snapshots stays
# untied: a person has to find its program another way, or not at all.
set -euo pipefail

usage() { echo "usage: compare.sh tie SYNS.txt DNS.txt SS.txt | measure EVIDENCE.json VERSION LICENCE TOOL_BYTES DATA_BYTES CONNECTIONS SETUP_S BUILD_S READ_S | capture TIE.json TOOLS_JSON TOOL_BYTES DATA_BYTES SETUP_S BUILD_S READ_S | pkgbytes PKG... | table ZOYYA.json CAPTURE.json" >&2; exit 2; }

tie() {
	local f
	for f in "$@"; do [ -r "$f" ] || { echo "compare.sh: cannot read $f" >&2; exit 2; }; done
	# Address and port in tcpdump text are a.b.c.d.port; in ss a.b.c.d:port.
	awk '
		FILENAME == ARGV[1] {
			# Only SYNs the runner sends ("Out"), IPv4 and IPv6, not to
			# loopback.
			if ($0 !~ / Out +IP6? /) next
			for (i = 1; i < NF; i++) if ($i == ">" && $(i - 1) ~ /^[0-9a-fA-F.:]+$/) {
				src = $(i - 1); dst = $(i + 1); sub(/:$/, "", dst)
				sp = src; sub(/.*\./, "", sp)
				dp = dst; sub(/.*\./, "", dp)
				da = dst; sub(/\.[0-9]+$/, "", da)
				if (da ~ /^127\./ || da == "::1") break
				k = sp " " da " " dp
				if (!(k in seen)) { seen[k] = 1; conn[++n] = k; addr[k] = da }
				break
			}
			next
		}
		FILENAME == ARGV[2] {
			# An answer reads "q: A? name. 2/0/0 A 1.2.3.4, A 5.6.7.8 (64)".
			name = ""
			for (i = 1; i < NF; i++) {
				if ($i == "A?" || $i == "AAAA?") name = $(i + 1)
				if (($i == "A" || $i == "AAAA") && name != "") { a = $(i + 1); sub(/[,]$/, "", a); named[a] = 1 }
			}
			next
		}
		{
			# ss -tnpH: state recv send local peer users:(("prog",pid=1,fd=3))
			if (NF < 6) next
			# IPv6 reads [2001:db8::1]:443.
			lp = $4; sub(/.*:/, "", lp)
			pa = $5; pp = pa; sub(/.*:/, "", pp); sub(/:[0-9]+$/, "", pa)
			gsub(/[][]/, "", pa)
			prog = $6; sub(/^users:\(\("/, "", prog); sub(/".*/, "", prog)
			owner[lp " " pa " " pp] = prog
		}
		END {
			for (i = 1; i <= n; i++) {
				k = conn[i]
				if (k in owner) { tied++; progs[owner[k]] = 1 }
				if (addr[k] in named) { withname++; hosts[addr[k]] = 1 } else bare[addr[k]] = 1
			}
			for (p in progs) np++
			for (h in hosts) nh++
			for (h in bare) nb++
			printf "{\"connections\":%d,\"tied_to_program\":%d,\"programs\":%d,\"connections_with_host_name\":%d,\"hosts_named\":%d,\"hosts_bare_address\":%d}\n", n, tied, np, withname, nh, nb
		}
	' "$1" "$2" "$3"
}

# counts NAMES VALUE...: each value must be a whole number; the first that
# is not stops with its name.
counts() {
	local names i=0 n
	read -ra names <<<"$1"
	shift
	for n in "$@"; do
		[[ $n =~ ^[0-9]+$ ]] || { echo "compare.sh: ${names[$i]} is not a whole number: '$n'" >&2; exit 2; }
		i=$((i + 1))
	done
}

# pkgbytes: the same size method for both sides, the regular files each
# package put on disk, links not counted.
pkgbytes() {
	local p f t=0 list
	for p in "$@"; do
		list=$(dpkg -L "$p") || { echo "compare.sh: dpkg -L $p failed" >&2; exit 2; }
		while read -r f; do
			if [ -f "$f" ] && [ ! -L "$f" ]; then t=$((t + $(wc -c <"$f"))); fi
		done <<<"$list"
	done
	echo "$t"
}

# capture writes the capture side, the counts of tie plus the measures.
capture() {
	local tie=$1 tools=$2
	shift 2
	[ -r "$tie" ] || { echo "compare.sh: cannot read $tie" >&2; exit 2; }
	jq -e 'type == "array" and length > 0' <<<"$tools" >/dev/null 2>&1 ||
		{ echo "compare.sh: tools is not a non-empty JSON list: '$tools'" >&2; exit 2; }
	counts "tool_bytes data_bytes setup_seconds build_seconds read_seconds" "$@"
	jq -n --slurpfile t "$tie" --argjson tools "$tools" \
		--argjson tb "$1" --argjson data "$2" \
		--argjson s "$3" --argjson b "$4" --argjson rd "$5" '$t[0] + {
			tools: $tools,
			steps: [
				"sudo apt-get install tcpdump",
				"sudo tcpdump -i any -nn -w build.pcap &",
				"while :; do sudo ss -tnpH; sleep 1; done >ss.txt &",
				"run the build",
				"stop the capture and the snapshots",
				"tcpdump -nn -r build.pcap with a filter for the SYN of each TCP connection, IPv4 and IPv6",
				"tcpdump -nn -r build.pcap udp src port 53, for the DNS answers",
				"match each connection to an ss line by local port and peer",
				"match each address to a DNS answer",
				"find the program of each connection no snapshot caught"],
			setup_seconds: $s, build_seconds: $b, read_seconds: $rd,
			tool_bytes: $tb, data_bytes: $data,
			agent: "no: a capture and ss carry no AI-agent mark",
			know: [
				"admin rights and which interfaces to capture on",
				"BPF filter syntax for the first packet of a TCP connection and for DNS answers",
				"how to read tcpdump and ss text",
				"that ss only sees connections open at the moment it runs",
				"that a capture holds payloads and must not be shared"],
			not_replaced: [
				"deep packet inspection and payload content",
				"timing of single packets",
				"a file that a protocol analyser opens"]
		}'
}

# measure writes the zoyya side of the table. Every count must be a whole
# number and every text must be set: an empty value from the step that
# measured it stops here with its name, not as a jq error.
measure() {
	local ev=$1 v=$2 l=$3 n
	shift 3
	[ -r "$ev" ] || { echo "compare.sh: cannot read $ev" >&2; exit 2; }
	[ -n "$v" ] || { echo "compare.sh: version is empty" >&2; exit 2; }
	[ -n "$l" ] || { echo "compare.sh: licence is empty" >&2; exit 2; }
	counts "tool_bytes data_bytes connections setup_seconds build_seconds read_seconds" "$@"
	jq -n --slurpfile e "$ev" --arg v "$v" --arg l "$l" \
		--argjson tb "$1" --argjson db "$2" --argjson tcp "$3" \
		--argjson s "$4" --argjson b "$5" --argjson rd "$6" '{
			tools: [{name: "zoyya", version: $v, licence: $l}],
			steps: [
				"sudo apt-get install ./zoyya_<version>_amd64.deb",
				"sudo zoyya service install",
				"run the build",
				"sudo zoyya connection list --since <start> --group program",
				"sudo zoyya connection list --since <start> --group domain"],
			setup_seconds: $s, build_seconds: $b, read_seconds: $rd,
			tool_bytes: $tb, data_bytes: $db,
			connections: $tcp,
			programs: ($e[0].programs | length), hosts: ($e[0].hosts | length),
			agent: "no: this release keeps no AI-agent mark on a connection",
			know: [
				"how to install a .deb package with admin rights",
				"the zoyya commands connection list, --since and --group"],
			not_replaced: [
				"deep packet inspection: zoyya keeps no payload",
				"timing of single packets",
				"a capture file that a protocol analyser opens"]
		}'
}

table() {
	local f
	for f in "$@"; do [ -r "$f" ] || { echo "compare.sh: cannot read $f" >&2; exit 2; }; done
	jq -rn --slurpfile z "$1" --slurpfile c "$2" '
		($z[0]) as $z | ($c[0]) as $c
		| def mib: . / 1048576 * 10 | round / 10 | tostring + " MiB";
		def min: . / 60 * 10 | round / 10 | tostring + " min";
		def tools: map("\(.name) \(.version) (\(.licence))") | join(", ");
		def list: map("- " + .) | join("<br>");
		def row(a; b; c): "| \(a) | \(b) | \(c) |";
		"| | zoyya | Packet capture read by hand |",
		"|---|---|---|",
		row("Tools, as the runner printed them"; $z.tools | tools; $c.tools | tools),
		row("Steps a person types"; $z.steps | length; $c.steps | length),
		row("Setup: install and start, before the build"; $z.setup_seconds | min; $c.setup_seconds | min),
		row("Build and test, the same span on both sides"; $z.build_seconds | min; $c.build_seconds | min),
		row("Reading the answer after the build, scripted part only"; $z.read_seconds | min; $c.read_seconds | min),
		row("Size of the tools on disk: the files dpkg -L lists for the packages under Tools"; $z.tool_bytes | mib; $c.tool_bytes | mib),
		row("Size of the data they keep"; $z.data_bytes | mib; $c.data_bytes | mib),
		row("What is counted"; "rows zoyya records with direction out and protocol tcp, IPv4 and IPv6, not to loopback";
			"SYN without ACK sent by the runner (tcpdump \"Out\"), IPv4 and IPv6, not to loopback; a repeated SYN counts once"),
		row("Outgoing TCP connections seen"; $z.connections; $c.connections),
		row("Names the program"; "yes, by full path (\($z.programs) programs)";
			"by command name, for \($c.tied_to_program) of \($c.connections) connections (\($c.programs) programs); the rest needs a person"),
		row("Names the host"; "yes (\($z.hosts) hosts)";
			"for \($c.connections_with_host_name) of \($c.connections) connections, from DNS answers in the capture; \($c.hosts_bare_address) addresses stay bare"),
		row("Names the AI agent"; $z.agent; $c.agent),
		row("What a person must know beforehand"; $z.know | list; $c.know | list),
		row("The steps"; $z.steps | list; $c.steps | list),
		row("What it does not replace"; $z.not_replaced | list; $c.not_replaced | list),
		row("Also used, not measured here"; "connect-event tools that also name the program: auditd with a connect rule, bpftrace, bcc tcpconnect"; "")
	'
}

[ $# -ge 1 ] || usage
cmd=$1; shift
case $cmd in
tie) [ $# = 3 ] || usage; tie "$@" ;;
measure) [ $# = 9 ] || usage; measure "$@" ;;
capture) [ $# = 7 ] || usage; capture "$@" ;;
pkgbytes) [ $# -ge 1 ] || usage; pkgbytes "$@" ;;
table) [ $# = 2 ] || usage; table "$@" ;;
*) usage ;;
esac
