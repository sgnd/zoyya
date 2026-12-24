#!/usr/bin/env bash
# Numbers of overhead.yml: the same build and test timed without and with
# zoyyad on one runner.
#
#   overhead.sh summary TIMES CPU_NS PEAK_BYTES   JSON on stdout
#   overhead.sh table SUMMARY_JSON                Markdown on stdout
#
# TIMES has one line per run: "without SECONDS" or "with SECONDS". The
# median and the spread (max - min) are taken per side; the difference is
# (median with - median without) / median without, in percent. CPU_NS and
# PEAK_BYTES are zoyyad's CPU time over all runs with it and its highest
# memory peak; each may be empty when systemd did not report it.
set -euo pipefail
usage() { echo "usage: overhead.sh summary TIMES CPU_NS PEAK_BYTES | table SUMMARY_JSON" >&2; exit 2; }
num='^[0-9]+(\.[0-9]+)?$'
int='^[0-9]+$'

summary() {
	[ -r "$1" ] || usage
	local cpu=$2 peak=$3 side t rest
	{ [ -z "$cpu" ] || [[ $cpu =~ $int ]]; } || { echo "CPU_NS is not a whole number" >&2; exit 1; }
	{ [ -z "$peak" ] || [[ $peak =~ $int ]]; } || { echo "PEAK_BYTES is not a whole number" >&2; exit 1; }
	while read -r side t rest; do
		[ -z "$side" ] && continue
		if ! { { [ "$side" = without ] || [ "$side" = with ]; } && [[ ${t:-} =~ $num ]] && [ -z "$rest" ]; }; then
			echo "bad line in TIMES: $side ${t:-}" >&2
			exit 1
		fi
	done <"$1"
	jq -nR --arg cpu "$cpu" --arg peak "$peak" '
		[inputs | select(length > 0) | split(" ") | {side: .[0], t: (.[1] | tonumber)}] as $runs
		| def stats($s): [$runs[] | select(.side == $s) | .t] | sort as $v | ($v | length) as $n
			| if $n == 0 then error("no runs \($s) zoyyad") else
			{runs: $n,
			 median: (if $n % 2 == 1 then $v[($n - 1) / 2] else ($v[$n / 2 - 1] + $v[$n / 2]) / 2 end),
			 min: $v[0], max: $v[-1], spread: ($v[-1] - $v[0])} end;
		stats("without") as $a | stats("with") as $b
		| {without: $a, with: $b,
		   difference_percent: (if $a.median == 0 then null
			else ((($b.median - $a.median) / $a.median * 1000 | round) / 10) end),
		   zoyyad_cpu_seconds: (if $cpu == "" then null else (($cpu | tonumber) / 1e7 | round) / 100 end),
		   zoyyad_peak_mib: (if $peak == "" then null else (($peak | tonumber) / 1048576 * 10 | round) / 10 end)}
	' <"$1"
}

table() {
	[ -r "$1" ] || usage
	jq -r '
		def s($unit): if . == null then "not reported" else "\(.) \($unit)" end;
		"| Side | Runs | Median (s) | Min (s) | Max (s) | Spread (s) |",
		"|---|---|---|---|---|---|",
		(["without", "with"][] as $k | .[$k] |
			"| \($k) zoyyad | \(.runs) | \(.median) | \(.min) | \(.max) | \(.spread) |"),
		"",
		"| Measure | Value |",
		"|---|---|",
		"| Difference of the medians | \(.difference_percent | s("%")) |",
		"| zoyyad CPU time over the runs with it | \(.zoyyad_cpu_seconds | s("s")) |",
		"| zoyyad peak memory | \(.zoyyad_peak_mib | s("MiB")) |"
	' "$1"
}

[ $# -ge 1 ] || usage
cmd=$1
shift
case $cmd in
summary) [ $# = 3 ] || usage; summary "$@" ;;
table) [ $# = 1 ] || usage; table "$1" ;;
*) usage ;;
esac
