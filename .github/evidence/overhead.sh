#!/usr/bin/env bash
# Numbers of overhead.yml: the same build and test timed without and with
# zoyyad on one runner.
#
#   overhead.sh summary TIMES CPU_NS RSS_KB FILE_BYTES STARTUP_S   JSON on stdout
#   overhead.sh table SUMMARY_JSON                               Markdown on stdout
#
# TIMES has one line per run, in run order: "without SECONDS" or "with
# SECONDS". Per side: median, min, max, spread (max - min) and IQR (third
# quartile - first, linear between ranks). The difference is median with -
# median without, in seconds and in percent of median without. The noise is
# the larger IQR of the two sides; a difference no larger than the noise is
# "no measurable cost".
# CPU_NS: zoyyad's CPU time over the runs with it. RSS_KB: zoyyad's resident
# memory high-water mark (VmHWM), which leaves out the page cache.
# FILE_BYTES: page cache charged to zoyyad's cgroup, shown apart. STARTUP_S:
# seconds from service start to a ready `zoyya status`. Each may be empty
# when the runner did not report it.
set -euo pipefail
usage() { echo "usage: overhead.sh summary TIMES CPU_NS RSS_KB FILE_BYTES STARTUP_S | table SUMMARY_JSON" >&2; exit 2; }
num='^[0-9]+(\.[0-9]+)?$'
int='^[0-9]+$'

summary() {
	[ -r "$1" ] || usage
	local side t rest
	for v in "$2" "$3" "$4"; do
		{ [ -z "$v" ] || [[ $v =~ $int ]]; } || { echo "CPU_NS, RSS_KB and FILE_BYTES must be whole numbers" >&2; exit 1; }
	done
	{ [ -z "$5" ] || [[ $5 =~ $num ]]; } || { echo "STARTUP_S is not a number" >&2; exit 1; }
	while read -r side t rest; do
		[ -z "$side" ] && continue
		if ! { { [ "$side" = without ] || [ "$side" = with ]; } && [[ ${t:-} =~ $num ]] && [ -z "$rest" ]; }; then
			echo "bad line in TIMES: $side ${t:-}" >&2
			exit 1
		fi
	done <"$1"
	jq -nR --arg cpu "$2" --arg rss "$3" --arg file "$4" --arg up "$5" '
		def r2: . * 100 | round / 100;
		def opt(f): if . == "" then null else (tonumber | f) end;
		def q($v; $p): ($v | length) as $n | (($n - 1) * $p) as $h | ($h | floor) as $lo
			| if $lo + 1 >= $n then $v[$lo] else $v[$lo] + ($h - $lo) * ($v[$lo + 1] - $v[$lo]) end;
		[inputs | select(length > 0) | split(" ") | {side: .[0], t: (.[1] | tonumber)}] as $runs
		| def stats($s): [$runs[] | select(.side == $s) | .t] | sort as $v | ($v | length) as $n
			| if $n == 0 then error("no runs \($s) zoyyad") else
			{runs: $n, median: (q($v; 0.5) | r2), min: $v[0], max: $v[-1],
			 spread: ($v[-1] - $v[0] | r2), iqr: (q($v; 0.75) - q($v; 0.25) | r2)} end;
		stats("without") as $a | stats("with") as $b
		| ($b.median - $a.median | r2) as $d
		| ([$a.iqr, $b.iqr] | max) as $noise
		| {order: ([$runs[].side | if . == "with" then "B" else "A" end] | join(" ")),
		   without: $a, with: $b,
		   difference_seconds: $d,
		   difference_percent: (if $a.median == 0 then null else ($d / $a.median * 1000 | round) / 10 end),
		   noise_seconds: $noise,
		   measurable: (($d | fabs) > $noise),
		   zoyyad_startup_seconds: ($up | opt(r2)),
		   zoyyad_cpu_seconds: ($cpu | opt(. / 1e9 | r2)),
		   zoyyad_rss_peak_mib: ($rss | opt(. / 1024 * 10 | round / 10)),
		   zoyyad_page_cache_mib: ($file | opt(. / 1048576 * 10 | round / 10))}
	' <"$1"
}

table() {
	[ -r "$1" ] || usage
	jq -r '
		def s($unit): if . == null then "not reported" else "\(.) \($unit)" end;
		"| Side | Runs | Median (s) | IQR (s) | Min (s) | Max (s) | Spread (s) |",
		"|---|---|---|---|---|---|---|",
		(["without", "with"][] as $k | .[$k] |
			"| \($k) zoyyad | \(.runs) | \(.median) | \(.iqr) | \(.min) | \(.max) | \(.spread) |"),
		"",
		"| Measure | Value |",
		"|---|---|",
		"| Run order (A without, B with) | \(.order) |",
		(if .measurable then
			"| Build cost of zoyyad | \(.difference_seconds) s (\(.difference_percent | s("%"))), noise ±\(.noise_seconds) s |"
		else
			"| Build cost of zoyyad | no measurable cost: difference \(.difference_seconds) s is inside the noise ±\(.noise_seconds) s (larger IQR) |"
		end),
		"| zoyyad startup, service start to ready | \(.zoyyad_startup_seconds | s("s")) |",
		"| zoyyad CPU time over the runs with it | \(.zoyyad_cpu_seconds | s("s")) |",
		"| zoyyad resident memory peak (VmHWM, no page cache) | \(.zoyyad_rss_peak_mib | s("MiB")) |",
		"| Page cache charged to zoyyad (apart, not its own memory) | \(.zoyyad_page_cache_mib | s("MiB")) |"
	' "$1"
}

[ $# -ge 1 ] || usage
cmd=$1
shift
case $cmd in
summary) [ $# = 5 ] || usage; summary "$@" ;;
table) [ $# = 1 ] || usage; table "$1" ;;
*) usage ;;
esac
