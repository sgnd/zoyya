#!/usr/bin/env bash
# Gate kind 8 for the command line: code size and start time of a candidate
# against a published release. It reads the two archives packaging/build.sh
# makes per architecture, prints the size of zoyya and zoyyad for each, and
# the median of 20 starts of `zoyya version` and of `zoyya status` (no
# zoyyad running, so status answers at once) for the architecture of this
# machine. It fails when zoyya grows past +20%, zoyyad past +34% (see
# zoyyad_margin), or a median start past +50%.
#
#   packaging/budgets.sh DIR PUBLISHED CANDIDATE
set -uo pipefail

dir=$(cd "${1:?usage: budgets.sh DIR PUBLISHED CANDIDATE}" && pwd)
pub=${2:?}
cand=${3:?}
size_margin=120 # percent of the published size
# zoyyad's margin, raised 2026-12-28 from 120: the signed policy fetch of
# `service management` links net/http (about 2.1 MB). A parser of our own
# on a root daemon is the larger risk. 134 is the size measured then
# (127% of v0.2.0 on amd64, 126% on arm64) plus about 5%.
zoyyad_margin=134
time_margin=150 # percent of the published median
case $(uname -m) in
x86_64) here=amd64 ;;
aarch64) here=arm64 ;;
*) echo "budgets.sh: no archive for $(uname -m)" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

unpack() { # VERSION ARCH: prints the folder of the unpacked archive
	mkdir -p "$work/$1-$2"
	tar -xzf "$dir/zoyya_${1}_linux_${2}.tar.gz" -C "$work/$1-$2" || exit 1
	echo "$work/$1-$2/zoyya_${1}_linux_${2}"
}
# median_ms BINARY ARGS...: the median wall time of 20 runs, in microseconds.
median_us() {
	python3 - "$@" <<'PY'
import statistics, subprocess, sys, time
t = []
for _ in range(20):
    s = time.perf_counter_ns()
    subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t.append((time.perf_counter_ns() - s) // 1000)
print(int(statistics.median(t)))
PY
}
judge() { # WHAT PUBLISHED CANDIDATE MARGIN UNIT
	local limit=$(($2 * $4 / 100))
	if [ "$3" -le "$limit" ]; then
		printf 'ok: %s: %s %s -> %s %s (limit %s)\n' "$1" "$2" "$5" "$3" "$5" "$limit"
	else
		printf 'FAIL: %s: %s %s -> %s %s, past the limit %s\n' "$1" "$2" "$5" "$3" "$5" "$limit"
		failures=$((failures + 1))
	fi
}

echo "## Code size, bytes ($pub -> $cand)"
for arch in amd64 arm64; do
	p=$(unpack "$pub" "$arch")
	c=$(unpack "$cand" "$arch")
	judge "zoyya $arch" "$(stat -c %s "$p/zoyya")" "$(stat -c %s "$c/zoyya")" "$size_margin" bytes
	judge "zoyyad $arch" "$(stat -c %s "$p/zoyyad")" "$(stat -c %s "$c/zoyyad")" "$zoyyad_margin" bytes
done

echo "## Start time, median of 20 runs, microseconds, $here ($pub -> $cand)"
p="$work/$pub-$here/zoyya_${pub}_linux_${here}"
c="$work/$cand-$here/zoyya_${cand}_linux_${here}"
for args in version status; do
	median_us "$p/zoyya" $args >/dev/null # one warm-up round each, so the page cache is the same
	median_us "$c/zoyya" $args >/dev/null
	judge "zoyya $args" "$(median_us "$p/zoyya" $args)" "$(median_us "$c/zoyya" $args)" "$time_margin" us
done

[ "$failures" = 0 ] || exit 1
