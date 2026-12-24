#!/usr/bin/env bash
# Tests of overhead.sh on made-up timings: odd and even counts per side,
# quartiles and percent worked out by hand, the "no measurable cost" rule
# on both sides of the noise, empty runner values, and bad input that must
# fail.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "$1" >&2; exit 1; }

# without: 90 100 110 -> median 100, Q1 95, Q3 105, IQR 10, spread 20
# with: 104 108 112 120 -> median 110, Q1 107, Q3 114, IQR 7, spread 16
# difference 10 s = 10 %, noise max(10, 7) = 10 -> not larger: no measurable cost
printf 'without 100\nwith 120\nwithout 90\nwith 104\nwithout 110\nwith 112\n\nwith 108\n' >"$t/times"
got=$("$here/overhead.sh" summary "$t/times" 2500000000 153600 52428800 3.456 | jq -c .)
want='{"order":"A B A B A B B","without":{"runs":3,"median":100,"min":90,"max":110,"spread":20,"iqr":10},"with":{"runs":4,"median":110,"min":104,"max":120,"spread":16,"iqr":7},"difference_seconds":10,"difference_percent":10,"noise_seconds":10,"measurable":false,"zoyyad_startup_seconds":3.46,"zoyyad_cpu_seconds":2.5,"zoyyad_rss_peak_mib":150,"zoyyad_page_cache_mib":50}'
[ "$got" = "$want" ] || fail "summary: got $got, want $want"
"$here/overhead.sh" summary "$t/times" "" "" "" "" >"$t/same.json"
tbl=$("$here/overhead.sh" table "$t/same.json")
grep -qF '| Build cost of zoyyad | no measurable cost: difference 10 s is inside the noise ±10 s (larger IQR) |' <<<"$tbl" || fail "table: no 'no measurable cost' row"
grep -qF '| Run order (A without, B with) | A B A B A B B |' <<<"$tbl" || fail "table: no order row"
grep -qF '| zoyyad resident memory peak (VmHWM, no page cache) | not reported |' <<<"$tbl" || fail "table: empty RSS not shown"

# Tight sides, clear gap: without 10 10 10, with 12 12 12 -> +2 s = 20 %, noise 0.
printf 'without 10\nwithout 10\nwithout 10\nwith 12\nwith 12\nwith 12\n' >"$t/gap"
"$here/overhead.sh" summary "$t/gap" "" "" "" "" >"$t/gap.json"
d=$(jq -c '[.difference_seconds, .difference_percent, .noise_seconds, .measurable, .zoyyad_cpu_seconds]' "$t/gap.json")
[ "$d" = '[2,20,0,true,null]' ] || fail "gap: got $d"
grep -qF '| Build cost of zoyyad | 2 s (20 %), noise ±0 s |' <<<"$("$here/overhead.sh" table "$t/gap.json")" || fail "table: no cost row"

# A faster side with zoyyad beyond the noise is a negative, measurable difference.
printf 'without 1.5\nwith 1\n' >"$t/neg"
d=$("$here/overhead.sh" summary "$t/neg" "" "" "" "" | jq -c '[.difference_percent, .measurable]')
[ "$d" = '[-33.3,true]' ] || fail "negative: got $d"

for bad in 'without abc' 'maybe 3' 'with 1 2' 'with -1' 'with'; do
	printf 'without 1\nwith 1\n%s\n' "$bad" >"$t/bad"
	if "$here/overhead.sh" summary "$t/bad" "" "" "" "" >/dev/null 2>&1; then fail "bad line passed: $bad"; fi
done
printf 'without 1\n' >"$t/one"
if "$here/overhead.sh" summary "$t/one" "" "" "" "" >/dev/null 2>&1; then fail "a side with no runs passed"; fi
if "$here/overhead.sh" summary "$t/neg" "1.5" "" "" "" >/dev/null 2>&1; then fail "CPU_NS not whole passed"; fi
if "$here/overhead.sh" summary "$t/neg" "" "" "" "x" >/dev/null 2>&1; then fail "STARTUP_S not a number passed"; fi
if "$here/overhead.sh" summary "$t/none" "" "" "" "" >/dev/null 2>&1; then fail "a missing file passed"; fi
echo "overhead_test: ok"
