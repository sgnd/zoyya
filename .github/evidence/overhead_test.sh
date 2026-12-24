#!/usr/bin/env bash
# Tests of overhead.sh on made-up timings: an odd and an even count per
# side, the percent worked out by hand, empty systemd values, and bad input
# that must fail.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "$1" >&2; exit 1; }

# without: 100 90 110 -> median 100, spread 20
# with: 120 104 112 108 -> median (108+112)/2 = 110, spread 16; +10 %
printf 'without 100\nwith 120\nwithout 90\nwith 104\nwithout 110\nwith 112\n\nwith 108\n' >"$t/times"
got=$("$here/overhead.sh" summary "$t/times" 2500000000 157286400 | jq -c .)
want='{"without":{"runs":3,"median":100,"min":90,"max":110,"spread":20},"with":{"runs":4,"median":110,"min":104,"max":120,"spread":16},"difference_percent":10,"zoyyad_cpu_seconds":2.5,"zoyyad_peak_mib":150}'
[ "$got" = "$want" ] || fail "summary: got $got, want $want"

# A slower side without zoyyad gives a negative difference: -0.5/1.5 = -33.3 %.
printf 'without 1.5\nwith 1\n' >"$t/neg"
"$here/overhead.sh" summary "$t/neg" "" "" >"$t/neg.json"
d=$(jq -c '[.difference_percent, .zoyyad_cpu_seconds, .zoyyad_peak_mib]' "$t/neg.json")
[ "$d" = '[-33.3,null,null]' ] || fail "negative: got $d"

tbl=$("$here/overhead.sh" table "$t/neg.json")
grep -qF '| without zoyyad | 1 | 1.5 | 1.5 | 1.5 | 0 |' <<<"$tbl" || fail "table: no without row"
grep -qF '| Difference of the medians | -33.3 % |' <<<"$tbl" || fail "table: no difference row"
grep -qF '| zoyyad peak memory | not reported |' <<<"$tbl" || fail "table: empty peak not shown"

for bad in 'without abc' 'maybe 3' 'with 1 2' 'with -1' 'with'; do
	printf 'without 1\nwith 1\n%s\n' "$bad" >"$t/bad"
	if "$here/overhead.sh" summary "$t/bad" "" "" >/dev/null 2>&1; then fail "bad line passed: $bad"; fi
done
printf 'without 1\n' >"$t/one"
if "$here/overhead.sh" summary "$t/one" "" "" >/dev/null 2>&1; then fail "a side with no runs passed"; fi
if "$here/overhead.sh" summary "$t/neg" "1.5" "" >/dev/null 2>&1; then fail "CPU_NS not whole passed"; fi
if "$here/overhead.sh" summary "$t/none" "" "" >/dev/null 2>&1; then fail "a missing file passed"; fi
echo "overhead_test: ok"
