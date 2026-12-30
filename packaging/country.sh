#!/usr/bin/env bash
# The country database of the packages: DB-IP's IP to Country Lite, in the
# MaxMind DB format, pinned by month and SHA-256 in packaging/country.lock.
#
#   packaging/country.sh fetch FILE   download the pinned month, check both
#                                     sums, write the database to FILE
#   packaging/country.sh pin [DATE]   pin the newest month that is at least
#                                     14 days old on DATE (default: today),
#                                     with its sums (a maintainer's step)
#   packaging/country.sh month DATE   print that month and nothing else
#   packaging/country.sh check [DATE] say when the pinned month leaves the
#                                     server; exit 1 from 7 days before that
#                                     day on DATE (default: today)
#
# DB-IP publishes a month's file on its first day. A month is taken only
# 14 days after that, so a file with a fault DB-IP fixes within two weeks
# never ships. fetch keeps the download in ZOYYA_CACHE (default
# ~/.cache/zoyya-build), so three builds in a row download it once; a cached
# file is checked like a new one. fetch refuses a pinned month younger than
# 14 days on the build date (SOURCE_DATE_EPOCH, else today).
#
# DB-IP serves the current month and the one before it (seen 2026-12-30:
# 2026-11 and 2026-12 answered, every older month was gone), so a month
# leaves on the first day of the second month after it. CONTRIBUTING.md
# says how to move the pin.
set -euo pipefail

top=$(cd "$(dirname "$0")/.." && pwd)
lock=$top/packaging/country.lock
cache=${ZOYYA_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/zoyya-build}
min_age_days=14
warn_days=7

url_of() { echo "https://download.db-ip.com/free/dbip-country-lite-$1.mmdb.gz"; }
sum_of() { sha256sum "$1" | cut -d' ' -f1; }
# day_of EPOCH: the UTC day (YYYY-MM-DD) of EPOCH, with GNU or BSD date.
day_of() { date -u -d "@$1" +%Y-%m-%d 2>/dev/null || date -u -r "$1" +%Y-%m-%d; }

# month_for DATE: the newest month whose first day is at least 14 days
# before DATE (YYYY-MM-DD): from the 15th on its own month, before that the
# month before.
month_for() {
	if ! [[ $1 =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})$ ]]; then
		echo "country.sh: $1 is not a date such as 2026-12-27" >&2
		exit 2
	fi
	local y=$((10#${BASH_REMATCH[1]})) m=$((10#${BASH_REMATCH[2]})) d=$((10#${BASH_REMATCH[3]}))
	if [ "$d" -le "$min_age_days" ]; then
		m=$((m - 1))
		[ "$m" -gt 0 ] || { m=12; y=$((y - 1)); }
	fi
	printf '%04d-%02d\n' "$y" "$m"
}

# day_number YEAR MONTH DAY: the days from a fixed day to that date, so two
# of them subtract, the same with GNU and BSD tools.
day_number() {
	local y=$((10#$1)) m=$((10#$2)) d=$((10#$3))
	if [ "$m" -le 2 ]; then y=$((y - 1)); fi
	echo $((365 * y + y / 4 - y / 100 + y / 400 + (153 * ((m + 9) % 12) + 2) / 5 + d))
}

# leaves_on MONTH: the day MONTH leaves the server.
leaves_on() {
	local y=$((10#${1%-*})) m=$((10#${1#*-} + 2))
	if [ "$m" -gt 12 ]; then m=$((m - 12)) y=$((y + 1)); fi
	printf '%04d-%02d-01\n' "$y" "$m"
}

read_lock() {
	month=$(sed -n 's/^month=//p' "$lock")
	gz_sha256=$(sed -n 's/^gz_sha256=//p' "$lock")
	mmdb_sha256=$(sed -n 's/^mmdb_sha256=//p' "$lock")
	if ! [[ $month =~ ^[0-9]{4}-[0-9]{2}$ && $gz_sha256 =~ ^[0-9a-f]{64}$ && $mmdb_sha256 =~ ^[0-9a-f]{64}$ ]]; then
		echo "country.sh: $lock does not hold a month and two SHA-256 sums" >&2
		exit 2
	fi
}

# download MONTH: the gzip of MONTH in the cache, downloaded when missing.
download() {
	local gz=$cache/dbip-country-lite-$1.mmdb.gz
	if [ ! -s "$gz" ]; then
		mkdir -p "$cache"
		curl --fail --silent --show-error --location --proto '=https' --max-time 300 \
			-o "$gz.part" "$(url_of "$1")"
		mv "$gz.part" "$gz"
	fi
	echo "$gz"
}

case ${1:-} in
fetch)
	dest=${2:?usage: country.sh fetch FILE}
	read_lock
	today=$(day_of "${SOURCE_DATE_EPOCH:-$(date +%s)}")
	if [[ $month > $(month_for "$today") ]]; then
		echo "country.sh: the month $month is less than $min_age_days days old on $today" >&2
		exit 1
	fi
	gz=$(download "$month")
	if [ "$(sum_of "$gz")" != "$gz_sha256" ]; then
		echo "country.sh: $gz is not the file packaging/country.lock pins; it is left for a look" >&2
		exit 1
	fi
	tmp=$(mktemp)
	trap 'rm -f "$tmp"' EXIT
	gzip -dc "$gz" >"$tmp"
	if [ "$(sum_of "$tmp")" != "$mmdb_sha256" ]; then
		echo "country.sh: the database in $gz is not the one packaging/country.lock pins" >&2
		exit 1
	fi
	install -m 0644 "$tmp" "$dest"
	;;
pin)
	day=${2:-$(date -u +%Y-%m-%d)}
	month=$(month_for "$day")
	gz=$(download "$month")
	tmp=$(mktemp)
	trap 'rm -f "$tmp"' EXIT
	gzip -dc "$gz" >"$tmp"
	head -n 5 "$lock" >"$lock.new"
	printf 'month=%s\ngz_sha256=%s\nmmdb_sha256=%s\n' "$month" "$(sum_of "$gz")" "$(sum_of "$tmp")" >>"$lock.new"
	mv "$lock.new" "$lock"
	echo "country.sh: pinned $month; check the sums against a second download before you commit"
	;;
month)
	month_for "${2:?usage: country.sh month DATE}"
	;;
check)
	day=${2:-$(date -u +%Y-%m-%d)}
	month_for "$day" >/dev/null # a bad date stops here
	read_lock
	gone=$(leaves_on "$month")
	left=$(($(day_number "${gone%%-*}" "${gone:5:2}" 1) - $(day_number "${day%%-*}" "${day:5:2}" "${day:8:2}")))
	if [ "$left" -le 0 ]; then
		echo "country.sh: the pinned month $month left the server on $gone; move the pin now (CONTRIBUTING.md, \"Move the country database pin\")" >&2
		exit 1
	fi
	if [ "$left" -le "$warn_days" ]; then
		echo "country.sh: the pinned month $month leaves the server in $left days, on $gone; move the pin (CONTRIBUTING.md, \"Move the country database pin\")" >&2
		exit 1
	fi
	echo "country.sh: the pinned month $month leaves the server in $left days, on $gone"
	;;
*)
	echo "usage: country.sh fetch FILE | pin [DATE] | month DATE | check [DATE]" >&2
	exit 2
	;;
esac
