#!/bin/sh
# mutation.sh: mutation testing of the guard and auth files that changed
# between a base (usually the last tag) and a commit.
#
# Usage: sh scripts/mutation.sh <commit> <base> [--measure]
#        sh scripts/mutation.sh [--files] <target.go>...
#   --measure  runs up to ten mutants of each changed target file, with the
#              tests the full run uses for it, and prints its estimate: the
#              mutants still to run times the seconds per mutant measured.
#              The measured mutants are kept as results.
#   --files    runs every mutant of the named target files at the checked-out
#              commit, changed or not. It needs no base and no tag, so a clone
#              of depth 1 is enough. A first argument that ends in .go means
#              the same.
#
# Targets, test selections and mutants come from scripts/mutation-targets.txt
# as it is at <commit>. Each mutant is applied by exact text, then only the
# named tests of its packages run. A target file that changed since <base>
# but has no mutant line is listed in the report as "no mutant lines".
#
# A target named *_linux.go is built only on Linux. On another system its
# mutants do not run: it is listed as "needs Linux" and the exit code is 10.
#
# Results are kept per target file under a key: the sha256 of the file, of the
# test files of every package its mutants run, of its mutant lines and test
# selections, the Go version and MUTANT_FORMAT. A kept result counts only
# while the whole key matches; a stopped run resumes from it. Only a clear
# result is kept: killed (a test failed), lived (all passed) or not viable
# (the log has a compiler error at a file and line). A run that ends any
# other way (a signal, a test timeout, a build that failed for another
# reason) is reported as unclear and not kept. A kept file that holds
# anything but one of those results is ignored, and its mutant runs again.
# Mutants run without vet, so a vet finding does not stand in for a test.
#
# Environment:
#   MUTATION_KEEP       where kept results live (default
#                       ${XDG_CACHE_HOME:-$HOME/.cache}/zoyya-mutation)
#   MUTATION_LIMIT      stop after this many minutes (default 120)
#   MUTATION_DIR        scratch folder; the report folder is made in it
#   MUTATION_OUT        file for the mutants that lived or were unclear, one a
#                       line (default survivors.txt in the report folder)
#   MUTATION_QUIET      any value but empty or 0: print counts only, never the
#                       name of a mutant
#
# The run uses its own GOCACHE in a temporary folder and removes it at the end.
# Exit codes: 0 killed plus not viable equals the number of mutants, 1 it does
# not (one lived, was unclear or has no result), 2 usage or a named file
# without mutants, 3 time limit, 6 a baseline fails, 8 a mutant text is not
# found once, 9 the source copy is not clean after, 10 all that ran is killed
# or not viable but a target needs Linux, 130 stopped by a signal.
set -eu

usage() { echo "usage: mutation.sh <commit> <base> [--measure] | mutation.sh [--files] <target.go>..." >&2; exit 2; }
case ${1:-} in
  --files) shift; MODE=--files ;;
  *.go) MODE=--files ;;
  *) MODE=${3:-} ;;
esac
if [ "$MODE" = --files ]; then
  [ $# -gt 0 ] || usage
  COMMIT=HEAD; BASE=
else
  COMMIT=${1:-}; BASE=${2:-}
  [ -n "$COMMIT" ] && [ -n "$BASE" ] || usage
fi
MUTANT_FORMAT=3
MEASURE_N=10
REPO=$(git rev-parse --show-toplevel)
KEEP=${MUTATION_KEEP:-${XDG_CACHE_HOME:-$HOME/.cache}/zoyya-mutation}
LIMIT_MIN=${MUTATION_LIMIT:-120}
case $LIMIT_MIN in ''|*[!0-9]*) echo "MUTATION_LIMIT must be a whole number of minutes" >&2; exit 2 ;; esac
case ${MUTATION_QUIET:-0} in 0) QUIET=0 ;; *) QUIET=1 ;; esac
if [ -n "${MUTATION_DIR:-}" ]; then
  mkdir -p "$MUTATION_DIR"; OUT=$(mktemp -d "$(cd "$MUTATION_DIR" && pwd)/run.XXXXXX")
else
  OUT=$(mktemp -d)
fi
SURVIVORS=${MUTATION_OUT:-$OUT/survivors.txt}
mkdir -p "$(dirname "$SURVIVORS")"; : > "$SURVIVORS"
SURVIVORS=$(cd "$(dirname "$SURVIVORS")" && pwd)/$(basename "$SURVIVORS")
SRC="$OUT/src"
GOCACHE="$OUT/gocache"; export GOCACHE
cleanup() { cd "$REPO" && git -C "$REPO" worktree remove --force "$SRC" 2>/dev/null || true; rm -rf "$GOCACHE"; }
trap cleanup EXIT
trap 'cleanup; echo "STOPPED: signal"; exit 130' INT TERM
START=$(date +%s)
command -v sha256sum >/dev/null || sha256sum() { shasum -a 256 "$@"; }
mkdir -p "$KEEP"
# say: a line of the report, also printed unless the run is quiet.
say() { echo "$1" >> "$OUT/summary.txt"; [ "$QUIET" = 1 ] || echo "$1"; }
say "report folder: $OUT"
say "$(go version)"

git -C "$REPO" worktree add -q --detach "$SRC" "$COMMIT"
cd "$SRC"
if [ "$MODE" != --files ]; then
  git rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "STOPPED: base $BASE not found (fetch tags first)"; exit 2; }
fi
say "base ${BASE:-none}, head $(git rev-parse HEAD)"

DATA=scripts/mutation-targets.txt
grep -v -e '^#' -e '^$' "$DATA" > "$OUT/data.txt"
grep '^mutant|' "$OUT/data.txt" | cut -d'|' -f2- > "$OUT/all-mutants.txt"
pkgrun() { grep "^run|$1|" "$OUT/data.txt" | cut -d'|' -f3-; }

# The targets that changed since the base, or the files named; only their
# mutants run.
: > "$OUT/mutants.txt"; TARGETS=""; NEEDS_LINUX=0; GOOS_HERE=$(go env GOOS)
grep '^target|' "$OUT/data.txt" | cut -d'|' -f2 > "$OUT/targets.txt"
if [ "$MODE" = --files ]; then
  for f in "$@"; do
    if ! grep -qxF "$f" "$OUT/targets.txt" || ! grep -qF "|$f|" "$OUT/all-mutants.txt"; then
      echo "STOPPED: $f is not a target with mutant lines"; exit 2
    fi
  done
  printf '%s\n' "$@" | sort -u > "$OUT/named.txt"; mv "$OUT/named.txt" "$OUT/targets.txt"
fi
while read -r f; do
  if [ "$MODE" != --files ] && git diff --quiet "$BASE" HEAD -- "$f"; then say "unchanged since $BASE: $f"; continue; fi
  if ! grep -q "^[^|]*|$f|" "$OUT/all-mutants.txt"; then say "no mutant lines: $f changed since $BASE"; continue; fi
  case $f in *_linux.go) if [ "$GOOS_HERE" != linux ]; then
    say "needs Linux: $f, its mutants do not run on $GOOS_HERE"; NEEDS_LINUX=1; continue
  fi ;; esac
  grep "^[^|]*|$f|" "$OUT/all-mutants.txt" >> "$OUT/mutants.txt"
  TARGETS="$TARGETS $f"
done < "$OUT/targets.txt"
[ -n "$TARGETS" ] || { echo "DONE: no target file has mutants to run here"; [ "$NEEDS_LINUX" -eq 0 ] || exit 10; exit 0; }
PKGS=$(cut -d'|' -f3 "$OUT/mutants.txt" | tr ',' '\n' | sort -u)

# flat: a package path as part of a file name (sensor/linux: sensor-linux).
flat() { echo "$1" | tr / -; }

# Baselines: the named tests must pass.
for p in $PKGS; do
  [ -n "$(pkgrun "$p")" ] || { echo "STOPPED: no run line for package $p"; exit 2; }
  go test -count=1 -timeout 600s -v -run "$(pkgrun "$p")" "./internal/$p/" > "$OUT/baseline-$(flat "$p").txt" 2>&1 || { echo "STOPPED: baseline $p fails"; exit 6; }
  say "baseline $p: $(grep -c '^--- PASS' "$OUT/baseline-$(flat "$p").txt") tests"
done

filepkgs() { grep "^[^|]*|$1|" "$OUT/mutants.txt" | cut -d'|' -f3 | tr ',' '\n' | sort -u; }
filekey() {
  f=$1
  { sha256sum "$f"; for p in $(filepkgs "$f"); do pkgrun "$p"; sha256sum internal/"$p"/*_test.go; done
    grep "^[^|]*|$f|" "$OUT/mutants.txt"; go version; echo "format $MUTANT_FORMAT"; } | sha256sum | cut -c1-16
}
keydir() { echo "$KEEP/$(echo "$1" | tr / -)-$(filekey "$1")"; }

# kept file pkgs: the result a kept file holds, or nothing when there is none
# or it is not exactly one of the known results.
kept() {
  [ -f "$1" ] || return 0
  k=$(cat "$1")
  case $k in lived|not-viable) echo "$k"; return 0 ;; esac
  for p in $(echo "$2" | tr ',' ' '); do
    if [ "$k" = "killed($p)" ]; then echo "$k"; fi
  done
}

# compile_error log: the build failed on a compiler error at a file and line,
# not because the compiler was stopped or could not write.
compile_error() {
  grep -q -e '\[build failed\]' -e '\[setup failed\]' "$1" &&
    grep -q '^[^ :]*\.go:[0-9][0-9]*:[0-9][0-9]*: ' "$1" &&
    ! grep -q -e 'signal: ' -e 'no space left' -e 'internal compiler error' "$1"
}

# stopped id: a mutant's text is not in its file once.
stopped() {
  if [ "$QUIET" = 1 ]; then echo "STOPPED: a mutant text not found once" >&2; else echo "STOPPED: $1 text not found once" >&2; fi
}

# run_mutant id file pkgs from to: applies one mutant, runs its tests, restores
# the file and prints killed(<pkg>), lived, not-viable or unclear.
run_mutant() {
  id=$1 f=$2 pkgs=$3
  cp "$f" "$OUT/orig"
  python3 - "$f" "$4" "$5" <<'PY' || { cp "$OUT/orig" "$f"; stopped "$id"; exit 8; }
import sys
p = sys.argv[1]
a, b = (x.replace("\\n", "\n").replace("\\p", "|") for x in sys.argv[2:4])
s = open(p).read()
if s.count(a) != 1: sys.exit(1)
open(p, "w").write(s.replace(a, b))
PY
  status=lived
  for p in $(echo "$pkgs" | tr ',' ' '); do
    log="$OUT/mutant-$id-$(flat "$p").txt"; rc=0
    go test -vet=off -count=1 -timeout 300s -run "$(pkgrun "$p")" "./internal/$p/" > "$log" 2>&1 || rc=$?
    [ "$rc" -eq 0 ] && continue
    if [ "$rc" -eq 1 ] && compile_error "$log"; then status=not-viable
    elif [ "$rc" -eq 1 ] && grep -q '^--- FAIL' "$log" && ! grep -q 'test timed out' "$log"; then status="killed($p)"
    else status=unclear; fi
    break
  done
  cp "$OUT/orig" "$f"
  echo "$status"
}

: > "$OUT/results.txt"
# record id file status: keeps a clear result and writes the report line.
# survivor id file status: writes a mutant that lived or was unclear to the
# survivors file at once, so a run that stops early leaves those it found.
survivor() { case $3 in lived|unclear) printf '%s\t%s\t%s\n' "$1" "$3" "$2" >> "$SURVIVORS" ;; esac; }
record() {
  [ -n "$3" ] || exit 8   # run_mutant stopped: its text was not found once
  [ "$3" = unclear ] || echo "$3" > "$(keydir "$2")/$1"
  survivor "$1" "$2" "$3"
  echo "$1 $3 $2" >> "$OUT/results.txt"
  [ "$QUIET" = 1 ] || echo "$1 $3 $2"
}

if [ "$MODE" = "--measure" ]; then
  for f in $TARGETS; do
    d=$(keydir "$f"); mkdir -p "$d"
    n=$(grep -c "^[^|]*|$f|" "$OUT/mutants.txt"); ran=0; have=0; t0=$(date +%s)
    grep "^[^|]*|$f|" "$OUT/mutants.txt" > "$OUT/file-mutants.txt"
    while IFS='|' read -r id mf pkgs from to; do
      if [ -n "$(kept "$d/$id" "$pkgs")" ]; then have=$((have + 1)); continue; fi
      [ "$ran" -ge "$MEASURE_N" ] && continue
      record "$id" "$mf" "$(run_mutant "$id" "$mf" "$pkgs" "$from" "$to")"
      ran=$((ran + 1))
      if [ -n "$(kept "$d/$id" "$pkgs")" ]; then have=$((have + 1)); fi
    done < "$OUT/file-mutants.txt"
    left=$((n - have))
    if [ "$ran" -eq 0 ]; then say "estimate $f: $n mutants, $left to run (nothing measured)"; continue; fi
    sec=$(( ($(date +%s) - t0) / ran ))
    say "estimate $f: $n mutants, $left to run, $sec s per mutant (measured on $ran), about $(( left * sec )) s"
  done
  git diff --quiet || { echo "STOPPED: the source copy is not clean after the run"; exit 9; }
  echo "DONE (measure): $OUT"; exit 0
fi

# counts: the results so far in one line, printed also when quiet.
count() { grep -c "$1" "$OUT/results.txt" || true; }
counts() {
  echo "results: $(wc -l < "$OUT/results.txt" | tr -d ' ') mutants, $(count ' killed') killed, $(count ' lived ') lived, $(count ' unclear ') unclear, $(count ' not-viable ') not viable" | tee -a "$OUT/summary.txt"
}

# The run: one mutant at a time; kept results are reused while the key holds.
while IFS='|' read -r id f pkgs from to; do
  d=$(keydir "$f"); mkdir -p "$d"
  st=$(kept "$d/$id" "$pkgs")
  if [ -n "$st" ]; then
    echo "$id $st $f (kept)" >> "$OUT/results.txt"; survivor "$id" "$f" "$st"; continue
  fi
  if [ $(( ($(date +%s) - START) / 60 )) -ge "$LIMIT_MIN" ]; then
    counts; echo "STOPPED: at the limit of $LIMIT_MIN minutes, $(wc -l < "$OUT/mutants.txt" | tr -d ' ') mutants in all"; exit 3
  fi
  record "$id" "$f" "$(run_mutant "$id" "$f" "$pkgs" "$from" "$to")"
done < "$OUT/mutants.txt"
git diff --quiet || { echo "STOPPED: the source copy is not clean after the run"; exit 9; }

counts
say "time: $(( $(date +%s) - START )) s"
say "DONE: report in $OUT"
total=$(wc -l < "$OUT/mutants.txt")
passed=$(( $(count ' killed(') + $(count ' not-viable ') ))
[ "$passed" -eq "$total" ] && [ "$(wc -l < "$OUT/results.txt")" -eq "$total" ] || exit 1
[ "$NEEDS_LINUX" -eq 0 ] || exit 10
