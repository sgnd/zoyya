#!/bin/sh
# mutation.sh: mutation testing of the guard and auth files that changed
# between a base (usually the last tag) and a commit.
#
# Usage: sh scripts/mutation.sh <commit> <base> [--measure]
#   --measure  runs the baselines only and prints an estimate per file.
#
# Targets, test selections and mutants come from scripts/mutation-targets.txt
# as it is at <commit>. Each mutant is applied by exact text, then only the
# named tests of its packages run. A target file that changed since <base>
# and has no mutant stops the run: add its mutants first.
#
# Results are kept per target file under a key: the sha256 of the file, of the
# test files of every package its mutants run, of its mutant lines and test
# selections, the Go version and MUTANT_FORMAT. A kept result counts only
# while the whole key matches; a stopped run resumes from it.
#
# Environment:
#   MUTATION_KEEP       where kept results live (default
#                       ${XDG_CACHE_HOME:-$HOME/.cache}/zoyya-mutation)
#   MUTATION_LIMIT_MIN  stop after this many minutes (default 120)
#
# The run uses its own GOCACHE in a temporary folder and removes it at the end.
# Exit codes: 0 every mutant killed or not viable, 1 a mutant lived, 2 usage,
# 3 time limit, 6 a baseline fails, 7 a changed target has no mutant,
# 8 a mutant text is not found once, 9 the source copy is not clean after.
set -eu

COMMIT=${1:-}
BASE=${2:-}
MODE=${3:-}
[ -n "$COMMIT" ] && [ -n "$BASE" ] || { echo "usage: mutation.sh <commit> <base> [--measure]" >&2; exit 2; }
MUTANT_FORMAT=1
REPO=$(git rev-parse --show-toplevel)
KEEP=${MUTATION_KEEP:-${XDG_CACHE_HOME:-$HOME/.cache}/zoyya-mutation}
LIMIT_MIN=${MUTATION_LIMIT_MIN:-120}
OUT=$(mktemp -d)
SRC="$OUT/src"
GOCACHE="$OUT/gocache"; export GOCACHE
cleanup() { git -C "$REPO" worktree remove --force "$SRC" 2>/dev/null || true; rm -rf "$GOCACHE"; }
trap cleanup EXIT INT TERM
START=$(date +%s)
command -v sha256sum >/dev/null || sha256sum() { shasum -a 256 "$@"; }
mkdir -p "$KEEP"
echo "report folder: $OUT"
go version | tee "$OUT/go-version.txt"

git -C "$REPO" worktree add -q --detach "$SRC" "$COMMIT"
cd "$SRC"
git rev-parse -q --verify "$BASE^{commit}" >/dev/null || { echo "STOPPED: base $BASE not found (fetch tags first)"; exit 2; }
echo "base $BASE, head $(git rev-parse HEAD)" | tee -a "$OUT/summary.txt"

DATA=scripts/mutation-targets.txt
grep -v -e '^#' -e '^$' "$DATA" > "$OUT/data.txt"
grep '^mutant|' "$OUT/data.txt" | cut -d'|' -f2- > "$OUT/all-mutants.txt"
pkgrun() { grep "^run|$1|" "$OUT/data.txt" | cut -d'|' -f3-; }

# The targets that changed since the base; only their mutants run.
: > "$OUT/mutants.txt"; TARGETS=""
for f in $(grep '^target|' "$OUT/data.txt" | cut -d'|' -f2); do
  if git diff --quiet "$BASE" HEAD -- "$f"; then echo "unchanged since $BASE: $f" | tee -a "$OUT/summary.txt"; continue; fi
  grep -q "^[^|]*|$f|" "$OUT/all-mutants.txt" || { echo "STOPPED: $f changed since $BASE and has no mutant in $DATA"; exit 7; }
  grep "^[^|]*|$f|" "$OUT/all-mutants.txt" >> "$OUT/mutants.txt"
  TARGETS="$TARGETS $f"
done
[ -n "$TARGETS" ] || { echo "DONE: no target file changed since $BASE"; exit 0; }
PKGS=$(cut -d'|' -f3 "$OUT/mutants.txt" | tr ',' '\n' | sort -u)

# Baselines: the named tests must pass; time and count recorded.
for p in $PKGS; do
  [ -n "$(pkgrun "$p")" ] || { echo "STOPPED: no run line for package $p"; exit 2; }
  t0=$(date +%s)
  go test -count=1 -timeout 600s -v -run "$(pkgrun "$p")" "./internal/$p/" > "$OUT/baseline-$p.txt" 2>&1 || { echo "STOPPED: baseline $p fails"; exit 6; }
  echo "$(( $(date +%s) - t0 ))" > "$OUT/baseline-$p.sec"
  echo "baseline $p: $(cat "$OUT/baseline-$p.sec") s, $(grep -c '^--- PASS' "$OUT/baseline-$p.txt") tests" | tee -a "$OUT/summary.txt"
done

filepkgs() { grep "^[^|]*|$1|" "$OUT/mutants.txt" | cut -d'|' -f3 | tr ',' '\n' | sort -u; }
filekey() {
  f=$1
  { sha256sum "$f"; for p in $(filepkgs "$f"); do pkgrun "$p"; sha256sum internal/"$p"/*_test.go; done
    grep "^[^|]*|$f|" "$OUT/mutants.txt"; go version; echo "format $MUTANT_FORMAT"; } | sha256sum | cut -c1-16
}

for f in $TARGETS; do
  n=$(grep -c "^[^|]*|$f|" "$OUT/mutants.txt"); key=$(filekey "$f"); d="$KEEP/$(echo "$f" | tr / -)-$key"
  s=0; for p in $(filepkgs "$f"); do s=$(( s + $(cat "$OUT/baseline-$p.sec") )); done
  done_n=$(ls "$d" 2>/dev/null | wc -l | tr -d ' ')
  echo "estimate $f: $n mutants, $(( n - done_n )) to run, about $(( (n - done_n) * s * 12 / 10 )) s (key $key)" | tee -a "$OUT/summary.txt"
done
[ "$MODE" = "--measure" ] && { echo "DONE (measure): $OUT"; exit 0; }

# One mutant at a time; kept results are reused while the key holds.
: > "$OUT/results.txt"
while IFS='|' read -r id f pkgs from to; do
  key=$(filekey "$f"); d="$KEEP/$(echo "$f" | tr / -)-$key"; mkdir -p "$d"
  if [ -f "$d/$id" ]; then echo "$id $(cat "$d/$id") $f (kept)" >> "$OUT/results.txt"; continue; fi
  if [ $(( ($(date +%s) - START) / 60 )) -gt "$LIMIT_MIN" ]; then echo "STOPPED: past $LIMIT_MIN minutes" | tee -a "$OUT/summary.txt"; exit 3; fi
  cp "$f" "$OUT/orig"
  python3 - "$f" "$from" "$to" <<'PY' || { echo "STOPPED: $id text not found once"; cp "$OUT/orig" "$f"; exit 8; }
import sys
p = sys.argv[1]
a, b = (x.replace("\\n", "\n").replace("\\p", "|") for x in sys.argv[2:4])
s = open(p).read()
if s.count(a) != 1: sys.exit(1)
open(p, "w").write(s.replace(a, b))
PY
  status=lived
  for p in $(echo "$pkgs" | tr ',' ' '); do
    if ! go test -count=1 -timeout 300s -run "$(pkgrun "$p")" "./internal/$p/" > "$OUT/mutant-$id-$p.txt" 2>&1; then
      if grep -q -e '\[build failed\]' -e 'setup failed' "$OUT/mutant-$id-$p.txt"; then status=not-viable; else status="killed($p)"; fi
      break
    fi
  done
  cp "$OUT/orig" "$f"
  echo "$status" > "$d/$id"
  echo "$id $status $f" | tee -a "$OUT/results.txt"
done < "$OUT/mutants.txt"
git diff --quiet || { echo "STOPPED: the source copy is not clean after the run"; exit 9; }

lived=$(grep -c ' lived ' "$OUT/results.txt" || true)
echo "results: $(wc -l < "$OUT/results.txt" | tr -d ' ') mutants, $(grep -c ' killed' "$OUT/results.txt" || true) killed, $lived lived, $(grep -c ' not-viable ' "$OUT/results.txt" || true) not viable" | tee -a "$OUT/summary.txt"
grep ' lived ' "$OUT/results.txt" > "$OUT/survivors.txt" || true
echo "time: $(( $(date +%s) - START )) s" | tee -a "$OUT/summary.txt"
echo "DONE: report in $OUT"
[ "$lived" -eq 0 ]
