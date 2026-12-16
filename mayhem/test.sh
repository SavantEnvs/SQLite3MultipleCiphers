#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own test suite (test/testsuite.c, the program upstream CI runs as `./testsuite <test>`),
# built by build.sh with normal flags. Each test prints a summary line with its check count and
# failure count; a test passes only if it exits 0 AND that line reports a non-zero amount of work
# and zero failures. These are all the `testsuite` runs of upstream's CI (ci4sqlite3mc.yml), `rekey` included.
RUNNER="$SRC/mayhem/out/testsuite"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — mayhem/build.sh must build it" >&2
  emit_ctrf "sqlite3mc-testsuite" 0 1 0
  exit 1
fi
WORK=$(mktemp -d "${TMPDIR:-/tmp}/mc-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

passed=0; failed=0
check() {   # check <name> <regex the last output line must match> <args...>
  local name="$1" re="$2"; shift 2
  local out rc last
  out=$("$RUNNER" "$@" 2>&1); rc=$?
  last=$(printf '%s\n' "$out" | tail -n 1)
  if [ "$rc" -eq 0 ] && printf '%s\n' "$last" | grep -Eq "$re"; then
    passed=$((passed + 1)); echo "PASS $name: $last"
  else
    failed=$((failed + 1)); echo "FAIL $name (rc=$rc): $last"
    printf '%s\n' "$out" | tail -n 20
  fi
}
check crypto          '^[1-9][0-9]* checks, 0 failed$'                     crypto
check tempfile        '^OK: 0 failure\(s\)$'                               tempfile 20000
check tempfile-faults '^OK: 0 failure\(s\)$'                               tempfile 20000 1 faults
check tempfile-db4096 '^OK: 0 failure\(s\)$'                               tempfile 20000 1 db4096
check tempfile-chunk-faults '^OK: 0 failure\(s\)$'                       tempfile 20000 1 chunk faults
check oom             '^[1-9][0-9]* allocations in sqlite3_initialize and [1-9][0-9]* in sqlite3_open failed in turn, 0 failures$' oom
check rekey           '^ALL TESTS PASSED \(0 failures, [0-9]+ warnings, 0 skipped\)$' rekey
check thread          '^OK: 0 failure\(s\)$'                               thread
check aes             '^[1-9][0-9]* checks, 0 failures$'                   aes
check crash           '^[1-9][0-9]* runs, 0 failures$'                     crash
check vfsstack        '^[1-9][0-9]* checks, 0 failures$'                   vfsstack
check zeropage        '^OK: 0 failure\(s\)$'                               zeropage

cd "$SRC"
emit_ctrf "sqlite3mc-testsuite" "$passed" "$failed" 0
