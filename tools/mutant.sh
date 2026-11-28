#!/bin/sh
# One mutant's test run, for mutmut 2.5.1 in .github/workflows/heavy.yml:
#   sh tools/mutant.sh MODULE TEST...
# Every run is written to mutants.log with the module's change (against the
# module.bak the liveness step left) and the tests that failed, so each kill
# names its test: on 2026-11-28 a macOS job counted mutants killed that pass
# the same tests on a Mac, and nothing showed why.
# mutmut counts only exit 1 as killed (pytest's 2, a broken collection, read
# as survived), so every failure is made 1. No stale .pyc: Python reuses one
# whose source has the same whole-second mtime and size. Exit codes other
# than pytest's 0, 1 and 2 (127: no python) are kills that prove nothing:
# tools/mutant_log.py fails the job on them.
module=$1
shift
find src tests -name __pycache__ -prune -exec rm -rf {} +
"${PYTHON:-python}" -m pytest -x -p no:cacheprovider -rfE "$@" > mutant.out 2>&1
code=$?
{
  echo "=== exit $code"
  diff module.bak "src/hlyn/$module.py"
  grep -E "^(FAILED|ERROR) " mutant.out
  tail -n 2 mutant.out
} >> mutants.log
[ "$code" -eq 0 ] || exit 1
