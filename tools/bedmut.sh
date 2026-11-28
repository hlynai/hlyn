#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Mutation of one module on a Linux test bed, as .github/workflows/heavy.yml
# does it, for the modules GitHub's runner can't exercise:
#
#   tools/linuxtest.sh --sh "sh tools/bedmut.sh tmpfs tests/test_scratch.py"
#   tools/sdtest.sh --sh "sh tools/bedmut.sh nproc tests/test_nproc.py"
#
# The baseline, a liveness control (the module broken on purpose must fail its
# tests), mutmut 2.5.1 with tools/mutant.sh, the kill check
# (tools/mutant_log.py), which tests killed, and every survivor: printed in
# full. Runs inside the bed's copy of the tree, so nothing is written back.
set -u
M=$1
shift
T="$*"
echo "== baseline"
python3 -m pytest -vv -rA -p no:cacheprovider $T > baseline.log 2>&1
echo "baseline exit $?"
grep -E "^(PASSED|FAILED|SKIPPED|ERROR)" baseline.log
tail -n 1 baseline.log
cp "src/hlyn/$M.py" module.bak
echo "raise SystemExit('liveness control: broken on purpose')" >> "src/hlyn/$M.py"
if python3 -m pytest -x -q -p no:cacheprovider $T > liveness.log 2>&1; then
    cat liveness.log
    echo "liveness control: the tests passed with the module broken"
    exit 1
fi
cp module.bak "src/hlyn/$M.py"
echo "liveness control: the broken module failed its tests, as it must"
# Each mutant's entry streamed out as it is written: a mutant that ends the
# bed itself (a cgroup mutant ended GitHub's runner twice, 2026-11-28) leaves
# the entries up to it in the caller's log, the last one named.
: > mutants.log
: > mutants.begun
tail -n +1 -f mutants.log | sed -u 's/^/[mutant] /' &
streaming=$!
tail -n +1 -f mutants.begun | sed -u 's/^/[begun] /' &
begun=$!
if [ -n "${MUTANTS:-}" ]; then  # only these ids (each run alone), e.g. to find one that ends the bed
    # mutmut knows ids only from its cache: a first pass makes it, its runner
    # passing the module as it is and failing any change, so no test runs.
    mutmut run --paths-to-mutate "src/hlyn/$M.py" --tests-dir tests \
        --runner "cmp -s module.bak src/hlyn/$M.py" --simple-output > enumerate.log 2>&1
    tail -c 300 enumerate.log | tr '\r' '\n' | tail -n 2
    # That pass marked every mutant killed; untested again, so each id runs.
    python3 -c "import sqlite3; db = sqlite3.connect('.mutmut-cache'); db.execute(\"update Mutant set status = 'untested'\"); db.commit()"
    for id in $MUTANTS; do
        PYTHON=python3 mutmut run "$id" --paths-to-mutate "src/hlyn/$M.py" --tests-dir tests \
            --runner "sh tools/mutant.sh $M $T" --simple-output >> mutation.log 2>&1
    done
else
    PYTHON=python3 mutmut run --paths-to-mutate "src/hlyn/$M.py" --tests-dir tests \
        --runner "sh tools/mutant.sh $M $T" --simple-output > mutation.log 2>&1
fi
kill "$streaming" "$begun"
echo "== mutation: $(tail -c 200 mutation.log | tr '\r' '\n' | grep KILLED | tail -n 1)"
grep -vE "^[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]" mutation.log | tail -n 20
echo "== kill check"
python3 tools/mutant_log.py mutants.log
echo "check exit $?"
echo "== killing tests"
grep -E "^(FAILED|ERROR) " mutants.log | sed -E 's/ - .*//' | sort | uniq -c | sort -rn
for kind in survived suspicious timeout; do
    echo "== $kind"
    for id in $(mutmut result-ids "$kind" 2>/dev/null); do
        echo "=== mutant $id"
        mutmut show "$id" 2>/dev/null | grep -E "^[-+][^-+]"
    done
done
