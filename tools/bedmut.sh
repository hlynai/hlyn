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
PYTHON=python3 mutmut run --paths-to-mutate "src/hlyn/$M.py" --tests-dir tests \
    --runner "sh tools/mutant.sh $M $T" --simple-output > mutation.log 2>&1
echo "== mutation: $(tail -c 200 mutation.log | tr '\r' '\n' | grep KILLED | tail -n 1)"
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
