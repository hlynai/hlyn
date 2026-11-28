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
# The mutant, written before its tests run: one that ends the machine itself
# (a cgroup mutant took GitHub's runner and the test bed, 2026-11-28) leaves
# no entry in mutants.log, which is written after; this names it.
{ echo "=== begun"; diff module.bak "src/hlyn/$module.py"; } >> mutants.begun
find src tests -name __pycache__ -prune -exec rm -rf {} +
# In a session of its own: a mutant that signals its process group (kill(0),
# an nproc mutant, 2026-11-28) ends this run, which the kill check then shows,
# not mutmut and the whole sweep. Python's setsid: macOS has no setsid(1).
# Linux, two more bounds (2026-11-28: a mutant made a test loop forever,
# growing a list until the bed's VM and GitHub's runner ran out of memory):
# pytest dies with this script, which is all mutmut kills when it times a
# run out (PR_SET_PDEATHSIG), and its heap is held to 2 GiB (RLIMIT_DATA,
# under the 3 GB test bed; the heaviest test grows 1 GB), so a runaway fails
# named, not the machine.
"${PYTHON:-python}" -c '
import ctypes, os, resource, signal, sys
os.setsid()
if sys.platform == "linux":
    ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
    resource.setrlimit(resource.RLIMIT_DATA, (2 << 30, 2 << 30))
os.execvp(sys.argv[1], sys.argv[1:])' \
    "${PYTHON:-python}" -m pytest -x -p no:cacheprovider -rfE "$@" > mutant.out 2>&1
code=$?
{
  echo "=== exit $code"
  diff module.bak "src/hlyn/$module.py"
  grep -E "^(FAILED|ERROR) " mutant.out
  tail -n 2 mutant.out
  # What is left behind after it, to see a leak grow mutant by mutant (a
  # cgroup sweep ended its machine at no fixed mutant, 2026-11-28).
  echo "left: $(ps -A | wc -l | tr -d ' ') processes, $(ls -d /sys/fs/cgroup/user.slice/user-"$(id -u)".slice/user@*/*/hlyn-*.scope 2>/dev/null | wc -l | tr -d ' ') hlyn scopes"
} >> mutants.log
[ "$code" -eq 0 ] || exit 1
