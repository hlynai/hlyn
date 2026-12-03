# SPDX-License-Identifier: Apache-2.0
"""Plants for the watched limits' poller (HL-17.32, T19). Run on both:
    python3 tools/plant.py tools/plants/watcher.py
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/watcher.py'"""

import os

# Where the bed has the run's cgroup, --memory is the kernel's (memory.max),
# not watched: a run with --memory alone has no watcher to end, and with
# --disk-floor too its one watcher is the floor's (found by plants.yml on
# GitHub's runner, 2026-12-04; the systemd bed the same).
CGROUP = "cgroup" in os.environ.get("HLYN_BED_HAS", "").split(",")

ARGS = ["tests/test_watcher.py"]

WATCHER = "src/hlyn/watcher.py"
WAIT = "test_the_wait_is_half_the_headroom_at_the_fastest_rate"
OVER = "test_a_fast_grower_is_stopped_at_its_first_read_past_the_cap_with_the_launcher_busy"
QUIET = "test_on_a_quiet_machine_a_fast_grower_is_stopped_near_the_cap"  # run where HLYN_BED_HAS has quiet
PACED = "test_the_wait_between_reads_is_paced_by_the_headroom"
OFTEN = "test_near_the_limit_it_reads_often"
LOOP_WAIT = "            self._done.wait(interval(self.limit - used, self.rate))\n"
CLI = "src/hlyn/cli.py"
ENDS = "test_a_run_ends_its_watchers_whatever_they_watch"
CLOSE = "        if full is not None:  # the watchers started here end here, whatever limits they watch,\n"

PLANTS = [
    {"name": "a fixed 250 ms, not paced", "file": WATCHER,
     "old": "    return min(SLOWEST, max(FASTEST, headroom / (2 * rate)))\n", "new": "    return SLOWEST\n",
     "expect": [OVER, QUIET, OFTEN, f"{PACED}[just-under]", f"{PACED}[1-GiB-under]",
                f"{WAIT}[0-16000000000.0-0.001]", f"{WAIT}[1048576-16000000000.0-0.001]",
                f"{WAIT}[1000000000.0-16000000000.0-0.03125]", f"{WAIT}[1000000000.0-8000000000.0-0.0625]"]},
    {"name": "paced by the cap, not the headroom", "file": WATCHER, "old": LOOP_WAIT,
     "new": "            self._done.wait(interval(self.limit, self.rate))\n",
     "expect": [OVER, OFTEN, f"{PACED}[just-under]", f"{PACED}[1-GiB-under]"]},  # OFTEN: 9 reads at most
    {"name": "passing the limit never told", "file": WATCHER,
     "old": "                self.over(used)\n", "new": "",
     "expect": [OVER, QUIET, "test_at_the_limit_is_not_past_it_and_one_more_byte_is"]},
    {"name": "the first read past the cap let by", "file": WATCHER,
     "old": "            self.peak = max(self.peak, used)\n            if used > self.limit:\n",
     "new": "            first = self.peak <= self.limit\n            self.peak = max(self.peak, used)\n"
            "            if used > self.limit and not first:\n",
     # One read late is a few MB: past QUIET's bound on the systemd bed once, not on Docker's (timing).
     "expect": [OVER], "may": [QUIET]},
    # Found 2026-11-28: closed only when --memory was set.
    {"name": "watchers ended only with --memory", "file": CLI, "old": CLOSE,
     "new": "        if full is not None and full.memory is not None:\n",
     "expect": [f"{ENDS}[disk-floor]", *([f"{ENDS}[both]"] if CGROUP else [])]},
    {"name": "watchers never ended", "file": CLI, "old": CLOSE, "new": "        if False:\n",
     "expect": [f"{ENDS}[disk-floor]", *([] if CGROUP else [f"{ENDS}[memory]"]), f"{ENDS}[both]"]},
]
