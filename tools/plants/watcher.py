# SPDX-License-Identifier: Apache-2.0
"""Plants for the watched limits' poller (HL-17.32, T19). Run on both:
    python3 tools/plant.py tools/plants/watcher.py
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/watcher.py'"""

ARGS = ["tests/test_watcher.py"]

WATCHER = "src/hlyn/watcher.py"
WAIT = "test_the_wait_is_half_the_headroom_at_the_fastest_rate"
OVER = "test_a_fast_grower_is_stopped_near_the_cap_with_the_launcher_busy"
CLI = "src/hlyn/cli.py"
ENDS = "test_a_run_ends_its_watchers_whatever_they_watch"
CLOSE = "        if full is not None:  # the watchers started here end here, whatever limits they watch,\n"

PLANTS = [
    {"name": "a fixed 250 ms, not paced", "file": WATCHER,
     "old": "    return min(SLOWEST, max(FASTEST, headroom / (2 * rate)))\n", "new": "    return SLOWEST\n",
     "expect": [OVER, f"{WAIT}[0-16000000000.0-0.001]", f"{WAIT}[1048576-16000000000.0-0.001]",
                f"{WAIT}[1000000000.0-16000000000.0-0.03125]", f"{WAIT}[1000000000.0-8000000000.0-0.0625]"]},
    {"name": "passing the limit never told", "file": WATCHER,
     "old": "                self.over(used)\n", "new": "", "expect": [OVER]},
    # Found 2026-11-28: closed only when --memory was set.
    {"name": "watchers ended only with --memory", "file": CLI, "old": CLOSE,
     "new": "        if full is not None and full.memory is not None:\n", "expect": [f"{ENDS}[disk-floor]"]},
    {"name": "watchers never ended", "file": CLI, "old": CLOSE, "new": "        if False:\n",
     "expect": [f"{ENDS}[disk-floor]", f"{ENDS}[memory]", f"{ENDS}[both]"]},
]
