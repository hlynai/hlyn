# SPDX-License-Identifier: Apache-2.0
"""Plants for the stop procedure (HL-17.12): each fix removed alone must fail
its own test. Run: python3 tools/plant.py tools/plants/stops.py"""

ARGS = ["tests/test_stops.py", "tests/test_canary.py", "tests/test_tree.py",
        "-k", "scans or chain or kill or wont_die or quiet or mid_scan or told_before or alone_stops"]

TREE, CANARY = "src/hlyn/tree.py", "src/hlyn/canary.py"
LOOP = "        while (quiet < 10 or time.monotonic() - since < quiet_for) and time.monotonic() < deadline:"
SETTLE = "        while time.monotonic() < end:  # the whole time"
PASSES = "        if not left or time.monotonic() >= deadline:"
CALL = "                if found_one is not None:\n                    found_one(pid, told)\n"
AFTER = ("        for pid, told in found:\n"
         "            if found_one is not None:\n                found_one(pid, told)\n")
INTACT = "        if not self.intact():\n            return \"can't"
TOLD = "                self.told[key] = who if mine else None\n"
NEW = "                if mine and found_one is not None:\n                    found_one(pid, who)\n"
WALK = "            if found_one is not None:\n                found_one(pid, got[2])\n"

MISSED = "test_a_process_the_scans_miss_for_a_while_is_stopped_before_the_kill"
TIMED = "test_the_scans_go_on_for_a_time_as_well_as_a_count"
QUIET = "test_a_run_that_never_goes_quiet_still_ends_in_time"
CHAIN = "test_a_chain_is_frozen_the_moment_a_scan_finds_a_link"
KILL = "test_what_a_kill_starts_is_found_by_scanning_after_it"
STUCK = "test_a_process_that_wont_die_is_named_and_the_stop_ends_in_time"
MID = "test_each_of_the_runs_processes_is_told_mid_scan_even_when_already_known"
BEFORE = "test_each_process_is_told_before_its_children_are_read"


def plant(name, file, old, new, *expect, on=None):
    found = {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}
    return {**found, "on": on} if on else found


PLANTS = [
    # Linux before 7.1: a gate stands before every `hlyn run`; behind it,
    # hlyn stopped on Ctrl-Z by itself, before the command (CI 2026-12-01).
    plant("hlyn stops on Ctrl-Z before the gate has", "src/hlyn/cli.py",
          "            restore.setdefault(signal.SIGTSTP, signal.signal(signal.SIGTSTP, forward))\n",
          "            pass\n", *(f"test_ctrl_z_sent_to_hlyn_alone_stops_the_whole_run[{case}]"
                          for case in ("no-gate", "behind-a-gate")), on="linux"),
    plant("quiet after three scans", TREE, LOOP, LOOP.replace("quiet < 10", "quiet < 3"), MISSED),
    plant("quiet by count alone", TREE, LOOP,
          "        while quiet < 10 and time.monotonic() < deadline:", TIMED),
    plant("quiet loop with no budget", TREE, LOOP,
          LOOP.replace(" and time.monotonic() < deadline", ""), QUIET),
    plant("frozen only after the whole scan", TREE, "            found = scan(freeze)",
          "            found = scan(lambda pid, who: None)", CHAIN),
    plant("no check after the kill", TREE, SETTLE, "        while False:  # the whole time",
          KILL, STUCK, QUIET),
    plant("one scan after the kill", TREE, "            if left:\n                break\n",
          "            break\n", KILL),
    plant("passes with no budget", TREE, PASSES, "        if not left:", STUCK, QUIET),
    plant("canary: told after the whole scan", CANARY, CALL + INTACT, AFTER + INTACT, MID, on="darwin"),
    plant("canary: told only when new", CANARY, TOLD, TOLD + NEW, MID, on="darwin"),
    plant("walk: told after the walk", TREE, WALK + "        todo.extend", "        todo.extend",
          BEFORE, on="linux"),
]
