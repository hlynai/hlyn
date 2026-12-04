# SPDX-License-Identifier: Apache-2.0
"""Plants for ending what the command leaves (HL-17.14). Run:
python3 tools/plant.py tools/plants/leftovers.py"""

ARGS = ["tests/test_leftovers.py", "tests/test_cli.py", "tests/test_canary.py", "tests/test_report_run.py",
        "-k", "daemon or keep_running or detached or background_child or cant_be_told or ended or reaps"]

CLI, TREE, PROCNS = "src/hlyn/cli.py", "src/hlyn/tree.py", "src/hlyn/procns.py"
ENDS = "        if not failed and not (full is not None and full.stopped is not None):\n"
TERM = ("        asked: set[tuple[int, Hashable]] = {(pid, who) for pid, who in found\n"
        "                                            if signal_(pid, who, signal.SIGTERM)}\n")
GRACE = "    deadline = time.monotonic() + grace\n"
TELL = ("        if not chosen.keep_running or counted:\n"
        "            _tellable(adopting, marked, grants, ear.tag, way, counting=chosen.keep_running)\n")
LAST = "    _last()\n    os.write(out, struct.pack(\"i\", status))\n"

SAVES = "test_a_daemon_left_running_is_asked_to_go_and_saves_its_work"
DEAF = "test_a_daemon_that_ignores_being_asked_is_ended_anyway"
KEPT = "test_keep_running_leaves_the_daemon_and_names_it"
REFUSED_NS = "test_keep_running_in_the_agents_own_process_view_is_refused"
CLI_DEFAULT = "test_by_default_a_detached_child_is_ended_with_the_command"
CLI_KEPT = "test_a_detached_child_kept_running_outlives_the_command_and_stays_confined"
MAC_DEFAULT = "test_by_default_a_detached_program_is_ended_when_the_command_ends"
MAC_KEPT = "test_a_detached_program_is_counted_as_left_running_one_of_all"
MAC_REFUSED = "test_a_run_whose_leftovers_cant_be_told_apart_is_refused_before_it_starts"
BACKGROUND = "test_a_background_child_does_not_hold_the_run_open"
CHAIN = "test_a_fork_and_exit_chain_left_by_a_finished_command_is_ended_every_time"
CHAIN_KEPT = "test_keep_running_leaves_the_chain_running_and_says_so_every_time"
LEAVES = "test_a_chain_that_leaves_the_group_is_ended_by_the_runs_cgroup"
BLIND = "test_a_chain_no_scan_finds_is_ended_by_its_process_group"  # ended, and its --keep-running twin
REAPS = "test_the_ending_reaps_what_the_chain_leaves_as_it_goes"
SCANS = "                return tree.members(os.getpid(), helpers, found_one)\n"
REAP = "                tree.reap(held)\n" + SCANS


def plant(name, file, old, new, *expect, on=None, may=None):
    found = {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}
    return {**found, **({"on": on} if on else {}), **({"may": may} if may else {})}


BLINDS = [f"{BLIND}[no-gate]", f"{BLIND}[behind-a-gate]"]  # parametrized: each case
LEADERLESS = "test_a_process_whose_main_thread_exited_is_ended_by_the_runs_cgroup"
SAID = "test_programs_ended_by_scans_are_said_so_and_by_the_cgroup_not"  # its exact line (HL-116)
SAIDS = [f"{SAID}[user-manager]", f"{SAID}[no-user-manager]"]
# Where the run has a cgroup (CI, tools/sdtest.sh); elsewhere these skip. Found
# by plants.yml's second run (2026-12-04): HL-116.2 made the cgroup every run's.
CGROUPED = [f"{LEAVES}[its-limits-cgroup]", f"{LEAVES}[by-default]", f"{LEADERLESS}[its-cgroup]",
            f"{LEADERLESS}[by-default]"]

PLANTS = [
    plant("the run's cgroup has no pass over each thread (HL-116)", "src/hlyn/cgroup.py",
          "                os.kill(int(tid), 9)  # SIGKILL to one thread ends its whole process\n",
          "                pass\n",
          f"{LEADERLESS}[its-cgroup]", f"{LEADERLESS}[by-default]", on="linux"),
    # Runs only where the run has a cgroup (tools/sdtest.sh, CI): elsewhere skipped.
    plant("the run's cgroup isn't asked to end it (HL-116)", TREE, "            out.exact = exact()\n",
          "            pass\n", *CGROUPED, on="linux"),
    plant("the ending doesn't reap as it goes (HL-115)", CLI, REAP, SCANS, REAPS, on="linux"),
    plant("never end leftovers", CLI, ENDS, "        if False:\n",
          SAVES + "[launcher]", DEAF + "[launcher]", CLI_DEFAULT, MAC_DEFAULT, BACKGROUND, KEPT, MAC_KEPT,
          CHAIN, CHAIN_KEPT, *BLINDS, REAPS, *CGROUPED, *SAIDS),
    plant("end them even with --keep-running", CLI,
          "            book.leftovers = {**before, \"kept\": True} if chosen.keep_running else {",
          "            book.leftovers = {",
          KEPT, CLI_KEPT, MAC_KEPT, CHAIN_KEPT, *BLINDS),
    plant("no SIGTERM first", TREE, TERM, "        asked: set[tuple[int, Hashable]] = set()\n",
          SAVES + "[launcher]", *SAIDS),
    plant("no grace", TREE, GRACE, "    deadline = time.monotonic()\n",
          # The deaf daemon: ended in time anyway on GitHub's macOS runner, not on
          # this Mac or the Linux beds (plants.yml, 2026-12-04): timing, unexplained.
          SAVES + "[launcher]", REAPS, may=[DEAF + "[launcher]"]),
    plant("macOS: no check before the start", CLI, TELL, "", MAC_REFUSED, on="darwin"),
    plant("namespace: no SIGTERM before pid 1 exits", PROCNS, LAST,
          "    os.write(out, struct.pack(\"i\", status))\n",
          SAVES + "[own process view]", DEAF + "[own process view]", on="linux"),
    plant("namespace: --keep-running not refused", CLI, "        if procns.possible():  # its pid 1",
          "        if False:  # its pid 1", REFUSED_NS, on="linux"),
]
