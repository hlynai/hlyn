# SPDX-License-Identifier: Apache-2.0
"""Plants for ending the command's process group whole (HL-89, pgroup.py).
Run: python3 tools/plant.py tools/plants/pgroup.py

The chain test of test_leftovers sees the scans outrun only on a machine
fast enough (GitHub's x86_64 runner, 3 runs in 10): a plant there would be
caught only sometimes. These are caught every time: by the units, by real
groups of this test's own, and by the chain run with hlyn's scans blinded."""

ARGS = ["tests/test_pgroup.py", "tests/test_tree_units.py", "-k",
        "group or stop_is_a_stop or led_is or keys or no_scan or leaves_the_group or held or kill_lines"
        " or daemon_and_names",
        "tests/test_leftovers.py", "tests/test_stops.py"]

# The command's process group is a layer below every run's cgroup (HL-116.2):
# with a user manager the cgroup would end the chains these plants leave.
UNMANAGED = True

PGROUP = "src/hlyn/pgroup.py"
TREE = "src/hlyn/tree.py"
CLI = "src/hlyn/cli.py"
HELD = "test_a_group_is_signalled_while_its_leader_is_held_and_not_once_it_is_reaped"
OWN = "test_hlyns_own_group_is_never_signalled"
PIN = "test_on_linux_a_child_still_in_the_group_pins_it"
STOPS = "test_a_stop_is_a_stop_and_an_exit_is_seen_without_reaping_it"
BLIND = "test_a_chain_no_scan_finds_is_ended_by_its_process_group"
KEYS = "test_the_terminals_keys_reach_the_command_when_no_terminal_is_handed_over"
FROZEN = "test_stop_freezes_the_group_before_every_scan_then_kills_it[its-group]"
FIRST = "test_end_freezes_the_group_then_finds_names_and_asks_what_is_in_it"
NAMES = "test_the_kept_line_names_the_group_while_a_member_found_is_in_it"
BETWEEN = "test_an_exit_between_the_two_looks_is_an_exit"
CLEAN = "test_end_with_nothing_in_the_group_lets_it_go_as_it_was"
LIVE = "test_live_is_a_member_that_runs_never_the_held_leader"
KILLS = "test_the_kill_lines_stop_a_kept_chain"
DAEMON = "test_keep_running_leaves_the_daemon_and_names_it"


def plant(name, file, old, new, *expect, on=None, may=None):
    found = {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}
    return {**found, **({"on": on} if on else {}), **({"may": may} if may else {})}


BLINDS = [f"{BLIND}[no-gate]", f"{BLIND}[behind-a-gate]"]  # parametrized: each case

KILLSS = [f"{KILLS}[no-gate]", f"{KILLS}[behind-a-gate]"]  # parametrized: each case

# macOS behind --net's gate (HL-117.1): the gate holds the command, and these
# see the group ended whole, or left alone once it is no longer surely the run's.
GATE = "test_behind_a_gate_a_group_no_longer_held_is_never_signalled"
TIMED = "test_a_time_stop_ends_a_chain_in_the_commands_group"
TIMEDS = [f"{TIMED}[no-gate]", f"{TIMED}[behind-a-gate]"]

PLANTS = [
    plant("the --keep-running count reaps the held child", CLI,
          "        if found or (tree.reap(held), not tree.adopted(helpers, held))[1]:\n",
          "        if found or (tree.reap(0), not tree.adopted(helpers, held))[1]:\n",
          "test_the_keep_running_count_never_reaps_the_held_child",
          # The kept chain's kill lines, on Linux: one case or the other fails now and then
          # (GitHub behind-a-gate, Docker's bed no-gate, 2026-12-04): reaping any child
          # can take one of the chain's; which, and whether, is timing.
          may=KILLSS),
    plant("the held child is taken for an orphan", TREE,
          "        if kid == skip:\n            continue\n", "",
          "test_adopted_leaves_out_the_launchers_held_child[only-the-held-child]"),
    # Linux before 7.1 puts a gate in front of every `hlyn run` (unix
    # sockets, jail.watched), and the gate passes the keys on itself: the
    # launcher's own passing on is macOS's here.
    plant("the group is never signalled (Linux)", PGROUP, "            os.killpg(self.number, number)\n",
          # The time stop's chain: the scans end it here, but GitHub's x86_64
          # runner outruns them (above), so it fails there only (plants.yml, 2026-12-04).
          "            pass\n", HELD, PIN, *BLINDS, on="linux", may=TIMEDS),
    plant("the group is never signalled (macOS)", PGROUP, "            os.killpg(self.number, number)\n",
          "            pass\n", HELD, *BLINDS, KEYS, f"{GATE}[gate-left]", *TIMEDS,
          on="darwin"),
    plant("a group no longer surely the run's is signalled (Linux)", PGROUP,
          "        if self.held():\n", "        if True:\n", HELD, PIN, on="linux"),
    plant("a group no longer surely the run's is signalled (macOS)", PGROUP,
          "        if self.held():\n", "        if True:\n", HELD, f"{GATE}[gate-killed]", on="darwin"),
    plant("hlyn's own group may be signalled", PGROUP,
          "        if self.number <= 1 or self.number == os.getpgrp():\n",
          "        if self.number <= 1:\n", OWN),
    plant("the leader is reaped at its exit (Linux: the launcher's other children still pin)", PGROUP,
          "HOLD = waitid.AVAILABLE\n", "HOLD = False\n", HELD, STOPS,
          f"{BETWEEN}[exited-between]", f"{BETWEEN}[no-exit-to-see]", on="linux"),
    plant("the leader is reaped at its exit (macOS: nothing else pins)", PGROUP,
          "HOLD = waitid.AVAILABLE\n", "HOLD = False\n", HELD, STOPS, *BLINDS, *KILLSS,
          f"{BETWEEN}[exited-between]", f"{BETWEEN}[no-exit-to-see]", f"{GATE}[gate-killed]",
          f"{GATE}[gate-left]", *TIMEDS, on="darwin"),
    plant("macOS: a stopped child is taken for an exit", PGROUP,
          # the first look; the second, after ECHILD, is 4 deeper (1e77e1c)
          "WNOWAIT)\n            if seen is not None and seen.si_code in _EXITS:\n",
          "WNOWAIT)\n            if seen is not None:\n", STOPS, KEYS, on="darwin"),
    plant("the stop doesn't freeze the group before each scan (Linux)", TREE,
          "                whole(signal.SIGSTOP)  # each time: on macOS a member mid-fork can miss one\n",
          "                pass\n", FROZEN, on="linux"),
    plant("the stop doesn't freeze the group before each scan (macOS)", TREE,
          "                whole(signal.SIGSTOP)  # each time: on macOS a member mid-fork can miss one\n",
          # gate-left fails in some runs only (a fork escapes the unfrozen scan): may, not expect
          "                pass\n", FROZEN, on="darwin", may=[f"{GATE}[gate-left]"]),
    plant("the ending doesn't freeze the group first", TREE,
          "    held = whole is not None and whole(signal.SIGSTOP)\n", "    held = False\n", FIRST, CLEAN),
    plant("the ending never lets the group go", TREE, "            whole(signal.SIGCONT)  # let go: to answer"
          " SIGTERM, or as it was, with nothing found\n", "            pass\n", FIRST, CLEAN),
    # Not "the command shares hlyn's group": both sides set it, so no single
    # edit plants that (either alone is enough, as shells do).
    plant("the command's group is never found (Linux)", PGROUP,
          "    return [Group(number, held)] if leads and number != os.getpgrp() else []\n", "    return []\n",
          *BLINDS, *KILLSS, "test_led_is_a_group_its_number_leads_and_none_other", on="linux",
          may=TIMEDS),  # as the group never signalled (Linux): GitHub's runner outruns the scans
    plant("the command's group is never found (macOS)", PGROUP,
          "    return [Group(number, held)] if leads and number != os.getpgrp() else []\n", "    return []\n",
          # behind the gate the gate's hold names the group (HL-117.1), not this
          BLINDS[0], KEYS, KILLSS[0], TIMEDS[0], "test_led_is_a_group_its_number_leads_and_none_other",
          on="darwin"),
    plant("the terminal's keys aren't passed on", CLI, "        if lone and tty is None and grouped:\n",
          "        if False:\n", KEYS, on="darwin"),
    # HL-113: the kill lines name the command's group while any of it runs.
    plant("the kill lines never name the group", CLI,
          "    named = group is not None and (live or inside)\n", "    named = False\n",
          *KILLSS, f"{NAMES}[found-in-it-none-seen-running]", f"{NAMES}[running-and-one-outside]"),
    # A member found in the pinned group names it, though none was seen running (systemd bed).
    # On macOS the chain is seen running (Group.live), which names it anyway.
    plant("a member found in the group doesn't name it (Linux)", CLI, "                inside = True\n",
          "                outside.append(pid)\n", f"{NAMES}[found-in-it-none-seen-running]",
          f"{NAMES}[running-and-one-outside]", *KILLSS, on="linux"),
    plant("a member found in the group doesn't name it (macOS)", CLI, "                inside = True\n",
          "                outside.append(pid)\n", f"{NAMES}[found-in-it-none-seen-running]",
          f"{NAMES}[running-and-one-outside]", on="darwin"),
    plant("the group named while not pinned", CLI, "    pinned = group is not None and group.pinned()\n",
          "    pinned = group is not None\n", f"{NAMES}[not-pinned]"),
    plant("live counts the held leader (Linux)", PGROUP,
          '                if got is not None and got[1] != "Z" and _of(kid) == self.number:\n',
          "                if got is not None and _of(kid) == self.number:\n", LIVE, on="linux"),
    plant("live counts the held leader (macOS)", PGROUP,
          "            os.killpg(self.number, 0)\n        except OSError:\n            return False\n",
          "            os.killpg(self.number, 0)\n        except ProcessLookupError:\n"
          "            return False\n        except PermissionError:\n            return True\n",
          # The chain that leaves the group: caught here, passed on GitHub's macOS runner
          # (plants.yml, 2026-12-04): timing, unexplained.
          LIVE, DAEMON, on="darwin", may=["test_a_chain_that_leaves_the_group_is_not_reached_by_it"]),
]
