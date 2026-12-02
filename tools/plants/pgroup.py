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


def plant(name, file, old, new, *expect, on=None):
    found = {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}
    return {**found, "on": on} if on else found


PLANTS = [
    plant("the --keep-running count reaps the held child", CLI,
          "        if found or (tree.reap(held), not tree.adopted(helpers, held))[1]:\n",
          "        if found or (tree.reap(0), not tree.adopted(helpers, held))[1]:\n",
          "test_the_keep_running_count_never_reaps_the_held_child"),
    plant("the held child is taken for an orphan", TREE,
          "        if kid == skip:\n            continue\n", "",
          "test_adopted_leaves_out_the_launchers_held_child[only-the-held-child]"),
    # Linux before 7.1 puts a gate in front of every `hlyn run` (unix
    # sockets, jail.watched), and the gate passes the keys on itself: the
    # launcher's own passing on is macOS's here.
    plant("the group is never signalled (Linux)", PGROUP, "            os.killpg(self.number, number)\n",
          "            pass\n", HELD, PIN, BLIND, on="linux"),
    plant("the group is never signalled (macOS)", PGROUP, "            os.killpg(self.number, number)\n",
          "            pass\n", HELD, BLIND, KEYS, on="darwin"),
    plant("a group no longer surely the run's is signalled", PGROUP,
          "        if self.held():\n", "        if True:\n", HELD, PIN),
    plant("hlyn's own group may be signalled", PGROUP,
          "        if self.number <= 1 or self.number == os.getpgrp():\n",
          "        if self.number <= 1:\n", OWN),
    plant("the leader is reaped at its exit (Linux: the launcher's other children still pin)", PGROUP,
          "HOLD = waitid.AVAILABLE\n", "HOLD = False\n", HELD, STOPS,
          f"{BETWEEN}[exited-between]", f"{BETWEEN}[no-exit-to-see]", on="linux"),
    plant("the leader is reaped at its exit (macOS: nothing else pins)", PGROUP,
          "HOLD = waitid.AVAILABLE\n", "HOLD = False\n", HELD, STOPS, BLIND, KILLS,
          f"{BETWEEN}[exited-between]", f"{BETWEEN}[no-exit-to-see]", on="darwin"),
    plant("macOS: a stopped child is taken for an exit", PGROUP,
          # the first look; the second, after ECHILD, is 4 deeper (1e77e1c)
          "WNOWAIT)\n            if seen is not None and seen.si_code in _EXITS:\n",
          "WNOWAIT)\n            if seen is not None:\n", STOPS, KEYS, on="darwin"),
    plant("the stop doesn't freeze the group before each scan", TREE,
          "                whole(signal.SIGSTOP)  # each time: on macOS a member mid-fork can miss one\n",
          "                pass\n", FROZEN),
    plant("the ending doesn't freeze the group first", TREE,
          "    held = whole is not None and whole(signal.SIGSTOP)\n", "    held = False\n", FIRST, CLEAN),
    plant("the ending never lets the group go", TREE, "            whole(signal.SIGCONT)  # let go: to answer"
          " SIGTERM, or as it was, with nothing found\n", "            pass\n", FIRST, CLEAN),
    # Not "the command shares hlyn's group": both sides set it, so no single
    # edit plants that (either alone is enough, as shells do).
    plant("the command's group is never found (Linux)", PGROUP,
          "    return [Group(number, held)] if leads and number != os.getpgrp() else []\n", "    return []\n",
          BLIND, KILLS, "test_led_is_a_group_its_number_leads_and_none_other", on="linux"),
    plant("the command's group is never found (macOS)", PGROUP,
          "    return [Group(number, held)] if leads and number != os.getpgrp() else []\n", "    return []\n",
          BLIND, KEYS, KILLS, "test_led_is_a_group_its_number_leads_and_none_other", on="darwin"),
    plant("the terminal's keys aren't passed on", CLI, "        if lone and tty is None and grouped:\n",
          "        if False:\n", KEYS, on="darwin"),
    # HL-113: the kill lines name the command's group while any of it runs.
    plant("the kill lines never name the group", CLI,
          "    named = group is not None and (live or inside)\n", "    named = False\n",
          KILLS, f"{NAMES}[found-in-it-none-seen-running]", f"{NAMES}[running-and-one-outside]"),
    # A member found in the pinned group names it, though none was seen running (systemd bed).
    plant("a member found in the group doesn't name it", CLI, "                inside = True\n",
          "                outside.append(pid)\n", f"{NAMES}[found-in-it-none-seen-running]",
          f"{NAMES}[running-and-one-outside]", KILLS),
    plant("the group named while not pinned", CLI, "    pinned = group is not None and group.pinned()\n",
          "    pinned = group is not None\n", f"{NAMES}[not-pinned]"),
    plant("live counts the held leader (Linux)", PGROUP,
          '                if got is not None and got[1] != "Z" and _of(kid) == self.number:\n',
          "                if got is not None and _of(kid) == self.number:\n", LIVE, on="linux"),
    plant("live counts the held leader (macOS)", PGROUP,
          "            os.killpg(self.number, 0)\n        except OSError:\n            return False\n",
          "            os.killpg(self.number, 0)\n        except ProcessLookupError:\n"
          "            return False\n        except PermissionError:\n            return True\n",
          LIVE, DAEMON, "test_a_chain_that_leaves_the_group_is_not_reached_by_it", on="darwin"),
]
