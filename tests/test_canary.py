# SPDX-License-Identifier: Apache-2.0
"""macOS: the run's canary (`canary.py`, HL-17.10).

Each run grants reading one file of its own and not its twin beside it; a
process is the run's when `sandbox_check` says it may read the first and not
the second. The folder must be outside every grant (T11), its files the ones
made, and a check of a throwaway process given the run's profile must pass
before anything is told by them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

import pytest
from conftest import SRC, enforces

from hlyn import canary, cli

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the canary is macOS's")
pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

CACHES = os.path.expanduser("~/Library/Caches/hlyn/runs")
TMP = os.path.join(os.path.realpath(tempfile.gettempdir()), "hlyn-runs")


def folders():
    """The canary folders in the two usual places now."""
    return {os.path.join(place, name) for place in (CACHES, TMP) if os.path.isdir(place)
            for name in os.listdir(place)}


def plan(*flags):
    return cli._policy(cli.build().parse_args(["run", *flags, "--", "x"]))


def hlyn(tmp_path, *flags, command=("/bin/sleep", "2")):
    log = tmp_path / "r.jsonl"
    starts = "import sys\nfrom hlyn.cli import main\nsys.exit(main())"
    return log, subprocess.Popen([sys.executable, "-c", starts,
                                  "run", "--log", str(log), "--no-report", *flags, "--", *command],
                                 env={**os.environ, "PYTHONPATH": SRC}, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)


def children(pid):
    """`pid`'s children, each with its program's name."""
    got = subprocess.run(["ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True,
                         check=True).stdout
    rows = (line.split(None, 2) for line in got.splitlines())
    return {int(kid): os.path.basename(name) for kid, parent, name in rows if int(parent) == pid}


def usage(log):
    return next(json.loads(line) for line in log.read_text().splitlines() if '"kind": "usage"' in line)


def appears(before, within=5.0):
    end = time.monotonic() + within
    while time.monotonic() < end:
        new = folders() - before
        if new:
            return new
        time.sleep(0.02)
    return set()


@MAC
@pytest.mark.parametrize(("flags", "place"), [([], CACHES), (["--read", os.path.expanduser("~")], TMP),
                                               (["--write", os.path.expanduser("~")], TMP)],
                         ids=["no grant", "read home", "write home"])
def test_the_run_is_told_by_its_canary_in_a_folder_no_grant_covers(tmp_path, flags, place):
    before = folders()
    _, run = hlyn(tmp_path, *flags)
    new = appears(before)
    time.sleep(0.5)
    kids = children(run.pid)
    folder = next(iter(new)) if len(new) == 1 else None
    told = canary.Canary(folder) if folder else None
    print(f"flags {flags}: new folder {new}; launcher {run.pid}, its children {kids}")
    members = [kids[pid] for pid in kids if told and told.member(pid)]
    me = told.member(os.getpid()) if told else None
    run.wait(30)
    print(f"members {members}; this unconfined test a member: {me}; after the run {folders() - before}")
    assert folder is not None and os.path.dirname(folder) == place
    assert members == ["sleep"], "the command is the run's, hlyn's own listener (log) is not"
    assert sorted(kids.values()) == ["log", "sleep"]
    assert me is False, "an unconfined process is not"
    assert folders() - before == set(), "removed when the run ends"


@MAC
def test_a_run_whose_grants_leave_no_folder_says_so(tmp_path):
    log, run = hlyn(tmp_path, "--read", "/", command=("/bin/echo", "ran"))
    run.wait(30)
    left = usage(log)["left_running"]
    print(left)
    assert left["off"].startswith("no folder outside the run's grants for its canary: "
                                                   "~/Library/Caches/hlyn/runs (under /)")


@MAC
def test_a_run_with_a_folder_left_is_not_counted_yet(tmp_path):
    """The twin of the above: the canary is made; counting by it is HL-17.11."""
    log, run = hlyn(tmp_path, command=("/bin/echo", "ran"))
    run.wait(30)
    left = usage(log)["left_running"]
    print(left)
    assert left == {"off": "not counted on macOS yet"}


class Stub:
    """`sandbox_check` that answers `allowed` for every path, and says every
    process is confined."""

    def __init__(self, allowed):
        self.allowed = allowed

    def sandbox_check(self, pid, operation, flags, *path):
        return 1 if operation is None else (0 if self.allowed else 1)


@MAC
def test_the_selftest_passes_with_the_runs_own_profile_and_fails_when_macos_answers_otherwise():
    from hlyn.core import mac

    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        profile = mac.profile(given.with_(read=(*given.read, made.path)))
        real = made.selftest(profile)
        allows = made.selftest(profile, api=Stub(True))
        refuses = made.selftest(profile, api=Stub(False))
        ungranted = made.selftest(mac.profile(given))
        print(f"real {real!r}\nallows all {allows!r}\nrefuses all {refuses!r}")
        print(f"canary not granted {ungranted!r}")
        assert real is None
        assert allows == refuses == ungranted == (
            "a process given the run's profile isn't told as the run's (sandbox_check changed?)")
    finally:
        made.remove()


class Everyone:
    """`sandbox_check` that tells every process as the run's."""

    def sandbox_check(self, pid, operation, flags, *path):
        return 1 if operation is None or path[0].endswith(b"/twin") else 0


@MAC
def test_the_selftest_fails_when_every_process_is_told_as_the_runs():
    from hlyn.core import mac

    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        said = made.selftest(mac.profile(given.with_(read=(*given.read, made.path))), api=Everyone())
        print(said)
        assert said == "an unconfined process is told as the run's (sandbox_check changed?)"
    finally:
        made.remove()


class Late:
    """`sandbox_check` that says the probe is the run's, but only after
    waiting long enough for it to have exited."""

    def __init__(self):
        self.calls = 0

    def sandbox_check(self, pid, operation, flags, *path):
        self.calls += 1
        if self.calls == 1:
            time.sleep(0.5)
        if pid == os.getpid():
            return 0 if operation is None else 1
        return 1 if operation is None or path[0].endswith(b"/twin") else 0


@MAC
def test_a_profile_sandbox_exec_wont_take_is_said_with_its_error():
    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        said = made.selftest("(version 1)(this is not a profile)")
        print(repr(said))
        assert said is not None and said.startswith("a process given the run's profile ")
        assert "unbound variable: this" in said
    finally:
        made.remove()


@MAC
def test_a_probe_that_has_exited_is_not_taken_as_an_answer():
    """Whatever `sandbox_check` says of a pid, a probe no longer running
    answers nothing."""
    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        said = made.selftest("(version 1)(this is not a profile)", api=Late())
        print(repr(said))
        assert said is not None and said.startswith("a process given the run's profile exited: ")
    finally:
        made.remove()


@MAC
@pytest.mark.parametrize("change", ["twin removed", "twin replaced", "canary replaced"])
def test_files_that_are_not_the_ones_made_tell_nothing(change):
    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        before = made.intact()
        path = made.path if change.startswith("canary") else made.twin
        os.unlink(path)
        if change.endswith("replaced"):
            open(path, "w").close()
        print(change, before, made.intact(), made.selftest("(version 1)(allow default)"))
        assert before is True and made.intact() is False
        assert made.selftest("(version 1)(allow default)") == "its canary files were changed or removed"
    finally:
        made.remove()


def test_a_place_under_a_grant_is_passed_over():
    """Without making anything: which place a set of grants leaves."""
    home = os.path.expanduser("~")
    print(canary._covered(canary._place(canary.PLACES[0]), [home]), canary._covered(TMP, [home]))
    assert canary._covered(canary._place(canary.PLACES[0]), [home]) == home
    assert canary._covered(canary._place(canary.PLACES[0]), True) == "everything"
    assert canary._covered(canary._place(canary.PLACES[0]), ["/elsewhere"]) is None
