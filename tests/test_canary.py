# SPDX-License-Identifier: Apache-2.0
"""macOS: the run's canary (`canary.py`, HL-17.10).

Each run grants reading one file of its own and not its twin beside it; a
process is the run's when `sandbox_check` says it may read the first and not
the second. The folder must be outside every grant (T11), its files the ones
made, and a check of a throwaway process given the run's profile must pass
before anything is told by them.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time

import pytest
from conftest import SRC, enforces

from hlyn import canary, cli, tree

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
    assert members == ["sleep"], "the command is the run's, hlyn's own listener (log, under sh) is not"
    assert sorted(kids.values()) == ["sh", "sleep"]  # sh: the listener's lifeline (HL-86)
    assert me is False, "an unconfined process is not"
    assert folders() - before == set(), "removed when the run ends"


@MAC
def test_a_run_whose_grants_leave_no_folder_says_so(tmp_path):
    """With --keep-running it runs, and the count says why it can't be made."""
    log, run = hlyn(tmp_path, "--keep-running", "--read", "/", command=("/bin/echo", "ran"))
    run.wait(30)
    left = usage(log)["left_running"]
    print(left)
    assert left["off"].startswith("no folder outside the run's grants for its canary: "
                                                   "~/Library/Caches/hlyn/runs (under /)")


@MAC
def test_a_run_whose_leftovers_cant_be_told_apart_is_refused_before_it_starts(tmp_path):
    """By default what the command leaves is ended, which needs the canary:
    with no folder for it, the run is refused before the command starts, and
    the refusal names --keep-running (T36)."""
    work = tmp_path / "work"
    work.mkdir()
    marker = work / "ran"
    _, run = hlyn(tmp_path, "--read", "/", "--write", str(work), command=("/usr/bin/touch", str(marker)))
    _, err = run.communicate(timeout=30)
    print(f"exit {run.returncode}; {err}")
    assert run.returncode == 2 and not marker.exists()
    rows = err.rstrip().split("\n")
    assert rows[0] == "hlyn: can't tell this run's programs from your others, to end what it leaves."
    assert rows[1].startswith("      Why: no folder outside the run's grants for its canary")
    assert rows[-1] == "      Or run with --keep-running to leave them running"


class Real:
    """Everything but `sandbox_check` from the real library."""

    def __getattr__(self, name):
        return getattr(canary._api(), name)


class Stub(Real):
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


class Everyone(Real):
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


class Late(Real):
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
        # Never asked: it exits before it is /bin/sleep (canary.selftest waits for that).
        assert said is not None and said.startswith("a process given the run's profile didn't start: ")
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


# HL-17.11: counting the run's processes by the canary.
LEAVES = ("import os, sys, time\n"
          "if os.fork() == 0:\n"
          "    os.setsid()\n"
          "    if os.fork() == 0:\n"
          "        open(sys.argv[1], 'w').write(str(os.getpid()))\n"
          "        time.sleep(30)\n"
          "        os._exit(0)\n"
          "    os._exit(0)\n"
          "os.wait()\n"
          "time.sleep(float(sys.argv[2]))\n")


def leaves(out, hold):
    """The command: a detached program of its own (pid in `out`/pid), then `hold` seconds."""
    return (sys.executable, "-c", LEAVES, str(out / "pid"), hold)


def leftover(path, within=5.0):
    """The pid the program writes to `path`, once it has: made, then written."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        with contextlib.suppress(OSError, ValueError):
            return int(open(path).read())
        time.sleep(0.02)
    return int(open(path).read())


@MAC
def test_a_detached_program_is_counted_as_left_running_one_of_all(tmp_path):
    out = tmp_path / "work"
    out.mkdir()
    log, run = hlyn(tmp_path, "--keep-running", "--write", str(out), command=leaves(out, "0"))
    run.wait(30)
    left = leftover(out / "pid")
    try:
        everyone = len(canary.pids())
        got = usage(log)["left_running"]
        print(f"the program {left}, alive {canary.ident(left)}; {everyone} processes on the machine; {got}")
        assert got["value"] == 1 and got["names"] == ["Python"] and got["kept"] is True
        assert canary.ident(left) is not None, "kept running"
        assert got["method"] == ("this user's processes that may read the run's canary and not its twin "
                                 "(sandbox_check)")
    finally:
        os.kill(left, 9)


@MAC
def test_by_default_a_detached_program_is_ended_when_the_command_ends(tmp_path):
    """The twin of the --keep-running count: the same program, asked to go
    (SIGTERM) when the command ends; the record says one was left and ended."""
    out = tmp_path / "work"
    out.mkdir()
    log, run = hlyn(tmp_path, "--write", str(out), command=leaves(out, "0"))
    run.wait(30)
    left = leftover(out / "pid")
    gone = canary.ident(left) is None
    if not gone:
        os.kill(left, 9)
    got = usage(log)["left_running"]
    print(f"the program {left} gone: {gone}; {got}")
    assert gone and got["value"] == 1 and got["ended"] == 1 and "kept" not in got


@MAC
def test_a_command_that_leaves_nothing_running_is_counted_so(tmp_path):
    waits = "import os\nif os.fork() == 0:\n    os._exit(0)\nos.wait()\n"
    log, run = hlyn(tmp_path, command=(sys.executable, "-c", waits))
    run.wait(30)
    got = usage(log)["left_running"]
    print(got)
    assert got["value"] == 0 and got["names"] == []


@MAC
def test_a_twin_removed_while_the_run_lasts_tells_nothing(tmp_path):
    """Without its twin every confined process of the user's would read as the
    run's (39 apps, measured): nothing is counted, and nothing is ended."""
    out = tmp_path / "work"
    out.mkdir()
    before = folders()
    log, run = hlyn(tmp_path, "--keep-running", "--write", str(out), command=leaves(out, "1.5"))
    new = appears(before)
    left = leftover(out / "pid")
    for folder in new:
        os.unlink(os.path.join(folder, "twin"))
    run.wait(30)
    try:
        got = usage(log)["left_running"]
        alive = canary.ident(left)
        print(f"twin removed in {new}; {got}; the program {left} still {alive}")
        assert got == {"off": "can't tell the run's processes: its canary files were changed or removed",
                       "kept": True}
        assert alive is not None
    finally:
        os.kill(left, 9)


@MAC
def test_a_signal_goes_only_to_the_process_it_was_meant_for():
    """A pid the kernel gave to another process is never signalled: who it is
    (uid, start, unique id) is checked first. The sleeper is confined, as a
    run's processes are (an unconfined one is never signalled: the next test)."""
    sleeper = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)",
                                "/bin/sleep", "30"])
    time.sleep(0.2)  # sandbox-exec has applied the profile and exec'd sleep
    try:
        who = canary.ident(sleeper.pid)
        other = who._replace(unique=who.unique + 1)
        later = who._replace(start=who.start + 1)
        refused = (canary.send(sleeper.pid, other, 15), canary.send(sleeper.pid, later, 15))
        time.sleep(0.2)
        alive = sleeper.poll() is None
        sent = canary.send(sleeper.pid, who, 15)
        code = sleeper.wait(5)
        print(f"{who}; another's id: {refused}, alive after {alive}; its own: {sent}, exit {code}")
        assert refused == (False, False) and alive
        assert sent is True and code == -15
        assert canary.send(sleeper.pid, who, 15) is False, "gone now: nothing to send to"
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


@MAC
def test_an_unconfined_process_is_never_signalled_even_as_itself():
    """The user's own programs aren't confined, a run's always are: an
    unconfined sleeper with its true identity is refused, and lives."""
    sleeper = subprocess.Popen(["/bin/sleep", "30"])
    try:
        who = canary.ident(sleeper.pid)
        sent = canary.send(sleeper.pid, who, 15)
        time.sleep(0.2)
        alive = sleeper.poll() is None
        print(f"{who}: sent {sent}, alive {alive}")
        assert sent is False and alive
    finally:
        sleeper.kill()
        sleeper.wait()


@MAC
def test_a_process_that_has_exited_is_not_counted(tmp_path):
    """The program left running has a child that exited unwaited for (a
    zombie): one is running, not two."""
    out = tmp_path / "work"
    out.mkdir()
    zombie = "        if os.fork() == 0:\n            os._exit(0)\n"
    keeps = LEAVES.replace("        open(sys.argv[1]", zombie + "        open(sys.argv[1]")
    command = (sys.executable, "-c", keeps, str(out / "pid"), "0")
    log, run = hlyn(tmp_path, "--keep-running", "--write", str(out), command=command)
    run.wait(30)
    left = leftover(out / "pid")
    try:
        got = usage(log)["left_running"]
        states = subprocess.run(["ps", "-axo", "pid=,ppid=,stat="], capture_output=True, text=True,
                                check=True).stdout.split("\n")
        zombies = [int(row.split()[0]) for row in states
                   if row.strip() and int(row.split()[1]) == left and row.split()[2].startswith("Z")]
        print(f"the program {left} with zombie children {zombies}; {got}")
        assert len(zombies) == 1 and got["value"] == 1
    finally:
        os.kill(left, 9)


@MAC
def test_each_scan_checks_the_files_and_the_selftest_is_asked_once():
    from hlyn.core import mac

    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        profile = mac.profile(given.with_(read=(*given.read, made.path)))
        first = made.members(profile)
        os.unlink(made.twin)
        second = made.members(profile)
        print(first, second, made.tested)
        assert first == [] and made.tested == [None]
        assert second == "can't tell the run's processes: its canary files were changed or removed"
    finally:
        made.remove()


@MAC
def test_a_failed_selftest_tells_no_process_as_the_runs():
    from hlyn.core import mac

    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    try:
        said = made.members(mac.profile(given.with_(read=(*given.read, made.path))), api=Everyone())
        print(said)
        assert said == ("can't tell the run's processes: an unconfined process is told as the run's "
                        "(sandbox_check changed?)")
    finally:
        made.remove()


@MAC
def test_a_run_with_hosts_is_counted_too(tmp_path):
    """The self-test's profile is the run's, the proxy's port in it."""
    log, run = hlyn(tmp_path, "--net", "example.com", command=("/bin/echo", "ran"))
    code = run.wait(30)
    got = usage(log)["left_running"]
    print(code, got)
    assert code == 0 and got["value"] == 0


def test_counting_never_changes_how_a_run_ends():
    class Broken:
        def members(self, profile):
            raise OSError(5, "Input/output error")

    got = cli._left("unused", None, Broken(), plan(), None, None, held=tree.Held(4242))
    print(got)
    assert got == {"off": "couldn't count them: [Errno 5] Input/output error"}


class Counted:
    """The real library, counting the questions asked of `proc_pidinfo`."""

    def __init__(self):
        self.lib, self.asked = canary._api(), 0

    def __getattr__(self, name):
        return getattr(self.lib, name)

    def proc_pidinfo(self, *args):
        self.asked += 1
        return self.lib.proc_pidinfo(*args)


@MAC
def test_each_of_the_runs_processes_is_told_mid_scan_even_when_already_known(monkeypatch):
    """`tree.stop` freezes a process the moment the scan tells it (a chain's
    link outlives no scan of every process): `found_one` is called before
    the scan goes on to the next process, on the first scan and on the next,
    when the process is already known."""
    from hlyn.core import mac

    given = plan()
    made = canary.Canary.make(given.reads(), given.writes())
    profile = mac.profile(given.with_(read=(*given.read, made.path)))
    sleeper = subprocess.Popen(["/usr/bin/sandbox-exec", "-p",
                                profile + '\n(allow process-exec file-read* (literal "/bin/sleep"))\n',
                                "/bin/sleep", "30"], stdin=subprocess.DEVNULL)
    try:
        api, mine = Counted(), sleeper.pid
        end = time.monotonic() + 5
        while api.sandbox_check(mine, None, 0) != 1 and time.monotonic() < end:
            time.sleep(0.01)
        everyone = canary.pids()
        monkeypatch.setattr(canary, "pids", lambda lib=None: [mine, *(p for p in everyone if p != mine)])
        scans = []
        for _ in range(2):
            told: list[tuple[int, int]] = []

            def tell(pid, who, told=told):
                told.append((pid, api.asked))

            found = made.members(profile, api, found_one=tell)
            scans.append((told, api.asked, found))
            api.asked = 0
        print([(t, asked, [p for p, _ in f]) for t, asked, f in scans], f"of {len(everyone)} processes")
        for told, asked, found in scans:
            assert [p for p, _ in found] == [mine] and [p for p, _ in told] == [mine]
            assert told[0][1] < asked - len(everyone) // 2, "told before the rest of the scan"
    finally:
        sleeper.kill()
        sleeper.wait()
        made.remove()
