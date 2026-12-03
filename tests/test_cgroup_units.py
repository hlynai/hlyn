# SPDX-License-Identifier: Apache-2.0
"""The cgroup tier's answers when systemd or the kernel says no, as units on
any machine (HL-17.52: its mutation sweep found every failure path below
untested). systemd's tools, /proc and the cgroup files are stood in for;
the clock is one a sleep moves, so each wait is checked to the poll. The
real tier is in test_cgroup.py, test_processes.py and test_cgroup_sweep.py
(tools/sdtest.sh)."""

from __future__ import annotations

import errno
import os
import subprocess

import pytest

from hlyn import cgroup


class Clock:
    """time.monotonic and time.sleep: a sleep moves the clock, and is counted."""

    def __init__(self, monkeypatch) -> None:
        self.now, self.sleeps = 1000.0, 0
        monkeypatch.setattr(cgroup.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(cgroup.time, "sleep", self.sleep)

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.sleeps += 1


# --- manager: whether a user manager and its bus are there ---------------

GUID = "unix:path=/b/bus,guid=ab12"  # as systemd's dbus-user-session writes it

@pytest.mark.parametrize(("tools", "env", "sockets", "want"), [
    ({"busctl"}, {"XDG_RUNTIME_DIR": "/r"}, set(), "systemd-run is not installed"),
    ({"systemd-run"}, {"XDG_RUNTIME_DIR": "/r"}, set(), "busctl is not installed"),
    ({"systemd-run", "busctl"}, {}, set(), "no user session: $XDG_RUNTIME_DIR is not set"),
    ({"systemd-run", "busctl"}, {"XDG_RUNTIME_DIR": "/r"}, set(),
     "no user manager: /r/systemd/private is not there (systemd --user is not running for this user)"),
    ({"systemd-run", "busctl"}, {"XDG_RUNTIME_DIR": "/r"}, {"/r/systemd/private", "/r/bus"}, None),
    ({"systemd-run", "busctl"}, {"XDG_RUNTIME_DIR": "/r", "DBUS_SESSION_BUS_ADDRESS": GUID},
     {"/r/systemd/private", "/b/bus"}, None),
    ({"systemd-run", "busctl"}, {"XDG_RUNTIME_DIR": "/r", "DBUS_SESSION_BUS_ADDRESS": GUID},
     {"/r/systemd/private"},
     "no user bus: /b/bus is not there (dbus-user-session is not installed or not running)"),
    ({"systemd-run", "busctl"}, {"XDG_RUNTIME_DIR": "/r", "DBUS_SESSION_BUS_ADDRESS": "unix:abstract=/tmp/x"},
     {"/r/systemd/private"}, None)],
    ids=["no-systemd-run", "no-busctl", "no-session", "no-manager", "default-bus", "bus-with-guid",
         "bus-missing", "abstract-bus"])
def test_the_user_manager_is_looked_for_and_why_not_said(monkeypatch, tools, env, sockets, want):
    """The bus address's path ends at its first comma (systemd adds
    ",guid=…"); an address of another kind is left to busctl."""
    monkeypatch.setattr(cgroup.sys, "platform", "linux")
    monkeypatch.setattr(cgroup, "_socket", lambda path: path in sockets)
    got = cgroup.manager(env, lambda tool: f"/usr/bin/{tool}" if tool in tools else None)
    print(f"{env}: {got!r}")
    assert got == want


# --- attach: a scope asked of systemd ------------------------------------

def run(monkeypatch, returncode: int = 0, stderr: str = "", raises: BaseException | None = None) -> dict:
    """subprocess.run as busctl answered; what it was called with, kept."""
    seen: dict = {}

    def fake(argv, **kwargs):
        seen.update(kwargs, argv=argv)
        if raises is not None:
            raise raises
        err = stderr if kwargs.get("text") else stderr.encode()
        return subprocess.CompletedProcess(argv, returncode, "" if kwargs.get("text") else b"", err)

    monkeypatch.setattr(cgroup.subprocess, "run", fake)
    return seen


def test_systemd_is_given_15_seconds_and_a_timeout_is_said(monkeypatch):
    seen = run(monkeypatch, raises=subprocess.TimeoutExpired(["busctl"], 15))
    got = cgroup.attach(4242)
    print(got, {k: v for k, v in seen.items() if k != "argv"})
    assert got == "systemd did not answer: Command '['busctl']' timed out after 15 seconds"
    assert (seen["timeout"], seen["text"], seen["check"]) == (15, True, False)


@pytest.mark.parametrize(("stderr", "said"), [
    ("Call failed: here\nAnd here\nFailed to start transient scope: Access denied\n",
     "systemd would not make a scope: Failed to start transient scope: Access denied"),
    ("", "systemd would not make a scope: busctl exit 1")], ids=["its-words", "no-words"])
def test_a_refused_scope_says_systemd_s_last_words(monkeypatch, stderr, said):
    run(monkeypatch, returncode=1, stderr=stderr)
    got = cgroup.attach(4242)
    print(got)
    assert got == said


def test_a_process_never_moved_is_said_after_2_seconds_of_polls(monkeypatch, tmp_path):
    """systemd answered, the process never showed in the scope: given up at
    MOVED (2 s), polled every 2 ms meanwhile."""
    run(monkeypatch)
    clock = Clock(monkeypatch)
    real = open
    proc = tmp_path / "cgroup"
    proc.write_text("0::/user.slice/elsewhere.scope\n", encoding="utf-8")
    monkeypatch.setattr("builtins.open",
                        lambda path, *a, **k: real(proc if path == "/proc/4242/cgroup" else path, *a, **k))
    got = cgroup.attach(4242)
    print(f"{got!r}; {clock.sleeps} polls")
    assert got is not None and got.startswith("systemd made the scope hlyn-4242-")
    assert got.endswith(".scope, but the process was not moved into it in 2 s")
    assert 900 <= clock.sleeps <= 1001 and clock.now - 1000.0 >= 2.0


def test_a_process_moved_is_found_at_once(monkeypatch, tmp_path):
    seen = run(monkeypatch)
    clock = Clock(monkeypatch)
    real = open

    def opened(path, *a, **k):
        if path == "/proc/4242/cgroup":
            name = next(arg for arg in seen["argv"] if arg.endswith(".scope"))
            (tmp_path / "cgroup").write_text(f"0::/user.slice/app.slice/{name}\n", encoding="utf-8")
            return real(tmp_path / "cgroup", *a, **k)
        return real(path, *a, **k)

    monkeypatch.setattr("builtins.open", opened)
    assert cgroup.attach(4242) is None and clock.sleeps == 0


# --- here, _settled, _checked: the scope as systemd handed it over ---------

def scope(tmp_path, controllers: str = "cpu memory pids", offered: str | None = "memory pids") -> str:
    """A delegated scope under a fake cgroup root; the proc file naming it."""
    folder = tmp_path / "root" / "user.slice" / "app.slice" / "hlyn-1-0123abcd.scope"
    folder.mkdir(parents=True)
    (folder / "cgroup.controllers").write_text(controllers + "\n", encoding="utf-8")
    if offered is not None:
        (folder.parent / "cgroup.subtree_control").write_text(offered + "\n", encoding="utf-8")
    proc = tmp_path / "proc-cgroup"
    proc.write_text("0::/user.slice/app.slice/hlyn-1-0123abcd.scope\n", encoding="utf-8")
    return str(proc)


def test_a_delegated_scope_is_read_whole(tmp_path):
    got = cgroup.here(scope(tmp_path), str(tmp_path / "root"))
    print(got)
    assert got == {"ok": True, "path": "/user.slice/app.slice/hlyn-1-0123abcd.scope",
                   "controllers": ["cpu", "memory", "pids"], "offered": "memory pids"}


def test_a_slice_whose_offer_cant_be_read_offers_nothing(tmp_path):
    got = cgroup.here(scope(tmp_path, offered=None), str(tmp_path / "root"))
    assert got["ok"] is True and got["offered"] == ""


@pytest.mark.parametrize("missing", ["proc", "scope"])
def test_what_cant_be_read_is_said(tmp_path, missing):
    proc = scope(tmp_path)
    root = str(tmp_path / "root")
    if missing == "proc":
        proc = str(tmp_path / "gone")
        want = {"ok": False, "why": f"can't read {proc}: No such file or directory"}
    else:
        root = str(tmp_path / "elsewhere")
        folder = f"{root}/user.slice/app.slice/hlyn-1-0123abcd.scope"
        want = {"ok": False, "why": f"can't read the scope {folder}: No such file or directory"}
    got = cgroup.here(proc, root)
    print(got)
    assert got == want


@pytest.mark.parametrize(("controllers", "offered", "why"), [
    ("cpu memory pids", "memory pids", None),
    ("cpu", "", "the scope was delegated without memory, pids (its slice hands down: nothing)"),
    ("cpu memory", "cpu memory", "the scope was delegated without pids (its slice hands down: cpu memory)")])
def test_a_scope_without_the_controllers_says_which_and_what_was_offered(tmp_path, controllers, offered, why):
    got = cgroup.here(scope(tmp_path, controllers, offered), str(tmp_path / "root"))
    assert cgroup._checked(got) == why
    assert cgroup._checked({"ok": False, "why": "a test"}) == "a test"


def test_a_settled_scope_is_taken_at_once_and_an_unsettled_one_waited_for(monkeypatch):
    """Handed over whole: the first look stands, no wait. Never handed over:
    looked at again every 10 ms until SETTLED (3 s), then what it said."""
    clock = Clock(monkeypatch)
    good = {"ok": True, "path": "/x.scope", "controllers": ["memory", "pids"], "offered": ""}
    monkeypatch.setattr(cgroup, "here", lambda proc: good)
    assert cgroup._settled("/p") == good and clock.sleeps == 0
    looks = []
    monkeypatch.setattr(cgroup, "here", lambda proc: looks.append(1) or {"ok": False, "why": "root's still"})
    got = cgroup._settled("/p")
    print(f"{got}; {len(looks)} looks, {clock.sleeps} sleeps over {clock.now - 1000.0:.2f} s")
    assert got == {"ok": False, "why": "root's still"}
    assert 290 <= clock.sleeps <= 301 and len(looks) == clock.sleeps + 1


# --- probe ----------------------------------------------------------------

def test_probe_says_why_not_without_trying(monkeypatch):
    monkeypatch.setattr(cgroup, "manager", lambda: "no user session: $XDG_RUNTIME_DIR is not set")
    monkeypatch.setattr(cgroup.subprocess, "Popen", lambda *a, **k: pytest.fail("nothing to try with"))
    assert cgroup.probe() == {"cgroup": False, "cgroup_why": "no user session: $XDG_RUNTIME_DIR is not set"}


def test_probe_quick_only_looks_and_by_default_tries(monkeypatch):
    monkeypatch.setattr(cgroup, "manager", lambda: None)
    quick = {"cgroup": True, "cgroup_why": "a user manager is there; not tried (--quick)"}
    assert cgroup.probe(tried=False) == quick

    def no_process(*a, **k):
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(cgroup.subprocess, "Popen", no_process)
    why = "no process to try a scope with: [Errno 2] No such file or directory"
    assert cgroup.probe() == {"cgroup": False, "cgroup_why": why}


def test_probe_says_a_refused_scope(monkeypatch):
    class Sleeper:
        pid = 4242

        def kill(self) -> None:
            pass

        def wait(self) -> None:
            pass

    monkeypatch.setattr(cgroup, "manager", lambda: None)
    monkeypatch.setattr(cgroup.subprocess, "Popen", lambda *a, **k: Sleeper())
    monkeypatch.setattr(cgroup, "attach", lambda pid: "systemd would not make a scope: busctl exit 1")
    assert cgroup.probe() == {"cgroup": False, "cgroup_why": "systemd would not make a scope: busctl exit 1"}


# --- Group: dividing the scope, handing down, closing ----------------------

@pytest.mark.parametrize(("exc", "said"), [
    (PermissionError(13, "Permission denied"), "Permission denied"), (OSError("no words of its own"),
                                                                       "no words of its own")])
def test_a_scope_that_cant_be_divided_says_why(monkeypatch, tmp_path, exc, said):
    monkeypatch.setattr(cgroup, "manager", lambda: None)
    monkeypatch.setattr(cgroup, "attach", lambda pid, wait: None)
    monkeypatch.setattr(cgroup, "_settled", lambda wanted: {"ok": True, "path": "/s.scope",
                                                            "controllers": ["memory", "pids"]})
    monkeypatch.setattr(cgroup, "ROOT", str(tmp_path))

    def refuse(path, *a, **k):
        raise exc

    monkeypatch.setattr(cgroup.os, "mkdir", refuse)
    got = cgroup.Group.make()
    print(got)
    assert got == f"hlyn couldn't divide its scope {tmp_path}/s.scope: {said}"


class Writes:
    """open() for writing a cgroup file: refused with `errors` in turn, then taken."""

    def __init__(self, monkeypatch, errors: list[int]) -> None:
        self.errors, self.tries, self.written = list(errors), 0, []
        monkeypatch.setattr("builtins.open", self.open)

    def open(self, path, mode="r", *a, **k):
        test = self

        class File:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def write(self, text):
                test.tries += 1
                if test.errors:
                    err = test.errors.pop(0)
                    raise OSError(err, os.strerror(err))
                test.written.append((path, text))

        return File()


def test_controllers_are_handed_down_once_the_kernel_lets_them(monkeypatch):
    """EBUSY while a process is still in the scope's own group: tried again
    each millisecond; another error at once; still EBUSY after 1000 tries: said."""
    Clock(monkeypatch)
    group = cgroup.Group("/s.scope")
    clock = cgroup.time.monotonic()
    writes = Writes(monkeypatch, [errno.EBUSY] * 3)
    group._enable()
    assert cgroup.time.monotonic() - clock == pytest.approx(0.003), "1 ms between tries"
    assert writes.tries == 4 and writes.written == [("/s.scope/cgroup.subtree_control", "+memory +pids")]
    writes = Writes(monkeypatch, [errno.EACCES])
    with pytest.raises(PermissionError):
        group._enable()
    assert writes.tries == 1
    writes = Writes(monkeypatch, [errno.EBUSY] * 2000)
    with pytest.raises(OSError) as busy:
        group._enable()
    assert str(busy.value) == "[Errno 16] the kernel still said EBUSY after 1000 tries"
    print(f"{writes.tries} tries")
    assert writes.tries == 1000


def test_a_file_of_run_that_cant_be_read_reads_empty(tmp_path):
    assert cgroup.Group(str(tmp_path)).read("pids.peak") == ""


def test_close_removes_run_and_says_what_kept_it(monkeypatch, tmp_path):
    """By default `run/` goes; EBUSY (its last processes exiting) tried
    again every 10 ms, 100 times; another error, or still busy, said."""
    clock = Clock(monkeypatch)
    group = cgroup.Group(str(tmp_path))
    os.mkdir(group.run)
    assert group.close() is None and not os.path.exists(group.run) and not os.path.exists(tmp_path / "kept")
    tries = []

    def rmdir(errors):
        def fake(path):
            tries.append(path)
            if errors:
                err = errors.pop(0)
                raise OSError(err, os.strerror(err))
        return fake

    monkeypatch.setattr(cgroup.os, "rmdir", rmdir([errno.EBUSY, errno.EBUSY]))
    began = clock.now
    assert group.close() is None and len(tries) == 3
    assert clock.now - began == pytest.approx(0.02), "10 ms between tries"
    monkeypatch.setattr(cgroup.os, "rmdir", rmdir([errno.EACCES]))
    assert group.close() == f"its group {group.run} was left: Permission denied"
    tries.clear()
    monkeypatch.setattr(cgroup.os, "rmdir", rmdir([errno.EBUSY] * 200))
    assert group.close() == f"its group {group.run} was left: processes are still in it"
    print(f"{len(tries)} tries, {clock.sleeps} sleeps")
    assert len(tries) == 100


# --- sweep: runs killed outright ------------------------------------------

ONE = ["cleaned up after 1 run killed outright, ending 1 program it left behind"]

def leftover(base, where: str, name: str, run: str = "", scope: str = "", hlyn: str = "",
             kept: bool = False) -> str:
    """A run's scope as a run killed outright (or not) left it."""
    folder = os.path.join(base, where, name)
    for sub in ("hlyn", "run"):
        os.makedirs(os.path.join(folder, sub))
    for path, text in ((folder, scope), (os.path.join(folder, "hlyn"), hlyn),
                       (os.path.join(folder, "run"), run)):
        with open(os.path.join(path, "cgroup.procs"), "w", encoding="ascii") as fh:
            fh.write(text)
    if kept:
        os.mkdir(os.path.join(folder, "kept"))
    return folder


def test_sweep_ends_each_leftover_run_and_counts_them(monkeypatch, tmp_path):
    """Three runs killed outright (two programs, one, none): each run/ is
    ended and removed, and said once in all. Left alone: a kept scope, one
    still starting (a process in the scope's own group), one whose hlyn is
    still there, one too deep to be a run's, and a scope not hlyn's."""
    clock = Clock(monkeypatch)
    base = str(tmp_path)
    done = [leftover(base, "app.slice", "hlyn-11-0000000a.scope", run="101 102\n"),
            leftover(base, "app.slice", "hlyn-12-0000000b.scope", run="103\n"),
            leftover(base, "app.slice", "hlyn-13-0000000c.scope")]
    alone = [leftover(base, "app.slice", "hlyn-14-0000000d.scope", run="104\n", kept=True),
             leftover(base, "app.slice", "hlyn-15-0000000e.scope", run="105\n", scope="99\n"),
             leftover(base, "app.slice", "hlyn-16-0000000f.scope", run="106\n", hlyn="98\n"),
             leftover(base, "a/b/c", "hlyn-17-00000010.scope", run="107\n"),
             leftover(base, "app.slice", "other-18.scope", run="108\n")]
    removed = []

    def rmdir(path):  # costs time, as the real one does: a loop that never stops ends at its deadline
        removed.append(path)
        clock.now += 0.001

    monkeypatch.setattr(cgroup.os, "rmdir", rmdir)
    got = cgroup.sweep(base)
    killed = sorted(f for f in done + alone if os.path.exists(os.path.join(f, "run", "cgroup.kill")))
    print(got, killed, removed)
    assert got == ["cleaned up after 3 runs killed outright, ending 3 programs it left behind"]
    assert killed == sorted(done[:2]) and sorted(removed) == sorted(os.path.join(f, "run") for f in done)


def test_sweep_says_one_run_and_one_program_in_the_singular(monkeypatch, tmp_path):
    clock = Clock(monkeypatch)
    leftover(str(tmp_path), "app.slice", "hlyn-11-0000000a.scope", run="101\n")
    removed = []

    def rmdir(path):  # costs time, as above
        removed.append(path)
        clock.now += 0.001

    monkeypatch.setattr(cgroup.os, "rmdir", rmdir)
    assert cgroup.sweep(str(tmp_path)) == ONE and len(removed) == 1


def test_sweep_with_nothing_left_says_nothing(tmp_path):
    leftover(str(tmp_path), "app.slice", "hlyn-11-0000000a.scope", run="101\n", hlyn="1\n")
    assert cgroup.sweep(str(tmp_path)) == []


def test_sweep_waits_for_a_killed_run_to_empty_then_removes_it(monkeypatch, tmp_path):
    """After cgroup.kill: rmdir refused EBUSY while its processes go, tried
    every 10 ms for GONE (1 s); another error ends the wait."""
    clock = Clock(monkeypatch)
    leftover(str(tmp_path), "app.slice", "hlyn-11-0000000a.scope", run="101\n")
    tries = []

    def busy(path):
        tries.append(path)
        raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(cgroup.os, "rmdir", busy)
    assert cgroup.sweep(str(tmp_path)) == ONE
    print(f"{len(tries)} tries over {clock.now - 1000.0:.2f} s")
    assert 95 <= len(tries) <= 101 and clock.now - 1000.0 >= 1.0
    tries.clear()

    def denied(path):
        tries.append(path)
        raise OSError(errno.EACCES, "Permission denied")

    (tmp_path / "app.slice" / "hlyn-11-0000000a.scope" / "run" / "cgroup.kill").unlink()
    monkeypatch.setattr(cgroup.os, "rmdir", denied)
    cgroup.sweep(str(tmp_path))
    assert len(tries) == 1


def test_off_linux_there_is_no_cgroup_tier(monkeypatch):
    monkeypatch.setattr(cgroup.sys, "platform", "darwin")
    assert cgroup.manager({}, lambda tool: "/x") == "cgroups are Linux's"


def test_a_scope_without_its_controllers_is_never_divided(monkeypatch, tmp_path):
    monkeypatch.setattr(cgroup, "manager", lambda: None)
    monkeypatch.setattr(cgroup, "attach", lambda pid, wait: None)
    scope = {"ok": True, "path": "/s.scope", "controllers": ["cpu"], "offered": ""}
    monkeypatch.setattr(cgroup, "_settled", lambda wanted: scope)
    monkeypatch.setattr(cgroup, "ROOT", str(tmp_path))
    monkeypatch.setattr(cgroup.os, "mkdir", lambda *a: pytest.fail("divided a scope that can't hold limits"))
    assert cgroup.Group.make() == ("the scope was delegated without memory, pids "
                                   "(its slice hands down: nothing)")


def test_sweep_goes_past_each_scope_it_must_leave(monkeypatch, tmp_path):
    """The scopes it must leave come first (sorted that way here): a kept one,
    one starting, one whose hlyn is there, one whose run can't be read, one
    whose cgroup.kill can't be written; and a branch too deep, walked before
    them all. The leftover after them is still swept."""
    Clock(monkeypatch)
    base = str(tmp_path)
    leftover(base, "app.slice", "hlyn-19-00000019.scope", run="101\n", kept=True)
    leftover(base, "app.slice", "hlyn-18-00000018.scope", run="102\n", scope="9\n")
    leftover(base, "app.slice", "hlyn-17-00000017.scope", run="103\n", hlyn="8\n")
    unreadable = leftover(base, "app.slice", "hlyn-16-00000016.scope", run="104\n")
    os.remove(os.path.join(unreadable, "run", "cgroup.procs"))
    unkillable = leftover(base, "app.slice", "hlyn-15-00000015.scope", run="105\n")
    os.mkdir(os.path.join(unkillable, "run", "cgroup.kill"))
    leftover(base, "z/y/x", "hlyn-12-00000012.scope", run="107\n")  # too deep, and walked first
    swept = leftover(base, "app.slice", "hlyn-11-00000011.scope", run="106\n")
    real = os.walk

    def walk(top):
        for folder, folders, files in real(top):
            folders.sort(reverse=True)  # in place: the sweep's own pruning still holds
            yield folder, folders, files

    monkeypatch.setattr(cgroup.os, "walk", walk)
    monkeypatch.setattr(cgroup.os, "rmdir", lambda path: None)
    got = cgroup.sweep(base)
    print(got)
    with open(os.path.join(swept, "run", "cgroup.kill")) as fh:
        assert got == ONE and fh.read() == "1"


def test_a_run_group_already_gone_ends_the_wait_at_once(monkeypatch, tmp_path):
    clock = Clock(monkeypatch)
    leftover(str(tmp_path), "app.slice", "hlyn-11-0000000a.scope", run="101\n")
    tries = []

    def gone(path):  # costs time, as the real one does: see the sweep tests
        tries.append(path)
        clock.now += 0.001
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(cgroup.os, "rmdir", gone)
    assert cgroup.sweep(str(tmp_path)) == ONE and len(tries) == 1


# --- end: every process in run/ at once (DESIGN §5 step 3, HL-116) -----------

@pytest.mark.parametrize(("case", "want", "killed", "waited"), [
    ("emptied", [], [], 0.0),
    ("a-thread-left", [], [41, 42], 1.0),
    ("still-there", ["40"], [41, 42], 2.0),
    ("kill-refused", ["cgroup.kill: Is a directory"], [], 0.0),
], ids=["emptied", "a-thread-left", "still-there", "kill-refused"])
def test_end_kills_run_at_once_waits_for_it_to_empty_then_each_thread(monkeypatch, tmp_path, case, want,
                                                                       killed, waited):
    """No new process (pids.max 0), cgroup.kill, then up to 1 s for
    `populated 0`. Still populated: each thread in cgroup.threads is killed
    (a process whose main thread exited survived cgroup.kill, measured) and
    it waits again; what is left is said, never assumed gone. Only run/."""
    clock = Clock(monkeypatch)
    group = cgroup.Group(str(tmp_path))
    os.mkdir(group.run)
    (tmp_path / "run" / "pids.max").write_text("max")
    (tmp_path / "run" / "cgroup.procs").write_text("40\n")
    (tmp_path / "run" / "cgroup.threads").write_text("41\n42\n")
    events = tmp_path / "run" / "cgroup.events"
    events.write_text("populated 1\nfrozen 0\n")
    if case == "kill-refused":
        os.mkdir(tmp_path / "run" / "cgroup.kill")
    sent: list[int] = []

    def kill(pid, number):
        sent.append(pid)
        if case == "a-thread-left" and pid == 42:
            events.write_text("populated 0\nfrozen 0\n")

    monkeypatch.setattr(cgroup.os, "kill", kill)
    began = clock.now
    if case == "emptied":
        real = cgroup.Group.read

        def read(self, name):
            if name == "cgroup.events" and (tmp_path / "run" / "cgroup.kill").read_text() == "1":
                return "populated 0\n"
            return real(self, name)

        monkeypatch.setattr(cgroup.Group, "read", read)
    got = group.end()
    asked = (tmp_path / "run" / "cgroup.kill").read_text() if case != "kill-refused" else None
    print(case, got, f"kill file {asked!r}, pids.max {(tmp_path / 'run' / 'pids.max').read_text()!r}, "
          f"threads killed {sent}, waited {clock.now - began:.2f} s")
    assert got == want and sent == killed and round(clock.now - began, 2) == waited
    assert (tmp_path / "run" / "pids.max").read_text() == "0"
    assert asked in ("1", None)


# --- ending: a group only to end the run (HL-116.2) ------------------------

def test_a_group_only_to_end_the_run_asks_for_no_controller_and_waits_2_seconds(monkeypatch, tmp_path):
    """Made with nothing handed down (`cgroup.kill` needs no controller), and
    taken from a scope delegated with none, which a run's limits refuse (the
    twin, `test_a_scope_without_its_controllers_is_never_divided`); systemd
    is given QUICK seconds, the limits' group WAIT."""
    asked: list = []
    monkeypatch.setattr(cgroup, "manager", lambda: None)
    monkeypatch.setattr(cgroup, "attach", lambda pid, wait: asked.append(wait))
    bare = {"ok": True, "path": "/s.scope", "controllers": [], "offered": ""}
    monkeypatch.setattr(cgroup, "_settled", lambda wanted: asked.append(wanted) or bare)
    monkeypatch.setattr(cgroup, "ROOT", str(tmp_path))
    os.mkdir(tmp_path / "s.scope")
    writes = Writes(monkeypatch, [])
    got = cgroup.ending(("/home/me/work",), kept=False)
    print(got, asked, writes.written)
    assert isinstance(got, cgroup.Group) and got.run == f"{tmp_path}/s.scope/run"
    assert asked == [cgroup.QUICK, ()] and cgroup.QUICK == 2
    assert writes.written == [(f"{tmp_path}/s.scope/hlyn/cgroup.procs", str(os.getpid()))], "none handed down"
    assert cgroup._checked(bare, ()) is None
    assert cgroup._checked(bare) == ("the scope was delegated without memory, pids "
                                     "(its slice hands down: nothing)")


LEAVES = "covers /sys/fs/cgroup, where the command could leave its group"


@pytest.mark.parametrize(("writes", "kept", "why"), [
    (("/home/me/work",), True, "--keep-running: what the command leaves is left where it is"),
    (("/sys/fs/cgroup",), False, f"--write /sys/fs/cgroup {LEAVES}"),
    (("/home/me", "/sys/"), False, f"--write /sys/ {LEAVES}"),
    (("/",), False, f"--write / {LEAVES}"),
    (True, False, f"--write (everything) {LEAVES}")],
    ids=["kept", "the-tree", "a-parent", "root", "everything"])
def test_no_group_to_end_the_run_where_it_would_claim_too_much(monkeypatch, writes, kept, why):
    """--keep-running ends nothing at the command's end, and its kept scope
    is never swept; a write grant over /sys/fs/cgroup lets the command move
    itself out of `run/` (T43). systemd isn't asked; the reason goes to the
    record. The twin: a grant elsewhere gets its group (above)."""
    monkeypatch.setattr(cgroup.Group, "make", classmethod(lambda cls, **k: pytest.fail("asked systemd")))
    got = cgroup.ending(writes, kept)
    print(got)
    assert got == why


# --- telling the run's processes by its cgroup, with no subreaper (HL-118) --

@pytest.mark.parametrize(("same", "inside", "sent"),
                         [(True, True, True), (True, False, False), (False, True, False)],
                         ids=["the-runs", "left-run", "pid-reused"])
def test_send_reaches_a_process_only_while_it_is_the_same_and_still_in_run(monkeypatch, same, inside, sent):
    """Checked after a pidfd is taken, so a pid reused between the check and
    the signal can't be reached: a child of this test's, SIGTERMed only when
    it is still the process that started then, and still in `run/`."""
    import signal
    import subprocess as sp

    from hlyn import tree

    kid = sp.Popen(["/bin/sleep", "30"])
    try:
        monkeypatch.setattr(tree, "still", lambda pid, start: same)
        group = cgroup.Group("/s.scope")
        monkeypatch.setattr(group, "_holds", lambda pid: inside)
        got = group.send(kid.pid, 1, signal.SIGTERM)
        try:
            code = kid.wait(2)
        except sp.TimeoutExpired:
            code = None
        print(f"sent {got}; the child's exit {code}")
        assert got is sent and (code == -signal.SIGTERM) is sent
    finally:
        kid.kill()
        kid.wait()


def test_members_are_the_live_processes_in_run(monkeypatch):
    """Every pid in run/'s cgroup.procs, its start time beside it; one that
    has exited (the held command) left out, and so is one gone meanwhile."""
    from hlyn import tree

    group = cgroup.Group("/s.scope")
    monkeypatch.setattr(group, "read", lambda name: "11\n12\n13\nnoise\n" if name == "cgroup.procs" else "")
    states = {11: (1, "S", 110), 12: (1, "Z", 120), 13: None}
    monkeypatch.setattr(tree, "stat", lambda pid: states[pid])
    monkeypatch.setattr(tree, "_threads", lambda pid: False)
    found: list = []
    got = group.members(lambda pid, start: found.append(pid))
    print(got, found)
    assert got == [(11, 110)] and found == [11]
