# SPDX-License-Identifier: Apache-2.0
"""The macOS canary's parts as units (HL-17.52: its mutation sweep on GitHub's
macOS runner left 79 of 297 alive). Folders are made under the test's own
tmp_path, never the user's; signals are stood in for. `ident` is also
checked against ps(1) on macOS, an independent reading."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from hlyn import canary

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="libproc is macOS's")
WHO = canary.Ident(os.getuid(), 1, 2, "x")


@MAC
def test_ident_agrees_with_ps():
    """Its start (to the second), uid and name as ps(1) says them, and its
    unique id the same on every call."""
    import datetime

    sleeper = subprocess.Popen(["/bin/sleep", "30"])
    try:
        who = canary.ident(sleeper.pid)
        ps = subprocess.run(["ps", "-o", "uid=,lstart=,comm=", "-p", str(sleeper.pid)], capture_output=True,
                            text=True, check=True).stdout.split(None, 1)
        uid, rest = int(ps[0]), ps[1].rsplit(None, 1)
        started = datetime.datetime.strptime(rest[0].strip(), "%a %b %d %H:%M:%S %Y").timestamp()
        print(who, ps)
        assert who is not None and who.uid == uid == os.getuid()
        assert who.name == "sleep" == rest[1].split("/")[-1]
        assert int(who.start // 1_000_000) == int(started)
        assert canary.ident(sleeper.pid) == who
    finally:
        sleeper.kill()
        sleeper.wait()


class Libproc:
    """proc_pidinfo answering each flavor as told (bytes written)."""

    def __init__(self, bsd: int, unique: int) -> None:
        self.answers = {canary._BSDINFO: bsd, canary._UNIQUE: unique}
        self.calls: list[tuple] = []

    def proc_pidinfo(self, pid, flavor, arg, buffer, size):
        self.calls.append((pid, flavor, arg, size))
        return self.answers[flavor]


@pytest.mark.parametrize(("bsd", "unique"), [(0, canary._UNIQUE_SIZE), (canary._BSDINFO_SIZE, 0), (0, 0)])
def test_ident_is_none_unless_both_answers_come_whole(bsd, unique):
    """A process gone or a zombie: no who, if either answer is short."""
    lib = Libproc(bsd, unique)
    assert canary.ident(4242, lib) is None
    assert all(call[2] == 0 for call in lib.calls)


def test_a_process_gone_at_the_signal_is_not_counted_sent(monkeypatch):
    def gone(pid, number):
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(canary, "same", lambda pid, was, api=None: True)
    monkeypatch.setattr(canary.os, "kill", gone)

    class Confined:
        def sandbox_check(self, *a):
            return 1

    assert canary.send(4242, WHO, 9, api=Confined()) is False


@pytest.mark.parametrize(("grants", "covered"),
                         [(True, "everything"), (False, None), (["/a"], "/a"), (["/b"], None)])
def test_a_folder_is_covered_by_a_grant_above_it(tmp_path, grants, covered):
    assert canary._covered("/a/b/c", grants) == covered


# --- sweep, over several runs' folders -------------------------------------------

def leftover(base, name: str, owner: str | None = None, age: float = 2 * canary.STALE):
    folder = base / name
    folder.mkdir(parents=True)
    for file in ("canary", "twin"):
        (folder / file).write_text("")
    if owner is not None:
        (folder / canary.OWNER).write_text(owner)
    import time

    os.utime(folder, (time.time() - age, time.time() - age))
    return folder


def test_sweep_ends_each_dead_run_and_leaves_live_and_young_ones(monkeypatch, tmp_path):
    """Two places: the first can't be listed. In the second: a live run's
    folder (its hlyn still that one), an ownerless one younger than a day,
    and three dead runs; seven programs told as theirs. Each dead run's
    programs are killed and its folder removed; the first five named."""
    base = tmp_path / "second"
    live = leftover(base, "1-live", owner="99 1 2 3")
    young = leftover(base, "2-young", age=60)
    dead = [leftover(base, f"3-dead{n}", owner="98 1 2 3") for n in range(3)]
    monkeypatch.setattr(canary, "PLACES", ("first", "second"))
    monkeypatch.setattr(canary, "_place", lambda name: str(tmp_path / name))
    real = os.listdir
    order = ["2-young", "1-live", "3-dead0", "3-dead1", "3-dead2"]  # the dead after those it must pass over
    monkeypatch.setattr(canary.os, "listdir", lambda path: order if path == str(base) else real(path))
    monkeypatch.setattr(canary, "same", lambda pid, was, api=None: pid == 99)
    monkeypatch.setattr(canary, "pids", lambda lib=None: list(range(101, 108)))
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: canary.Ident(os.getuid(), pid, pid, f"p{pid}"))
    told = {str(dead[0]): [101, 102, 103], str(dead[1]): [104, 105, 106, 107], str(dead[2]): []}
    monkeypatch.setattr(canary.Canary, "member", lambda self, pid, api=None: pid in told.get(self.folder, []))
    sent = []
    monkeypatch.setattr(canary, "send", lambda pid, who, n, lib=None, member=None: sent.append(pid) or True)
    got = canary.sweep(api=object())
    print(got, sent)
    assert sorted(sent) == list(range(101, 108))
    prefix = "cleaned up after 3 runs killed outright, ending 7 programs left frozen: "
    assert len(got) == 1 and got[0].startswith(prefix)
    named = got[0][len(prefix):].split(", ")  # the first five ended, in the order the folders came
    assert len(named) == len(set(named)) == 5
    assert set(named) <= {f"p{pid} (pid {pid})" for pid in range(101, 108)}
    assert live.exists() and young.exists() and not any(folder.exists() for folder in dead)


def test_sweep_says_one_run_and_one_program_in_the_singular(monkeypatch, tmp_path):
    folder = leftover(tmp_path / "p", "1-dead", owner="98 1 2 3")
    monkeypatch.setattr(canary, "PLACES", ("p",))
    monkeypatch.setattr(canary, "_place", lambda name: str(tmp_path / name))
    monkeypatch.setattr(canary, "same", lambda pid, was, api=None: False)
    monkeypatch.setattr(canary, "pids", lambda lib=None: [101])
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: canary.Ident(os.getuid(), pid, pid, "sleep"))
    monkeypatch.setattr(canary.Canary, "member", lambda self, pid, api=None: True)
    monkeypatch.setattr(canary, "send", lambda pid, who, n, lib=None, member=None: True)
    one = "cleaned up after 1 run killed outright, ending 1 program left frozen: sleep (pid 101)"
    assert canary.sweep(api=object()) == [one]
    assert not folder.exists()


def test_an_ownerless_folder_is_swept_once_exactly_a_day_old(monkeypatch, tmp_path):
    import time

    now = 2_000_000_000.0
    folder = leftover(tmp_path / "p", "1-old", age=0)
    os.utime(folder, (now - 24 * 3600, now - 24 * 3600))  # a day, as DESIGN says: not the constant
    monkeypatch.setattr(canary.time, "time", lambda: now)
    monkeypatch.setattr(canary, "PLACES", ("p",))
    monkeypatch.setattr(canary, "_place", lambda name: str(tmp_path / name))
    monkeypatch.setattr(canary, "pids", lambda lib=None: [])
    assert canary.sweep(api=object()) == ["cleaned up after 1 run killed outright"]
    assert not folder.exists() and time.time() > 0


# --- make: where the canary goes ------------------------------------------------

@MAC  # it records who made it, through libproc
def test_the_canary_is_the_user_s_alone_in_the_first_place_it_can_be(monkeypatch, tmp_path):
    """A place a grant covers, then one that can't be made, then one that
    can: made there, the folder 0700, each file 0600; the places passed over
    said, each with why, if none could be."""
    blocked = tmp_path / "file"
    blocked.write_text("not a folder")
    monkeypatch.setattr(canary, "PLACES", ("covered", "blocked", "good"))
    places = {"covered": str(tmp_path / "granted" / "runs"), "blocked": str(blocked / "runs"),
              "good": str(tmp_path / "good" / "runs")}
    monkeypatch.setattr(canary, "_place", lambda name: places[name])
    old = os.umask(0o002)
    try:
        made = canary.Canary.make([str(tmp_path / "granted")], False)
    finally:
        os.umask(old)
    assert isinstance(made, canary.Canary) and made.folder.startswith(places["good"] + "/")
    modes = {path: os.stat(path).st_mode & 0o777 for path in (places["good"], made.path, made.twin)}
    print(made.folder, {k: oct(v) for k, v in modes.items()})
    assert modes == {places["good"]: 0o700, made.path: 0o600, made.twin: 0o600}
    monkeypatch.setattr(canary, "PLACES", ("covered", "blocked"))
    why = canary.Canary.make([str(tmp_path / "granted")], False)
    print(why)
    granted = tmp_path / "granted"
    assert why == (f"no folder outside the run's grants for its canary: covered (under {granted}); "
                   "blocked (Not a directory)")


# --- the self-test's answers ------------------------------------------------------

def test_a_self_test_that_cant_start_sandbox_exec_says_why(monkeypatch, tmp_path):
    made = canary.Canary(str(tmp_path))
    monkeypatch.setattr(made, "intact", lambda: True)

    def refused(*a, **k):
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(canary.subprocess, "Popen", refused)
    got = made.selftest("(version 1)", api=object())
    assert got == "sandbox-exec would not start: No such file or directory"


class Probe:
    """A sandbox-exec that exited at once, saying `err`."""

    pid = 4242
    returncode = 65

    def __init__(self, err: bytes) -> None:
        import io

        self.stderr = io.BytesIO(err)

    def poll(self):
        return self.returncode

    def kill(self):
        pass

    def wait(self):
        pass


@pytest.mark.parametrize(("err", "end"), [(b"x" * 300 + b"profile error", "x" * 187 + "profile error"),
                                          (b"", "65")], ids=["its-words", "its-code"])
def test_a_probe_that_never_starts_says_its_last_words_or_code(monkeypatch, tmp_path, err, end):
    made = canary.Canary(str(tmp_path))
    monkeypatch.setattr(made, "intact", lambda: True)
    monkeypatch.setattr(canary.subprocess, "Popen", lambda *a, **k: Probe(err))

    class Unconfined:
        def sandbox_check(self, *a):
            return 0

    got = made.selftest("(version 1)", api=Unconfined())
    print(got)
    assert got == f"a process given the run's profile didn't start: {end}"


def test_a_canary_file_already_there_is_never_taken_over(monkeypatch, tmp_path):
    """Each file is made new (O_EXCL): one planted where it would go stops
    the canary, never becomes it."""
    folder = tmp_path / "runs" / "abcd1234-x"
    folder.mkdir(parents=True)
    (folder / "canary").write_text("planted")
    monkeypatch.setattr(canary, "PLACES", ("p",))
    monkeypatch.setattr(canary, "_place", lambda name: str(tmp_path / "runs"))
    monkeypatch.setattr(canary.tempfile, "mkdtemp", lambda prefix, dir: str(folder))
    with pytest.raises(FileExistsError):
        canary.Canary.make([], False)
    assert (folder / "canary").read_text() == "planted"


def test_a_place_s_name_is_the_user_s_own(monkeypatch):
    import tempfile

    tmp = tempfile.gettempdir().rstrip("/")
    assert canary._place("$TMPDIR/hlyn-runs") == os.path.realpath(tmp + "/hlyn-runs")
    uid = os.getuid()
    assert canary._place("/private/tmp/hlyn-runs-$UID") == os.path.realpath(f"/private/tmp/hlyn-runs-{uid}")
    assert canary._place("~/x") == os.path.realpath(os.path.expanduser("~/x"))


def test_a_survivor_is_named_or_marked_unknown(monkeypatch):
    sleep = canary.Ident(1, 2, 3, "sleep")
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: sleep if pid == 5 else None)
    assert canary.Canary.named(5) == "sleep (pid 5)" and canary.Canary.named(6) == "? (pid 6)"


class Clock:
    def __init__(self, monkeypatch) -> None:
        self.now = 0.0
        monkeypatch.setattr(canary.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(canary.time, "sleep", self.sleep)

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_a_probe_that_exits_is_said_at_once_and_one_that_never_starts_after_5_seconds(monkeypatch, tmp_path):
    made = canary.Canary(str(tmp_path))
    monkeypatch.setattr(made, "intact", lambda: True)
    clock = Clock(monkeypatch)

    class Unconfined:
        def sandbox_check(self, *a):
            return 0

    monkeypatch.setattr(canary.subprocess, "Popen", lambda *a, **k: Probe(b"bad profile"))
    assert made.selftest("(version 1)", api=Unconfined()).endswith("didn't start: bad profile")
    assert clock.now == 0.0, "an exited probe is said without waiting"

    class Running(Probe):
        def poll(self):
            return None

    monkeypatch.setattr(canary.subprocess, "Popen", lambda *a, **k: Running(b""))
    got = made.selftest("(version 1)", api=Unconfined())
    print(got, clock.now)
    assert got == "a process given the run's profile didn't start: 65" and 5.0 < clock.now <= 5.003


def test_a_probe_that_starts_then_exits_says_its_last_words_or_code(monkeypatch, tmp_path):
    made = canary.Canary(str(tmp_path))
    monkeypatch.setattr(made, "intact", lambda: True)
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: canary.Ident(os.getuid(), 1, 2, "sleep"))
    monkeypatch.setattr(made, "member", lambda pid, lib=None: True)

    class Confined:
        def sandbox_check(self, *a):
            return 1

    for err, end in ((b"y" * 250 + b"killed", "y" * 194 + "killed"), (b"", "65")):
        monkeypatch.setattr(canary.subprocess, "Popen", lambda *a, err=err, **k: Probe(err))
        got = made.selftest("(version 1)", api=Confined())
        print(got)
        assert got == f"a process given the run's profile exited: {end}"
