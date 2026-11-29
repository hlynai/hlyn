# SPDX-License-Identifier: Apache-2.0
"""The record's disk fills while the command runs (HL-85).

hlyn's record is evidence. When it can't be written, the run must not end as
if it were whole: hlyn says how many records are missing and doesn't exit 0,
and a run that goes on losing records is stopped. Three processes write the
record (hlyn itself, the gate, the proxy) and a seal ends it; each is made to
meet a full disk here, a real one with room for an exact number of bytes
(`smalldisk.py`), and each has its twin, the same run with room for all.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import textwrap
import time

import pytest
import smalldisk
from conftest import SRC, enforces, namespaces_ok
from smalldisk import disk

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
linux = pytest.mark.skipif(sys.platform != "linux", reason="the gate's refusals are Linux's")

COUNT = 30  # distinct refusals, each one record
ROOM = 1500  # bytes: a few records' worth
INCOMPLETE = 125  # the command finished, its record did not
STOPPED = 124

FILES = textwrap.dedent(f"""
    import os
    for n in range({COUNT}):
        try:
            open(f"../outside/{{n}}", "w")
        except OSError:
            pass
    print("agent done", flush=True)
""")
DIRECT = textwrap.dedent(f"""
    import socket
    for n in range({COUNT}):
        s = socket.socket()
        s.settimeout(5)
        try:
            s.connect((f"192.0.2.{{n + 1}}", 443))
        except OSError:
            pass
        s.close()
    print("agent done", flush=True)
""")
PROXIED = textwrap.dedent(f"""
    import os, socket, urllib.parse
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    for n in range({COUNT}):
        with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
            host = f"h{{n}}.example.net"
            s.sendall(f"CONNECT {{host}}:443 HTTP/1.1\\r\\nHost: {{host}}\\r\\n\\r\\n".encode())
            s.recv(1000)
    print("agent done", flush=True)
""")
WRITERS = [
    pytest.param(FILES, [], id="hlyn"),
    pytest.param(DIRECT, ["--net", "example.com"], id="gate", marks=linux),
    pytest.param(PROXIED, ["--net", "example.com"], id="proxy"),
]


@pytest.fixture(autouse=True)
def folders(tmp_path, monkeypatch):
    """The agent works in one folder; the one beside it is the user's to write,
    so only hlyn refuses it (a refusal the file's own permissions make too is
    nobody's news, and not recorded)."""
    for name in ("work", "outside"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path / "work")


def hlyn(*args: str, timeout: float = 90) -> tuple[int, str, str, float]:
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", *args], capture_output=True, text=True,
                          timeout=timeout, check=False, env={**os.environ, "PYTHONPATH": SRC})
    return done.returncode, done.stdout, done.stderr, time.monotonic() - began


def lines(log: str) -> list[dict[str, object]]:
    """Every record. One cut short by the full disk may stay, but as a line of
    its own (the last, if there was never room for its newline): it must not
    swallow a later record, whole or in part."""
    with open(log, "rb") as fh:
        data = fh.read()
    whole = []
    cut: list[bytes] = []
    *ended, last = data.split(b"\n")
    for part in filter(None, ended):
        try:
            whole.append(json.loads(part))
        except ValueError:
            cut.append(part)
    if last:  # its newline had no room: cut, even if all the rest is there
        cut.append(last)
    for part in cut:
        print("not a record:", part[:200])
    print(f"log: {len(data)} bytes, {len(whole)} records, {len(cut)} cut short")
    for part in cut:
        start = b'{"t": '  # cut anywhere, even inside this
        assert part[:6] == start[:len(part)] and part.count(start) <= 1, "a cut record swallowed another"
    return whole


def run(log: str, code: str, flags: list[str], *more: str) -> tuple[int, str, float]:
    code_, out, err, took = hlyn("run", "--log", log, *flags, *more, "--", sys.executable, "-c", code)
    print(f"exit {code_} after {took:.1f} s\n--- stdout\n{out}--- stderr\n{err}---")
    assert "Exception ignored" not in err and "Traceback" not in err
    return code_, err, took


def verify(log: str) -> int:
    code, out, err, _ = hlyn("log", "verify", log)
    print("verify:", code, out, err)
    return code


def own(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    """The run's records: not the one before it, not the seal."""
    return [r for r in rows if r["kind"] not in ("earlier", "log-seal")]


def lost(err: str) -> int:
    found = re.search(r"(\d+) records? (?:was|were) not written", err)
    assert found, "the run doesn't say how many records were not written"
    return int(found[1])


@pytest.mark.parametrize(("code", "flags"), WRITERS)
def test_records_that_can_not_be_written_are_counted_and_the_run_does_not_exit_0(tmp_path, code, flags):
    with disk(str(tmp_path)) as small:
        whole = os.path.join(str(tmp_path), "whole.jsonl")
        run(whole, code, flags)  # the same run with room: how many records it writes here
        made = len(own(lines(whole)))
        log = small.record(ROOM)
        status, err, _ = run(log, code, flags)
        kept = len(own(lines(log)))
        print(f"{made} records made, {kept} kept")
        assert made >= COUNT and 0 < kept < made, "the disk held none, or all: nothing was tested"
        assert lost(err) == made - kept
        assert status == INCOMPLETE
        assert verify(log) == 3


@pytest.mark.parametrize(("code", "flags"), WRITERS)
def test_the_same_run_with_room_keeps_every_record(tmp_path, code, flags):
    with disk(str(tmp_path)) as small:
        log = os.path.join(small.path, "r.jsonl")
        status, err, _ = run(log, code, flags)
        kept = [r for r in lines(log) if r["kind"] == "deny"]
        assert status == 0 and "not written" not in err
        assert len(kept) >= COUNT
        assert verify(log) == 0


def test_an_opening_record_that_does_not_fit_is_counted(tmp_path):
    """The first record is the confined process's own: the policy it sealed with."""
    with disk(str(tmp_path)) as small:
        whole = os.path.join(str(tmp_path), "whole.jsonl")
        run(whole, "print('agent done')", [])
        made = own(lines(whole))
        assert [row["kind"] for row in made[:2]] == ["limits", "seal"]
        log = small.record(100)
        status, err, _ = run(log, "print('agent done')", [])
        kinds = [r["kind"] for r in lines(log)]
        assert status == INCOMPLETE and kinds == ["earlier"]
        assert lost(err) == len(made)  # the opening record, and any the launcher writes
        assert verify(log) == 3


LAUNCH = """
import sys
from hlyn import cli
from hlyn.policy import Policy
policy = Policy(log=sys.argv[1], net=sys.argv[2].split() or False)
raise SystemExit(cli._launch(sys.argv[4:], policy, own=sys.argv[3] == "own"))
"""
LAYERS = [
    pytest.param("", "", id="plain"),
    pytest.param("example.com", "", id="gate"),
    pytest.param("", "own", id="namespace", marks=linux),
    pytest.param("example.com", "own", id="gate and namespace", marks=linux),
]


def launch(log: str, net: str, own: str, *cmd: str) -> subprocess.Popen[str]:
    return subprocess.Popen([sys.executable, "-c", LAUNCH, log, net, own, *cmd], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, "PYTHONPATH": SRC})


@pytest.mark.parametrize(("net", "mode"), LAYERS)
def test_an_opening_record_that_did_not_fit_is_written_once_there_is_room(tmp_path, net, mode):
    """Its process has become the command by then: the launcher has the record,
    while the command runs, whatever stands between the two."""
    with disk(str(tmp_path)) as small:
        log = small.record(100)
        proc = launch(log, net, mode, sys.executable, "-c",
                      "import time\nprint('agent up', flush=True)\ntime.sleep(4)")
        assert proc.stdout is not None and proc.stdout.readline() == "agent up\n"
        time.sleep(0.3)
        small.free()
        end = time.monotonic() + 3
        opening = 0
        while not opening and proc.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
            with open(log, "rb") as fh:
                opening = fh.read().count(b'"effective"')  # its last field: whole, not the cut one
        print(f"opening records while the command ran: {opening}")
        running = proc.poll() is None
        out, err = proc.communicate(timeout=60)
        print(f"exit {proc.returncode}\n{out}{err}")
        rows = [r for r in lines(log) if r["kind"] == "seal"]
        assert running and opening == 1
        assert proc.returncode == 0 and "not written" not in err
        assert len(rows) == 1 and rows[0]["pid"] != proc.pid
        assert verify(log) == 0


@pytest.mark.parametrize(("net", "mode"), LAYERS)
def test_the_opening_record_of_a_command_that_ends_at_once_is_still_counted(tmp_path, net, mode):
    said = []
    with disk(str(tmp_path)) as small:
        log = small.record(100)
        for _ in range(10):
            proc = launch(log, net, mode, "/bin/echo", "hi")
            out, err = proc.communicate(timeout=60)
            said.append((proc.returncode, lost(err)))
            assert out == "hi\n", err
    print(said)
    assert said == [(INCOMPLETE, 3)] * 10  # limits, the opening record, usage


SLOW = """
import time
from hlyn import cli, jail
seal, hear = jail._seal, cli._hear
def late(*args, **more):  # the launcher's first wait is over before the command is confined ...
    time.sleep(0.8)
    return seal(*args, **more)
def busy(*args):  # ... and it looks up again only after the command has come and gone
    time.sleep(1.5)
    return hear(*args)
jail._seal, cli._hear = late, busy
""" + LAUNCH


def test_an_opening_record_left_between_two_looks_is_not_missed(tmp_path):
    with disk(str(tmp_path)) as small:
        log = small.record(100)
        done = subprocess.run([sys.executable, "-c", SLOW, log, "", "", "/bin/echo", "hi"], text=True,
                              capture_output=True, timeout=60, check=False,
                              env={**os.environ, "PYTHONPATH": SRC})
        print(done)
        assert done.stdout == "hi\n" and done.returncode == INCOMPLETE
        assert lost(done.stderr) == 3  # limits, the opening record, usage


LATE = """
import time
from hlyn import jail
seal = jail._seal
def late(*args, **more):  # the disk has room again after the fork, before the child opens its log
    time.sleep(2)
    return seal(*args, **more)
jail._seal = late
""" + LAUNCH


@pytest.mark.parametrize("net", ["", "example.com"], ids=["plain", "gate"])
def test_a_row_waiting_when_the_command_is_forked_is_written_once(tmp_path, net):
    with disk(str(tmp_path)) as small:
        log = small.record(50)  # the first row, `limits`, doesn't fit
        most = os.path.getsize(log) + 50
        proc = subprocess.Popen([sys.executable, "-c", LATE, log, net, "", "/bin/echo", "hi"], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**os.environ, "PYTHONPATH": SRC})
        end = time.monotonic() + 3
        while os.path.getsize(log) < most and time.monotonic() < end:
            time.sleep(0.02)
        assert os.path.getsize(log) == most, "the row fitted: nothing was tested"
        time.sleep(0.8)  # the child is forked, and late
        small.free()
        out, err = proc.communicate(timeout=60)
        print(proc.returncode, out, err)
        kinds = [r["kind"] for r in own(lines(log))]
        print(kinds)
        assert proc.returncode == 0 and out == "hi\n" and verify(log) == 0
        assert sorted(kinds) == ["limits", "seal", "usage"]


def unsealed(folder: str) -> int:
    """The bytes a quiet run writes before its seal, measured."""
    with disk(folder) as small:
        log = small.record(9000)
        start = os.path.getsize(log)
        status, _, _ = run(log, "print('agent done')", [])
        assert status == 0
        with open(log, "rb") as fh:
            data = fh.read()
        return data.rindex(b"\n", 0, -1) + 1 - start


@pytest.mark.parametrize(("extra", "fits"), [(100, False), (1000, True)])
def test_a_seal_stands_only_when_it_fits(tmp_path, extra, fits):
    first = tmp_path / "first"
    first.mkdir()
    before = unsealed(str(first))
    with disk(str(tmp_path)) as small:
        log = small.record(before + extra)  # a seal is longer than 100 bytes: its write is cut short
        status, err, _ = run(log, "print('agent done')", [])
        seals = [r for r in lines(log) if r["kind"] == "log-seal"]
        assert len(seals) == (1 if fits else 0)
        said = "could not be sealed: [Errno 28] No space left on device" in err  # the real cause
        assert said == (not fits)
        assert status == (0 if fits else INCOMPLETE)
        assert verify(log) == (0 if fits else 3)


LONG = FILES + "import time\nfor n in range(40):\n    print('still here', n, flush=True)\n    time.sleep(1)\n"


def test_a_run_whose_record_stays_full_is_stopped(tmp_path):
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, err, took = run(log, LONG, [])
        # timed: not stopped, the run goes on for ever
        assert status == STOPPED and took < 30
        assert lost(err) > 0 and "--log-full continue" in err
        lines(log)


HEAVY = [
    pytest.param(code, flags, id=name, marks=marks) for name, code, flags, marks in (
        ("hlyn", FILES, [], ()), ("gate", DIRECT, ["--net", "example.com"], linux),
        ("proxy", PROXIED, ["--net", "example.com"], ()))
]
THEN = "import os, time\nprint('pid', os.getpid(), flush=True)\ntime.sleep(60)\n"
DEAF = "import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
SAVES = ("import os, signal, sys\ndef end(*_):\n    print('saved', flush=True)\n    sys.exit(0)\n"
         "signal.signal(signal.SIGTERM, end)\n")


def gone(pid: int) -> bool:
    for _ in range(40):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize(("code", "flags"), HEAVY)
def test_whichever_writer_is_stuck_the_run_is_stopped(tmp_path, code, flags):
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, out, err, took = hlyn("run", "--log", log, *flags, "--", sys.executable, "-c",
                                      SAVES + code + THEN)
        print(f"exit {status} after {took:.1f} s\n{out}{err}")
        # timed: the stop comes at 5 s; not stopped is for ever
        assert status == STOPPED and 4.5 < took < 9
        assert "stopping the command" in err and "--log-full continue" in err and lost(err) > 0
        assert "the command finished" not in err and "before it was stopped" in err
        assert err.count("Make room") == 1, "said twice"
        assert "saved" in out, "it was not asked to end before it was made to"
        assert gone(int(out.split("pid ")[1].split()[0]))
        lines(log)


@pytest.mark.parametrize(("room", "extra", "then", "want"), [
    (ROOM, [], THEN, {"stopped": "its record could not be written", "sealed": False}),
    (ROOM, ["--log-full", "continue"], "", {"stopped": None, "sealed": False}),
    (60000, [], "", {"stopped": None, "sealed": True}),
], ids=["stopped", "continued", "whole"])
def test_json_says_what_became_of_the_record(tmp_path, room, extra, then, want):
    with disk(str(tmp_path)) as small:
        log = small.record(room)
        status, _, err, _ = hlyn("run", "--json", "--log", log, *extra, "--",
                                 sys.executable, "-c", FILES + then)
        got = json.loads(err.strip().splitlines()[-1])
        print(status, {k: got[k] for k in ("exit", "stopped", "record")}, err)
        assert got["stopped"] == want["stopped"] and got["record"]["sealed"] is want["sealed"]
        unwritten = got["record"]["unwritten"]
        assert (unwritten == 0) == want["sealed"]
        assert unwritten == (0 if want["sealed"] else lost(err))


@pytest.mark.parametrize("flags", [[], ["--net", "example.com"]], ids=["plain", "gate"])
def test_a_command_that_ignores_being_asked_is_killed(tmp_path, flags):
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, out, err, took = hlyn("run", "--log", log, *flags, "--", sys.executable, "-c",
                                      DEAF + FILES + THEN)
        print(f"exit {status} after {took:.1f} s\n{out}{err}")
        # timed: asked at 5 s, killed after the 10 s grace; not killed is for ever
        assert status == STOPPED and 14 < took < 20
        assert gone(int(out.split("pid ")[1].split()[0]))


@pytest.mark.parametrize(("code", "flags"), HEAVY)
def test_log_full_continue_lets_it_finish_and_counts(tmp_path, code, flags):
    """The twin of the stop: the person said to go on."""
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, out, err, took = hlyn("run", "--log", log, "--log-full", "continue", *flags, "--",
                                      sys.executable, "-c", code + "import time\ntime.sleep(8)\nprint('end')")
        print(f"exit {status} after {took:.1f} s\n{out}{err}")
        assert status == 0 and took > 8 and out.endswith("end\n")
        assert lost(err) > 0 and "stopping" not in err


@pytest.mark.parametrize(("code", "flags"), WRITERS)
def test_a_full_record_that_gets_room_again_loses_nothing(tmp_path, code, flags):
    """The twin of the stop: the disk has room again within the 5 seconds."""
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        most = os.path.getsize(log) + ROOM
        proc = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--log", log, *flags, "--",
                                 sys.executable, "-c", code + "import time\ntime.sleep(4)\n"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={**os.environ, "PYTHONPATH": SRC})
        assert proc.stdout is not None and proc.stdout.readline() == "agent done\n"
        end = time.monotonic() + 3
        while os.path.getsize(log) < most and time.monotonic() < end:
            time.sleep(0.02)
        full = os.path.getsize(log)
        assert full == most, "the disk never filled: nothing was tested"
        small.free()
        # Written as soon as there is room, not only when the run ends.
        end = time.monotonic() + 3
        during = 0
        while during < COUNT and proc.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
            with open(log, "rb") as fh:
                during = fh.read().count(b'"kind": "deny"')
        print(f"{during} refusals in the log while the command still ran: {proc.poll() is None}")
        assert proc.poll() is None and during >= COUNT
        out, err = proc.communicate(timeout=60)
        print(f"exit {proc.returncode}; {full} bytes while full\n{out}{err}")
        kept = [r for r in lines(log) if r["kind"] == "deny"]
        assert proc.returncode == 0 and "not written" not in err
        assert len(kept) >= COUNT
        assert verify(log) == 0


def test_a_command_keeps_its_own_exit_code_and_output_when_the_record_is_whole(tmp_path):
    with disk(str(tmp_path)) as small:
        log = os.path.join(small.path, "r.jsonl")
        status, err, _ = run(log, "raise SystemExit(7)", [])
        assert status == 7 and "not written" not in err


def test_a_command_that_failed_keeps_its_own_exit_code_when_the_record_is_not_whole(tmp_path):
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, err, _ = run(log, FILES + "raise SystemExit(7)", [])
        assert status == 7 and lost(err) > 0


def test_a_disk_command_that_hangs_fails_named_and_in_time(monkeypatch):
    """A stuck command fails the test it is in, with its name, in WAIT seconds;
    one that finishes is let through."""
    monkeypatch.setattr(smalldisk, "WAIT", 1)
    began = time.monotonic()
    with pytest.raises(pytest.fail.Exception) as stuck:
        smalldisk._run(["sleep", "30"])
    took = time.monotonic() - began
    print(f"{stuck.value} after {took:.1f}s;", smalldisk._run(["echo", "fine"]).stdout.strip())
    # timed: WAIT is 1 s against a 30 s sleep
    assert str(stuck.value) == "sleep 30 did not finish in 1 s" and took < 5
    assert smalldisk._run(["echo", "fine"]).stdout == "fine\n"


@pytest.mark.parametrize("room", [0, 1, 100, 4095, 4096, 4097, 9000])
def test_the_small_disk_takes_exactly_what_it_was_made_for(tmp_path, room):
    """The fixture itself: that many bytes fit, and the next one doesn't."""
    with disk(str(tmp_path)) as small:
        log = small.record(room)
        fd = os.open(log, os.O_WRONLY | os.O_APPEND)
        took = 0
        try:
            while True:
                took += os.write(fd, b"x" * 250)
        except OSError as exc:
            said = exc.strerror
        os.close(fd)
        print(f"room {room}: took {took}, then {said}")
        assert took == room and said == "No space left on device"


# HL-17.12: the stop ends what the command detached too (T34).
DETACHES = ("import os, signal, sys, time\n"
            "if os.fork() == 0:\n"
            "    os.setsid()\n"
            "    if os.fork() == 0:\n"
            "        signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "        print('left', os.getpid(), flush=True)\n"
            "        null = os.open(os.devnull, os.O_RDWR)\n"
            "        for fd in (0, 1, 2):\n"
            "            os.dup2(null, fd)\n"
            "        time.sleep(60)\n"
            "        os._exit(0)\n"
            "    os._exit(0)\n"
            "os.wait()\n")


@pytest.mark.parametrize("deaf", [False, True], ids=["ends when asked", "ignores being asked"])
@pytest.mark.parametrize("flags", [[], ["--net", "example.com"]], ids=["plain", "gate"])
def test_a_stopped_run_ends_what_the_command_left_running(tmp_path, flags, deaf):
    """The program the command detached (setsid, a double fork, SIGTERM
    ignored) goes with it: when the command ends on being asked, and when it
    is killed after the grace period. Either way the detached program, which
    ignores SIGTERM, is ended only once the grace every process of the run was
    given has passed (HL-17.21: it may be saving, as systemd waits for a
    whole control group)."""
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        status, out, err, took = hlyn("run", "--log", log, *flags, "--", sys.executable, "-c",
                                      DETACHES + (DEAF if deaf else "") + FILES + THEN)
        left = int(out.split("left ")[1].split()[0])
        ended = gone(left)
        print(f"exit {status} after {took:.1f} s; the detached program {left} gone: {ended}\n{out}{err}")
        if not ended:
            os.kill(left, 9)
        assert status == STOPPED and ended
        # timed: asked at 5 s, killed after the 10 s grace; not killed is for ever
        assert 14 < took < 20
        assert "may still run" not in err and "could not be ended" not in err


MARK = "hlyn-chain-3f9a"
# 50 chains: each link forks the next and exits at once, so a chain's process
# is new every moment and never the one a scan just saw (DESIGN §5: keyed by
# pid alone, 3 of 10 chains survived).
# On macOS 10, not 50: fifty forking without pause took this Mac's load
# average to 173 (2026-11-26); Linux runs in Docker, with a process cap. Every
# link exits by itself past `END` (an absolute time, set by the test): the
# chains end even if hlyn's stop and the test's sweep both fail.
CHAINS = (f"import os, sys, time\n# {MARK}\nEND = float(os.environ['HLYN_TEST_END'])\n"
          "print('group', os.getpgrp(), flush=True)\n"
          f"for _ in range({50 if sys.platform == 'linux' else 10}):\n"
          "    if os.fork() == 0:\n"
          "        null = os.open(os.devnull, os.O_RDWR)\n"
          "        for fd in (0, 1, 2):\n"
          "            os.dup2(null, fd)\n"
          "        while time.time() < END:\n"
          "            if os.fork():\n"
          "                os._exit(0)\n"
          "        os._exit(0)\n")


def strays(group: int) -> list[str]:
    """The live processes left in the command's process group (hlyn ran in a
    group of its own, so nothing else is in it), each as "pid name"."""
    rows = subprocess.run(["ps", "-axo", "pid=,pgid=,stat=,comm="], capture_output=True, text=True,
                          check=True).stdout.splitlines()
    return [f"{row.split()[0]} {row.split(None, 3)[3]}" for row in rows
            if row.split() and row.split()[1] == str(group) and not row.split()[2].startswith("Z")]


def sweep(group: int) -> list[str]:
    """Freeze, then kill, the command's group, once it holds only the
    chains (listed first; nothing else is signalled)."""
    import signal as signals

    found = strays(group)
    if found and all("Python" in item or "python" in item for item in found):
        for _ in range(10):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(group, signals.SIGSTOP)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(group, signals.SIGKILL)
    return found


@pytest.mark.parametrize("run", [1, 2, 3])
def test_fifty_fork_and_exit_chains_are_all_ended(tmp_path, run):
    """Every link of every chain is gone when hlyn has stopped the run. The
    chains are bounded: each link exits by itself 40 s after the start."""
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        began = time.monotonic()
        command = CHAINS + FILES + THEN
        hlyn_ = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--log", log,
                                  "--env", "HLYN_TEST_END", "--", sys.executable, "-c", command],
                                 env={**os.environ, "PYTHONPATH": SRC,
                                      "HLYN_TEST_END": str(time.time() + 40)},
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, process_group=0)
        group = int(hlyn_.stdout.readline().split()[1])
        try:
            _, err = hlyn_.communicate(timeout=60)
            took = time.monotonic() - began
            time.sleep(0.5)
            left = strays(group)
            print(f"run {run}: exit {hlyn_.returncode} after {took:.1f} s; left in the group: {left}\n{err}")
            assert hlyn_.returncode == STOPPED and left == []
        finally:
            if hlyn_.poll() is None:
                hlyn_.kill()
            print(f"swept after the test: {sweep(group)}")


# A process whose first thread has exited while another runs: it reads as a
# zombie, and a cgroup's kill missed it on Linux 7.0 (DESIGN §5, measured).
LEADERLESS = ("import ctypes, os, sys, threading, time\n"
              "if os.fork() == 0:\n"
              "    os.setsid()\n"
              "    null = os.open(os.devnull, os.O_RDWR)\n"
              "    print('left', os.getpid(), flush=True)\n"
              "    for fd in (0, 1, 2):\n"
              "        os.dup2(null, fd)\n"
              "    def keep():\n"
              "        ctypes.CDLL(None).prctl(15, sys.argv[1].encode())\n"  # PR_SET_NAME: found by it
              "        time.sleep(60)\n"
              "    threading.Thread(target=keep, daemon=True).start()\n"
              "    ctypes.CDLL(None).pthread_exit(None)\n"
              "time.sleep(0.5)\n")


def named(name: str) -> list[str]:
    """Every live thread on the machine called `name` (/proc/PID/task/TID):
    found by name, since a pid inside the run's namespace is not the host's."""
    found = []
    for pid in (n for n in os.listdir("/proc") if n.isdigit()):
        with contextlib.suppress(OSError):
            for tid in os.listdir(f"/proc/{pid}/task"):
                with contextlib.suppress(OSError), open(f"/proc/{pid}/task/{tid}/comm") as fh:
                    if fh.read().strip() == name:
                        found.append(f"{pid}/{tid}")
    return found


PROC = pytest.mark.skipif(sys.platform != "linux", reason="found by /proc, Linux's")


@PROC
def test_the_finder_of_a_leaderless_process_sees_one_that_lives():
    """The twin: the same program, not confined and not stopped, is found by
    its thread's name, and its first thread reads as a zombie."""
    from hlyn import tree

    name = f"hl-left-{os.getpid() % 100000}"
    done = subprocess.run([sys.executable, "-c", LEADERLESS, name], capture_output=True, text=True,
                          timeout=30, check=True)
    left = int(done.stdout.split("left ")[1].split()[0])
    try:
        time.sleep(0.3)
        found, state = named(name), tree.stat(left)
        print(f"found {found}; the process {left}: {state}")
        assert found and found[0].split("/")[0] == str(left) and state is not None and state[1] == "Z"
    finally:
        os.kill(left, 9)
    assert gone(left)


@pytest.mark.parametrize("way", ["plain", pytest.param("namespace", marks=PROC)])
def test_a_process_whose_first_thread_has_exited_is_ended(tmp_path, way):
    """It reads as a zombie, and must still be ended. In the run's namespace
    this shows the outcome only: the kernel ends every process of a pid
    namespace when its pid 1 exits, so the stop is not what is tested there
    (removing its check for live threads fails `plain` alone, FINDINGS)."""
    name = f"hl-left-{os.getpid() % 100000}"
    if way == "namespace" and not namespaces_ok():
        pytest.skip("pid and user namespaces can't be made here")
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        command = LEADERLESS + FILES + THEN
        if way == "namespace":
            began = time.monotonic()
            done = subprocess.run([sys.executable, "-c", OWN, log, command, name], capture_output=True,
                                  text=True, timeout=90, check=False, env={**os.environ, "PYTHONPATH": SRC})
            status, out, took = done.returncode, done.stdout, time.monotonic() - began
        else:
            status, out, _, took = hlyn("run", "--log", log, "--", sys.executable, "-c", command, name)
        left = int(out.split("left ")[1].split()[0])
        time.sleep(0.3)
        found = named(name) if sys.platform == "linux" else []
        ended = gone(left) if way == "plain" else not found
        print(f"exit {status} after {took:.1f} s; the process {left} whose first thread exited "
              f"gone: {ended}; threads by its name: {found}")
        if way == "plain" and not ended:
            os.kill(left, 9)
        for each in found:
            with contextlib.suppress(OSError):
                os.kill(int(each.split("/")[0]), 9)
        assert status == STOPPED and ended and found == []


# A stop hlyn makes is not the user's (T5, T39): on a terminal, the shell must
# see no stop, though hlyn freezes the command and its gate stops with it.
OWN = ("import sys\nfrom hlyn import cli\nfrom hlyn.policy import Policy\n"
       "sys.exit(cli._launch([sys.executable, '-c', *sys.argv[2:]], Policy(log=sys.argv[1]), own=True))\n")


@pytest.mark.parametrize("way", ["plain", "gate", "namespace"])
def test_a_stop_hlyn_makes_is_not_a_stop_the_shell_sees(tmp_path, way):
    from ptystate import run as on_a_terminal

    if way == "namespace" and not namespaces_ok():

        pytest.skip("pid and user namespaces can't be made here")
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        code = DEAF + FILES + THEN
        hosts = ["--net", "example.com"] if way == "gate" else []
        run = [sys.executable, "-m", "hlyn.cli", "run", "--log", log, *hosts, "--",
               sys.executable, "-c", code]
        argv = [sys.executable, "-c", OWN, log, code] if way == "namespace" else run
        seen = on_a_terminal(argv, env={**os.environ, "PYTHONPATH": SRC, "TERM": "xterm"}, timeout=40)
        print(seen)
        assert seen.exit == STOPPED and seen.stops == []
        # The gate hands the terminal back to hlyn's group as it exits: one
        # killed with the command (not told apart as hlyn's, T37) can't.
        assert seen.front and seen.changed == []
