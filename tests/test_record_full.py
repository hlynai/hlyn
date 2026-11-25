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

import json
import os
import re
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, enforces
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
    for part in data.split(b"\n"):
        if not part.strip():
            continue
        try:
            whole.append(json.loads(part))
        except ValueError:
            cut.append(part)
            print("not a record:", part[:200])
    print(f"log: {len(data)} bytes, {len(whole)} records, {len(cut)} cut short")
    for part in cut:
        assert part.startswith(b'{"t') and part.count(b'{"t') == 1, "a cut record swallowed another"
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
        assert made[0]["kind"] == "seal"
        log = small.record(100)
        status, err, _ = run(log, "print('agent done')", [])
        kinds = [r["kind"] for r in lines(log)]
        assert status == INCOMPLETE and kinds == ["earlier"]
        assert lost(err) == len(made)  # the opening record, and any the launcher writes
        assert verify(log) == 3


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
        assert status == STOPPED and took < 30
        assert lost(err) > 0 and "--log-full continue" in err
        lines(log)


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
