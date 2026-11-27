# SPDX-License-Identifier: Apache-2.0
"""Seals while a run goes (`seal.Sealer`, `seal.Every`, `hlyn run
--seal-every`; HL-1, REMAINING #72).

A sealer starts its lookup at its own last seal line instead of reading the
whole file. The property test holds it to the full read: over any appends,
forged and malformed seals, half-written lines and cuts, a file sealed with
the hint is byte for byte the file sealed without it. Then the clock rules
(an idle run gets no more seals; two runs sharing one record don't seal each
other's seal lines for ever), and real runs: several seals that verify, a run
killed with SIGKILL that leaves only what came after its last seal unsealed,
its twin with `--seal-every end` that leaves all of it, and two runs writing
one record at once.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

import pytest
from conftest import SRC, enforces
from hypothesis import given, settings
from hypothesis import strategies as st

from hlyn import seal

RECORD = b'{"kind": "deny", "what": "read", "target": "/x"}\n'
FORGED = (json.dumps({"kind": seal.KIND, "from": 0, "bytes": 5, "records": 1, "prev": "",
                      "sha256": "0" * 64}) + "\n").encode()
MALFORMED = b'{"kind": "log-seal", "from": "x"}\n'

STEP = st.one_of(
    st.tuples(st.just("records"), st.integers(1, 40)),
    st.tuples(st.just("seal"), st.just(0)),
    st.tuples(st.just("forged"), st.just(0)),
    st.tuples(st.just("malformed"), st.just(0)),
    st.tuples(st.just("half"), st.just(0)),
    st.tuples(st.just("newline"), st.just(0)),
    st.tuples(st.just("cut"), st.integers(1, 300)),
)


def _open(path: str) -> int:
    return os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)


@settings(max_examples=300, derandomize=True, database=None, deadline=None)
@given(st.lists(STEP, min_size=1, max_size=25))
def test_a_seal_with_the_hint_is_the_seal_a_whole_read_gives(steps):
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(seal.time, "time", lambda: 1.0):
        hinted, whole = os.path.join(tmp, "a.jsonl"), os.path.join(tmp, "b.jsonl")
        fa, fb = _open(hinted), _open(whole)
        sealer = seal.Sealer(fa)
        try:
            for kind, n in steps:
                if kind == "seal":
                    sealer.seal()
                    seal.seal(fb)
                    assert Path(hinted).read_bytes() == Path(whole).read_bytes(), steps
                    continue
                if kind == "cut":
                    size = os.fstat(fa).st_size
                    for fd in (fa, fb):
                        os.ftruncate(fd, max(0, size - n))
                    continue
                data = {"records": RECORD * n, "forged": FORGED, "malformed": MALFORMED,
                        "half": b'{"kind": "deny"', "newline": b"\n"}[kind]
                for fd in (fa, fb):
                    os.write(fd, data)
            sealer.seal()
            seal.seal(fb)
            assert Path(hinted).read_bytes() == Path(whole).read_bytes(), steps
        finally:
            os.close(fa)
            os.close(fb)


def test_the_hint_is_used_and_a_moved_line_falls_back_to_a_whole_read(tmp_path, monkeypatch):
    """The point of the hint, measured: after the first seal, a seal reads
    from its last line on, not from byte 0; when that line isn't where it
    was, it reads the whole file again."""
    fd = _open(str(tmp_path / "r.jsonl"))
    os.write(fd, RECORD * 100)
    sealer = seal.Sealer(fd)
    sealer.seal()
    starts: list[int] = []
    real = seal._lines
    monkeypatch.setattr(seal, "_lines", lambda f, size, begin=0: starts.append(begin) or real(f, size, begin))
    os.write(fd, RECORD * 5)
    sealer.seal()
    assert sealer.mark is not None
    hinted = list(starts)
    starts.clear()
    os.ftruncate(fd, 0)  # the line the hint names is gone
    os.write(fd, RECORD * 5)
    sealer.seal()
    print("lookups with the hint start at", hinted, "; after the file was cut:", starts)
    assert hinted and hinted[0] == 100 * len(RECORD) and 0 not in hinted
    assert starts == [0]
    assert seal.verify(str(tmp_path / "r.jsonl"))["state"] == "sealed"
    os.close(fd)


def test_a_record_glued_to_the_line_before_the_hint_sends_it_back_to_byte_0(tmp_path):
    """The one way the hinted place can lie: the newline before it replaced,
    so a whole read sees one junk line where the seal was. Sealed with the
    hint and without, the files must be the same."""
    files = []
    with mock.patch.object(seal.time, "time", lambda: 1.0):
        for name in ("hinted", "whole"):
            path = tmp_path / f"{name}.jsonl"
            fd = _open(str(path))
            os.write(fd, RECORD * 3)
            sealer = seal.Sealer(fd)
            sealer.seal()
            assert sealer.mark is not None
            data = path.read_bytes()
            at = sealer.mark.at
            os.ftruncate(fd, 0)
            os.write(fd, data[:at - 1] + b"X" + data[at:] + RECORD)  # the same seal line, glued on
            if name == "hinted":
                sealer.seal()
            else:
                seal.seal(fd)
            os.close(fd)
            files.append(path.read_bytes())
    result = seal.verify(str(tmp_path / "hinted.jsonl"))
    print(result)
    assert files[0] == files[1]
    assert result["state"] == "sealed" and result["seals"] == 1, "the glued seal was counted"


def test_a_malformed_last_seal_makes_the_next_seal_start_again_from_byte_0(tmp_path):
    """Its text is never trusted (ares 2026-11-17): neither its hash nor the
    seal before it is followed, with the hint or without."""
    for hinted in (True, False):
        path = tmp_path / f"{hinted}.jsonl"
        fd = _open(str(path))
        os.write(fd, RECORD * 3)
        sealer = seal.Sealer(fd)
        sealer.seal()
        os.write(fd, MALFORMED + RECORD)
        if hinted:
            sealer.seal()
        else:
            seal.seal(fd)
        os.close(fd)
        rows = [json.loads(line) for line in path.read_bytes().splitlines() if b'"log-seal"' in line]
        print("hint" if hinted else "whole read", [(r.get("from"), r.get("prev", "")[:8]) for r in rows])
        assert (rows[-1]["from"], rows[-1]["prev"]) == (0, "")


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _seals(path: Path) -> int:
    return sum(1 for line in path.read_bytes().splitlines() if b'"log-seal"' in line)


def test_seals_come_on_time_or_size_and_never_while_nothing_is_written(tmp_path):
    path = tmp_path / "r.jsonl"
    fd = _open(str(path))
    clock = Clock()
    every = seal.Every(fd, 60, 1000, clock)
    every.tick()
    assert _seals(path) == 0, "an empty record got a seal"
    os.write(fd, RECORD)
    clock.now = 59
    every.tick()
    first = _seals(path)
    clock.now = 60
    every.tick()
    on_time = _seals(path)
    sealing = mock.patch.object(seal, "_seal", wraps=seal._seal)
    with sealing as spy:  # four more intervals with nothing written: not even a lock or a read
        for minute in range(2, 6):
            clock.now = 60 * minute
            every.tick()
    idle = _seals(path)
    assert spy.call_count == 0, f"idle ticks locked and read the record {spy.call_count} times"
    os.write(fd, RECORD * (1000 // len(RECORD) + 1))  # past the size, well before the time
    clock.now += 1
    every.tick()
    by_size = _seals(path)
    print(f"before the minute {first}, at it {on_time}, after 4 idle minutes {idle}, "
          f"past 1000 bytes {by_size}")
    assert (first, on_time, idle, by_size) == (0, 1, 1, 2)
    assert seal.verify(str(path))["state"] == "sealed"
    os.close(fd)


def test_two_runs_sharing_one_record_dont_seal_each_others_seals_for_ever(tmp_path):
    """`hlyn claude` keeps one record for every session: two at once each
    seal it. A seal line from the other run is not new work."""
    path = tmp_path / "claude.jsonl"
    fa, fb = _open(str(path)), _open(str(path))
    clock = Clock()
    one, two = seal.Every(fa, 60, None, clock), seal.Every(fb, 60, None, clock)
    os.write(fa, RECORD * 3)
    os.write(fb, RECORD * 2)
    counts = []
    for minute in range(1, 7):
        clock.now = 60 * minute
        one.tick()
        two.tick()
        counts.append(_seals(path))
    result = seal.verify(str(path))
    print("seals after each minute:", counts, result)
    assert counts[0] in (1, 2) and counts[-1] == counts[1], "idle runs went on sealing each other's seals"
    assert result["ok"] and result["state"] == "sealed"
    os.close(fa)
    os.close(fb)


def test_a_failed_seal_is_said_once_and_the_run_goes_on(tmp_path, capsys):
    path = tmp_path / "r.jsonl"
    fd = _open(str(path))
    clock = Clock()
    every = seal.Every(fd, 1, None, clock)
    os.write(fd, RECORD)
    with mock.patch.object(seal, "_seal", side_effect=OSError(28, "No space left on device")):
        for second in range(1, 4):
            clock.now = second
            every.tick()
    said = capsys.readouterr().err
    print(said)
    assert said.count("stopped sealing") == 1 and "No space left" in said
    assert every.close()  # the last seal still goes in
    assert seal.verify(str(path))["state"] == "sealed"
    os.close(fd)


@pytest.mark.parametrize("words, expected", [
    (["1m", "8MB"], (60, 8 << 20)), (["30s"], (30, None)), (["2h", "5m"], (300, None)),
    (["64mb", "1GB"], (None, 64 << 20)), (["end"], (None, None)), (["10KB", "end"], (None, 10 << 10)),
])
def test_seal_every_reads_times_and_sizes(words, expected):
    assert seal.every(words) == expected


@pytest.mark.parametrize("word", ["0s", "0MB", "-5m", "5", "5x", "1.5m", "", "never"])
def test_seal_every_refuses_what_it_cant_read_saying_what_works(word):
    with pytest.raises(ValueError, match=r"30s, 5m.*64MB.*end"):
        seal.every([word])


def test_hlyn_run_refuses_a_bad_seal_every_before_anything_runs(tmp_path):
    done = subprocess.run([sys.executable, "-c", "from hlyn.cli import main; raise SystemExit(main())",
                           "run", "--seal-every", "soon", "--", "/bin/echo", "RAN"],
                          env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True, timeout=30,
                          check=False)
    print(done.returncode, done.stdout, done.stderr)
    assert done.returncode == 2 and "RAN" not in done.stdout and "--seal-every: 'soon'" in done.stderr


# -- real runs -----------------------------------------------------------------


def _files(tmp_path: Path, count: int) -> Path:
    """Files outside every grant: reading each is a refusal the record keeps."""
    folder = tmp_path / "outside"
    folder.mkdir()
    for i in range(count):
        (folder / f"f{i}").write_text("x")
    return folder


def _start(log: Path, folder: Path, count: int, every: list[str]) -> subprocess.Popen[str]:
    script = f"i=0; while [ $i -lt {count} ]; do cat {folder}/f$i 2>/dev/null; i=$((i+1)); sleep 0.05; done"
    flags = [arg for word in every for arg in ("--seal-every", word)]
    return subprocess.Popen(
        [sys.executable, "-c", "from hlyn.cli import main; raise SystemExit(main())", "run",
         "--log", str(log), *flags, "--exec-any", "--no-stdin", "--", "/bin/sh", "-c", script],
        env={**os.environ, "PYTHONPATH": SRC}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        start_new_session=True)


def _wait_for(check, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def _after(log: Path) -> int:
    """Bytes after the last seal line: records written since it."""
    data = log.read_bytes()
    cut = data.rfind(b'"log-seal"')
    return len(data) - (data.index(b"\n", cut) + 1) if cut >= 0 and b"\n" in data[cut:] else 0


def _kill(run: subprocess.Popen[str]) -> None:
    """SIGKILL to hlyn itself, then to everything it started, so nothing
    writes the record after it."""
    os.kill(run.pid, signal.SIGKILL)
    run.wait(timeout=10)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(run.pid, signal.SIGKILL)
    time.sleep(0.3)


def test_a_long_run_gets_several_seals_that_all_verify(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    log = tmp_path / "r.jsonl"
    run = _start(log, _files(tmp_path, 60), 60, ["1s"])
    _, err = run.communicate(timeout=60)
    result = seal.verify(str(log))
    sizes = [json.loads(line)["bytes"] for line in log.read_bytes().splitlines() if b'"log-seal"' in line]
    print("exit", run.returncode, "| bytes each seal covers:", sizes, "|", result)
    assert run.returncode == 0, err
    assert result["ok"] and result["problems"] == [] and result["seals"] == result["intact"] >= 3


def test_a_run_killed_hard_leaves_only_what_came_after_its_last_seal(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    folder = _files(tmp_path, 400)
    log = tmp_path / "r.jsonl"
    run = _start(log, folder, 400, ["1s"])
    assert _wait_for(lambda: log.exists() and _seals(log) >= 2 and _after(log) > 0, 30), \
        "no two seals, or nothing written after them"
    _kill(run)
    size = log.stat().st_size
    result = seal.verify(str(log))
    print(f"killed with seals in: {size} bytes, {result}")

    twin = tmp_path / "twin.jsonl"
    again = _start(twin, folder, 400, ["end"])
    assert _wait_for(lambda: twin.exists() and twin.stat().st_size >= size, 30), "the twin wrote too little"
    _kill(again)
    twin_size = twin.stat().st_size
    other = seal.verify(str(twin))
    print(f"killed with --seal-every end: {twin_size} bytes, {other}")

    assert result["problems"] == [] and result["seals"] == result["intact"] >= 2
    assert result["state"] == "unsealed" and 0 < result["after_last_seal"] < size // 2
    assert other["problems"] == [] and other["seals"] == 0 and other["after_last_seal"] == twin_size


def test_two_runs_writing_one_record_at_once_still_verify(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    log = tmp_path / "shared.jsonl"
    folders = []
    for n in range(2):
        (tmp_path / str(n)).mkdir()
        folders.append(_files(tmp_path / str(n), 40))
    runs = [_start(log, folder, 40, ["1s"]) for folder in folders]
    said = [run.communicate(timeout=60)[1] for run in runs]
    result = seal.verify(str(log))
    pids = {json.loads(line)["pid"] for line in log.read_bytes().splitlines() if b'"log-seal"' in line}
    print("exits", [run.returncode for run in runs], "| sealed by", len(pids), "processes |", result)
    for n, text in enumerate(said):  # HL-99: one exited 2 once, and what it said was lost
        own = [line for line in text.splitlines() if line.startswith("hlyn:")]
        print(f"run {n} said, hlyn's own lines: {own}")
    assert all(run.returncode == 0 for run in runs)
    assert len(pids) == 2 and result["ok"] and result["seals"] == result["intact"] >= 4
