# SPDX-License-Identifier: Apache-2.0
"""The record's `limits`, `stopped` and `usage` rows (`usage.py`)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys

import pytest
from conftest import SRC, enforces
from smalldisk import disk

from hlyn import log, seal, usage

seals = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
ENV = {**os.environ, "PYTHONPATH": SRC}
NETS = pytest.mark.parametrize("net", [[], ["--net", "example.com"]], ids=["plain", "gate"])


@pytest.fixture(autouse=True)
def logs_let_go():
    """The log files a test pointed records at are let go after it, as a
    finished run's are (`log.release`)."""
    held = set(log._held)
    yield
    for path in set(log._held) - held:
        log.release(path)


@pytest.fixture
def work(tmp_path, monkeypatch):
    for name in ("work", "outside"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path / "work")
    return tmp_path


def rows(path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def run(work, code: str, *flags: str) -> tuple[int, list[dict], dict]:
    path = work / "r.jsonl"
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--log", str(path), *flags, "--",
                           sys.executable, "-c", code], capture_output=True, text=True, timeout=90,
                          check=False, env=ENV)
    got = rows(path)
    last = next(row for row in got if row["kind"] == "usage")
    print(f"exit {done.returncode}\n{done.stdout}{done.stderr}usage row: {last}")
    return done.returncode, got, last


OOM = [{"limit": "out-of-memory", "value": "the agent goes first",
        "by": "kernel (oom_score_adj 1000 on the command)"}] if sys.platform == "linux" else []
CORE_BY = "kernel (RLIMIT_CORE)" + (
    "; macOS's own crash reports are not covered" if sys.platform == "darwin" else "")


@seals
@NETS
def test_limits_come_first_and_usage_last_before_the_final_seal(work, net):
    # Five refusals, not one: macOS drops a lone refusal's report now and then
    # (README; once on GitHub's runner, 2026-11-28), and these rows' order is
    # the point here, not that one report.
    tries = ("\nfor n in range(5):\n    try:\n        open(f'../outside/{n}', 'w')\n"
             "    except OSError:\n        pass\n")
    code, got, _ = run(work, tries + "raise SystemExit(1)", "--seal-every", "end", *net)
    kinds = [row["kind"] for row in got]
    print(kinds)
    assert code == 1
    assert kinds[0] == "limits" and kinds[-2:] == ["usage", "log-seal"]
    assert kinds.count("limits") == kinds.count("usage") == kinds.count("seal") == 1 and "deny" in kinds
    assert got[0]["v"] == usage.VERSION
    assert got[0]["limits"] == [{"limit": "log-full", "value": "stop after 5s", "by": "watched by hlyn"},
                                {"limit": "leftovers", "value": "ended when the command ends", "by": "hlyn"},
                                *OOM, {"limit": "crash-dumps", "value": "off", "by": CORE_BY}]
    assert got[0]["pid"] == got[-2]["pid"], "the launcher writes both, not the command"


@seals
def test_usage_is_covered_by_the_last_seal_when_seals_come_often(work):
    code, got, _ = run(work, "import time\nfor n in range(4):\n    try:\n"
                             "        open(f'../outside/{n}', 'w')\n"
                             "    except OSError:\n        pass\n    time.sleep(0.8)", "--seal-every", "1s")
    kinds = [row["kind"] for row in got]
    print(kinds, seal.verify(str(work / "r.jsonl")))
    assert code == 0 and kinds.count("log-seal") >= 2 and kinds[-2:] == ["usage", "log-seal"]
    assert seal.verify(str(work / "r.jsonl"))["state"] == "sealed"


@seals
@NETS
@pytest.mark.parametrize(("code", "want"), [
    ("pass", ("exited", 0, None)),
    ("raise SystemExit(3)", ("exited", 3, None)),
    (f"import os\nos.kill(os.getpid(), {int(signal.SIGKILL)})", ("exited", None, int(signal.SIGKILL))),
], ids=["0", "3", "killed"])
def test_how_the_command_ended(work, net, code, want):
    _, _, last = run(work, code, *net)
    assert (last["status"], last["exit"], last["signal"]) == want


@seals
@NETS
@pytest.mark.parametrize("code", [124, 125])
def test_a_command_that_exits_with_one_of_hlyns_codes_is_told_apart(work, net, code):
    """Its own 124 or 125: `exited` in the record, no `stopped` row. Its twin, a
    run hlyn stopped, is test_a_stop_is_in_the_record_once_there_is_room."""
    status, got, last = run(work, f"raise SystemExit({code})", *net)
    assert status == code
    assert (last["status"], last["exit"]) == ("exited", code)
    assert not [row for row in got if row["kind"] == "stopped"]


@seals
def test_a_command_that_never_started_is_hlyns_error(work):
    program = work / "work" / "broken"
    program.write_bytes(b"\x7fELF not a program")
    program.chmod(0o755)
    path = work / "r.jsonl"
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--log", str(path), "--", str(program)],
                          capture_output=True, text=True, timeout=60, check=False, env=ENV)
    last = rows(path)[-2]
    print(done.returncode, done.stderr, last)
    assert done.returncode == 1 and "can't start" in done.stderr
    assert last["kind"] == "usage" and last["status"] == "hlyn-error"


@seals
@NETS
def test_cpu_is_what_the_command_and_its_children_used(work, net):
    """The command says what it and its child used; hlyn's own part is under 0.5 s."""
    burn = ("import os, time\n"
            "def burn(s):\n    while time.process_time() < s:\n        pass\n"
            "if os.fork() == 0:\n    burn(0.6)\n    os._exit(0)\n"
            "os.wait()\nburn(0.5)\nt = os.times()\nprint('used', t[0] + t[1] + t[2] + t[3])")
    path = work / "r.jsonl"
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--log", str(path), *net, "--",
                           sys.executable, "-c", burn], capture_output=True, text=True, timeout=60,
                          check=False, env=ENV)
    used = float(done.stdout.split()[1])
    cpu = rows(path)[-2]["cpu"]
    print(f"the command said {used:.3f} s; the row {cpu}")
    assert used > 1.0 and used <= cpu["value"] < used + 0.5
    assert "programs it waited for" in cpu["method"]


@seals
def test_a_command_that_only_waits_uses_almost_none(work):
    _, _, last = run(work, "import time\ntime.sleep(1)")
    assert last["wall"] >= 1.0 and last["cpu"]["value"] < 0.5


@seals
@NETS
def test_memory_peak_is_the_largest_process(work, net):
    _, _, big = run(work, "b = bytearray(200 << 20)\nfor i in range(0, len(b), 4096):\n    b[i] = 1", *net)
    (work / "r.jsonl").unlink()
    _, _, small = run(work, "pass", *net)
    print(big["memory_peak"], small["memory_peak"])
    assert 200 << 20 <= big["memory_peak"]["value"] < 260 << 20
    assert small["memory_peak"]["value"] < 60 << 20
    assert "single process" in big["memory_peak"]["method"]


@seals
def test_refusals_are_counted(work):
    _, got, last = run(work, "for n in range(7):\n    try:\n        open(f'../outside/{n}', 'w')\n"
                             "    except OSError:\n        pass")
    outside = [row for row in got if row["kind"] == "deny" and "/outside/" in row["target"]]
    print(len(outside), "refused writes in the log")
    # Linux lists every refusal; macOS those its log reported (README: it
    # drops some of a burst), and the usage row counts exactly those.
    assert len(outside) == 7 if sys.platform == "linux" else 1 <= len(outside) <= 7
    # Linux also refuses Python listing the folder it starts in.
    assert last["refusals"] == sum(row["kind"] == "deny" for row in got) and last["unwritten"] == 0


@seals
def test_a_stop_is_in_the_record_once_there_is_room(work):
    """The disk has room again before the command has ended: the reason is
    there, and the record is whole and sealed."""
    with disk(str(work)) as small:
        path = small.record(1500)
        code = ("import os, signal, sys, time\n"
                "def end(*_):\n    print('asked', flush=True)\n    time.sleep(2)\n    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, end)\n"
                "for n in range(30):\n    try:\n        open(f'../outside/{n}', 'w')\n"
                "    except OSError:\n        pass\n"
                "time.sleep(60)\n")
        proc = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--log", path, "--",
                                 sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=ENV)
        assert proc.stdout is not None and proc.stdout.readline() == "asked\n"
        small.free()
        _, err = proc.communicate(timeout=60)
        with open(path, "rb") as fh:
            got = [json.loads(line) for line in fh.read().split(b"\n") if line.endswith(b"}")]
        stop = [row for row in got if row["kind"] == "stopped"]
        print(proc.returncode, err, stop, got[-2])
        assert proc.returncode == 124 and len(stop) == 1
        assert (stop[0]["limit"], stop[0]["value"], stop[0]["by"]) == ("log-full", "5s", "watched by hlyn")
        assert 5 <= stop[0]["seen"] < 6.5
        assert got[-2]["kind"] == "usage" and got[-2]["status"] == "stopped" and got[-2]["unwritten"] == 0
        assert seal.verify(path)["state"] == "sealed"


@seals
@pytest.mark.parametrize("flags", [["--no-log"], []], ids=["no log", "stderr"])
def test_a_run_without_a_log_file_gets_no_such_rows(work, flags):
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", *flags, "--",
                           sys.executable, "-c", "pass"],
                          capture_output=True, text=True, timeout=60, check=False, env=ENV)
    print(done.returncode, done.stderr)
    assert done.returncode == 0
    assert not any(f'"kind": "{kind}"' in done.stderr for kind in ("limits", "usage", "near", "stopped"))
    assert ('"kind": "seal"' in done.stderr) == (not flags)


def test_the_rows_of_a_process_just_forked_are_its_own(tmp_path, monkeypatch):
    """What waits in the launcher is not written a second time by its child."""
    path = str(tmp_path / "r.jsonl")
    log.sink(path)
    try:
        monkeypatch.setattr(log.Lines, "flush", lambda self: None)  # nothing gets out
        log.emit("mine")
        monkeypatch.undo()
        assert log.unwritten() == 1
        pid = os.fork()
        if pid == 0:
            log.fresh()
            log.sink(path)
            log.emit("childs")
            os._exit(log.unwritten())
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
        log.flush()
        kinds = [row["kind"] for row in rows(path)]
        print(kinds)
        assert kinds == ["childs", "mine"] and log.unwritten() == 0
    finally:
        log.sink(True)


def test_losses_are_said_under_the_log_that_lost_them(tmp_path, monkeypatch, capsys):
    """A record one log lost is said, by its name, when records go elsewhere,
    and never counted as the next log's."""
    first, second = str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl")
    log.sink(first)
    try:
        monkeypatch.setattr(log.Lines, "flush", lambda self: None)  # nothing gets out
        log.emit("lost")
        log.sink(second)
        monkeypatch.undo()
        said = capsys.readouterr().err
        print(repr(said), log.unwritten())
        assert said == f"hlyn: 1 record was not written to the log {first}.\n"
        assert log.unwritten() == 0
        log.emit("kept")
        assert log.missing(second) == 0
    finally:
        log.sink(True)
    print(rows(first), rows(second))
    assert rows(first) == [] and [row["kind"] for row in rows(second)] == ["kept"]
    assert capsys.readouterr().err == ""


def test_a_log_that_lost_nothing_is_left_without_a_word(tmp_path, capsys):
    first, second = str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl")
    log.sink(first)
    try:
        log.emit("kept")
        log.sink(second)
        print(log.unwritten())
        assert log.unwritten() == 0
    finally:
        log.sink(True)
    assert capsys.readouterr().err == ""
    assert [row["kind"] for row in rows(first)] == ["kept"]


def test_a_loss_already_said_is_not_said_again(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "a.jsonl")
    log.sink(path)
    try:
        monkeypatch.setattr(log.Lines, "flush", lambda self: None)
        log.emit("one")
        log.emit("two")
        assert log.missing(path, hint=False) == 2
        log.emit("three")  # lost too, and not yet said
        assert log.missing(path, hint=False) == 1
    finally:
        log.sink(True)
        monkeypatch.undo()
    said = capsys.readouterr().err
    print(repr(said))
    assert said == (f"hlyn: 2 records were not written to the log {path}.\n"
                    f"hlyn: 1 record was not written to the log {path}.\n")


def test_a_log_left_is_not_blamed_for_the_next_ones_losses(tmp_path, monkeypatch, capsys):
    """`missing` for a log no longer in use (`seal_at_exit`'s, after a switch)
    says nothing of what the log in use lost."""
    first, second = str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl")
    log.sink(first)
    log.sink(second)
    try:
        monkeypatch.setattr(log.Lines, "flush", lambda self: None)
        log.emit("lost")
        left, now = log.missing(first), log.missing(second, hint=False)
    finally:
        log.sink(True)
        monkeypatch.undo()
    said = capsys.readouterr().err
    print(left, now, repr(said))
    assert (left, now) == (0, 1)
    assert said == f"hlyn: 1 record was not written to the log {second}.\n"


def test_near_and_stopped_rows(tmp_path):
    path = str(tmp_path / "r.jsonl")
    log.sink(path)
    try:
        usage.near("memory", "4GB", "3.3GB")
        usage.stopped("memory", "4GB", "4.0GB", "the kernel")
    finally:
        log.sink(True)
    got = rows(path)
    print(got)
    assert [(r["kind"], r["v"], r["limit"], r["value"], r["seen"]) for r in got] == [
        ("near", 1, "memory", "4GB", "3.3GB"), ("stopped", 1, "memory", "4GB", "4.0GB")]
    assert got[1]["by"] == "the kernel"


def test_a_run_that_ended_in_hlyns_own_error_says_so():
    row = usage.Run().row(0, 4)
    print(row)
    assert row["status"] == "hlyn-error" and row["exit"] is row["signal"] is None and row["unwritten"] == 4
    assert "cpu" not in row and "memory_peak" not in row, "a figure that was not measured"
    assert 0 <= row["wall"] < 1


def _rusage(utime: float, stime: float, maxrss: int):
    return type("Rusage", (), {"ru_utime": utime, "ru_stime": stime, "ru_maxrss": maxrss})()


@pytest.mark.parametrize(("stopped", "failed", "status"), [
    (False, False, "exited"), (True, False, "stopped"), (False, True, "hlyn-error")])
def test_the_row_says_how_the_run_ended(stopped, failed, status):
    """Each way a run ends, from Run's own flags (mutation, 2026-11-28: their
    defaults were never checked)."""
    run = usage.Run()
    run.stopped, run.failed = stopped, failed
    run.ended(0, _rusage(0.12345, 0.0, 1000))
    row = run.row(0, 0)
    print(row)
    assert row["status"] == status and row["exit"] == 0 and "left_running" not in row
    assert row["cpu"]["value"] == 0.123  # rounded to the millisecond
    assert row["memory_peak"]["value"] == (1000 if sys.platform == "darwin" else 1000 * 1024)  # macOS: bytes


def test_a_run_s_own_counts_take_the_place_of_the_command_s():
    """A limit's own figure (the cgroup's peak, --cpu's count, what was left
    running, --processes') replaces the command's rusage in the row."""
    run = usage.Run()
    run.ended(0, _rusage(1.0, 0.0, 1))
    run.memory = {"value": 5 << 20, "method": "cgroup memory.peak"}
    run.run_cpu = {"value": 4.0, "method": "cgroup cpu.stat (the whole run)"}
    run.left = {"value": 0}
    run.processes = {"value": 3, "refused": 0}
    row = run.row(2, 1)
    print(row)
    assert row["memory_peak"] == run.memory and row["cpu"] == run.run_cpu
    assert row["left_running"] == {"value": 0}
    method = "the run's cgroup: pids.peak, and pids.events for those refused"
    assert row["processes_peak"] == {"method": method, "value": 3, "refused": 0}
    assert (row["refusals"], row["unwritten"]) == (2, 1)


def test_the_written_row_counts_what_this_process_and_its_helpers_lost(monkeypatch):
    rows = []
    monkeypatch.setattr(usage.log, "unwritten", lambda: 2)
    monkeypatch.setattr(usage.log, "emit", lambda kind, **fields: rows.append((kind, fields)))
    usage.Run().write(refusals=4, unlogged=3)
    print(rows)
    assert rows[0][0] == "usage" and (rows[0][1]["refusals"], rows[0][1]["unwritten"]) == (4, 5)


@pytest.mark.parametrize(("platform", "peak"), [("darwin", 50_000_000), ("linux", 50_000_000 * 1024)])
def test_the_row_written_out_whole_on_each_platform(monkeypatch, platform, peak):
    """The whole row as a person reads it: its version, wall to the
    millisecond, and ru_maxrss in each platform's own unit (bytes on macOS,
    KiB on Linux), each figure with its method."""
    monkeypatch.setattr(usage.sys, "platform", platform)
    clock = iter([100.0, 101.23456])
    monkeypatch.setattr(usage.time, "monotonic", lambda: next(clock))
    run = usage.Run()
    run.ended(0, _rusage(1.25, 0.5, 50_000_000))
    row = run.row(3, 0)
    print(f"{platform}: {row}")
    method = "the command and the programs it waited for, hlyn's start and gate included"
    assert row == {"v": usage.VERSION, "status": "exited", "exit": 0, "signal": None, "wall": 1.235,
                   "cpu": {"value": 1.75, "method": method},
                   "memory_peak": {"value": peak, "method": "the largest single process of them"},
                   "refusals": 3, "unwritten": 0}
    assert usage.VERSION == 1
