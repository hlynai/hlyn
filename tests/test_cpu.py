# SPDX-License-Identifier: Apache-2.0
"""--cpu TIME: the whole run's CPU, counted, and the run stopped past it
(HL-17.37, DESIGN-resource-limits.md P5).

Four workers each burn a set amount of CPU; the command waits for them and
says what they and it used (its own rusage), which the run's count must
match within 1%. Linux uses the run's cgroup where the user's systemd gives
one (`cpu.stat`), else hlyn's adding up; macOS always adds up.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, cgroup_ok, enforces

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
tier = pytest.mark.skipif(sys.platform != "linux" or not cgroup_ok(),
                          reason="no cgroup tier here (tools/sdtest.sh has one)")

BURN = textwrap.dedent("""
    import os, resource, sys, time
    each, rest = float(sys.argv[1]), float(sys.argv[2])
    kids = []
    for _ in range(4):
        pid = os.fork()
        if pid == 0:
            began = time.process_time()
            while time.process_time() - began < each:
                pass
            os._exit(0)
        kids.append(pid)
    for kid in kids:
        os.waitpid(kid, 0)
    time.sleep(rest)  # long enough for a count after they were reaped
    them, me = resource.getrusage(resource.RUSAGE_CHILDREN), resource.getrusage(resource.RUSAGE_SELF)
    print(f"{them.ru_utime + them.ru_stime + me.ru_utime + me.ru_stime:.3f}", flush=True)
""")


def env(session: bool) -> dict[str, str]:
    hidden = () if session else ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
    return {**{k: v for k, v in os.environ.items() if k not in hidden}, "PYTHONPATH": SRC}


def burn(tmp_path, limit: str, each: float, rest: float, *flags: str,
         session: bool = False) -> tuple[subprocess.CompletedProcess, list[dict]]:
    log = tmp_path / "run.jsonl"
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--cpu", limit, *flags, "--",
            sys.executable, "-c", BURN, str(each), str(rest)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=90, check=False, env=env(session))
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    used = next((r for r in rows if r["kind"] == "usage"), {}).get("cpu")
    print(f"--cpu {limit}, 4 x {each} s: exit {done.returncode}; the command said {done.stdout!r}; "
          f"hlyn counted {used}; said {done.stderr[-200:]!r}")
    return done, rows


def test_the_count_matches_what_the_run_used(tmp_path):
    """Watched (no cgroup): within 1% of the workers' and the command's own
    CPU, as the command's rusage says."""
    done, rows = burn(tmp_path, "60s", 1.0, 1.5)
    used = next(r for r in rows if r["kind"] == "usage")["cpu"]
    said = float(done.stdout)
    assert done.returncode == 0 and said >= 4.0
    assert used["method"] == ("added up by hlyn: the run's processes and what they and hlyn reaped, "
                              "the most counted while it ran or reaped after it")
    assert abs(used["value"] - said) <= 0.01 * said, f"{used['value']} against {said}"


def test_past_the_limit_it_is_stopped(tmp_path):
    """Workers that would burn 30 s each under --cpu 2s: asked to stop once
    the count passes 2 s (checked each second: four workers can add up to
    about 4 s more between two counts), exit 124, the reason recorded."""
    done, rows = burn(tmp_path, "2s", 30, 0)
    stopped = [r for r in rows if r["kind"] == "stopped"]
    print(stopped)
    assert done.returncode == 124 and done.stdout == ""
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"]) == ("cpu", "2s")
    assert 2 <= stopped[0]["seen"] <= 2 + 4 * 1.5
    assert done.stderr.startswith(f"hlyn: ✗ stopping the command: it used {stopped[0]['seen']:.1f} s of CPU, "
                                  "past --cpu 2s.\n      Allow more with --cpu 4s\n")


@tier
def test_with_a_cgroup_the_kernels_count_is_used(tmp_path):
    """The run's cgroup (made here for --processes) counts every task that
    was ever in it: within 1% of what the run used, by its cpu.stat."""
    done, rows = burn(tmp_path, "60s", 1.0, 0, "--processes", "100", session=True)
    used = next(r for r in rows if r["kind"] == "usage")["cpu"]
    said = float(done.stdout)
    assert done.returncode == 0 and used["method"] == "cgroup cpu.stat (the whole run)"
    assert abs(used["value"] - said) <= 0.01 * said, f"{used['value']} against {said}"


# Forks a child that burns 0.5 s of CPU, reaps it, says so, and waits: its
# reaped child's time is then only in its own children's counts.
REAPS = textwrap.dedent("""
    import os, sys, time
    pid = os.fork()
    if pid == 0:
        began = time.process_time()
        while time.process_time() - began < 0.5:
            pass
        os._exit(0)
    os.waitpid(pid, 0)
    print("reaped", flush=True)
    sys.stdin.readline()
""")


def test_a_process_s_reaped_children_s_time_is_read():
    """What --cpu adds up without a cgroup leans on: a live process's count
    includes the children it reaped (Linux: cutime and cstime; macOS:
    proc_pid_rusage's child times). Seen 0.011 s against 4.05 s on GitHub's
    macOS 15 runner (2026-11-28) while this Mac read it whole: this pins
    which call gives it on each machine."""
    from hlyn import cpu

    proc = subprocess.Popen([sys.executable, "-c", REAPS], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)
    try:
        assert proc.stdout is not None and proc.stdout.readline() == "reaped\n"
        got = cpu._process(proc.pid)
        print(f"{platform.platform()}: the process's count with its reaped child: {got:.3f} s")
        assert got >= 0.45
    finally:
        assert proc.stdin is not None
        proc.stdin.close()
        proc.wait(timeout=10)
        proc.stdout.close()


# `hlyn run --cpu 60s` in a process of its own with one piece of hlyn made to
# fail (PATCH); prints the record's cpu count.
UNCOUNTED = textwrap.dedent("""
    import json, sys
    from hlyn import canary, cli
    PATCH
    log = sys.argv[1]
    cli.main(["run", "--log", log, "--no-report", "--cpu", "60s", "--", "/bin/sleep", "1.5"])
    rows = [json.loads(line) for line in open(log)]
    print(json.dumps(next(r for r in rows if r["kind"] == "usage").get("cpu")))
""")


@pytest.mark.skipif(sys.platform != "darwin", reason="the canary's scan is macOS's")
@pytest.mark.parametrize(("patch", "end"), [
    ('canary.Canary.members = lambda self, *a, **k: "can\'t tell the run\'s processes: a test"',
     "not counted while it ran: can't tell the run's processes: a test"),
    ("pass", "the most counted while it ran or reaped after it")], ids=["untold", "told"])
def test_a_count_that_couldnt_be_made_is_said_in_the_record(tmp_path, patch, end):
    """A scan that couldn't tell the run's processes left the last count
    standing and said nothing (once on GitHub's macOS runner: 0.011 s for a
    run that used 4.05 s, 2026-11-28). "told" is the twin."""
    script = UNCOUNTED.replace("PATCH", patch)
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "r.jsonl")],
                          capture_output=True, text=True, timeout=60, check=False, env=env(False))
    print(f"{patch!r}: printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    used = json.loads(done.stdout.splitlines()[-1])
    assert used["method"].endswith(end)
    assert (used["value"] is None) == (patch != "pass")  # never counted: no figure passed off as the count


class _Group:
    """A run's cgroup that answers cpu.stat with the given text."""

    def __init__(self, text: str) -> None:
        self.text = text

    def read(self, name: str) -> str:
        assert name == "cpu.stat"
        return self.text


@pytest.mark.parametrize(("text", "want"), [
    ("usage_usec 2500000\nuser_usec 7\n", 2.5),
    ("nr_periods 7\nusage_usec 2500000\n", 2.5),  # read by name, not by place
    ("usage_usec x\nuser_usec 7\n", None)], ids=["first", "not-first", "unreadable"])
def test_the_cgroups_count_is_read_by_name(text, want):
    """Only usage_usec counts, wherever it stands; a line that isn't a
    number gives no count, not some other line's."""
    from hlyn import cpu

    use = cpu.Use(lambda: [], _Group(text))
    got = use()
    print(f"{text!r}: {got}, {use.how!r}")
    assert got == want
    assert use.how == ("cgroup cpu.stat (the whole run)" if want is not None else "")


def test_a_scan_that_cant_tell_is_said_and_reaped_time_is_added(monkeypatch):
    """Without a cgroup: a scan's reason is kept for the record, and what
    hlyn reaped (user and system both) is added to the live processes'."""
    from hlyn import cpu

    use = cpu.Use(lambda: "can't tell the run's processes: a test")
    assert (use.how, use.why) == ("", "")
    assert use() is None and use.why == "can't tell the run's processes: a test"
    reaped = type("Rusage", (), {"ru_utime": 2.0, "ru_stime": 3.0})()
    monkeypatch.setattr(cpu.resource, "getrusage", lambda who: reaped)
    monkeypatch.setattr(cpu, "_process", lambda pid: {11: 0.25, 12: 0.5}[pid])
    got = cpu.Use(lambda: [(11, "a"), (12, "b")])()
    print(f"two processes 0.25 + 0.5, reaped 2 + 3: {got}")
    assert got == 5.75
    since = cpu.Use(lambda: [(11, "a"), (12, "b")], before=1.5)
    print(f"the same, 1.5 reaped before the command's fork: {since()}, reaped {since.reaped()}")
    assert since() == 4.25 and since.reaped() == 3.5


# `hlyn run --cpu 60s` in a process of its own; HELPER runs in hlyn just
# before the command starts (where the macOS canary's self-test runs), and
# the command is COMMAND. Prints the record's cpu count.
OWN = textwrap.dedent("""
    import json, os, sys, time
    from hlyn import cli
    def burner():  # a child of hlyn that burns 0.5 s and is reaped by it
        pid = os.fork()
        if pid == 0:
            began = time.process_time()
            while time.process_time() - began < 0.5:
                pass
            os._exit(0)
        os.waitpid(pid, 0)
    real = cli._tellable
    def tellable(*args, **kwargs):
        HELPER
        return real(*args, **kwargs)
    cli._tellable = tellable
    log = sys.argv[1]
    cli.main(["run", "--log", log, "--no-report", "--cpu", "60s", "--", *sys.argv[2:]])
    rows = [json.loads(line) for line in open(log)]
    print(json.dumps(next(r for r in rows if r["kind"] == "usage").get("cpu")))
""")

# The command: a child of its own that burns 0.5 s, reaped, then a pause.
OWN_CHILD = textwrap.dedent("""
    import os, time
    pid = os.fork()
    if pid == 0:
        began = time.process_time()
        while time.process_time() - began < 0.5:
            pass
        os._exit(0)
    os.waitpid(pid, 0)
    time.sleep(1.5)
""")


@pytest.mark.parametrize(("helper", "command", "low", "high"), [
    ("burner()", ["/bin/sleep", "1.5"], 0.0, 0.2),
    ("pass", [sys.executable, "-c", OWN_CHILD], 0.5, 1.5)], ids=["hlyn's-helper", "the-run's-child"])
def test_what_hlyn_reaped_before_the_command_is_not_the_runs(tmp_path, helper, command, low, high):
    """hlyn's own helper before the command (macOS: the canary's self-test,
    0.04 s on GitHub's runner, which put a 4.093 s run at 4.134 s) is not
    counted; the twin: the run's own child's 0.5 s, reaped, is."""
    script = OWN.replace("HELPER", helper)
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "r.jsonl"), *command],
                          capture_output=True, text=True, timeout=60, check=False, env=env(False))
    print(f"helper {helper!r}, command {command[0]}: printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    used = json.loads(done.stdout.splitlines()[-1])
    assert low <= used["value"] <= high


def test_linux_stat_is_read_after_the_last_parenthesis(monkeypatch, tmp_path):
    """/proc/PID/stat: a name holding ") " doesn't move the fields; utime,
    stime, cutime and cstime (14-17) are each counted once; a gone process
    is 0."""
    import builtins

    from hlyn import cpu

    ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    times = [str(seconds * ticks) for seconds in (100, 20, 3, 4000)]
    rest = ["S"] + ["0"] * 10 + times + ["9"] * 5
    stat = tmp_path / "stat"
    stat.write_text(f"123 (a) b) {' '.join(rest)}\n", encoding="ascii")
    real = builtins.open
    monkeypatch.setattr(cpu.sys, "platform", "linux")
    monkeypatch.setattr(builtins, "open", lambda path, *a, **k: real(
        stat if path == "/proc/123/stat" else tmp_path / "gone", *a, **k))
    got = cpu._process(123)
    print(f"utime 100 + stime 20 + cutime 3 + cstime 4000 s: {got}; gone: {cpu._process(124)}")
    assert got == 4123.0
    assert cpu._process(124) == 0.0


def test_a_process_gone_counts_nothing():
    """A process that ended and was reaped between the scan and its count
    adds 0, not some figure (macOS: proc_pid_rusage fails for it)."""
    from hlyn import cpu

    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait(timeout=10)
    got = cpu._process(gone.pid)
    print(f"{platform.platform()}: pid {gone.pid}, reaped: {got}")
    assert got == 0.0


def test_a_count_below_one_before_never_replaces_it():
    """The run's CPU only grows. A count that saw less (a process between its
    exit and its parent's wait is in no scan and in nothing reaped yet:
    GitHub's macOS runner, 4.046 s then 0.01 s) leaves the most counted, and
    a count that couldn't be made changes nothing."""
    import itertools

    from hlyn import full

    counts = iter([3.0, 4.0, 0.01, None, 4.5])

    class Use:
        how = "a test"

        def __call__(self):
            return next(counts)

    ticks = itertools.count(0.0, 1.0)
    watch = full.Full(None, clock=lambda: next(ticks))
    watch.cpu, watch.cpu_limit = Use(), 3600
    seen = []
    for _ in range(5):
        watch.tick(None, "", os.getpid(), None)
        seen.append(watch.cpu_used)
    print(f"counts 3.0, 4.0, 0.01, None, 4.5 -> kept {seen}")
    assert seen == [3.0, 4.0, 4.0, 4.0, 4.5] and watch.stopped is None


def test_a_run_that_ends_between_two_counts_is_counted_whole(tmp_path):
    """A command that burns 0.6 s and ends before hlyn's second count: only
    the count at its start was made (0.01 s, before this fix). Once the
    command is reaped, what hlyn reaped holds all of it; the record says the
    more of the two."""
    log = tmp_path / "run.jsonl"
    code = ("import resource, time\nbegan = time.process_time()\n"
            "while time.process_time() - began < 0.6:\n    pass\n"
            "me = resource.getrusage(resource.RUSAGE_SELF)\nprint(f'{me.ru_utime + me.ru_stime:.3f}')\n")
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--no-report", "--cpu",
                           "60s", "--", sys.executable, "-c", code],
                          capture_output=True, text=True, timeout=60, check=False, env=env(False))
    used = next(json.loads(line) for line in log.read_text().splitlines() if '"usage"' in line)["cpu"]
    print(f"exit {done.returncode}; the command said {done.stdout!r}; hlyn counted {used}; "
          f"said {done.stderr[-200:]!r}")
    said = float(done.stdout)
    assert done.returncode == 0 and said >= 0.6
    assert used["method"].endswith("the most counted while it ran or reaped after it")
    assert said <= used["value"] <= said + 0.1, "the command's own, and hlyn's few helpers"


@pytest.mark.skipif(sys.platform != "darwin", reason="proc_pid_rusage is macOS's")
@pytest.mark.parametrize("which", ["cpu._RusageV2", "idle._RusageInfoV0"])
def test_the_newest_rusage_flavor_fits_its_buffer(which):
    """The kernel's newest flavor (RUSAGE_INFO_V6) asked into each buffer:
    written within it, its last 512 bytes untouched, and its first fields
    those the flavor hlyn asks for reads. A wrong flavor can't overflow."""
    import ctypes

    from hlyn import cpu, idle

    module, name = which.split(".")
    struct = getattr({"cpu": cpu, "idle": idle}[module], name)
    lib, _ = cpu._mach()
    newest, own = struct(), struct()
    assert lib.proc_pid_rusage(os.getpid(), 6, ctypes.byref(newest)) == 0
    raw = bytes(newest)
    flavor = 2 if name == "_RusageV2" else 0
    assert lib.proc_pid_rusage(os.getpid(), flavor, ctypes.byref(own)) == 0
    print(f"{which}: {ctypes.sizeof(struct)} bytes; v6 wrote up to byte "
          f"{max((i for i, b in enumerate(raw) if b), default=0)}; user {own.user} vs {newest.user}")
    assert raw[-512:] == bytes(512)
    assert bytes(newest)[:16] == bytes(own)[:16] and own.user >= newest.user  # own was read after


# Spends system time as well as user time (reads of /dev/zero are the
# kernel's work), says both, then waits.
SYSTEM = textwrap.dedent("""
    import os, resource, sys, time
    fd = os.open("/dev/zero", os.O_RDONLY)
    began = time.monotonic()
    while time.monotonic() - began < 0.6:
        os.read(fd, 1 << 20)
    me = resource.getrusage(resource.RUSAGE_SELF)
    print(f"{me.ru_utime:.3f} {me.ru_stime:.3f}", flush=True)
    sys.stdin.readline()
""")


def test_a_process_s_count_is_its_user_and_system_time_added():
    """User and system time both, added: a process whose time is mostly the
    kernel's (the burn above is mostly its own) is counted whole."""
    from hlyn import cpu

    proc = subprocess.Popen([sys.executable, "-c", SYSTEM], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)
    try:
        assert proc.stdout is not None
        user, system = (float(word) for word in proc.stdout.readline().split())
        got = cpu._process(proc.pid)
        print(f"{platform.platform()}: user {user:.3f} s, system {system:.3f} s; counted {got:.3f} s")
        assert system >= 0.1, "the kernel's share is what this test is about"
        assert abs(got - (user + system)) <= 0.05 + 0.02 * (user + system)
    finally:
        assert proc.stdin is not None
        proc.stdin.close()
        proc.wait(timeout=10)
        proc.stdout.close()
