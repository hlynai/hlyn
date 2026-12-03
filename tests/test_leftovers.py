# SPDX-License-Identifier: Apache-2.0
"""What the command leaves running is ended when it ends (HL-17.14, T36, T40).

By default each program it left (detached, a daemon) is asked to go with
SIGTERM, given 2 s to save its work, then ended by the stop procedure; with
--keep-running it stays, confined, and the report names it. Routes: the
launcher as a subreaper (Linux), the canary (macOS), and the agent's own
process view, whose pid 1 asks them itself before it exits (Linux).
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import tempfile
import textwrap
import time

import pytest
from conftest import SRC, cgroup_ok, enforces, namespaces_ok, peekable

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# The command: a daemon of its own (setsid, a double fork) that says its pid,
# and when asked to go (SIGTERM) writes "saved" first, or with "deaf" ignores
# it; then the command exits.
DAEMON = textwrap.dedent("""
    import os, signal, sys, time
    out, deaf = sys.argv[1], sys.argv[2] == "deaf"
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            def save(*_):
                time.sleep(0.5)  # work that takes a moment
                open(out + "/saved", "w").write("saved")
                os._exit(0)
            signal.signal(signal.SIGTERM, signal.SIG_IGN if deaf else save)
            null = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            open(out + "/pid", "w").write(str(os.getpid()))
            time.sleep(60)
            os._exit(0)
        os._exit(0)
    os.wait()
    while not os.path.exists(out + "/pid"):
        time.sleep(0.02)
""")

# The run in the agent's own process view, as `hlyn claude` makes it.
OWN = ("import sys\nfrom hlyn import cli, limits\nfrom hlyn.policy import Policy\n"
       "keep = sys.argv[1] == 'keep'\n"
       "sys.exit(cli._launch([sys.executable, '-c', sys.argv[2], *sys.argv[3:]],\n"
       "                     Policy(write=(sys.argv[3],), log=False), own=True,\n"
       "                     chosen=limits.Limits(keep_running=keep)))\n")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


def unmanaged() -> dict[str, str]:
    """`env()` with no user session to ask systemd in: no cgroup of the
    run's own (`cgroup.manager`), as on a machine without one."""
    return {k: v for k, v in env().items() if k not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def run(tmp_path, how: str, *flags: str, own: bool = False) -> tuple[subprocess.CompletedProcess, int, float]:
    out = tmp_path / "out"
    out.mkdir()
    if own:
        keep = "keep" if "--keep-running" in flags else "end"
        argv = [sys.executable, "-c", OWN, keep, DAEMON, str(out), how]
    else:
        argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", *flags, "--write", str(out), "--",
                sys.executable, "-c", DAEMON, str(out), how]
    began = time.monotonic()
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    took = time.monotonic() - began
    pid = int((out / "pid").read_text()) if (out / "pid").exists() else -1
    return done, pid, took


def namespaced():
    if sys.platform != "linux":
        pytest.skip("the agent's own process view is Linux's")

    if not namespaces_ok():
        pytest.skip("pid and user namespaces can't be made here")


@pytest.mark.parametrize("route", ["launcher", "own process view"])
def test_a_daemon_left_running_is_asked_to_go_and_saves_its_work(tmp_path, route):
    """Asked with SIGTERM, it has time to save (0.5 s of its 2) and is gone."""
    own = route == "own process view"
    if own:
        namespaced()
    done, pid, took = run(tmp_path, "saves", own=own)
    saved = (tmp_path / "out" / "saved").exists()
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"{route}: exit {done.returncode} after {took:.1f} s; the daemon {pid} saved {saved}, "
          f"alive after {left}; said {done.stderr[-300:]!r}")
    assert done.returncode == 0 and pid > 0
    assert saved and not left


@pytest.mark.parametrize("route", ["launcher", "own process view"])
def test_a_daemon_that_ignores_being_asked_is_ended_anyway(tmp_path, route):
    """It ignores SIGTERM: after the grace it is killed, never saving."""
    own = route == "own process view"
    if own:
        namespaced()
    done, pid, took = run(tmp_path, "deaf", own=own)
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"{route}: exit {done.returncode} after {took:.1f} s; the daemon {pid} alive after {left}")
    assert done.returncode == 0 and pid > 0 and not left
    assert not (tmp_path / "out" / "saved").exists()
    assert took >= 2.0, "it had its grace first"


def test_keep_running_leaves_the_daemon_and_names_it(tmp_path):
    """The twin: with --keep-running it is never asked, stays running, and
    the report gives its pid and how to stop it."""
    done, pid, took = run(tmp_path, "saves", "--keep-running")
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"exit {done.returncode} after {took:.1f} s; the daemon {pid} alive after {left}; "
          f"said {done.stderr!r}")
    assert done.returncode == 0 and left
    assert not (tmp_path / "out" / "saved").exists()
    assert "hlyn: kept running, still confined: 1 program (" in done.stderr
    assert f"      Stop them with: kill {pid}\n      If any remain:  kill -KILL {pid}\n" in done.stderr


def test_keep_running_in_the_agents_own_process_view_is_refused(tmp_path):
    """Its pid 1 exits with the command and the kernel ends what is left: a
    program can't be kept there. Refused before the command starts, naming
    the flag (T40)."""
    namespaced()
    done, pid, _ = run(tmp_path, "saves", "--keep-running", own=True)
    print(f"exit {done.returncode}; said {done.stderr!r}; the daemon {pid}")
    assert done.returncode != 0 and pid == -1
    assert "--keep-running can't keep programs in the agent's own process view" in done.stderr


# One fork-and-exit chain left by a command that then exits by itself: each
# link forks the next and exits at once, so the chain's one live process is
# new every moment (some 16,000 a second on the systemd bed). It says its
# process group (the command's: nothing else runs in it) and every link exits
# by itself past END, so it ends even if hlyn and the test's sweep both miss
# it (HL-89). `ps` can't tell whether it is alive: it lists /proc, then reads
# each entry, and a link is gone by then (on GitHub's x86_64 runner it never
# saw one). So the chain says so itself: a beat, the time, every 10 ms (the
# last beat's time passes from link to link), and why a link ended early (an
# exception, a signal it can catch), to a file opened before its loop. With
# "leave", every link leaves the group (`setsid`). With "deaf", links ignore
# SIGTERM, so the ending's grace runs with the chain going. With "slow", links
# come 5 ms apart: where the ending's scans are blinded (below), nothing
# reaps the zombies its links leave under the launcher (the scan does,
# HL-115), and at full speed they fill a bed's process limit (4096): its
# forks fail (EAGAIN), which would end it for a reason no real machine
# promises.
CHAIN = textwrap.dedent("""
    import os, signal, sys, time
    END = time.time() + float(sys.argv[1])
    leave, slow, deaf = "leave" in sys.argv[3:], "slow" in sys.argv[3:], "deaf" in sys.argv[3:]
    told = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)  # now: later it may not open
    def said(text):
        os.write(told, f"{os.getpid()} {text}\\n".encode())
    print(os.getpgrp(), flush=True)
    if os.fork() == 0:
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGPIPE):
            signal.signal(number, lambda n, _: (said(f"signal {n}"), os._exit(0)))
        if deaf:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        beat = 0.0
        try:
            while (now := time.time()) < END:
                if leave:
                    os.setsid()
                if slow:
                    time.sleep(0.005)
                if now - beat >= 0.01:
                    os.write(told, f"beat {now}\\n".encode())
                    beat = now
                if os.fork():
                    os._exit(0)
            said("reached its end")
        except BaseException as exc:
            said(repr(exc))
        os._exit(0)
""")
RUNS = 10


def chain_beats(told: str) -> list[float]:
    """When the chain beat (each 10 ms while any link runs)."""
    with open(told) as fh:
        return [float(line.split()[1]) for line in fh if line.startswith("beat ")]


def chain_said(told: str) -> str:
    """Why links ended early, in the chain's own words."""
    with open(told) as fh:
        return "".join(line for line in fh if not line.startswith("beat "))


def chain_swept(group: int, told: str) -> None:
    """Freeze, then kill, the chain's process group (never this test's own:
    hlyn runs in a group of its own, `process_group=0`), and check it stopped
    beating. A link mid-fork can miss one signal to the group (macOS): it is
    frozen again until no beat comes."""
    import signal

    assert group != os.getpgrp(), "the chain is in the test's own group"
    for _ in range(100):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGSTOP)
        frozen = time.time()
        time.sleep(0.05)
        if not [beat for beat in chain_beats(told) if beat > frozen]:
            break
    for _ in range(10):
        # macOS answers EPERM while a member of the group is exiting: the
        # beats, checked next, say whether the chain stopped.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGKILL)
    killed = time.time()
    time.sleep(0.2)
    late = [beat for beat in chain_beats(told) if beat > killed]
    assert late == [], f"the test's own sweep left the chain beating: {late[:3]}"


def chain_run(*flags: str) -> tuple[int, int, float, str, str]:
    """One run leaving a chain: hlyn's exit status, how many times the chain
    beat in the 0.3 s after hlyn returned (none: gone), how long hlyn took,
    what it said, and why links ended early (the chain's own words)."""
    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        began = time.monotonic()
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", out, *flags,
                               "--", sys.executable, script, "20", told], capture_output=True, text=True,
                              timeout=60, check=False, env=env(), process_group=0)
        returned, took = time.time(), time.monotonic() - began
        group = int(done.stdout.split()[0])  # no pid namespace of its own here: the group ps knows
        time.sleep(0.3)
        after = [beat for beat in chain_beats(told) if beat > returned + 0.05]
        chain_swept(group, told)
        words = chain_said(told)
    return done.returncode, len(after), took, done.stderr, words


def test_a_fork_and_exit_chain_left_by_a_finished_command_is_ended_every_time():
    """The command leaves one chain and exits. Ten runs: after each, nothing
    of the chain is left. One scan finding nothing can't be trusted (a link
    may be between forks): the ending looks again (HL-89)."""
    escaped = []
    for n in range(RUNS):
        status, beats, took, said, why = chain_run()
        print(f"run {n + 1}: exit {status} after {took:.2f} s; the chain beat {beats} times after; "
              f"said {said[-200:]!r}; the chain said {why!r}")
        assert status == 0
        if beats:
            escaped.append(n + 1)
    print(f"escaped in runs {escaped} of {RUNS}")
    assert escaped == []


def test_keep_running_leaves_the_chain_running_and_says_so_every_time():
    """The twin: with --keep-running the chain is never ended, and the
    report names it in every one of ten runs. Its count is a scan too: one
    finding nothing said nothing in 1 of 10 runs on the root bed while the
    chain ran (2026-12-01), so it looks again."""
    silent = []
    for n in range(RUNS):
        status, beats, took, said, why = chain_run("--keep-running")
        print(f"run {n + 1}: exit {status} after {took:.2f} s; the chain beat {beats} times after; "
              f"said {said!r}; the chain said {why!r}")
        assert status == 0 and beats, f"the chain stopped beating; it said {why!r}"
        if "hlyn: kept running, still confined:" not in said:
            silent.append(n + 1)
    print(f"said nothing in runs {silent} of {RUNS}")
    assert silent == []


def zombies(pid: int) -> int:
    """How many of `pid`'s children have exited and wait to be reaped."""
    count = 0
    for task in os.listdir(f"/proc/{pid}/task"):
        with open(f"/proc/{pid}/task/{task}/children") as fh:
            kids = fh.read().split()
        for kid in kids:
            with contextlib.suppress(OSError), open(f"/proc/{kid}/stat") as fh:
                count += fh.read().rsplit(")", 1)[1].split()[0] == "Z"
    return count


@pytest.mark.skipif(sys.platform != "linux", reason="Linux: the launcher is a subreaper")
def test_the_ending_reaps_what_the_chain_leaves_as_it_goes():
    """A chain's links exit under the launcher (a subreaper) while hlyn ends
    them: each a zombie, counted against the user's processes until reaped.
    Reaped only when hlyn returned, ~360 stayed through the ending on the
    root bed (2026-12-02); a long ending's grew until forks failed (EAGAIN,
    HL-115). The chain ignores SIGTERM: where the ending asks it, it runs
    on through the 2 s grace, its zombies coming all along. The stop kills
    it, then scans for a second: in hlyn's last 0.5 s nothing of it waits,
    but the launcher's own child, held unreaped to the last (`pgroup`)."""
    for tries in range(1, 6):
        status, most, last, each, said, words = reaped_run()
        print(f"run {tries}: exit {status}; zombies under hlyn, most each 0.1 s: {each}")
        print(f"most {most}, in its last 0.5 s {last}; said {said!r}; the chain said {words!r}")
        assert status == 0 and last <= 1
        if most >= 50:
            break
    # Where the ending's first look misses the chain, the stop freezes it at
    # once and nothing piles: such a run shows nothing either way.
    assert most >= 50, "no run of 5 left a pile to reap: the test proves nothing"


def reaped_run() -> tuple[int, int, int, dict[float, int], str, str]:
    """One run leaving a chain deaf to SIGTERM; zombies under hlyn sampled
    every 2 ms: its exit, the most at once, the most in its last 0.5 s, the
    most each 0.1 s, what it said, and the chain's words."""
    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        hlyn = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", out, "--",
                                 sys.executable, script, "20", told, "deaf"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=env(), process_group=0)
        seen: list[tuple[float, int]] = []
        while hlyn.poll() is None:
            with contextlib.suppress(OSError):
                seen.append((time.monotonic(), zombies(hlyn.pid)))
            time.sleep(0.002)
        returned = time.monotonic()  # within 2 ms of hlyn's exit
        said = hlyn.stderr.read()
        group = int(hlyn.stdout.read().split()[0])
        chain_swept(group, told)
        words = chain_said(told)
    each: dict[float, int] = {}
    for at, count in seen:
        tenth = round(at - seen[0][0], 1)
        each[tenth] = max(each.get(tenth, 0), count)
    most = max(count for _, count in seen)
    last = max(count for at, count in seen if at > returned - 0.5)
    return hlyn.returncode, most, last, each, said, words


@pytest.mark.parametrize("net", [(), ("--net", "example.com")], ids=["no-gate", "behind-a-gate"])
def test_the_kill_lines_stop_a_kept_chain(net):
    """HL-113: with --keep-running the report says how to stop what it
    kept. A fork-and-exit chain's pids were gone before anyone read them
    ('kill 326 327' while 2401 ran, root bed, 2026-12-01); its group, the
    command's, is there while it runs, and the lines name it. The first
    asks (SIGTERM): this chain catches it, and Python runs a handler only
    after the fork it is in, whose child never heard it, so whether it
    stops is timing, printed, not asserted. The second (SIGKILL) can't be
    caught: on Linux, sent to the group, it ends the chain at once (a fork
    under way is undone, `kernel/fork.c`); macOS makes no such promise, and
    a link mid-fork can leave a child: run again, it ends (20 runs, 2026-12-02:
    12 took one, 7 two, 1 four; up to 10 here). The
    twin, a daemon that left the group: `test_keep_running_leaves_the_daemon_and_names_it`.
    Behind a gate (--net) too: on macOS the gate holds the command's exit
    until hlyn is done (HL-117.1), as hlyn holds it with no gate."""
    if net and sys.platform == "darwin" and not peekable():
        pytest.skip("no waitid on this system: nothing pins the group")
    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", out, *net,
                               "--keep-running", "--", sys.executable, script, "20", told],
                              capture_output=True, text=True, timeout=60, check=False, env=env(),
                              process_group=0)
        group = int(done.stdout.split()[0])
        rows = {row.strip()[:16]: row.strip()[16:] for row in done.stderr.splitlines()}
        ask, kill = rows.get("Stop them with: ", ""), rows.get("If any remain:  ", "")
        subprocess.run(["sh", "-c", ask], timeout=10, check=False)
        asked = time.time()
        time.sleep(2)  # the grace hlyn's own ending gives
        after_ask = [beat for beat in chain_beats(told) if beat > asked + 0.05]
        tries, late = 0, [0.0]
        while late and tries < 10:
            tries += 1
            subprocess.run(["sh", "-c", kill], timeout=10, check=False, capture_output=True)
            killed = time.time()
            time.sleep(0.3)
            late = [beat for beat in chain_beats(told) if beat > killed + 0.05]
        chain_swept(group, told)
        words = chain_said(told)
    print(f"exit {done.returncode}; group {group}; asked {ask!r}: beats after {len(after_ask)}; "
          f"{kill!r} run {tries} times, beats after the last {len(late)}; the chain said {words!r}")
    assert done.returncode == 0 and ask == f"kill -TERM -{group}" and kill == f"kill -KILL -{group}"
    assert late == [] and (tries == 1 or sys.platform != "linux")


# The same chain with hlyn's scans blinded: `tree.end` and `tree.stop` are
# given a scan that finds nothing, as GitHub's x86_64 runner's scans were in
# 3 runs of 10 (HL-89). What ends the chain then is only its process group,
# signalled whole (`pgroup`): a deterministic proof of that layer, where the
# runs above are proof only on a machine fast enough to outrun the scans.
# Slow ("slow", above): blind, its speed doesn't matter.
BLIND = ("import sys\nfrom hlyn import cli, tree\n"
         "def blind(fn):\n"
         "    return lambda scan, *a, **k: fn(lambda found_one: [], *a, **k)\n"
         "tree.end, tree.stop = blind(tree.end), blind(tree.stop)\n"
         "sys.exit(cli.main(sys.argv[1:]))\n")


def blind_run(*flags: str, leave: bool = False,
              environ: dict[str, str] | None = None) -> tuple[int, int, str, str, bool, bool]:
    # `environ`: no user manager unless asked (HL-116.2): a blind run tests
    # what is left once the scans see nothing, and every run's cgroup would
    # end its chain for the layer under test. The cgroup's own tests pass env().
    """One run, its scans blind, in a process group it shares with a
    program of this test's (as a shell's job shares one with hlyn). Returns
    hlyn's status, the chain's beats 50 ms or more after hlyn returned, what
    hlyn said, the chain's words, whether that program survived, and
    whether the chain was in a group of its own, not hlyn's."""
    outsider = subprocess.Popen(["sleep", "60"], process_group=0)
    seconds = "3" if leave else "20"  # a chain that leaves the group ends by itself
    try:
        with tempfile.TemporaryDirectory() as out:
            told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
            with open(script, "w") as fh:
                fh.write(CHAIN)
            chain = [sys.executable, script, seconds, told, "slow", *(["leave"] if leave else [])]
            done = subprocess.run([sys.executable, "-c", BLIND, "run", "--no-log", "--write", out, *flags,
                                   "--", *chain], capture_output=True, text=True, timeout=60, check=False,
                                  env=environ or unmanaged(), process_group=outsider.pid)
            returned = time.time()
            group = int(done.stdout.split()[0])
            time.sleep(0.3)
            after = [beat for beat in chain_beats(told) if beat > returned + 0.05]
            survived = outsider.poll() is None
            if leave:
                time.sleep(float(seconds))
                final = time.time()
                time.sleep(0.2)
                late = [beat for beat in chain_beats(told) if beat > final]
                assert late == [], f"the chain went on past its end: {late[:3]}"
            else:
                chain_swept(group, told)
            words = chain_said(told)
    finally:
        outsider.kill()
        outsider.wait()
    return done.returncode, len(after), done.stderr, words, survived, group != outsider.pid


@pytest.mark.skipif(not peekable(), reason="no waitid on this system: nothing pins the group")
@pytest.mark.parametrize("net", [(), ("--net", "example.com")], ids=["no-gate", "behind-a-gate"])
def test_a_chain_no_scan_finds_is_ended_by_its_process_group(net):
    """No scan finds the chain: its group, signalled whole, ends it, and the
    program sharing hlyn's own group is never touched. The twin: with
    --keep-running nothing is sent to the group, and it runs on. No user
    manager: where one runs, every run's cgroup ends the chain too (HL-116.2),
    and this would no longer show the group doing it. Behind a gate (--net)
    as well: on macOS the gate holds the command's exit (HL-117.1)."""
    for flags in ((), ("--keep-running",)):
        status, beats, said, why, survived, apart = blind_run(*net, *flags, environ=unmanaged())
        print(f"{' '.join(flags) or 'ended'}: exit {status}; the chain beat {beats} times after; in a group "
              f"of its own {apart}; hlyn's group's program survived {survived}; said {said!r}; "
              f"the chain said {why!r}")
        assert status == 0 and apart and survived
        assert bool(beats) is bool(flags)


@pytest.mark.skipif(sys.platform != "linux" or not cgroup_ok(), reason="no cgroup of the run's own here")
@pytest.mark.parametrize("flags", [("--memory", "4GB"), ()], ids=["its-limits-cgroup", "by-default"])
def test_a_chain_that_leaves_the_group_is_ended_by_the_runs_cgroup(flags):
    """HL-116: the same chain, each link leaving the group, the scans blind,
    in a run that has a cgroup of its own: the one --memory asks for, or,
    with no limit, the one every run has where the user's systemd makes it
    (HL-116.2). The stop's cgroup.kill ends it, setsid or not, and nothing
    of it beats once hlyn returns. The twin, with no cgroup: the test below."""
    status, beats, said, why, survived, _ = blind_run(*flags, leave=True, environ=env())
    print(f"exit {status}; the chain beat {beats} times after hlyn returned; said {said!r}; "
          f"the chain said {why!r}; hlyn's group's program survived {survived}")
    assert status == 0 and beats == 0 and survived


# A process whose main thread has exited while another runs: it reads as a
# zombie, and `cgroup.kill` alone misses it (3 of 3, Linux 7.0, FINDINGS).
LEADERLESS = ("import ctypes, os, sys, threading, time\n"
              "if os.fork() == 0:\n"
              "    os.setsid()\n"
              "    print(os.getpid(), flush=True)\n"
              "    null = os.open(os.devnull, os.O_RDWR)\n"
              "    for fd in (0, 1, 2):\n"
              "        os.dup2(null, fd)\n"
              "    def keep():\n"
              "        ctypes.CDLL(None).prctl(15, sys.argv[1].encode())\n"  # PR_SET_NAME: found by it
              "        time.sleep(30)\n"
              "    threading.Thread(target=keep, daemon=True).start()\n"
              "    ctypes.CDLL(None).pthread_exit(None)\n"
              "time.sleep(0.3)\n")


def threads_named(name: str) -> list[str]:
    """Every live thread here called `name`, as pid/tid."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        with contextlib.suppress(OSError):
            for tid in os.listdir(f"/proc/{pid}/task"):
                with contextlib.suppress(OSError), open(f"/proc/{pid}/task/{tid}/comm") as fh:
                    if fh.read().strip() == name:
                        found.append(f"{pid}/{tid}")
    return found


@pytest.mark.skipif(sys.platform != "linux" or not cgroup_ok(), reason="no cgroup of the run's own here")
@pytest.mark.parametrize(("flags", "cgroup"), [(["--memory", "4GB"], True), ([], True), ([], False)],
                         ids=["its-cgroup", "by-default", "no-cgroup"])
def test_a_process_whose_main_thread_exited_is_ended_by_the_runs_cgroup(flags, cgroup):
    """HL-116: left by the command, the scans blind: `cgroup.kill` misses
    it, and the cgroup's pass over each thread ends it, the limits' cgroup
    or the one every run has by default (HL-116.2). The twin: with no user
    manager to make a cgroup nothing reaches it, and it runs on."""
    name = f"hl-lead-{os.getpid() % 100000}"
    with tempfile.TemporaryDirectory() as out:
        done = subprocess.run([sys.executable, "-c", BLIND, "run", "--no-log", "--write", out, *flags, "--",
                               sys.executable, "-c", LEADERLESS, name], capture_output=True, text=True,
                              timeout=60, check=False, env=env() if cgroup else unmanaged(), process_group=0)
    time.sleep(0.3)
    found = threads_named(name)
    for each in found:
        with contextlib.suppress(OSError):
            os.kill(int(each.split("/")[0]), 9)
    print(f"exit {done.returncode}; its threads after hlyn returned: {found}; said {done.stderr!r}")
    assert done.returncode == 0 and bool(found) is not cgroup


def test_a_chain_that_leaves_the_group_is_not_reached_by_it():
    """What the group can't do: each link leaves it (`setsid`), and with the
    scans blind nothing ends the chain (it ends by itself, 3 s on). Unblinded
    the scans are all there is for such a chain (SECURITY.md); where they are
    outrun, only a cgroup or the run's own pid namespace ends it (HL-116).
    No user manager here: where one runs, every run has a cgroup (above)."""
    status, beats, said, why, survived, _ = blind_run(leave=True, environ=unmanaged())
    print(f"exit {status}; the chain beat {beats} times after hlyn returned; said {said!r}; "
          f"the chain said {why!r}; hlyn's group's program survived {survived}")
    assert status == 0 and beats and survived


@pytest.mark.skipif(sys.platform != "linux", reason="Linux's tiers; macOS's is its canary")
@pytest.mark.parametrize(("flags", "managed", "want"), [
    ((), True, "cgroup"), (("--keep-running",), True, "--keep-running"), ((), False, "no user session")],
    ids=["by-default", "keep-running", "no-user-manager"])
def test_the_record_says_which_tier_ends_the_runs_programs(tmp_path, flags, managed, want):
    """HL-116.2: `left_running.ended_by` is `cgroup` where the run had one to
    end it with, else `scans` (its process group and /proc), and
    `cgroup_why` says why not. Where no user manager runs at all (Docker),
    every case is `scans` with systemd's absence said."""
    import json

    log = tmp_path / "run.jsonl"
    starts = "import sys\nfrom hlyn.cli import main\nsys.exit(main())"
    done = subprocess.run([sys.executable, "-c", starts, "run", "--log", str(log), *flags, "--", "true"],
                          capture_output=True, text=True, timeout=60, check=False,
                          env=env() if managed else unmanaged())
    print(f"exit {done.returncode}; said {done.stderr!r}")
    assert done.returncode == 0
    row = next(json.loads(line) for line in log.read_text().splitlines() if '"kind": "usage"' in line)
    left = row["left_running"]
    print(f"left_running {left}")
    from hlyn import cgroup

    if not managed:  # this machine's own reason, as `cgroup.manager` gives it in the run's environment
        assert left["ended_by"] == "scans" and left["cgroup_why"] == cgroup.manager(unmanaged())
        assert want in left["cgroup_why"] or not cgroup_ok()  # a user manager here: none, for this run
    elif want == "cgroup" and not cgroup_ok():
        assert left["ended_by"] == "scans" and left["cgroup_why"] == cgroup.manager()
    elif want == "cgroup":
        assert left["ended_by"] == "cgroup" and "cgroup_why" not in left
    else:
        assert left["ended_by"] == "scans" and want in left["cgroup_why"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux's tiers; macOS has only the scans and its canary")
@pytest.mark.parametrize("managed", [True, False], ids=["user-manager", "no-user-manager"])
def test_programs_ended_by_scans_are_said_so_and_by_the_cgroup_not(managed):
    """The report on what the command left: where the scans ended it (no
    cgroup), a chain that leaves its group could have outrun them, so it says
    so, with why there was no cgroup (HL-116); where the run's cgroup ended
    it, everything was, and nothing more is said. Where no user manager runs
    at all (Docker), both cases are the scans."""
    from hlyn import cgroup

    left = "import os, time\nif os.fork() == 0:\n    time.sleep(30)"  # a child the command leaves running
    command = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--", sys.executable, "-c", left]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False,
                          env=env() if managed else unmanaged())
    print(f"exit {done.returncode}; said:\n{done.stderr}")
    assert done.returncode == 0
    name = os.path.basename(sys.executable)[:15]  # the kernel's name for it: `python` on GitHub's runner
    assert f"hlyn: ended 1 program the command left running: {name}." in done.stderr
    if managed and cgroup_ok():
        assert "Found by scans" not in done.stderr and "outrun" not in done.stderr
    else:
        why = cgroup.manager(unmanaged()) if not managed else cgroup.manager()
        assert f"      Found by scans, not a cgroup ({why}):\n" in done.stderr
        assert "      a chain that leaves its group can outrun them. See: hlyn probe" in done.stderr


def _held_by_gate(hlyn: subprocess.Popen, within: float = 10.0) -> tuple[int, int]:
    """The chain's group (its first line on hlyn's output: the command's pid,
    which leads it) and the gate's pid, once the command has exited and the
    gate holds it unreaped (a zombie whose parent is the gate)."""
    assert hlyn.stdout is not None
    group = int(hlyn.stdout.readline().split()[0])
    end = time.monotonic() + within
    while time.monotonic() < end:
        got = subprocess.run(["ps", "-o", "stat=,ppid=", "-p", str(group)], capture_output=True, text=True,
                             check=False).stdout.split()
        if got and got[0].startswith("Z"):
            return group, int(got[1])
        time.sleep(0.02)
    raise AssertionError(f"the command {group} was never held as a zombie: {got}")


gated = pytest.mark.skipif(sys.platform != "darwin" or not peekable(),
                           reason="macOS's gate holds the command's exit (HL-117.1); Linux pins otherwise")


@gated
def test_behind_a_gate_hlyn_killed_while_the_gate_holds_lets_it_go():
    """The gate holds the command's exit until hlyn's end of their socket
    closes: hlyn killed outright closes it too, so the gate reaps and goes
    at once, and no copy of that end left with the chain keeps it waiting.
    Shown held first (the command a zombie, the gate its parent)."""
    import signal

    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        hlyn = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report",
                                 "--write", out, "--net", "example.com", "--",
                                 sys.executable, script, "20", told, "deaf"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=unmanaged(),
                                process_group=0)
        try:
            group, gate = _held_by_gate(hlyn)
            hlyn.kill()
            hlyn.wait(10)
            killed = time.monotonic()
            while (alive(gate) or alive(group)) and time.monotonic() - killed < 5:
                time.sleep(0.02)
            gone = time.monotonic() - killed
            print(f"held: command {group} a zombie of gate {gate}; hlyn killed; gate alive {alive(gate)}, "
                  f"command alive {alive(group)} after {gone:.2f} s")
            assert not alive(gate) and not alive(group) and gone < 5
        finally:
            with contextlib.suppress(OSError):
                os.killpg(group, signal.SIGKILL)
            hlyn.kill()


@gated
@pytest.mark.parametrize("gate_killed", [True, False], ids=["gate-killed", "gate-left"])
def test_behind_a_gate_a_group_no_longer_held_is_never_signalled(gate_killed):
    """The gate killed while it holds the command: launchd reaps the command,
    its group is no longer surely the run's, and hlyn sends it nothing; the
    chain (deaf to being asked, the scans blind) runs on. The twin: the gate
    left alone, the group is ended whole once the grace is over."""
    import signal

    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        hlyn = subprocess.Popen([sys.executable, "-c", BLIND, "run", "--no-log", "--no-report",
                                 "--write", out, "--net", "example.com", "--",
                                 sys.executable, script, "6", told, "deaf"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=unmanaged(),
                                process_group=0)
        try:
            group, gate = _held_by_gate(hlyn)
            if gate_killed:
                os.kill(gate, signal.SIGKILL)
            _, said = hlyn.communicate(timeout=60)
            returned = time.time()
            time.sleep(0.5)
            after = [beat for beat in chain_beats(told) if beat > returned + 0.1]
            print(f"gate killed {gate_killed}: exit {hlyn.returncode}; the chain beat {len(after)} times "
                  f"after hlyn returned; said {said!r}")
            assert bool(after) is gate_killed
        finally:
            with contextlib.suppress(OSError):
                os.killpg(group, signal.SIGKILL)


@pytest.mark.parametrize("net", [(), ("--net", "example.com")], ids=["no-gate", "behind-a-gate"])
def test_a_time_stop_ends_a_chain_in_the_commands_group(net):
    """--time stops a command still running with a chain in its group (deaf
    to being asked, the scans blind): the group, pinned the whole run, is
    frozen and ended with it, exit 124, and the run isn't left stopped.
    Behind --net's gate too (HL-117.1: there the stop freezes the gate with
    the group, and hlyn wakes it). No user manager: every run's cgroup would
    end the chain there."""
    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        # The command waits on after starting the chain: the stop meets it running.
        waits = (f"import subprocess, sys, time\nsubprocess.Popen([sys.executable, {script!r}, '20', "
                 f"{told!r}, 'deaf'])\ntime.sleep(30)\n")
        started = time.monotonic()
        done = subprocess.run([sys.executable, "-c", BLIND, "run", "--no-log", "--write", out, *net,
                               "--time", "2s", "--", sys.executable, "-c", waits],
                              capture_output=True, text=True, timeout=90, check=False, env=unmanaged(),
                              process_group=0)
        took = time.monotonic() - started
        returned = time.time()
        time.sleep(0.5)
        after = [beat for beat in chain_beats(told) if beat > returned + 0.1]
        print(f"exit {done.returncode} after {took:.1f} s; the chain beat {len(after)} times after hlyn "
              f"returned; said {done.stderr!r}")
    # timed: --time 2s, then the 10 s grace at most and the stop's own budget; 60 s is far past both
    assert done.returncode == 124 and after == [] and took < 60
