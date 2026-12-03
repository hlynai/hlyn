# SPDX-License-Identifier: Apache-2.0
"""The processes of a run, on Linux (`tree.py`, HL-17.8).

A program the command starts can detach (`setsid` and a double fork); its
parent is then pid 1, and it outlives `hlyn run` unseen. hlyn's launcher is a
child subreaper, so such orphans come to it instead; it waits for them as they
exit; and the record's `usage` row says how many the command left running,
hlyn's own processes (the gate, its successor, the namespace's pid 1) never
among them.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, enforces, namespaces_ok

from hlyn import tree

LINUX = pytest.mark.skipif(sys.platform != "linux", reason="the subreaper and /proc are Linux's")
pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# hlyn's launch as `hlyn run` makes it, with a log; the token marks the
# launcher's command line, which the gate and its successor inherit.
LAUNCH = """
import os, sys  # hlyn-tree-launch-7c1e
from hlyn import cli, limits
from hlyn.policy import Policy
net = tuple(sys.argv[3].split(",")) if sys.argv[3] else ()
sys.exit(cli._launch([sys.executable, "-c", sys.argv[1]],
                     Policy(write=(sys.argv[2],), net=net, log=sys.argv[2] + ".r.jsonl"),
                     own=sys.argv[4] == "1", quiet=True,
                     chosen=limits.Limits(keep_running=sys.argv[5] == "1")))
"""
TOKEN = b"hlyn-tree-launch-7c1e"

# The command: leaves a program of its own (detached: setsid and a double
# fork), which says its pid and, a moment later, its parent; then exits.
# The process name the kernel gives the interpreter this test runs (the last
# part of the path it was started by, 15 bytes at most): "python3" here,
# "python" on GitHub's runner.
NAME = os.path.basename(sys.executable)[:15]
LEAVES = """
import os, sys, time
out = sys.argv[1]
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        open(out + "/pid", "w").write(str(os.getpid()))
        time.sleep(0.8)
        open(out + "/ppid", "w").write(str(os.getppid()))
        time.sleep(float(sys.argv[2]))
        os._exit(0)
    os._exit(0)
os.wait()
time.sleep(1.5)
sys.exit(int(sys.argv[3]))
"""


def launch(tmp_path, code, *args, net="", own=False, env=None, patch="", keep=False):
    """Run `code` (with `args`) under hlyn, the launcher first running
    `patch`; its exit code, the launcher's pid, the `usage` row, stderr, and
    the command's folder."""
    work = tmp_path / "work"
    work.mkdir()
    command = f"import sys; sys.argv[1:] = {[str(work), *args]!r}\n" + code
    err = open(tmp_path / "err", "w+")  # noqa: SIM115 - read after: a leftover can't hold a pipe open
    anchor = "from hlyn import cli, limits\n"
    assert LAUNCH.count(anchor) == 1, "the patch would not be applied"  # it once wasn't, silently
    starts = LAUNCH.replace(anchor, anchor + patch)
    run = subprocess.Popen([sys.executable, "-c", starts, command, str(work), net, "1" if own else "0",
                            "1" if keep else "0"],
                           env={**os.environ, "PYTHONPATH": SRC, **(env or {})},
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
    code = run.wait(60)
    with open(f"{work}.r.jsonl") as fh:
        rows = [json.loads(line) for line in fh if '"kind": "usage"' in line]
    return code, run.pid, rows[0] if rows else None, (tmp_path / "err").read_text(), work


def gone(pid, within=5.0):
    """Wait for a process to exit; kill it if it doesn't."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        if tree.stat(pid) is None or tree.stat(pid)[1] == "Z":
            return True
        time.sleep(0.05)
    os.kill(pid, signal.SIGKILL)
    return False


def read(path, within=5.0):
    """The number a program writes to `path`, once it has: the file is made,
    then written, so it can be there and still empty."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        with contextlib.suppress(OSError, ValueError):
            return int(path.read_text())
        time.sleep(0.05)
    return int(path.read_text())


METHOD = "hlyn's descendants, its own processes left out, found in /proc (a subreaper)"


def tier(kept: bool = False) -> dict:
    """What the record says ends the run's processes here (HL-116.2): the
    run's cgroup where the user's systemd makes one, else the scans, with
    why not (this machine's own reason, or --keep-running's)."""
    from hlyn import cgroup

    if kept:
        return {"ended_by": "scans",
                "cgroup_why": "--keep-running: what the command leaves is left where it is"}
    why = cgroup.manager()
    return {"ended_by": "cgroup"} if why is None else {"ended_by": "scans", "cgroup_why": why}


@LINUX
@pytest.mark.parametrize("net", ["", "example.com"], ids=["plain", "hosts"])
@pytest.mark.parametrize("exit_code", [0, 3])
def test_a_detached_program_comes_to_hlyn_and_is_counted_as_left_running(tmp_path, net, exit_code):
    code, launcher, usage, err, work = launch(tmp_path, LEAVES, "30", str(exit_code), net=net, keep=True)
    left, parent = read(work / "pid"), read(work / "ppid")
    print(f"exit {code}, launcher {launcher}, the program {left} had parent {parent}; usage {usage}")
    try:
        assert code == exit_code, err
        assert parent == launcher
        assert usage["left_running"] == {"value": 1, "names": [NAME], "pids": [left], "method": METHOD,
                                         "kept": True, **tier(kept=True)}
        assert not gone(left, within=0.5), "kept running"
    finally:
        os.kill(left, signal.SIGKILL)


@LINUX
@pytest.mark.parametrize("net", ["", "example.com"], ids=["plain", "hosts"])
def test_by_default_a_detached_program_is_ended_when_the_command_ends(tmp_path, net):
    """The twin: the same program, asked to go (SIGTERM) when the command
    ends; the record says one was left and ended, and the command's own exit
    code is kept."""
    code, _, usage, err, work = launch(tmp_path, LEAVES, "30", "3", net=net)
    left = read(work / "pid")
    ended = gone(left)
    print(f"exit {code}; the program {left} gone: {ended}; usage {usage}")
    if not ended:
        os.kill(left, signal.SIGKILL)
    assert code == 3, err
    assert ended and usage["left_running"]["value"] == 1 and usage["left_running"]["ended"] == 1


def test_without_hlyn_a_detached_program_goes_elsewhere(tmp_path):
    """The twin: the same command, not under hlyn. Its program's parent is not
    the process that ran it (pid 1, or the machine's own subreaper)."""
    work = tmp_path / "work"
    work.mkdir()
    run = subprocess.Popen([sys.executable, "-c", LEAVES, str(work), "30", "0"], stdin=subprocess.DEVNULL)
    run.wait(30)
    left, parent = read(work / "pid"), read(work / "ppid")
    print(f"ran by {run.pid}; the program {left} had parent {parent}")
    os.kill(left, signal.SIGKILL)
    assert parent != run.pid and parent != os.getpid()


@LINUX
def test_a_command_that_leaves_nothing_running_is_counted_so(tmp_path):
    waits = "import os\nif os.fork() == 0:\n    os._exit(0)\nos.wait()\n"
    code, _, usage, err, _ = launch(tmp_path, waits)
    print(f"exit {code}; usage {usage}")
    assert code == 0, err
    assert usage["left_running"] == {"value": 0, "names": [], "pids": [], "method": METHOD, "ended": 0,
                                     **tier()}


@LINUX
def test_a_process_that_has_exited_is_not_counted_as_running(tmp_path):
    """The program left running has a child that exited and was never waited
    for (a zombie): one program is running, not two."""
    zombie = '        if os.fork() == 0:\n            os._exit(0)\n'
    keeps = LEAVES.replace('        open(out + "/pid", "w")', zombie + '        open(out + "/pid", "w")')
    code, _, usage, err, work = launch(tmp_path, keeps, "30", "0", keep=True)
    left = read(work / "pid")
    zombies = [kid for kid in tree.children(left) if (tree.stat(kid) or (0, ""))[1] == "Z"]
    print(f"exit {code}; the program {left} has zombie children {zombies}; usage {usage}")
    os.kill(left, signal.SIGKILL)
    assert code == 0, err
    assert len(zombies) == 1
    assert usage["left_running"]["value"] == 1


@LINUX
def test_the_gates_successor_is_not_counted(tmp_path):
    """With hosts, the gate leaves a successor to answer the program the command
    left: it is hlyn's (its command line is the launcher's), not counted."""
    code, launcher, usage, err, work = launch(tmp_path, LEAVES, "30", "0", net="example.com", keep=True)
    left = read(work / "pid")
    try:
        heirs = []
        for name in os.listdir("/proc"):
            if name.isdigit() and int(name) != launcher:
                try:
                    with open(f"/proc/{name}/cmdline", "rb") as fh:
                        if TOKEN in fh.read():
                            heirs.append(int(name))
                except OSError:
                    pass
        print(f"exit {code}; successor {heirs}; the program {left}; usage {usage}")
        assert code == 0, err
        assert len(heirs) == 1, "the gate left one successor"
        assert usage["left_running"]["value"] == 1
    finally:
        os.kill(left, signal.SIGKILL)
    assert gone(heirs[0]), "the successor ends once the program it served has"


@LINUX
def test_an_adopted_program_that_exits_is_waited_for(tmp_path):
    """No zombie: the launcher waits for the orphans it takes in, while the
    command still runs."""
    code_, holds = LEAVES.replace("time.sleep(1.5)", "time.sleep(3)"), "0.1"
    work = tmp_path / "work"
    work.mkdir()
    command = f"import sys; sys.argv[1:] = {[str(work), holds, '0']!r}\n" + code_
    run = subprocess.Popen([sys.executable, "-c", LAUNCH, command, str(work), "", "0", "0"],
                           env={**os.environ, "PYTHONPATH": SRC}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    left, parent = read(work / "pid"), read(work / "ppid")
    time.sleep(1.0)  # it has exited, the command has not
    kids = [(kid, tree.stat(kid)) for kid in tree.children(run.pid)]
    state = tree.stat(left)
    print(f"launcher {run.pid}; the program {left} (parent {parent}) now {state}; launcher's children {kids}")
    run.wait(30)
    assert parent == run.pid
    assert state is None, "waited for, so gone from /proc"
    assert all(got is None or got[1] != "Z" for _, got in kids)


@LINUX
@pytest.mark.parametrize("managed", [True, False], ids=["user-manager", "no-user-manager"])
def test_a_refused_subreaper_is_said_not_counted_as_none(tmp_path, managed):
    """No subreaper: what the command left goes to init, not hlyn, and no
    scan can tell it. Where the run has a cgroup (a user manager runs, every
    run has one: HL-116.2) it tells them instead, and ends them (HL-118):
    counted from the cgroup, ended, the tier named. The twin, with no user
    manager (and on a bed with none): nothing ends them, and it is said."""
    from hlyn import cgroup

    patch = "from hlyn import tree\ntree.subreaper = lambda on=True: 'refused for this test'\n"
    unmanaged = {"XDG_RUNTIME_DIR": "", "DBUS_SESSION_BUS_ADDRESS": ""}  # empty: no user session
    code, launcher, usage, err, work = launch(tmp_path, LEAVES, "30", "0", patch=patch,
                                              env=None if managed else unmanaged)
    left, parent = read(work / "pid"), read(work / "ppid")
    ended = gone(left, within=3.0)
    print(f"exit {code}; the program's parent {parent} (launcher {launcher}); it was ended: {ended}; "
          f"usage {usage}")
    assert code == 0, err
    assert parent != launcher
    refused = "refused for this test"
    if managed and cgroup.manager() is None:
        got = usage["left_running"]
        assert ended and got["ended"] == 1 and got["ended_by"] == "cgroup" and got["value"] == 1
        assert got["method"] == f"the processes in the run's cgroup (no subreaper: {refused})"
    else:
        # Nothing ends them, so no tier is named: the run has no cgroup to ask.
        assert not ended
        assert usage["left_running"] == {"off": refused, "ended": 0, "unended": refused}


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS's answer")
def test_on_macos_what_was_left_running_is_counted_by_the_canary(tmp_path):
    """The same command as on Linux; macOS counts by the canary (`canary.py`,
    tests/test_canary.py has the rest)."""
    code, _, usage, err, work = launch(tmp_path, LEAVES, "30", "0", keep=True)
    print(f"exit {code}; usage {usage}")
    os.kill(read(work / "pid"), signal.SIGKILL)
    assert code == 0, err
    assert usage["left_running"]["value"] == 1 and usage["left_running"]["names"] == ["Python"]


# hlyn's own namespace processes (`procns`): the outer one and pid 1 inside
# are helpers; the command inside is a member. A real tree, made here.
NAMESPACED = """
import json, os, sys, time
from hlyn import procns, tree
if sys.argv[1] == "ppid":
    tree._listed = False
assert tree.subreaper() is None
helpers = tree.Helpers()
c = os.fork()
if c == 0:
    if procns.contain():
        time.sleep(4)
        os._exit(0)
    os._exit(9)
helpers.add(c, outer=True)
time.sleep(1.0)
found = tree.members(os.getpid(), helpers)
everyone = tree.members(os.getpid(), tree.Helpers())
print(json.dumps({"outer": c, "members": [[pid, tree._inner(pid)] for pid, _ in found],
                  "everyone": [[pid, tree._inner(pid)] for pid, _ in everyone]}))
os.kill(c, 9)
"""


@LINUX
@pytest.mark.parametrize("way", ["children", "ppid"])
def test_hlyns_namespace_processes_are_not_members_but_the_command_is(way):

    if not namespaces_ok():
        pytest.skip("pid and user namespaces can't be made here")
    done = subprocess.run([sys.executable, "-c", NAMESPACED, way], env={**os.environ, "PYTHONPATH": SRC},
                          capture_output=True, text=True, timeout=60, check=False)
    print(done.stdout, done.stderr[-500:])
    got = json.loads(done.stdout)
    assert [inner[1:] for _, inner in got["members"]] == [["2"]], "only the command, pid 2 inside"
    assert sorted(len(inner) for _, inner in got["everyone"]) == [1, 2, 2], "outer, pid 1, the command"
    assert got["outer"] not in [pid for pid, _ in got["members"]]


def test_a_helpers_pid_alone_does_not_make_a_process_hlyns():
    """A helper is known by pid and start time: a reused pid is not it."""
    helpers = tree.Helpers()
    helpers.hear({"kind": "successor", "pid": os.getpid(), "start": 1})
    mine = tree.stat(os.getpid())
    print(mine, helpers.known)
    if mine is None:
        pytest.skip("no /proc here")
    assert not helpers.mine(os.getpid(), mine[2], None)
    helpers.hear({"kind": "successor", "pid": os.getpid(), "start": mine[2]})
    assert helpers.mine(os.getpid(), mine[2], None)


def test_the_module_reads_its_own_process():
    if sys.platform != "linux":
        pytest.skip("no /proc here")
    me = tree.stat(os.getpid())
    print(me, textwrap.shorten(str(tree.children(os.getppid())), 80))
    assert me is not None and me[0] == os.getppid() and me[1] in ("R", "S")
    assert os.getpid() in tree.children(os.getppid())


@LINUX
def test_hlyn_is_a_subreaper_only_while_a_run_lasts(tmp_path):
    """The launcher may be a longer-lived process (a test, a program calling
    `cli._launch`): after the run it takes in no one's orphans."""
    asks = textwrap.dedent("""
        import ctypes, sys
        from hlyn import cli
        from hlyn.policy import Policy
        libc = ctypes.CDLL(None)
        def state():
            got = ctypes.c_int(-1)
            libc.prctl(37, ctypes.byref(got), 0, 0, 0)
            return got.value
        before = state()
        code = cli._launch(["/bin/true"], Policy(log=sys.argv[1]), quiet=True)
        print(before, code, state())
    """)
    done = subprocess.run([sys.executable, "-c", asks, str(tmp_path / "r.jsonl")],
                          env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True, timeout=60,
                          check=False)
    print(done.stdout, done.stderr[-300:])
    assert done.stdout.split() == ["0", "0", "0"]


@LINUX
def test_a_signal_goes_only_to_the_process_it_was_meant_for():
    """A pid the kernel gave to another process is never signalled: its start
    time is checked first."""
    sleeper = subprocess.Popen(["/bin/sleep", "30"])
    try:
        start = tree.stat(sleeper.pid)[2]
        refused = tree.send(sleeper.pid, start + 1, signal.SIGTERM)
        time.sleep(0.2)
        alive = sleeper.poll() is None
        sent = tree.send(sleeper.pid, start, signal.SIGTERM)
        code = sleeper.wait(5)
        print(f"start {start}; another's start: sent {refused}, alive after {alive}")
        print(f"its own start: sent {sent}, exit {code}")
        assert refused is False and alive
        assert sent is True and code == -15
        assert tree.send(sleeper.pid, start, signal.SIGTERM) is False, "gone now"
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


@LINUX
def test_each_process_is_told_before_its_children_are_read(monkeypatch):
    """`tree.stop` freezes a process the moment the walk finds it, so it can
    fork no more while the walk reads its children."""
    family = subprocess.Popen([sys.executable, "-c", textwrap.dedent("""
        import os, time
        if os.fork() == 0:
            os.fork()
        print("ready", flush=True)
        time.sleep(30)
    """)], stdout=subprocess.PIPE, text=True)
    try:
        for _ in range(3):
            family.stdout.readline()
        steps: list[str] = []
        read = tree.children

        def children(pid):
            steps.append(f"children {pid}")
            return read(pid)

        monkeypatch.setattr(tree, "children", children)
        found = tree.members(family.pid, tree.Helpers(), lambda pid, start: steps.append(f"told {pid}"))
        print(steps)
        assert len(found) == 2
        for pid, _ in found:
            assert steps.index(f"told {pid}") < steps.index(f"children {pid}")
    finally:
        for pid in [family.pid, *(p for p, _ in tree.members(family.pid, tree.Helpers()))]:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        family.wait(5)


@pytest.mark.parametrize(("chain", "root", "under"), [
    ({30: 20, 20: 10}, 10, True), ({30: 20, 20: 1}, 10, False), ({30: 1}, 1, True), ({30: 0}, 10, False),
    ({}, 10, False)], ids=["grandchild", "orphan-to-init", "hlyn-is-init", "kernel-thread", "gone"])
def test_a_process_is_signalled_only_if_it_descends_from_the_launcher(monkeypatch, chain, root, under):
    """By its parents in /proc (fake here): the run's processes all descend
    from the launcher, a subreaper; anything else is never signalled."""
    monkeypatch.setattr(tree, "stat", lambda pid: (chain[pid], "S", 7) if pid in chain else None)
    got = tree._under(30, root)
    print(f"{chain}, root {root}: {got}")
    assert got is under


@pytest.mark.skipif(sys.platform != "linux", reason="/proc is Linux's")
def test_send_reaches_its_own_child_but_never_an_orphan_elsewhere():
    """Real processes: a child of this process is signalled; a sleep left by a
    shell that exited (an orphan, now another process's) is not, though it is
    who it was."""
    child = subprocess.Popen(["sleep", "30"])
    shell = subprocess.run(["sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!"], capture_output=True,
                           text=True, check=True)
    orphan = int(shell.stdout)
    try:
        time.sleep(0.1)
        mine, theirs = tree.stat(child.pid), tree.stat(orphan)
        assert mine is not None and theirs is not None
        assert theirs[0] != os.getpid(), "this process is a subreaper: the orphan came to it"
        refused = tree.send(orphan, theirs[2], signal.SIGTERM)
        sent = tree.send(child.pid, mine[2], signal.SIGTERM)
        code = child.wait(5)
        print(f"orphan {orphan} (parent {theirs[0]}): sent {refused}; "
              f"child {child.pid}: sent {sent}, exit {code}")
        assert refused is False and tree.stat(orphan) is not None
        assert sent is True and code == -signal.SIGTERM
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(orphan, signal.SIGKILL)
        if child.poll() is None:
            child.kill()
            child.wait()
