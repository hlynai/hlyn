# SPDX-License-Identifier: Apache-2.0
"""`--processes N` (HL-17.27) and the run's own cgroup it lives in (HL-17.26).

The run's scope is divided: hlyn, its gate and its proxy in `hlyn/`, the
command and what it starts in `run/` (T4), where `pids.max` caps processes
and threads together: one more fails to start (EAGAIN) and the report says
how many did. The agent can't raise its own cap or leave `run/` (T43): only
the seal stops it, and a write grant over /sys/fs/cgroup is refused.

Enforced where the user's systemd can give a run a cgroup (`tools/sdtest.sh`);
refused, with the reason, everywhere else.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, enforces

from hlyn import cgroup, cli, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
tier = pytest.mark.skipif(sys.platform != "linux" or cgroup.manager() is not None,
                          reason="no cgroup tier here (tools/sdtest.sh has one)")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


FORKS = textwrap.dedent("""
    import os, time
    kids, failed = [], 0
    for n in range(30):
        try:
            pid = os.fork()
        except OSError:
            failed += 1
            continue
        if pid == 0:
            time.sleep(2)
            os._exit(0)
        kids.append(pid)
    print("started", len(kids), "refused", failed, flush=True)
    for kid in kids:
        os.waitpid(kid, 0)
""")


def forks(n: int, *flags: str) -> subprocess.CompletedProcess:
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--processes", str(n), *flags,
                           "--", sys.executable, "-c", FORKS], capture_output=True, text=True, timeout=60,
                          check=False, env=env())
    print(f"--processes {n}: exit {done.returncode}; printed {done.stdout!r}; said {done.stderr!r}")
    return done


@tier
def test_past_the_cap_new_processes_fail_and_the_report_says_how_many():
    """Ten at once, the command among them: nine children start, the other
    21 forks fail; the run goes on, and the report names the flag."""
    done = forks(10)
    assert done.returncode == 0 and done.stdout == "started 9 refused 21\n"
    assert ("hlyn: 21 new processes couldn't start: the run reached --processes 10.\n"
            "      Allow more with --processes 20\n") in done.stderr


@tier
def test_under_the_cap_every_process_starts():
    """The allowed twin: the same command under --processes 50."""
    done = forks(50)
    assert done.returncode == 0 and done.stdout == "started 30 refused 0\n"
    assert "couldn't start" not in done.stderr


# The command: prints its pid and its parent's, then does what it is told,
# one line at a time, saying what came of it.
OBEYS = textwrap.dedent("""
    import os, sys, socket
    print(os.getpid(), os.getppid(), flush=True)
    for line in sys.stdin:
        act, _, arg = line.strip().partition(" ")
        if act == "write":
            path, value = arg.split(" ", 1)
            try:
                with open(path, "w") as fh:
                    fh.write(value)
                print("wrote", flush=True)
            except OSError as exc:
                print("refused", exc.errno, flush=True)
        elif act == "alloc":
            block = bytearray(int(arg) << 20)
            for at in range(0, len(block), 4096):
                block[at] = 1
            print("allocated", flush=True)
        elif act == "echo":
            print(arg, flush=True)
        elif act == "end":
            break
""")


class Run:
    """`hlyn run --processes 64 [flags] -- OBEYS`, driven line by line."""

    def __init__(self, *flags: str) -> None:
        argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--processes", "64", *flags, "--",
                sys.executable, "-c", OBEYS]
        pipe = subprocess.PIPE
        self.hlyn = subprocess.Popen(argv, stdin=pipe, stdout=pipe, stderr=pipe, text=True, env=env())
        self.pid, self.parent = (int(word) for word in self.hlyn.stdout.readline().split())

    def ask(self, line: str) -> str:
        self.hlyn.stdin.write(line + "\n")
        self.hlyn.stdin.flush()
        return self.hlyn.stdout.readline().strip()

    def end(self) -> tuple[int, str]:
        with contextlib.suppress(BrokenPipeError):
            self.hlyn.stdin.close()
        err = self.hlyn.stderr.read()
        self.hlyn.wait(timeout=30)
        return self.hlyn.returncode, err

    @staticmethod
    def group(pid: int) -> str:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
            return fh.read().strip().split("::", 1)[1]


@tier
def test_the_command_is_in_run_and_hlyn_and_its_gate_are_not():
    """T4: hlyn and the gate (the command's parent, with hosts in --net) in
    `hlyn/`; the command in `run/`, both in the same scope."""
    run = Run("--net", "example.com")
    try:
        groups = {"hlyn": Run.group(run.hlyn.pid), "gate": Run.group(run.parent),
                  "command": Run.group(run.pid)}
        print(groups)
        scope = groups["command"].rsplit("/", 1)[0]
        assert scope.endswith(".scope")
        assert groups == {"hlyn": scope + "/hlyn", "gate": scope + "/hlyn", "command": scope + "/run"}
    finally:
        print(run.end())


@tier
def test_the_command_cant_raise_its_cap_or_leave_run_and_hlyn_can():
    """T43: the files are the agent's user's, so the seal is what refuses
    the agent writing its own pids.max or moving itself to hlyn/. The twin:
    the same writes from outside the run (this test, the same user) work."""
    run = Run()
    try:
        run_dir = cgroup.ROOT + Run.group(run.pid)
        hlyn_dir = run_dir.rsplit("/", 1)[0] + "/hlyn"
        inside = {"raise its cap": run.ask(f"write {run_dir}/pids.max max"),
                  "leave run/": run.ask(f"write {hlyn_dir}/cgroup.procs {run.pid}")}
        with open(f"{run_dir}/pids.max", encoding="ascii") as fh:
            cap = fh.read().strip()
        with open(f"{run_dir}/pids.max", "w", encoding="ascii") as fh:  # outside: allowed
            fh.write(cap)
        print(f"inside: {inside}; pids.max still {cap}; written again from outside")
        assert inside == {"raise its cap": "refused 13", "leave run/": "refused 13"} and cap == "64"
        assert Run.group(run.pid).endswith("/run")
    finally:
        print(run.end())


@tier
def test_out_of_memory_in_run_leaves_hlyn_alive_and_reporting():
    """T4: memory.max on `run/` (written here, from outside: --memory is
    HL-17.31) is met by the command alone; hlyn, outside it, lives to say
    how it ended. The twin: the same allocation under no cap succeeds."""
    run = Run()
    try:
        run_dir = cgroup.ROOT + Run.group(run.pid)
        # The claim is hlyn outside the cap: in a group of the command's own,
        # it would survive anyway only because the command's OOM score is 1000.
        assert Run.group(run.hlyn.pid) != Run.group(run.pid)
        with open(f"{run_dir}/memory.swap.max", "w", encoding="ascii") as fh:
            fh.write("0")
        with open(f"{run_dir}/memory.max", "w", encoding="ascii") as fh:
            fh.write(str(32 << 20))
        said = run.ask("alloc 200")
    finally:
        code, err = run.end()
    print(f"the command said {said!r}; hlyn exit {code}; said {err!r}")
    assert said == "" and code == 137 and "hlyn: the command exited with signal 9." in err
    twin = Run()
    try:
        assert twin.ask("alloc 200") == "allocated"
    finally:
        print("twin:", twin.end())


@tier
def test_a_frozen_run_leaves_the_gate_working():
    """T4: `run/` frozen (cgroup.freeze, as a stop may) freezes the command,
    not the gate in `hlyn/`; thawed, the command goes on where it was."""
    run = Run("--net", "example.com")
    try:
        run_dir = cgroup.ROOT + Run.group(run.pid)
        hlyn_dir = run_dir.rsplit("/", 1)[0] + "/hlyn"
        with open(f"{run_dir}/cgroup.freeze", "w", encoding="ascii") as fh:
            fh.write("1")
        time.sleep(0.5)
        with open(f"{run_dir}/cgroup.events", encoding="ascii") as fh:
            run_events = fh.read()
        with open(f"{hlyn_dir}/cgroup.events", encoding="ascii") as fh:
            hlyn_events = fh.read()
        with open(f"{hlyn_dir}/cgroup.procs", encoding="ascii") as fh:
            in_hlyn = [int(pid) for pid in fh.read().split()]
        with open(f"{run_dir}/cgroup.freeze", "w", encoding="ascii") as fh:
            fh.write("0")
        answer = run.ask("echo thawed")
        print(f"run/: {run_events!r}; hlyn/: {hlyn_events!r}; in hlyn/: {in_hlyn}; then {answer!r}")
        assert "frozen 1" in run_events and "frozen 0" in hlyn_events
        assert run.parent in in_hlyn and run.hlyn.pid in in_hlyn
        assert answer == "thawed"
    finally:
        print(run.end())


@tier
def test_a_write_grant_over_the_cgroup_files_is_refused():
    """T43: with /sys/fs/cgroup writable the agent could lift its own cap,
    so the limit is refused before anything runs; without it, the twin runs."""
    done = forks(10, "--write", "/sys")
    assert done.returncode == 2
    assert done.stderr == ("hlyn: --processes can't hold while --write /sys lets the command change its own "
                           "limit (it covers /sys/fs/cgroup).\n"
                           "      Narrow that grant, or run without --processes\n")


def test_without_a_cgroup_tier_it_is_refused_with_the_reason():
    """Where systemd can't give the run a cgroup (no user manager, macOS),
    --processes is refused with why, never quietly ignored."""
    if sys.platform == "linux" and cgroup.manager() is None:
        pytest.skip("a cgroup tier is here: the tests above are this one's twin")
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--processes", "10", "--",
            "/bin/echo", "ran"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    print(done.returncode, repr(done.stdout), repr(done.stderr))
    assert done.returncode == 2 and done.stdout == ""
    if sys.platform == "darwin":
        assert done.stderr == ("hlyn: --processes isn't available on macOS yet.\n"
                               "      Run without --processes\n")
    else:
        assert done.stderr == ("hlyn: --processes needs a cgroup of the run's own, and this machine can't "
                               f"give one: {cgroup.manager()}.\n"
                               "      Run without --processes (hlyn probe shows what this machine allows)\n")


@pytest.mark.parametrize(("given", "row"), [
    ([], None),
    (["--processes", "50"], {"limit": "processes", "value": "50", "by": "kernel (cgroup pids.max)"})])
def test_the_record_says_the_cap(given, row):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "processes"]
    print(given, rows)
    assert rows == ([row] if row else [])


@tier
def test_the_command_joins_run_from_inside_its_own_namespaces():
    """`hlyn claude` and `hlyn opencode` start the command in pid and user
    namespaces of its own (procns) before it joins `run/`: the write works
    from there too, and procns's pid 1 stays out (it is forked before)."""
    from hlyn import procns

    if not procns.possible():
        pytest.skip("no namespaces of the command's own here")
    code = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {SRC!r})
        from hlyn import cgroup, procns
        group = cgroup.Group.make()
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            procns.contain()
            group.join()
            os.write(w, f"{{os.getpid()}} {{open('/proc/self/cgroup').read().strip()}}".encode())
            os._exit(0)
        os.close(w)
        print(os.read(r, 4096).decode(), open("/proc/self/cgroup").read().strip(), flush=True)
        os.waitpid(pid, 0)
    """)
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                          check=False)
    print(done.returncode, done.stdout, done.stderr)
    inner, command, launcher = done.stdout.split()
    assert int(inner) <= 2  # inside its own pid namespace (procns's pid 1, then the command)
    assert command.endswith("/run") and launcher.endswith("/hlyn")


@tier
def test_the_record_says_the_peak_and_how_many_were_refused(tmp_path):
    """The usage row: the most processes at once (pids.peak) and the forks
    refused (pids.events), in the record as well as the report."""
    import json

    log = tmp_path / "run.jsonl"
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--processes", "10", "--",
            sys.executable, "-c", FORKS]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    usage = [row for row in rows if row["kind"] == "usage"]
    print(done.returncode, done.stdout, usage)
    assert done.stdout == "started 9 refused 21\n" and len(usage) == 1
    assert usage[0]["processes_peak"]["value"] == 10 and usage[0]["processes_peak"]["refused"] == 21
