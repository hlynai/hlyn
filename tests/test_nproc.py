# SPDX-License-Identifier: Apache-2.0
"""--processes without a cgroup: counted in the run's own user namespace
(HL-17.28, T1-T3).

`RLIMIT_NPROC`, set in the command after its user namespace is made, counts
the run only; hlyn's two processes in that namespace are added to the
kernel's cap, so N means what it means with the cgroup (the same 9 + 1 of
10). The kernel's behaviour is tried, not read from its version; root,
whom the kernel doesn't count, is refused.

Run where a user namespace of the run's own can be made by an ordinary user
(`tools/sdtest.sh`, with the user's systemd hidden so the cgroup isn't
chosen); the root case where hlyn runs as root (`tools/linuxtest.sh`).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, cgroup_ok, enforces, nproc_ok

from hlyn import nproc

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux's"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]
counted = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0 or not nproc_ok(),
    reason="no user namespace of an ordinary user's own here (tools/sdtest.sh has one)")


def env() -> dict[str, str]:
    """No user session: the cgroup tier can't be had, so this one is used."""
    out = {key: value for key, value in os.environ.items()
           if key not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
    return {**out, "PYTHONPATH": SRC}


FORKS = textwrap.dedent("""
    import os, sys, time
    if len(sys.argv) > 1:  # first a user namespace of its own, inside the run's
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        made = libc.unshare(0x10000000) == 0
        print("nested namespace", "made" if made else f"refused {ctypes.get_errno()}", flush=True)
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


def forks(n: int, *flags: str, nested: bool = False) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--processes", str(n), *flags, "--",
            sys.executable, "-c", FORKS, *(["nested"] if nested else [])]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    print(f"--processes {n}: exit {done.returncode}; printed {done.stdout!r}; said {done.stderr[-400:]!r}")
    return done


@counted
def test_past_the_cap_new_processes_fail_the_same_as_with_the_cgroup():
    """Ten at once, the command among them: nine children, 21 refused, as
    under the cgroup's pids.max (test_processes.py)."""
    done = forks(10, "--no-log")
    assert done.returncode == 0 and done.stdout == "started 9 refused 21\n"


@counted
def test_under_the_cap_every_process_starts():
    """The allowed twin."""
    done = forks(50, "--no-log")
    assert done.returncode == 0 and done.stdout == "started 30 refused 0\n"


@counted
def test_a_namespace_of_the_agents_own_does_not_reset_the_count():
    """The agent makes a user namespace inside the run's, where its count
    would start again at 0. Measured: hlyn's seal doesn't let it (the kernel
    ends the command at unshare, as for any call hlyn never allows); were it
    let, the run's level above would still hold the count: no more than nine."""
    done = forks(10, "--no-log", nested=True)
    if done.returncode == 159:
        assert done.stdout == "" and "it made a system call hlyn never allows" in done.stderr
        return
    lines = done.stdout.splitlines()
    assert done.returncode == 0 and len(lines) == 2 and lines[0].startswith("nested namespace ")
    started = int(lines[1].split()[1])
    assert started <= 9, f"the nested namespace reset the count: {started} started"


@counted
def test_the_record_names_the_namespace_count(tmp_path):
    log = tmp_path / "run.jsonl"
    done = forks(10, "--log", str(log))
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    said = next(row for row in rows if row["kind"] == "limits")["limits"]
    print(said)
    assert done.stdout == "started 9 refused 21\n"
    by = ("kernel (RLIMIT_NPROC in the run's user namespace; hlyn's 2 helpers there not counted in it); "
          "no cgroup: no user session: $XDG_RUNTIME_DIR is not set")
    assert {"limit": "processes", "value": "10", "by": by} in said  # why not the cgroup, said
    assert {"limit": "namespace", "value": "the run's own user and pid namespace",
            "by": "made for --processes; in it, other users' files and groups show as nobody"} in said
    used = next(row for row in rows if row["kind"] == "usage")["processes_peak"]
    print(used)
    assert used == {"value": None, "refused": None,
                    "method": "not counted: RLIMIT_NPROC keeps no peak or count of refusals"}


@counted
@pytest.mark.parametrize("blocked", [False, True])
def test_a_failed_command_is_told_the_cap_it_may_have_reached(blocked):
    """The kernel keeps no count of refused forks here, so the report can't
    say how many: a command that fails is told the flag that may be why,
    whether or not hlyn also blocked something (the list's path and the
    plain one). The twin: one that fails under no cap isn't."""
    script = "for i in 1 2 3 4 5 6; do /usr/bin/sleep 1 & done; wait"
    if blocked:
        script = 'echo x > "$HOME/hlyn-nproc-blocked"; ' + script
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--exec", "/usr/bin/sleep",
            "--processes", "5", "--", "/bin/sh", "-c", script]
    capped = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    plain = subprocess.run([*argv[:7], *argv[9:-1], "exit 2"], capture_output=True, text=True, timeout=60,
                           check=False, env=env())
    print({"capped": (capped.returncode, capped.stderr), "plain": (plain.returncode, plain.stderr)})
    advice = ("hlyn: if a process couldn't start (\"Cannot fork\", \"Resource temporarily unavailable\"), "
              "the run reached --processes 5.\n      Allow more with --processes 10\n")
    assert capped.returncode == 2 and "Cannot fork" in capped.stderr and advice in capped.stderr
    assert ("hlyn blocked 1 thing:" in capped.stderr) is blocked
    assert plain.returncode == 2 and "--processes" not in plain.stderr


@counted
def test_in_the_namespace_root_owned_files_show_as_nobody():
    """T38: the run's user namespace maps only the user's own ids, so
    /etc/passwd's owner reads as nobody (65534). The twin: the same run
    without --processes has no namespace, and root owns it."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--processes", "10", "--",
            "/usr/bin/stat", "-c", "%u", "/etc/passwd"]
    inside = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    plain = subprocess.run([*argv[:5], *argv[7:]], capture_output=True, text=True, timeout=60, check=False,
                           env=env())
    print({"with --processes": (inside.returncode, inside.stdout),
           "without": (plain.returncode, plain.stdout)})
    assert (inside.returncode, inside.stdout) == (0, "65534\n")
    assert (plain.returncode, plain.stdout) == (0, "0\n")


@counted
def test_keep_running_with_the_namespace_count_is_refused():
    """T40: the namespace's pid 1 exits with the command and the kernel ends
    the rest, so --keep-running can't keep them: refused before anything runs.
    The twin: --keep-running alone runs (no namespace)."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--keep-running", "--processes", "10", "--",
            "/bin/echo", "ran"]
    refused = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    alone = subprocess.run([*argv[:6], *argv[8:]], capture_output=True, text=True, timeout=60, check=False,
                           env=env())
    print({"refused": (refused.returncode, refused.stdout, refused.stderr), "alone": (alone.returncode,
                                                                                    alone.stdout)})
    assert (refused.returncode, refused.stdout) == (2, "")
    assert refused.stderr == ("hlyn: --keep-running can't keep programs in the agent's own process view: "
                              "they end with it.\n      Run without --keep-running\n")
    assert (alone.returncode, alone.stdout) == (0, "ran\n")


def test_the_kernels_count_is_tried_not_read_from_its_version(monkeypatch):
    """T3: a kernel that doesn't count per namespace (before 5.17) is found
    by trying: the throwaway child, under a cap of 3, forks none (the user's
    other processes use it up). The twin: one that does forks 2."""
    if os.geteuid() == 0:
        pytest.skip("root is refused before trying (the next test)")
    monkeypatch.setattr(nproc, "_try", lambda: 0)
    old = nproc.possible()
    monkeypatch.setattr(nproc, "_try", lambda: 2)
    new = nproc.possible()
    print({"old": old, "new": new})
    assert old == "the kernel doesn't count per user namespace (3 allowed 0 forks, not 2)"
    assert new is None


def test_root_without_a_cgroup_is_refused():
    """The kernel holds root to no process count: without a cgroup, refused,
    with both reasons."""
    if os.geteuid() != 0:
        pytest.skip("hlyn runs as an ordinary user here: the tests above are this one's twin")
    from hlyn import cgroup

    if cgroup_ok():
        pytest.skip("a cgroup tier is here")
    assert nproc.possible() == "hlyn runs as root, which the kernel holds to no process count"
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--processes", "10", "--",
            "/bin/echo", "ran"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    print(done.returncode, repr(done.stdout), repr(done.stderr))
    assert done.returncode == 2 and done.stdout == ""
    assert done.stderr == ("hlyn: --processes needs a cgroup or a user namespace of the run's own; this "
                           "machine has neither:\n"
                           f"      cgroup:     {cgroup.manager()}\n"
                           "                  allowed by: a systemd login for this user (a desktop, or ssh "
                           "with pam_systemd)\n"
                           "      namespace:  hlyn runs as root, which the kernel holds to no process count\n"
                           "                  allowed by: running hlyn as an ordinary user\n"
                           "      Run without --processes (hlyn probe shows what this machine allows)\n")


@pytest.mark.parametrize(("rows", "own"), [("0 0 4294967295\n", False), ("1000 1000 1\n", True),
                                           ("0 1000 1\n", True)],
                         ids=["the-machines", "mapped-to-a-user", "root-mapped-to-a-user"])
def test_a_user_namespace_of_the_runs_own_is_told_from_the_machines(tmp_path, monkeypatch, rows, own):
    """The cap is set only below the machine's namespace (its uid_map the
    whole range): above, it would meet the user's every process (T1)."""
    fake = tmp_path / "uid_map"
    fake.write_text(rows)
    real = open

    def opened(path, *args, **kwargs):
        return real(fake if path == "/proc/self/uid_map" else path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", opened)
    assert nproc.own() is own


@pytest.mark.parametrize(("why", "allowed"), [
    ("hlyn runs as root, which the kernel holds to no process count", "running hlyn as an ordinary user"),
    ("the kernel doesn't count per user namespace (3 allowed 0 forks, not 2)", "Linux 5.17 or later"),
    ("no user namespace of the run's own here ([Errno 1] Operation not permitted)",
     "user namespaces for ordinary users\n"
     "                  (Docker's stock seccomp profile and Ubuntu's AppArmor rule refuse them)"),
    ("no pid namespace of the run's own here",
     "user namespaces for ordinary users\n"
     "                  (Docker's stock seccomp profile and Ubuntu's AppArmor rule refuse them)")],
    ids=["root", "no-count-per-namespace", "no-user-namespace", "no-pid-namespace"])
def test_where_neither_tier_exists_the_refusal_says_why_and_what_would_allow_it(monkeypatch, why, allowed):
    """HL-17.30: Docker without systemd, Ubuntu without namespaces, root:
    each reason, and what would allow it, before anything runs. The twin:
    where the namespace can be had, the run is counted there (above)."""
    from hlyn import cgroup, cli, limits, procns
    from hlyn.error import Error

    monkeypatch.setattr(cgroup.Group, "make", classmethod(lambda cls: "systemd-run is not installed"))
    monkeypatch.setattr(nproc, "possible", lambda: None if why.startswith("no pid") else why)
    monkeypatch.setattr(procns, "possible", lambda: not why.startswith("no pid"))
    args = cli.build().parse_args(["run", "--processes", "10", "--", "true"])
    with pytest.raises(Error) as said:
        cli._tier(cli._policy(args), limits.read(args), False)
    print(str(said.value))
    assert str(said.value) == (
        "--processes needs a cgroup or a user namespace of the run's own; this machine has neither:\n"
        "      cgroup:     systemd-run is not installed\n"
        "                  allowed by: a systemd login for this user (a desktop, or ssh with pam_systemd)\n"
        f"      namespace:  {why}\n                  allowed by: {allowed}\n"
        "      Run without --processes (hlyn probe shows what this machine allows)")
    assert all(len(line) <= 100 for line in f"hlyn: {said.value}".splitlines())  # as printed


@counted
def test_the_real_try_answers_quickly_and_leaves_no_child():
    """The try itself, here where the kernel counts: None, in well under the
    5 s its children sleep (a child that went its parent's way waited them
    out), and nothing of it left to reap."""
    began = time.monotonic()
    got = nproc.possible()
    took = time.monotonic() - began
    time.sleep(0.2)
    try:
        left = os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        left = None
    print(f"possible() -> {got!r} in {took:.3f} s; left to reap: {left}")
    # timed: a child that went the parent's way waits out its 5 s sleep
    assert got is None and took < 2.0 and left is None
