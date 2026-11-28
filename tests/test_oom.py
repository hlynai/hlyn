# SPDX-License-Identifier: Apache-2.0
"""Linux: when memory runs out, the agent goes first (HL-17.20).

The kernel's out-of-memory killer ends the process with the highest score:
mostly its size, plus `oom_score_adj`. hlyn gives the command 1000 (its
children inherit it), so the agent is ended before the editor or the shell
it was started from, however large they are; hlyn itself stays at 0. The
agent can't write a lower one: Landlock refuses the write.

The race is run for real, in a cgroup of its own capped at 300 MB (root on a
cgroup v2 machine: the test bed), with an "editor" holding 200 MB.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="oom_score_adj is Linux's"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

ROOT = "/sys/fs/cgroup"
CAP = 300 << 20

EDITOR = ("import time\nheld = bytearray(200 << 20)\nfor i in range(0, len(held), 4096):\n    held[i] = 1\n"
          "print('editor ready', flush=True)\ntime.sleep(120)\n")
AGENT = ("import time\nchunks = []\nwhile True:\n    chunk = bytearray(8 << 20)\n"
         "    for i in range(0, len(chunk), 4096):\n        chunk[i] = 1\n    chunks.append(chunk)\n")
JOIN = 'echo $$ > "$0/cgroup.procs" && exec "$@"'  # the shell joins the group, then becomes the program


def read(path: str) -> str:
    with open(path) as fh:
        return fh.read()


def capped() -> str:
    """A cgroup capped at CAP with no swap, or skip where one can't be made.
    The machine's processes move to a group of their own first: cgroup v2
    lets a group hand controllers to its children only once it holds none."""
    if os.geteuid() != 0 or not os.path.exists(f"{ROOT}/cgroup.subtree_control"):
        pytest.skip("needs root and cgroup v2 (the Linux test bed)")
    try:
        if "memory" not in read(f"{ROOT}/cgroup.subtree_control"):
            os.makedirs(f"{ROOT}/rest", exist_ok=True)
            for pid in read(f"{ROOT}/cgroup.procs").split():
                try:
                    with open(f"{ROOT}/rest/cgroup.procs", "w") as fh:
                        fh.write(pid)
                except OSError:
                    pass  # a kernel thread, or gone
            with open(f"{ROOT}/cgroup.subtree_control", "w") as fh:
                fh.write("+memory")
        group = f"{ROOT}/hlyn-oom-{os.getpid()}-{time.monotonic_ns()}"
        os.mkdir(group)
        with open(f"{group}/memory.max", "w") as fh:
            fh.write(str(CAP))
        if os.path.exists(f"{group}/memory.swap.max"):
            with open(f"{group}/memory.swap.max", "w") as fh:
                fh.write("0")
    except OSError as exc:
        pytest.skip(f"no capped cgroup here: {exc}")
    return group


def race(group: str, agent: list[str], hlyn: bool = False) -> tuple[bool, int | None]:
    """The editor fills 200 MB, then the agent grows until the cap is hit.
    Whether the editor survived, and how the agent ended."""
    editor = subprocess.Popen(["/bin/sh", "-c", JOIN, group, sys.executable, "-c", EDITOR],
                              stdout=subprocess.PIPE, text=True)
    try:
        assert editor.stdout is not None and editor.stdout.readline().strip() == "editor ready"
        done = subprocess.run(agent if hlyn else ["/bin/sh", "-c", JOIN, group, *agent], capture_output=True,
                              text=True, timeout=120, check=False, env={**os.environ, "PYTHONPATH": SRC})
        time.sleep(0.5)
        return editor.poll() is None, done.returncode
    finally:
        if editor.poll() is None:
            editor.kill()
        editor.wait()
        os.rmdir(group)


def test_out_of_memory_the_agent_goes_and_the_editor_stays():
    group = capped()
    # Only the agent joins the group: hlyn's own process, near the cap with
    # it, allocated as the run ended and set off a second kill (4 of 6 runs).
    stays, ended = race(group, [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report",
                                "--write", group, "--exec", "/bin/sh",
                                "--exec", os.path.realpath(sys.executable), "--",
                                "/bin/sh", "-c", JOIN, group, sys.executable, "-c", AGENT], hlyn=True)
    print(f"under hlyn: the editor survived {stays}; hlyn exit {ended} (137: the agent was killed)")
    assert stays and ended == 137


def test_without_hlyn_the_larger_editor_goes_instead():
    """The twin: the same agent, not under hlyn (its score's adjustment 0):
    the editor, the larger, is the one ended."""
    group = capped()
    stays, ended = race(group, [sys.executable, "-c", AGENT])
    print(f"without hlyn: the editor survived {stays}; the agent exit {ended}")
    assert not stays


LOWERS = """
import sys
try:
    print("reads", open("/proc/self/oom_score_adj").read().strip())
except OSError as exc:
    print("reads", "refused", exc.errno)
try:
    with open("/proc/self/oom_score_adj", "w") as fh:
        fh.write("0")
    print("writes", "done")
except OSError as exc:
    print("writes", "refused", exc.errno)
"""


@pytest.mark.parametrize("flags", [[], ["--read", "/proc"]], ids=["default", "read /proc"])
def test_the_agent_cant_lower_it(flags):
    with open("/proc/self/oom_score_adj") as fh:
        before = fh.read().strip()  # 0 on a desktop, 500 on GitHub's runner: what hlyn started with
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--",
                           sys.executable, "-c", LOWERS], capture_output=True, text=True, timeout=60,
                          check=False, env={**os.environ, "PYTHONPATH": SRC})
    said = dict(line.split(" ", 1) for line in done.stdout.strip().splitlines())
    with open("/proc/self/oom_score_adj") as fh:
        mine = fh.read().strip()
    print(flags, said, f"hlyn's own (this test's) score adjustment: {mine}")
    assert said["writes"].startswith("refused")
    if flags:
        assert said["reads"] == "1000"
    assert mine == before  # hlyn (this side) left as it was; only the command was raised


def test_unconfined_the_same_write_works():
    """The allowed twin of the refusal: outside hlyn the same process may set
    its own (to 500, upward, which needs no privilege)."""
    done = subprocess.run([sys.executable, "-c", LOWERS.replace('fh.write("0")', 'fh.write("500")')],
                          capture_output=True, text=True, timeout=30, check=False)
    print(done.stdout)
    assert "writes done" in done.stdout
