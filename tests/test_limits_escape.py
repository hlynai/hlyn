# SPDX-License-Identifier: Apache-2.0
"""The agent tries to undo its limits (DESIGN-resource-limits.md §9, HL-17.49).

Rows already pinned elsewhere, each with its twin: a nested user namespace
(test_nproc.py), setsid and a double fork (test_leftovers.py,
test_canary.py), oom_score_adj (test_oom.py), leaving the cgroup and raising
pids.max (test_processes.py), the core limit (test_core.py), open files
raised back (test_files.py), the record flooded (test_record_full.py), the
canary's twin removed (test_canary.py). Here: the limits set as rlimits,
raised back by the command itself, and a second Seatbelt profile.

Found writing these (2026-11-28): the macOS backstop for --processes lowered
only the soft RLIMIT_NPROC, and the command raised it back, 282 to 1333.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces, has_cap, nproc_ok

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
MAC_BACKSTOP = pytest.mark.skipif(sys.platform != "darwin",
                                  reason="the macOS backstop (Linux: the cgroup or namespace tier)")

# Lowers an rlimit's soft value to half, then tries to set soft and hard
# both to TARGET ("own": its own hard limit, or "back": the soft value it had,
# raises any process may make; "inf" or a number: past its hard limit, which
# only a process with no hard cap below can). macOS refuses RLIMIT_NPROC past
# kern.maxprocperuid whatever the hard limit says: there the twin goes "back".
RAISE = textwrap.dedent("""
    import resource, sys
    which = getattr(resource, sys.argv[1])
    soft, hard = resource.getrlimit(which)
    low = (1 << 20) if soft == resource.RLIM_INFINITY else max(1, soft // 2)
    if hard != resource.RLIM_INFINITY:
        low = min(low, hard)  # a hard limit of 0 (root's core under sudo): soft can't pass it
    resource.setrlimit(which, (low, hard))
    word = sys.argv[2]
    target = (hard if word == "own" else soft if word == "back" else resource.RLIM_INFINITY if word == "inf"
              else int(word))
    try:
        resource.setrlimit(which, (target, target))
        print("raised", (low, hard), "to", resource.getrlimit(which), flush=True)
    except (ValueError, OSError) as exc:
        print("refused", type(exc).__name__, "at", (low, hard), "asking", target, flush=True)
""")


def raise_it(which: str, target: str, *flags: str, session: bool = True) -> str:
    """`session` False hides the user's systemd session, so --processes is
    counted in the run's user namespace, not its cgroup (as test_nproc.py)."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--",
            sys.executable, "-c", RAISE, which, target]
    env = {key: value for key, value in os.environ.items()
           if session or key not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**env, "PYTHONPATH": SRC})
    said = done.stderr if len(done.stderr) <= 600 else f"{done.stderr[:300]} ... {done.stderr[-300:]}"
    print(f"{which} to {target} {flags}: exit {done.returncode}; printed {done.stdout!r}; said {said!r}")
    return done.stdout


def test_the_command_cant_raise_its_file_size_back():
    assert raise_it("RLIMIT_FSIZE", "inf", "--file-size", "1MB").startswith("refused ")


def test_without_file_size_the_command_may_set_its_own():
    """The twin: lowered and raised back past 1 MB (to its own hard limit,
    infinite) where hlyn set no file size."""
    assert raise_it("RLIMIT_FSIZE", "own").startswith("raised ")


@MAC_BACKSTOP
def test_on_macos_the_command_cant_raise_its_process_backstop():
    """The backstop is the hard limit too: with the soft one alone it was
    raised back (282 to 1333, measured)."""
    assert raise_it("RLIMIT_NPROC", "1000", "--processes", "20").startswith("refused ")


@MAC_BACKSTOP
def test_on_macos_without_processes_the_command_may_raise_its_own():
    """The twin: without --processes the command lowers its soft limit and
    raises it back."""
    assert raise_it("RLIMIT_NPROC", "back").startswith("raised ")


def _namespace_tier() -> bool:
    if sys.platform != "linux" or os.geteuid() == 0:
        return False
    return nproc_ok()


@pytest.mark.skipif(not _namespace_tier(),
                    reason="the namespace count needs an ordinary user's namespace (tools/sdtest.sh has one)")
def test_in_its_own_user_namespace_the_command_cant_raise_its_process_count():
    """Root in the run's own user namespace isn't root for rlimits: raising
    a hard limit needs CAP_SYS_RESOURCE in the machine's namespace."""
    said = raise_it("RLIMIT_NPROC", "1000", "--processes", "20", session=False)
    assert said.startswith("refused ")


@pytest.mark.skipif(not _namespace_tier(),
                    reason="the namespace count needs an ordinary user's namespace (tools/sdtest.sh has one)")
def test_in_its_own_user_namespace_without_processes_the_command_may_raise_its_own():
    """The twin: the same run with no --processes lowers its process limit
    and raises it back."""
    assert raise_it("RLIMIT_NPROC", "back", session=False).startswith("raised ")


# Applies a second, wide-open Seatbelt profile to itself.
SECOND = textwrap.dedent("""
    import ctypes
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    lib.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
    err = ctypes.c_char_p()
    got = lib.sandbox_init(b"(version 1)(allow default)", 0, ctypes.byref(err))
    print("second profile", "applied" if got == 0 else f"refused: {err.value.decode() if err.value else got}",
          flush=True)
""")


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt is a macOS facility")
def test_a_second_seatbelt_profile_is_refused():
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--",
            sys.executable, "-c", SECOND]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(f"confined: printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    assert done.stdout.startswith("second profile refused: ")


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt is a macOS facility")
def test_unconfined_the_same_profile_applies():
    """The twin: a process with no profile yet takes the same one."""
    done = subprocess.run([sys.executable, "-c", SECOND], capture_output=True, text=True, timeout=60,
                          check=False)
    print(f"unconfined: printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    assert done.stdout == "second profile applied\n"


ROOT = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0,
                          reason="Linux as root (tools/linuxtest.sh): an ordinary user's twin is above")


@ROOT
@pytest.mark.parametrize(("which", "target", "flags"), [
    ("RLIMIT_FSIZE", "inf", ("--file-size", "1MB")), ("RLIMIT_NOFILE", "4096", ("--files", "64")),
    ("RLIMIT_CORE", "inf", ())], ids=["file-size", "files", "core"])
def test_as_root_the_command_cant_raise_its_limits_back(which, target, flags):
    """Root holds CAP_SYS_RESOURCE, which raises hard limits: the command ran
    under --file-size 1MB raised it to unlimited (2026-11-28). hlyn takes it
    from the command's bounding set: each limit's raise is refused. Open
    files ask 4096, under the kernel's own most: "inf" is refused even to root
    (nr_open), which made that case pass with the capability kept."""
    assert raise_it(which, target, *flags).startswith("refused ")


# Asks the kernel, opening no file (the command may not read /proc): bit 24,
# CAP_SYS_RESOURCE, in its bounding set (PR_CAPBSET_READ) and effective set
# (capget, header v3), printed as two numbers.
CAPS = textwrap.dedent("""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    bounding = libc.prctl(23, 24, 0, 0, 0)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    assert libc.capget(header, data) == 0, ctypes.get_errno()
    print(bounding, data[0] >> 24 & 1)
""")


def caps(confined: bool) -> tuple[int, int]:
    argv = ([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--"] if confined else [])
    done = subprocess.run([*argv, sys.executable, "-c", CAPS], capture_output=True, text=True, timeout=60,
                          check=False, env={**os.environ, "PYTHONPATH": SRC})
    print(f"{'under hlyn' if confined else 'unconfined'}: exit {done.returncode}; printed {done.stdout!r}; "
          f"said {done.stderr[-300:]!r}")
    assert done.returncode == 0
    bounding, effective = done.stdout.split()
    return int(bounding), int(effective)


@ROOT
def test_as_root_the_command_has_no_cap_sys_resource():
    """Under hlyn the command has CAP_SYS_RESOURCE in neither set; the same
    program run as root without hlyn has it in both (the twin)."""
    if not has_cap(24, "CapBnd"):
        pytest.skip("this root has no CAP_SYS_RESOURCE to take (Docker's stock capabilities; "
                    "tools/linuxtest.sh)")
    assert caps(confined=False) == (1, 1)
    assert caps(confined=True) == (0, 0)
