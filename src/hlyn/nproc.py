# SPDX-License-Identifier: Apache-2.0
"""Linux: --processes without a cgroup, counted in the run's own user
namespace (HL-17.28; tier N, DESIGN-resource-limits.md §4b).

`RLIMIT_NPROC` caps the processes (and threads) of a user. Since Linux 5.17
the count is kept per user namespace and checked up the chain: in the run's
own namespace it counts only the run, and the user's other processes don't
use it up. The order matters (T1, measured): set before the namespace is
made, the limit meets the user's whole count and every fork fails; set after,
in the command (`Limits.apply`, after `procns.contain` made the namespace), it
counts the run, and the namespace's level above still holds the limit its
creator had. Two of procns's processes are the same user in the namespace
and count (T2, measured: under a cap of 11, the command forked 8): the one
that made the namespace and waits outside the pid namespace, and pid 1. The
kernel's cap is N+2, so N stays the run's, the command among them, as with
the cgroup.

Whether the kernel counts this way is tried, not read from its version
(T3): a throwaway child makes a namespace, sets a cap of 3, and must be able
to fork exactly 2. Root is not held to the count by the kernel at all
(CAP_SYS_RESOURCE): refused.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import resource
import time

TRIED = 3  # the cap the try sets: the child and two more
_CLONE_NEWUSER = 0x10000000


def possible() -> str | None:
    """Why the run's processes can't be counted in a namespace of its own
    here, or None when they can (tried)."""
    if os.geteuid() == 0:  # root: the kernel exempts uid 0 itself, capabilities or not
        return "hlyn runs as root, which the kernel holds to no process count"
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # the try: a namespace, a cap of TRIED, as many forks as it allows
        os.close(r)
        said = b"?"
        try:
            said = str(_try()).encode()
        except BaseException as exc:  # noqa: BLE001 - whatever stopped it is the answer
            said = f"error {exc}".encode()
        os.write(w, said)
        os._exit(0)
    os.close(w)
    with os.fdopen(r, "rb") as fh:
        got = fh.read().decode(errors="replace")
    os.waitpid(pid, 0)
    if got == str(TRIED - 1):
        return None
    if got.startswith("error "):
        return f"no user namespace of the run's own here ({got[6:]})"
    return f"the kernel doesn't count per user namespace ({TRIED} allowed {got} forks, not {TRIED - 1})"


def _try() -> int:
    """In a throwaway process: a user namespace, then the cap (that order),
    then forks until one fails. How many worked."""
    libc = ctypes.CDLL(None, use_errno=True)  # this process's libc: find_library forks ldconfig
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(_CLONE_NEWUSER) != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    with open("/proc/self/setgroups", "w", encoding="ascii") as fh:
        fh.write("deny")
    with open("/proc/self/uid_map", "w", encoding="ascii") as fh:
        fh.write(f"{uid} {uid} 1")
    with open("/proc/self/gid_map", "w", encoding="ascii") as fh:
        fh.write(f"{gid} {gid} 1")
    resource.setrlimit(resource.RLIMIT_NPROC, (TRIED, TRIED))
    return _forks()


def _forks() -> int:
    """Fork until the kernel refuses; how many it allowed. Each child only
    sleeps and exits, forking nothing (else its own forks would race this
    process's for the count); every one is ended and reaped before the
    answer."""
    kids = []
    try:
        for _ in range(TRIED + 2):
            try:
                kid = os.fork()
            except OSError:
                break
            if kid == 0:
                time.sleep(5)
                os._exit(0)
            kids.append(kid)
        return len(kids)
    finally:
        for kid in kids:
            if kid <= 0:  # never: kill(0) is this process's whole group, kill(-1) every process it may signal
                continue
            with contextlib.suppress(OSError):
                os.kill(kid, 9)
                os.waitpid(kid, 0)


def allowed(why: str) -> str:
    """What would let the run's processes be counted in a namespace of its
    own, for each reason `possible` (or the pid namespace's try) gives."""
    if why.startswith("hlyn runs as root"):
        return "running hlyn as an ordinary user"
    if why.startswith("the kernel doesn't count"):
        return "Linux 5.17 or later"
    # Two lines, to fit 100 columns under the refusal's indent.
    return ("user namespaces for ordinary users\n"
            "                  (Docker's stock seccomp profile and Ubuntu's AppArmor rule refuse them)")


HELPERS = 2  # procns's processes in the namespace: the one that made it, and pid 1


def cap(processes: int) -> int:
    """The kernel's cap for N of the run's: procns's two count too (T2)."""
    return processes + HELPERS


def own() -> bool:
    """Whether this process is in a user namespace below the machine's (its
    uid_map isn't the whole range): a cap set here counts only the run."""
    try:
        with open("/proc/self/uid_map", encoding="ascii") as fh:
            rows = [line.split() for line in fh.read().splitlines()]
    except OSError:
        return False
    return rows != [["0", "0", "4294967295"]]
