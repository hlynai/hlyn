# SPDX-License-Identifier: Apache-2.0
"""Linux: a command run as root starts with no capabilities (HL-104).

Root keeps every capability under Landlock and seccomp, and some reach past
them: measured on the root test bed (2026-11-29; the probes are in
tests/test_caps.py), a root command under hlyn could set the host clock
(CAP_SYS_TIME), change the network it shares (CAP_NET_ADMIN), reprioritise
processes outside the run (CAP_SYS_NICE), make files undeletable
(CAP_LINUX_IMMUTABLE), give files away (CAP_CHOWN), leave a file capability
on a binary (CAP_SETFCAP) and raise its own limits (CAP_SYS_RESOURCE).

So all of them go, as bubblewrap does by default ("By default no caps are
left in the sandboxed process", bwrap(1)) and as `setpriv --inh-caps=-all
--bounding-set=-all` does, in setpriv's order: every capability out of the
bounding set (CAP_SETPCAP, which each drop needs, last), then the ambient
and inheritable sets cleared. After exec, root's permitted and effective
sets are what the bounding and inheritable sets allow (capabilities(7)):
none; the effective and permitted sets are cleared as well, for a process
that goes on without an exec (the gate). Refused at any step, the command doesn't start: it would keep powers
the run was meant to have taken away.

Raw prctl(2) and capset(2), as the rest of hlyn calls the kernel: the last
capability is found by asking PR_CAPBSET_READ until EINVAL, since /proc is
closed once the run is sealed.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import os

from .error import Error

_CAPBSET_READ, _CAPBSET_DROP = 23, 24
_CAP_AMBIENT, _AMBIENT_CLEAR_ALL = 47, 4
_SETPCAP = 8
_VERSION_3 = 0x20080522
_MOST = 64  # far past any kernel's last capability (40 on Linux 7.0)


def libc() -> ctypes.CDLL:
    """The C library, loaded (before the run is sealed: it reads files)."""
    return ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def bounding(lib: ctypes.CDLL | None = None) -> list[int]:
    """The capabilities in this process's bounding set."""
    lib = lib or libc()
    held = []
    for cap in range(_MOST):
        got = lib.prctl(_CAPBSET_READ, cap, 0, 0, 0)
        if got < 0:  # EINVAL: past the kernel's last capability
            break
        if got == 1:
            held.append(cap)
    return held


SYS_PTRACE = 19  # the gate's one: it reads the command's memory and takes its descriptors
# capabilities(7)'s names, in kernel order (index = number), without the cap_ prefix.
NAMES = ("chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
         "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
         "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
         "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
         "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
         "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore")
kept: tuple[int, ...] = ()  # what --capability keeps, set by `hlyn run` before it forks (`cli._launch`)


def flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--capability", action="append", metavar="NAME", default=[],
                   help="Linux, run as root: keep this capability for the command (it has none by default), "
                        "e.g. chown for tar -x or cp -a keeping owners. Repeatable")


def chosen(args: argparse.Namespace) -> tuple[int, ...]:
    """The capabilities --capability names, as numbers; a name not in
    capabilities(7) is refused, naming the ones there are."""
    from .error import Invalid

    out = []
    for name in getattr(args, "capability", []) or []:
        bare = name.lower().removeprefix("cap_")
        if bare not in NAMES:
            raise Invalid(f"--capability {name}: not a capability. Names are those of capabilities(7), "
                          f"e.g. chown, fowner, net_bind_service")
        out.append(NAMES.index(bare))
    return tuple(sorted(set(out)))


def drop(lib: ctypes.CDLL, keep: tuple[int, ...] = (), optional: tuple[int, ...] = ()) -> None:
    """Every capability out of this process but `keep` and, where it holds
    them, `optional` (Linux, root): the command's before it execs (keeps
    --capability's, which it must hold), the gate's before it serves (those,
    and SYS_PTRACE if held: after exec a root command whose capabilities
    changed is not dumpable, and reading its memory or taking its
    descriptors then needs it: without it every metadata call failed,
    EFAULT and EBADF, 2026-11-29). Docker's stock root holds 14 and not
    SYS_PTRACE: asking capset for one not held is EPERM, which stopped
    every run there (407 tests, 2026-11-29). `lib` is the C library, loaded
    before the seal (`libc`)."""

    def refused(what: str) -> Error:
        err = ctypes.get_errno()
        return Error(f"couldn't take the command's capabilities away ({what}: {os.strerror(err)}): as root "
                     "it could undo what hlyn confines.\n      Run hlyn as an ordinary user")

    header = (ctypes.c_uint32 * 2)(_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()  # two {effective, permitted, inheritable}: low words, then high
    if lib.capget(header, data) != 0:
        raise refused("reading its sets")
    permitted = data[1] | data[4] << 32
    missing = [cap for cap in keep if not permitted >> cap & 1]
    if missing:
        names = ", ".join(NAMES[cap] if cap < len(NAMES) else str(cap) for cap in missing)
        raise Error(f"--capability {names}: this root doesn't hold it, so it can't be kept (a container's "
                    "root holds fewer).\n      Run without it, or where root holds it")
    final = set(keep) | {cap for cap in optional if permitted >> cap & 1}
    held = [cap for cap in bounding(lib) if cap not in final]
    for cap in [c for c in held if c != _SETPCAP] + [c for c in held if c == _SETPCAP]:
        if lib.prctl(_CAPBSET_DROP, cap, 0, 0, 0) != 0:
            raise refused(f"capability {cap}")
    if lib.prctl(_CAP_AMBIENT, _AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        raise refused("the ambient set")
    kept = sum(1 << cap for cap in final)
    for word in range(3):  # effective, permitted, inheritable: what is kept, exec or not (none inheritable)
        data[word] = kept & 0xFFFFFFFF if word < 2 else 0
        data[word + 3] = kept >> 32 if word < 2 else 0
    if lib.capset(header, data) != 0:
        raise refused("its own sets")


def effective(lib: ctypes.CDLL | None = None) -> set[int]:
    """The capabilities this process holds now (capget's effective set)."""
    lib = lib or libc()
    header = (ctypes.c_uint32 * 2)(_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()
    if lib.capget(header, data) != 0:
        return set()
    word = data[0] | data[3] << 32
    return {cap for cap in range(_MOST) if word >> cap & 1}
