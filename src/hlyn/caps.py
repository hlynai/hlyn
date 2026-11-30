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

An ordinary user can hold capabilities too: ambient ones (systemd's
AmbientCapabilities=, `capsh --addamb`) survive exec even under
NO_NEW_PRIVS, and the command kept them (HL-111: CAP_NET_ADMIN as nobody,
measured 2026-11-30). So any process holding one drops them the same way,
but for the bounding set: dropping from it needs CAP_SETPCAP, and it only
matters to root, whose exec takes it whole; an ordinary user's exec under
NO_NEW_PRIVS gains nothing from it. What --root keeps is made ambient
there, the one way it survives that user's exec.

Raw prctl(2) and capset(2), as the rest of hlyn calls the kernel: the last
capability is found by asking PR_CAPBSET_READ until EINVAL, since /proc is
closed once the run is sealed.
"""

from __future__ import annotations

import argparse
import ctypes
import os

from .error import Error

_CAPBSET_READ, _CAPBSET_DROP = 23, 24
_CAP_AMBIENT, _AMBIENT_RAISE, _AMBIENT_CLEAR_ALL = 47, 2, 4
_SETPCAP = 8
_VERSION_3 = 0x20080522
_MOST = 64  # far past any kernel's last capability (40 on Linux 7.0)


def libc() -> ctypes.CDLL:
    """The C library this process already has, as listen.py takes it. Not
    `ctypes.util.find_library`: on Linux that starts `ldconfig -p`, a child
    of the gate-to-be before it forks the command; a test waiting for the
    command's pid took ldconfig for it, stopped it, and the gate hung for
    ever on its own lookup (HL-107: 8 of 20 root starts had that child)."""
    return ctypes.CDLL(None, use_errno=True)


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


def holds(lib: ctypes.CDLL | None = None) -> bool:
    """Whether this process holds any capability: effective, permitted or
    inheritable (an ambient one is in the last two). True if it can't be
    read: the drop then tries, and refuses if it can't."""
    lib = lib or libc()
    header = (ctypes.c_uint32 * 2)(_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()
    if lib.capget(header, data) != 0:
        return True
    return any(data)


SYS_PTRACE = 19  # the gate's one: it reads the command's memory and takes its descriptors
# capabilities(7)'s names, in kernel order (index = number), without the cap_ prefix.
NAMES = ("chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
         "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
         "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
         "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
         "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
         "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore")
kept: tuple[int, ...] | None = ()  # what --root keeps (None: --root-any, all of root's), set by `hlyn run`
# Plain words for what people need back (each a set of capabilities(7) names).
WORDS = {"owners": ("chown", "fowner"), "read-all": ("dac_read_search",),
         "write-all": ("dac_override",)}  # dac_override reads, writes and searches past permissions


def flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--root", action="append", metavar="POWER", default=[],
                   help="Linux, run as root: give the command back one of root's powers (it has none by "
                        "default): owners (tar -x or cp -a keeping owners), read-all, write-all (other "
                        "users' files), or a capabilities(7) name. Repeatable")
    p.add_argument("--root-any", action="store_true",
                   help="Linux: give the command back all of root's powers (run as root), or the "
                        "capabilities hlyn's user holds (it has none by default)")


def chosen(args: argparse.Namespace) -> tuple[int, ...] | None:
    """What --root and --root-any give back, as capability numbers (None:
    all of them). A word or name that isn't one is refused, naming some."""
    from .error import Invalid

    if getattr(args, "root_any", False):
        return None
    out: list[int] = []
    for word in getattr(args, "root", []) or []:
        bare = word.lower().removeprefix("cap_")
        names = WORDS.get(bare, (bare,) if bare in NAMES else None)
        if names is None:
            raise Invalid(f"--root {word}: not a power. Use owners, read-all or write-all, or a name from "
                          "capabilities(7), e.g. net_bind_service. Or --root-any for all of them")
        out.extend(NAMES.index(name) for name in names)
    return tuple(sorted(set(out)))


def said(caps: tuple[int, ...]) -> str:
    """The --root words that give `caps` back, for a message."""
    for word, names in WORDS.items():
        if tuple(sorted(NAMES.index(name) for name in names)) == tuple(sorted(caps)):
            return f"--root {word}"
    return " ".join(f"--root {NAMES[cap]}" for cap in caps)


# What this process held and `drop` took away, for the gate's words: a
# change refused for want of one names the --root that gives it back (root,
# or an ordinary user holding it ambient, HL-111).
taken: set[int] = set()


def drop(lib: ctypes.CDLL, keep: tuple[int, ...] = (), optional: tuple[int, ...] = ()) -> None:
    """Every capability out of this process but `keep` and, where it holds
    them, `optional` (Linux: root, or any user holding one): the command's before it execs (keeps
    what --root names, which it must hold), the gate's before it serves (those,
    and SYS_PTRACE if held: after exec a root command whose capabilities
    changed is not dumpable, and reading its memory or taking its
    descriptors then needs it: without it every metadata call failed,
    EFAULT and EBADF, 2026-11-29). Docker's stock root holds 14 and not
    SYS_PTRACE: asking capset for one not held is EPERM, which stopped
    every run there (407 tests, 2026-11-29). `lib` is the C library, loaded
    before the seal (`libc`)."""

    root = os.geteuid() == 0  # root: its exec takes the bounding set whole; any other's, the ambient

    def refused(what: str) -> Error:
        err = ctypes.get_errno()
        if root:
            return Error(f"couldn't take the command's capabilities away ({what}: {os.strerror(err)}): as "
                         "root it could undo what hlyn confines.\n      Run hlyn as an ordinary user")
        return Error(f"couldn't take the command's capabilities away ({what}: {os.strerror(err)}): with "
                     "them it could undo what hlyn confines.\n      Run hlyn without them, or keep them "
                     "with --root-any")

    header = (ctypes.c_uint32 * 2)(_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()  # two {effective, permitted, inheritable}: low words, then high
    if lib.capget(header, data) != 0:
        raise refused("reading its sets")
    permitted = data[1] | data[4] << 32
    missing = [cap for cap in keep if not permitted >> cap & 1]
    if missing:
        names = ", ".join(NAMES[cap] if cap < len(NAMES) else str(cap) for cap in missing)
        who = "this root doesn't" if root else "hlyn's user doesn't"
        raise Error(f"--root: {who} hold {names}, so it can't be given back (a container's "
                    "root holds fewer).\n      Run without it, or where it is held")
    final = set(keep) | {cap for cap in optional if permitted >> cap & 1}
    if root:  # an ordinary user's exec gains nothing from the bounding set (see above)
        held = [cap for cap in bounding(lib) if cap not in final]
        for cap in [c for c in held if c != _SETPCAP] + [c for c in held if c == _SETPCAP]:
            if lib.prctl(_CAPBSET_DROP, cap, 0, 0, 0) != 0:
                raise refused(f"capability {cap}")
    if lib.prctl(_CAP_AMBIENT, _AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        raise refused("the ambient set")
    kept = sum(1 << cap for cap in final)
    # Effective and permitted: what is kept, exec or not. Inheritable: none
    # for root (its exec takes the bounding set), the kept ones for an
    # ordinary user, so they can be ambient (below).
    passed = 0 if root else kept
    for word, value in enumerate((kept, kept, passed)):
        data[word] = value & 0xFFFFFFFF
        data[word + 3] = value >> 32
    if lib.capset(header, data) != 0:
        raise refused("its own sets")
    for cap in sorted(final) if not root else ():
        if lib.prctl(_CAP_AMBIENT, _AMBIENT_RAISE, cap, 0, 0) != 0:
            raise refused(f"keeping capability {cap} past exec")
    global taken
    taken = {cap for cap in range(_MOST) if permitted >> cap & 1} - final


def effective(lib: ctypes.CDLL | None = None) -> set[int]:
    """The capabilities this process holds now (capget's effective set)."""
    lib = lib or libc()
    header = (ctypes.c_uint32 * 2)(_VERSION_3, 0)
    data = (ctypes.c_uint32 * 6)()
    if lib.capget(header, data) != 0:
        return set()
    word = data[0] | data[3] << 32
    return {cap for cap in range(_MOST) if word >> cap & 1}


def _can(path: str, want: int, groups: set[int]) -> bool:
    """Whether uid 0 with no capabilities may `want` (4 read, 2 write, 1
    search/execute) on `path`, by its owner, group and other bits."""
    try:
        st = os.stat(path)
    except OSError:
        return True  # not there (yet): nothing to say
    shift = 6 if st.st_uid == 0 else 3 if st.st_gid in groups else 0
    return bool(st.st_mode >> shift & want == want)


def unreachable(reads: list[str], writes: list[str]) -> list[tuple[str, str]]:
    """The granted paths a command run as root, with none of root's powers,
    couldn't use by their permissions alone: (path, the --root word that gives
    it back). Another user's private home (mode 750) is the usual one."""
    groups = {0, *os.getgroups()}
    out: list[tuple[str, str]] = []
    reads = [path for path in reads if path not in writes]  # a write grant reads too: said once, as a write
    for path, write in [*((p, False) for p in reads), *((p, True) for p in writes)]:
        real = os.path.realpath(path)
        parts = real.split("/")
        folders = ["/".join(parts[:n]) or "/" for n in range(2, len(parts))]
        blocked = any(not _can(folder, 1, groups) for folder in folders)
        if blocked or not _can(real, 4 | (1 if os.path.isdir(real) else 0), groups):
            out.append((path, "write-all" if write else "read-all"))
        elif write and not _can(real, 2, groups):
            out.append((path, "write-all"))
    return out


def giveable(need: str, held: set[int] | None = None) -> str | None:
    """The --root word that gives `need` back and that this root can give:
    read-all where it holds dac_read_search, else write-all (dac_override
    reads too), else none. Docker's stock root holds dac_override only, and
    advice it would refuse is no advice."""
    held = effective() if held is None else held
    for word in ("read-all", "write-all") if need == "read-all" else ("write-all",):
        if all(NAMES.index(name) in held for name in WORDS[word]):
            return word
    return None


def unopened(lib: str, held: set[int] | None = None) -> str:
    """The report library out of the command's reach (HL-108): its refusals
    won't be listed, and the ways to fix that this root has."""
    word = giveable("read-all", held)
    fix = (f"Give that back with --root {word}, or install" if word else "Install")
    return ("hlyn: warning: run as root, the command has none of root's powers, so it can't open hlyn's "
            f"report library:\n  {lib}\n  Refusals won't be listed. {fix} hlyn in a folder root owns")


def warning(hits: list[tuple[str, str]], held: set[int] | None = None) -> str:
    """Rows, one per path, and the flag that gives all of them back, if this
    root can give it."""
    word = giveable("write-all" if any(need == "write-all" for _, need in hits) else "read-all", held)
    rows = "\n".join(f"  {path}" for path, _ in hits)
    fix = f"Give that back with --root {word}, or grant" if word else "Grant"
    return (f"hlyn: warning: run as root, the command has none of root's powers, so it can't use "
            f"{'this' if len(hits) == 1 else 'these'} by their permissions alone:\n{rows}\n"
            f"  {fix} a folder root owns")
