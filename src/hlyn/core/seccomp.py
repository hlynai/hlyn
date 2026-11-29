# SPDX-License-Identifier: Apache-2.0
"""Syscall filtering, via libseccomp.

We call into `libseccomp.so`, the audited C library maintained alongside the
kernel feature, and never assemble BPF ourselves. Everything here is argument
marshalling; the filter compiler, the architecture handling, and the BPF
generation all live in the library.

This layer is not where deny-by-default lives. Landlock supplies that for the
filesystem. seccomp's job is narrower and equally load-bearing: shut the doors
that would otherwise let a process step around Landlock entirely (io_uring),
read another agent's memory (ptrace), or rebuild its own world (mount,
namespaces, module loading).
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Iterable, Sequence

from ..error import Failed, Unsupported
from . import notify  # at import time: after the seal nothing more may be loaded

# `typing` itself costs a helper's start ~5 ms, and every use here is an
# annotation; mypy reads this flag as it reads typing's.
TYPE_CHECKING = False
if TYPE_CHECKING:
    from ..policy import Policy

__all__ = [
    "ATTRIBUTES", "METADATA", "MISSING", "REFUSED_IOCTLS", "SHARED", "SHUT",
    "busy", "load", "program", "ready", "unfiltered", "why",
]


# -- libseccomp constants ---------------------------------------------------

KILL = 0x80000000  # SCMP_ACT_KILL_PROCESS
ALLOW = 0x7FFF0000  # SCMP_ACT_ALLOW
ERROR = 0x00050000  # SCMP_ACT_ERRNO(x), errno in the low 16 bits
NOTIFY = 0x7FC00000  # SCMP_ACT_NOTIFY: ask the gate (host mode)
EPERM = 1
EBUSY = 16
ENOSYS = 38
EPROTONOSUPPORT = 93

BADARCH = 2  # SCMP_FLTATR_ACT_BADARCH
NNP = 3  # SCMP_FLTATR_CTL_NNP
TSYNC = 4  # SCMP_FLTATR_CTL_TSYNC
WAITKILL = 10  # SCMP_FLTATR_CTL_WAITKILL, libseccomp 2.6+ (checked against its 2.6.0 header)

NE = 1  # SCMP_CMP_NE
GE = 5  # SCMP_CMP_GE
EQ = 4  # SCMP_CMP_EQ
MASKED = 7  # SCMP_CMP_MASKED_EQ
LOW = 0xFFFFFFFF  # an int argument: the only bits the kernel reads

BAD = -1  # __NR_SCMP_ERROR: syscall unknown on this architecture

# socket(2) domains, as an allowlist. `net` describes reach over IP, so only
# the families it describes are allowed at all: unix (never leaves the
# machine; Landlock scoping confines it), IPv4 and IPv6 (refused too when the
# network is closed), and netlink (route only, below). Every other family --
# packet, RDS, TIPC, CAN, XDP, ALG, PF_KEY, VSOCK, Bluetooth and the rest --
# crosses a boundary `net` does not describe, and some carry traffic off the
# machine (RDS over TCP, VSOCK to the hypervisor). Refused whatever `net` says.
UNIX = 1
INET = 2
INET6 = 10
ALLOWED = (UNIX, INET, INET6, 16)  # 16 is NETLINK
# One past the highest family Linux defines (AF_MAX is 46 from 5.15 through
# 7.x). libseccomp can't put two comparisons on one argument (FINDINGS.md,
# "Host allowlisting groundwork"), so there is no range rule: one rule per
# refused value below this, and one for everything at or above it -- which
# also catches a value with garbage in the upper 32 bits, since the filter
# compares the whole register while the kernel reads only the low half.
FAMILIES = 46

# Netlink talks to kernel subsystems rather than to the network. Protocol 0 is
# NETLINK_ROUTE, which `getifaddrs(3)` needs -- Python, Node, Go and most HTTP
# clients call it while starting up, so refusing it breaks the agent before it
# runs. Writing through it still needs CAP_NET_ADMIN, which nothing here has.
NETLINK = 16
ROUTE = 0

# Host mode (DESIGN-host-allowlisting.md 5.3, layer 2): an IP socket must be
# TCP. The type's low four bits are the kind (the rest are SOCK_NONBLOCK and
# SOCK_CLOEXEC); only SOCK_STREAM passes, so UDP (DNS, QUIC), raw, RDM and
# seqpacket IP sockets are refused. The protocol must be 0 or TCP: SCTP (132)
# and MPTCP (262) are stream protocols Landlock's TCP rules don't cover, and
# they, like every other value, get the answer of a kernel without them, so
# clients fall back to TCP.
STREAM = 1
KINDS = 0xF
TCP = 6

# Unix sockets before Landlock ABI 9 (residual 3 of the design, closed
# 2026-09-29). A datagram socket can name where each message goes in
# sendmsg()'s msg_name, inside a struct in memory the filter can't read, and
# no unprivileged kernel facility checks that name before Linux 7.1's
# LANDLOCK_ACCESS_FS_RESOLVE_UNIX. Measured on 6.12: under net=False and
# [443] the gate refused connect() and sendto() to a socket outside the write
# grants, and sendmsg() delivered anyway, as did one end of a datagram
# socketpair (a named send ignores the pair's own peer) and AF_UNIX SOCK_RAW,
# which the kernel turns into SOCK_DGRAM. So while the gate checks unix
# sockets on such a kernel, AF_UNIX sockets are stream or seqpacket only:
# unix_stream_sendmsg refuses a name and unix_seqpacket_sendmsg ignores it.
# Registers only, so nothing to race (the kernel's own advice for pointer
# arguments: seccomp.h, SECCOMP_USER_NOTIF_FLAG_CONTINUE). The domain is
# compared on its low 32 bits, the half the kernel reads. RESEARCH-host-
# allowlisting.md, "Unix datagram sockets", has how other environments do this.
SEQPACKET = 5
UNIX_KINDS = (STREAM, SEQPACKET)

# Two ways to open a TCP connection that Landlock's port rules do not see.
# Landlock checks connect(). TCP Fast Open connects from a send call instead,
# and Landlock only covers it from Linux 7.2 and 6.18.54 (commit 33cb713db016,
# "landlock: Fix TCP Fast Open connection bypass"); no 6.12 release has the
# fix. Measured on 6.12: with only port 443 allowed, a Fast Open send reached
# port 47002 and delivered its data. The same fix says MPTCP shares the flaw.
FASTOPEN = 0x20000000  # MSG_FASTOPEN
MPTCP = 262  # IPPROTO_MPTCP
SCTP = 132  # IPPROTO_SCTP
# Where each send call keeps its flags: sendto(fd, buf, len, flags, ...),
# sendmsg(fd, msg, flags), sendmmsg(fd, vec, vlen, flags).
SENDS = {"sendto": 3, "sendmsg": 2, "sendmmsg": 3}

# execveat(2) flag. With it, the pathname may be empty and the program is taken
# from the descriptor alone -- so a program written into anonymous memory can be
# run without ever having a path. Landlock enforces an exec allowlist per path,
# and has nothing to match against when there is no path.
EMPTY = 0x1000  # AT_EMPTY_PATH

# Calls that change a file's mode, owner, times or extended attributes. Landlock
# has no right for them (measured on 7.0.14: a confined program with no write
# grants changed the mode of a file it could only read), so with writes limited
# the gate answers each and does it only inside a write grant (guard._metadata).
# Path-based, then descriptor-based; the ones an architecture lacks (aarch64 has
# no chmod, chown, utime or utimes) are skipped by `_rule`.
METADATA: tuple[str, ...] = (
    "chmod", "fchmodat", "fchmodat2", "fchmod",
    "chown", "lchown", "fchownat", "fchown",
    "utime", "utimes", "futimesat", "utimensat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
)
# ioctl requests that change a regular file's attributes (chattr's, and an inode's
# generation), which Landlock's ioctl right does not cover: it covers devices.
# Measured on 7.0.14: a program with only read access set a file's flags. Same
# values on x86_64 and aarch64: FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR, FS_IOC_SETVERSION.
ATTRIBUTES: tuple[int, ...] = (0x40086602, 0x401C5820, 0x40087602)

# ioctl requests refused (EPERM) while writes are limited: they change a file or
# folder for good and only need the file's mode, which Landlock does not look at.
# Measured on 7.0.14 (ext4 with `encrypt`): a program with a read grant put an
# encryption policy on a folder in it, after which files could not be created
# there. fs-verity's enable needs write access to the inode by mode only, on a
# read-only descriptor (kernel docs: filesystems/fsverity), and can't be undone;
# not measured, the kernel here has no fs-verity. Nothing a confined agent needs.
# FS_IOC_ENABLE_VERITY, FS_IOC_SET_ENCRYPTION_POLICY, FS_IOC_ADD_ENCRYPTION_KEY
# and FS_IOC_REMOVE_ENCRYPTION_KEY (the key ones act on the whole filesystem
# through any descriptor on it).
REFUSED_IOCTLS: tuple[int, ...] = (0x40806685, 0x800C6613, 0xC0506617, 0xC0406618)

# Where a libseccomp too old to know a name still has the call (the numbers
# are the same on x86_64 and aarch64).
LATE = {"fchmodat2": 452, "setxattrat": 463, "removexattrat": 466, "file_setattr": 469}

# By-path attribute changes refused (EPERM) while writes are limited: Linux
# 6.17's `file_setattr` sets what FS_IOC_FSSETXATTR sets (flags, project id),
# by path, and Landlock has no right for it (ares 2026-11-18, finding 22). The
# gate doesn't do it for the agent as it does chmod; nothing a confined agent
# needs. `file_getattr` only reads, and stays open.
SETATTR: tuple[str, ...] = ("file_setattr",)

# ioctl requests that type into the terminal (see `_build`).
TIOCSTI = 0x5412
TIOCLINUX = 0x541C
TERMINAL = (TIOCSTI, TIOCLINUX)

# clone(2) flags that build a new namespace. Each is refused individually
# because a masked comparison can only test for equality, not for "any of".
NEW = {
    "mount": 0x00020000,
    "cgroup": 0x02000000,
    "uts": 0x04000000,
    "ipc": 0x08000000,
    "user": 0x10000000,
    "pid": 0x20000000,
    "net": 0x40000000,
}


# Syscalls that are never legitimate for a confined agent, with the reason each
# one is here. The reasons are not decoration: they are what a reviewer needs to
# judge whether the list is right, and what the log prints when one is refused.
SHUT: dict[str, str] = {
    # One agent reading or writing another agent's memory.
    "ptrace": "reads and writes another process's memory",
    "process_vm_readv": "reads another process's memory",
    "process_vm_writev": "writes another process's memory",
    # The same attack by a newer route, and the reason it is easy to miss:
    # Landlock governs *opening* a path, not *using* a descriptor that is
    # already open. `pidfd_getfd` lifts an open descriptor straight out of
    # another process, so a sibling holding a secret file open hands over the
    # whole filesystem boundary without a path ever being resolved.
    #
    # Its siblings `pidfd_open` and `pidfd_send_signal` are deliberately not
    # here. A handle by itself steals nothing, blocking it does not stop the
    # theft (a pidfd also arrives via clone(CLONE_PIDFD)), and signalling is
    # already handled correctly one layer down -- Landlock's signal scoping
    # allows it inside the agent's own domain and refuses it outside, which is
    # the behaviour we want and a blanket refusal here would destroy.
    "pidfd_getfd": "takes an open file descriptor from another process",
    # Loading code into the kernel.
    "init_module": "loads kernel code",
    "finit_module": "loads kernel code",
    "delete_module": "unloads kernel code",
    "kexec_load": "replaces the running kernel",
    "kexec_file_load": "replaces the running kernel",
    "bpf": "loads programs into the kernel",
    "perf_event_open": "observes the whole system",
    # Rebuilding the filesystem view Landlock was applied to.
    "mount": "rearranges the filesystem",
    "mount_setattr": "rearranges the filesystem",
    "move_mount": "rearranges the filesystem",
    "open_tree": "rearranges the filesystem",
    "fsopen": "rearranges the filesystem",
    "fsconfig": "rearranges the filesystem",
    "fsmount": "rearranges the filesystem",
    "umount2": "rearranges the filesystem",
    "pivot_root": "replaces the root filesystem",
    "chroot": "replaces the root filesystem",
    # Escaping into a fresh namespace.
    "unshare": "creates new namespaces",
    "setns": "joins another process's namespaces",
    # Handling faults in userspace is a well-worn primitive for winning races
    # against a checking kernel path.
    "userfaultfd": "enables time-of-check races",
    # Kernel keyrings hold credentials.
    "keyctl": "reaches the kernel keyring",
    "add_key": "reaches the kernel keyring",
    "request_key": "reaches the kernel keyring",
    # Opening a file by handle sidesteps path-based checks, which is exactly
    # what Landlock performs.
    "open_by_handle_at": "opens files without a path",
    "name_to_handle_at": "opens files without a path",
    # Assorted machine-wide controls.
    "personality": "changes the execution domain",
    "modify_ldt": "changes the descriptor table",
    "quotactl": "administers filesystem quotas",
    "swapon": "administers swap",
    "swapoff": "administers swap",
    "reboot": "reboots the machine",
    "settimeofday": "moves the system clock",
    "clock_settime": "moves the system clock",
    "clock_adjtime": "moves the system clock",
    "acct": "turns on process accounting",
    "syslog": "reads the kernel log",
}

# Deliberately empty, and this used to be
# ("connect", "sendto", "sendmsg", "sendmmsg", "bind", "listen").
#
# Those syscalls do not carry an address family. Refusing them by number to
# close the network also refused every one of them on AF_UNIX -- which the
# comment above INET claims is left alone, and which `multiprocessing`, a local
# database socket and `SysLogHandler` all need. `net=False` quietly broke local
# IPC while a test that only *created* an AF_UNIX socket kept passing.
#
# Removing them costs nothing, because each thing they blocked is blocked
# better elsewhere. Creating an INET socket is refused by family below, which
# is exact. TCP bind and connect on a socket that already exists -- an
# inherited one -- are refused by Landlock, which sees the address family the
# filter cannot. What is left is an inherited socket that is *already
# connected*, and the list never covered that anyway: `write` and `send` were
# not on it. `linux.wired` closes that hole properly by refusing to seal at
# all while such a descriptor is open.
WIRE: tuple[str, ...] = ()

# Creating a new program. Refused when exec is off entirely; when exec names
# specific paths, Landlock enforces per-path and these stay open.
BIRTH: tuple[str, ...] = ("execve", "execveat")

# Refused as a kernel without them refuses them (ENOSYS), not killed.
#
# The critical one. io_uring submits work through a shared ring buffer
# instead of issuing syscalls, so a seccomp filter never observes it. Left
# open, every other rule here is bypassable and the syscall boundary is
# decorative. Refusing is what makes it safe; killing adds nothing, and
# libuv asks for a ring at startup and falls back on any failure, so a kill
# stopped Node and npm from starting at all (FINDINGS.md, "Checking the eight
# decisions"). ENOSYS is the answer programs are written to fall back on;
# moby answers clone3 the same way for the same reason.
MISSING: dict[str, str] = {
    "io_uring_setup": "bypasses syscall filtering entirely",
    "io_uring_enter": "bypasses syscall filtering entirely",
    "io_uring_register": "bypasses syscall filtering entirely",
}

# SysV IPC, refused with EPERM, as Seatbelt refuses it on macOS.
#
# Its objects are named by a number, not a path, so Landlock never sees them:
# the only check is the object's mode against the uid, and the agent runs as
# the user who owns them. Left open, a confined program read another
# process's shared memory and message queue, finding the segment without its
# key, and two agents could talk through them (FINDINGS.md, "a confined
# program reaches SysV shared memory"). OpenAPPA's file runner refuses the
# same twelve. An IPC namespace would keep a program's own segments working,
# but needs a user namespace, which hlyn refuses.
#
# A refusal, not a kill: nothing measured needs these (Python's
# multiprocessing uses POSIX shared memory, which Landlock checks as a file;
# node, npm, git, sqlite, gcc, cargo and pytest made none), and the programs
# that do (PostgreSQL, X11's MIT-SHM) report the error or fall back.
SHARED: dict[str, str] = {
    "shmget": "reaches another process's shared memory",
    "shmat": "reaches another process's shared memory",
    "shmdt": "reaches another process's shared memory",
    "shmctl": "reaches another process's shared memory",
    "msgget": "reaches another process's message queue",
    "msgsnd": "reaches another process's message queue",
    "msgrcv": "reaches another process's message queue",
    "msgctl": "reaches another process's message queue",
    "semget": "reaches another process's semaphores",
    "semop": "reaches another process's semaphores",
    "semtimedop": "reaches another process's semaphores",
    "semctl": "reaches another process's semaphores",
}


def why(name: str) -> str:
    """The reason a syscall is refused, for the log and for reviewers."""
    return SHUT.get(name) or MISSING.get(name) or SHARED.get(name) or "not permitted by policy"


# -- the library ------------------------------------------------------------


class Arg(ctypes.Structure):
    """`struct scmp_arg_cmp`: one comparison against one syscall argument."""

    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("a", ctypes.c_uint64),
        ("b", ctypes.c_uint64),
    ]


_lib: ctypes.CDLL | None = None


def lib() -> ctypes.CDLL:
    """Load libseccomp once, or explain precisely why we cannot confine."""
    global _lib
    if _lib is not None:
        return _lib

    where = None
    for name in ("libseccomp.so.2", "libseccomp.so"):
        try:
            _lib = ctypes.CDLL(name, use_errno=True)
            where = name
            break
        except OSError:
            continue
    if _lib is None:
        from ctypes.util import find_library  # slow (it may run a compiler): only as a fallback

        found = find_library("seccomp")
        if found:
            try:
                _lib = ctypes.CDLL(found, use_errno=True)
                where = found
            except OSError:
                _lib = None
    if _lib is None:
        raise Unsupported(
            "libseccomp is not installed, so syscall filtering cannot be applied. "
            "Install it (Debian/Ubuntu: libseccomp2, Fedora/RHEL: libseccomp, "
            "Alpine: libseccomp) and try again. Refusing to continue unconfined."
        )

    del where
    # seccomp_init returns an opaque context pointer, not an int; on 64-bit the
    # default int restype would truncate it and corrupt every later call.
    _lib.seccomp_init.argtypes = [ctypes.c_uint32]
    _lib.seccomp_init.restype = ctypes.c_void_p
    _lib.seccomp_release.argtypes = [ctypes.c_void_p]
    _lib.seccomp_release.restype = None
    _lib.seccomp_load.argtypes = [ctypes.c_void_p]
    _lib.seccomp_load.restype = ctypes.c_int
    _lib.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
    _lib.seccomp_attr_set.restype = ctypes.c_int
    _lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    _lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    _lib.seccomp_arch_resolve_name.argtypes = [ctypes.c_char_p]
    _lib.seccomp_arch_resolve_name.restype = ctypes.c_uint32
    _lib.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _lib.seccomp_arch_add.restype = ctypes.c_int
    _lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    _lib.seccomp_export_bpf.restype = ctypes.c_int
    # The array form takes a pointer to the comparisons. The variadic
    # seccomp_rule_add passes structs by value, which ctypes cannot do
    # dependably across ABIs, so we never use it.
    _lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(Arg),
    ]
    _lib.seccomp_rule_add_array.restype = ctypes.c_int
    return _lib


def ready() -> bool:
    """True if syscall filtering can be applied here."""
    try:
        lib()
    except Unsupported:
        return False
    return True


# -- building the filter ----------------------------------------------------


def _nr(name: str) -> int:
    """Resolve a syscall name on this architecture, or BAD if it has none."""
    return int(lib().seccomp_syscall_resolve_name(name.encode()))


def _rule(ctx: int, action: int, name: str, args: Iterable[Arg] = ()) -> None:
    """Add one rule, tolerating syscalls this architecture does not define.

    A missing syscall is not a gap: if the architecture has no `modify_ldt`,
    nothing can call it. Silently skipping keeps one filter correct on both
    x86_64 and aarch64 without branching per architecture.
    """
    nr = _nr(name)
    if nr == BAD:
        return
    args = tuple(args)
    block = (Arg * len(args))(*args) if args else None
    rc = lib().seccomp_rule_add_array(ctx, action, nr, len(args), block)
    if rc != 0:
        # EDOM/EEXIST style failures mean the rule could not be expressed, which
        # would leave a hole we believe is closed.
        raise Failed(f"could not add a seccomp rule for {name!r}: error {-rc}")


# Calls this libseccomp refused even by number while building the filter: each
# is refused by a filter of hlyn's own (`_refuse`) once the main one is loaded.
_missed: list[int] = []


def _late_rule(ctx: int, action: int, name: str) -> None:
    """`_rule`, by number where this libseccomp lacks the name. A libseccomp
    that refuses the number too (2.5.5: error 14 for `setxattrat`) can't
    filter it, so it is refused instead (`_refuse`): never left open (ares
    2026-11-18, finding 18)."""
    if _nr(name) == BAD and name in LATE:
        if lib().seccomp_rule_add_array(ctx, action, LATE[name], 0, None) != 0:
            _missed.append(LATE[name])
        return
    _rule(ctx, action, name)


# AUDIT_ARCH_* for the machines hlyn seals on; LATE's numbers are the same on both.
NATIVE = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}


def _refuse(numbers: Sequence[int]) -> None:
    """Install a second filter that answers EPERM to `numbers`, in classic BPF
    written here (`seccomp(2)`'s own example shape: check the architecture,
    compare the number, return). Filters stack, and the kernel takes the most
    restrictive answer, so an error from this one wins over the main filter's
    notification: the calls are refused rather than sent to the gate."""
    import platform
    import struct

    arch = NATIVE.get(platform.machine())
    if arch is None:
        raise Failed(f"no filter for {platform.machine()} to refuse calls libseccomp can't name. "
                     "The process is NOT confined.")
    load_word, jump_eq, give = 0x20, 0x15, 0x06  # BPF_LD|W|ABS, BPF_JMP|JEQ|K, BPF_RET|K
    count = len(numbers)
    insns = [(load_word, 0, 0, 4), (jump_eq, 0, count + 1, arch), (load_word, 0, 0, 0)]
    insns += [(jump_eq, count - i, 0, number) for i, number in enumerate(numbers)]
    insns += [(give, 0, 0, ALLOW), (give, 0, 0, ERROR | EPERM)]
    code = b"".join(struct.pack("=HBBI", *insn) for insn in insns)
    buffer = ctypes.create_string_buffer(code, len(code))

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    program = Program(len(insns), ctypes.cast(buffer, ctypes.c_void_p))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise Failed(f"the kernel refused the filter for calls libseccomp can't name "
                     f"(error {ctypes.get_errno()}). The process is NOT confined.")


def _notify_call(ctx: int, name: str) -> None:
    """Send `name` to the gate, by number where this libseccomp lacks the name;
    one it refuses even by number is refused instead (`_late_rule`)."""
    _late_rule(ctx, NOTIFY, name)


def unfiltered() -> list[str]:
    """The metadata calls this machine has that the filter cannot send to the
    gate: newer than the installed libseccomp, which then refuses their number
    (measured: error 14 from 2.5.5 for `setxattrat`). A call the kernel does
    not have is not listed. Asked of a scratch filter and of the kernel with
    empty arguments (EFAULT or EBADF; nothing changes)."""
    api = lib()
    ctx = api.seccomp_init(ALLOW)
    if not ctx:
        return []
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    out = []
    try:
        for name, nr in LATE.items():
            if _nr(name) != BAD:
                continue  # named: filtered
            if api.seccomp_rule_add_array(ctx, NOTIFY, nr, 0, None) == 0:
                continue  # filtered by number
            ctypes.set_errno(0)
            libc.syscall(ctypes.c_long(nr), ctypes.c_long(-1), ctypes.c_long(0), ctypes.c_long(0),
                         ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0))
            if ctypes.get_errno() != ENOSYS:
                out.append(name)
    finally:
        api.seccomp_release(ctx)
    return out


SETUID, SETGID = 0o4000, 0o2000
_OPENAT2 = 437  # the same number on every architecture


def setid(openat2: bool = False) -> None:
    """Add a filter that refuses the set-user-ID bit, and on a created file
    the set-group-ID bit too (EPERM), on top of the seal (HL-104).

    A file the run leaves in a writable grant with these bits runs, for
    whoever starts it later, as the file's owner: as root's, a way back in
    to root. No capability is needed to set them on a file one owns, so
    dropping root's (caps.py) doesn't stop it: measured on the root bed,
    2026-11-29, chmod 4755 kept the bit. The modes are plain arguments, so
    the kernel's own filter checks them: chmod, fchmod, fchmodat and
    fchmodat2 (set-user-ID; set-group-ID on a folder is ordinary group
    sharing and stays), open, openat and creat that create a file, and
    mknod(at) (either bit). openat2 keeps its mode in a struct no filter can
    read: for a root run refused as a kernel without it refuses it (ENOSYS),
    and programs fall back to openat; an ordinary user's run keeps it (a
    nested hlyn needs it, 2026-11-29: refused, row 21 of test_hostmode
    failed), so there a set-user-ID file of its own user can still be made
    that way. Filters stack, and the strictest answer wins (as
    `alone`); loaded last in the seal, after hlyn's own openat2."""
    api = lib()
    ctx = api.seccomp_init(ALLOW)
    if not ctx:
        raise Failed("libseccomp could not create a filter context")
    tmpfile = getattr(os, "O_TMPFILE", 0) & ~os.O_DIRECTORY
    try:
        for name, mode in (("chmod", 1), ("fchmod", 1), ("fchmodat", 2)):
            _rule(ctx, ERROR | EPERM, name, [Arg(mode, MASKED, SETUID, SETUID)])
        if _nr("fchmodat2") != BAD:
            _rule(ctx, ERROR | EPERM, "fchmodat2", [Arg(2, MASKED, SETUID, SETUID)])
        else:  # a libseccomp that doesn't know it by name: by number, else the seal refuses it already
            arg = (Arg * 1)(Arg(2, MASKED, SETUID, SETUID))
            if api.seccomp_rule_add_array(ctx, ERROR | EPERM, LATE["fchmodat2"], 1, arg) != 0 \
                    and LATE["fchmodat2"] not in _missed:
                raise Failed("could not add a seccomp rule for 'fchmodat2'")
        for bit in (SETUID, SETGID):
            for name, flags, mode in (("open", 1, 2), ("openat", 2, 3)):
                for made in (os.O_CREAT, tmpfile):
                    if made:
                        _rule(ctx, ERROR | EPERM, name,
                              [Arg(flags, MASKED, made, made), Arg(mode, MASKED, bit, bit)])
            _rule(ctx, ERROR | EPERM, "creat", [Arg(1, MASKED, bit, bit)])
            _rule(ctx, ERROR | EPERM, "mknod", [Arg(1, MASKED, bit, bit)])
            _rule(ctx, ERROR | EPERM, "mknodat", [Arg(2, MASKED, bit, bit)])
        # openat2 (asked by `openat2`) for a root run that execs a command
        # next: an ordinary user's nested hlyn opens its grants with it and
        # won't fall back (landlock.py), and hlyn's own code in hlyn.on() and
        # hlyn.run(fn) pins sockets with it after the seal.
        if openat2 and api.seccomp_rule_add_array(ctx, ERROR | ENOSYS, _OPENAT2, 0, None) != 0:
            raise Failed("could not add a seccomp rule for 'openat2'")
        if api.seccomp_load(ctx) != 0:
            raise Failed("the kernel refused the filter that keeps set-user-ID files from being made")
    finally:
        api.seccomp_release(ctx)


def alone() -> None:
    """Add a filter that refuses every `connect` and every send with an
    address (EPERM), on top of whatever this process is already sealed with.

    For a process that must talk to nothing, where no gate can check what it
    reaches: `interpreter.ask`'s probe of an interpreter that may be anything.
    Filters stack, and the strictest answer wins, so this only ever narrows.
    Needs NO_NEW_PRIVS, which a seal has set."""
    api = lib()
    ctx = api.seccomp_init(ALLOW)
    if not ctx:
        raise Failed("libseccomp could not create a filter context")
    try:
        _rule(ctx, ERROR | EPERM, "connect")
        _rule(ctx, ERROR | EPERM, "sendto", [Arg(4, NE, 0, 0)])  # a send naming an address
        # sendmsg's address is inside a struct no filter can read: refuse
        # them all, since nothing here needs to send.
        _rule(ctx, ERROR | EPERM, "sendmsg")
        _rule(ctx, ERROR | EPERM, "sendmmsg")
        if api.seccomp_load(ctx) != 0:
            raise Failed("the kernel refused a filter that shuts every connection")
    finally:
        api.seccomp_release(ctx)


# The refusal when this process is already inside a seccomp notifier (5.2).
BUSY = (
    "can't restrict hosts here: this process is already inside an environment that filters "
    "connections (a host-mode hlyn run, LXD, Sysbox, nono or Sandlock), and Linux allows "
    "only one. The outer environment's rules still apply. Use ports (--net 443) or net=False "
    "here, or run hlyn outside it."
)


def busy() -> bool:
    """Whether a filter with a notification listener would be refused here
    (`EBUSY`: the kernel allows one listener per filter chain).

    Asked in a forked child, which tries it for real and exits, so this
    process is never changed. Called before anything is sealed, so the
    refusal comes while the caller can still act on it.
    """
    import os
    import struct

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    number = _nr("seccomp")
    # One instruction: return ALLOW. struct sock_filter, then sock_fprog.
    code = ctypes.create_string_buffer(struct.pack("=HBBI", 0x06, 0, 0, ALLOW))
    prog = ctypes.create_string_buffer(struct.pack("=HxxxxxxQ", 1, ctypes.addressof(code)))
    pid = os.fork()
    if pid == 0:
        out = 1
        try:
            libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
            # SECCOMP_SET_MODE_FILTER (1), SECCOMP_FILTER_FLAG_NEW_LISTENER (8)
            rc = libc.syscall(ctypes.c_long(number), ctypes.c_long(1), ctypes.c_long(8), prog)
            out = 0 if rc >= 0 else (2 if ctypes.get_errno() == EBUSY else 3)
        finally:
            os._exit(out)
    _, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 2


def _build(policy: Policy, watch: bool = False, datagrams: bool = False, meta: bool = False) -> int:
    """The compiled filter for `policy`, as a libseccomp context the caller
    releases. Nothing is loaded. `watch`: send unix connects to a gate
    without naming hosts (see `load`). `datagrams`: refuse unix datagram
    sockets (see UNIX_KINDS); `linux.load` asks for it while a gate checks
    unix sockets on a kernel before Landlock ABI 9. `meta`: send the calls
    that change a file's mode, owner, times or attributes to the gate
    (METADATA)."""
    named = bool(policy.hosts())
    api = lib()
    ctx = api.seccomp_init(ALLOW)
    if not ctx:
        raise Failed("libseccomp could not create a filter context")
    try:
        # NO_NEW_PRIVS is mandatory for an unprivileged filter. libseccomp sets
        # it by default; we ask explicitly so the requirement is visible here
        # rather than inherited from a library default that could change.
        if api.seccomp_attr_set(ctx, NNP, 1) != 0:
            raise Failed("libseccomp refused to set NO_NEW_PRIVS")
        # Python has threads. Without TSYNC the filter binds to the calling
        # thread only and every other thread stays unconfined.
        if api.seccomp_attr_set(ctx, TSYNC, 1) != 0:
            raise Failed("libseccomp refused to synchronise the filter across threads")
        # Host mode: a notified connect() stays put while its thread is sent a
        # signal, instead of being restarted half-swapped
        # (SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, Linux 5.19). libseccomp
        # before 2.6 has no attribute for it and refuses the call; the gate
        # then answers the restarted call itself (FINDINGS.md, "half").
        if named or watch or meta:
            api.seccomp_attr_set(ctx, WAITKILL, 1)

        # On x86_64 a syscall number can carry the x32 bit. Adding the x32
        # architecture makes libseccomp emit each rule for that convention too,
        # instead of letting x32 numbers fall through to the default action.
        if os.uname().machine in ("x86_64", "amd64"):
            x32 = api.seccomp_arch_resolve_name(b"x32")
            if x32:
                api.seccomp_arch_add(ctx, x32)

        # A call through another architecture's convention (ia32's int 0x80
        # on x86_64) matches no rule written for this one. libseccomp's
        # default kills only the calling thread, which seccomp(2) warns "is
        # likely to leave the process in a permanently inconsistent and
        # possibly corrupt state"; kill the process, as every rule here does.
        if api.seccomp_attr_set(ctx, BADARCH, KILL) != 0:
            raise Failed("libseccomp refused to set the action for a foreign architecture")

        for name in SHUT:
            _rule(ctx, KILL, name)
        for name in MISSING:
            _rule(ctx, ERROR | ENOSYS, name)
        for name in SHARED:
            _rule(ctx, ERROR | EPERM, name)

        # clone3 takes its flags in a struct, and seccomp cannot follow a
        # pointer. Reporting it missing makes glibc fall back to clone, whose
        # flags are a plain register we can inspect. This is the same approach
        # container runtimes take.
        _rule(ctx, ERROR | ENOSYS, "clone3")
        for flag in NEW.values():
            _rule(ctx, KILL, "clone", [Arg(0, MASKED, flag, flag)])

        # Running a program straight out of a descriptor, with no path for an
        # allowlist to match. The flag is a plain register here, unlike clone3's
        # struct, so the one dangerous form is refused and ordinary execveat
        # keeps working. `memfd_create` itself stays open: making anonymous
        # memory is not the dangerous step, and shared-memory users need it.
        _rule(ctx, KILL, "execveat", [Arg(4, MASKED, EMPTY, EMPTY)])

        # Typing into the terminal: TIOCSTI pushes bytes into its input, which
        # the user's shell reads after the agent exits, and TIOCLINUX can do
        # the same on a virtual console. Landlock's device-ioctl right doesn't
        # cover the terminal the agent inherits. Refused as Flatpak refuses
        # them, on the low 32 bits only: the kernel ignores the rest of the
        # command, and a filter that compared all 64 was passed with high bits
        # set (CVE-2019-10063).
        for request in TERMINAL:
            _rule(ctx, ERROR | EPERM, "ioctl", [Arg(1, MASKED, LOW, request)])

        # Socket families outside what `net` describes, whatever `net` says.
        for domain in range(FAMILIES):
            if domain not in ALLOWED:
                _rule(ctx, ERROR | EPERM, "socket", [Arg(0, EQ, domain, 0)])
        _rule(ctx, ERROR | EPERM, "socket", [Arg(0, GE, FAMILIES, 0)])
        _rule(ctx, ERROR | EPERM, "socket", [Arg(0, EQ, NETLINK, 0), Arg(2, NE, ROUTE, 0)])

        if datagrams:
            # See UNIX_KINDS. Disjoint from every notify rule: those name the
            # IP families, whose low 32 bits are never AF_UNIX's.
            for name in ("socket", "socketpair"):
                for kind in range(KINDS + 1):
                    if kind not in UNIX_KINDS:
                        _rule(ctx, ERROR | EPERM, name,
                              [Arg(0, MASKED, LOW, UNIX), Arg(1, MASKED, KINDS, kind)])

        if policy.net is False:
            for domain in (INET, INET6):
                _rule(ctx, ERROR | EPERM, "socket", [Arg(0, EQ, domain, 0)])
            for name in WIRE:
                _rule(ctx, ERROR | EPERM, name)
        elif isinstance(policy.net, tuple) and not named:
            # Named ports: close the two routes around Landlock (see FASTOPEN).
            # Fast Open is refused outright. It is an optimisation every client
            # can do without, and its flag is a plain register, so the refusal
            # cannot be raced. An MPTCP socket gets the answer a kernel without
            # MPTCP gives, so clients fall back to plain TCP, which Landlock
            # checks.
            for name, arg in SENDS.items():
                _rule(ctx, ERROR | EPERM, name, [Arg(arg, MASKED, FASTOPEN, FASTOPEN)])
            # The protocol is an int, so only its low 32 bits reach the
            # kernel: compare those, or (1 << 32) | MPTCP walks past an EQ.
            for domain in (INET, INET6):
                _rule(ctx, ERROR | EPROTONOSUPPORT, "socket",
                      [Arg(0, EQ, domain, 0), Arg(2, MASKED, LOW, MPTCP)])
                # SCTP is a stream protocol Landlock's TCP port rules don't
                # cover: socket(INET, SOCK_STREAM, 132) reached any port, and so
                # does SOCK_SEQPACKET, SCTP by default (ares 2026-11-18,
                # finding 17). The answer a kernel without SCTP gives.
                _rule(ctx, ERROR | EPROTONOSUPPORT, "socket",
                      [Arg(0, EQ, domain, 0), Arg(2, MASKED, LOW, SCTP)])
                _rule(ctx, ERROR | EPROTONOSUPPORT, "socket",
                      [Arg(0, EQ, domain, 0), Arg(1, MASKED, KINDS, SEQPACKET)])
        elif named:
            # Host mode (5.3). Landlock handles TCP with no port allowed, so
            # a TCP connect the kernel runs is refused whatever its address;
            # these rules keep every other route shut and send the rest to
            # the gate. Measured: when a refusing rule and a notify rule both
            # match a call, the notify rule can win (FINDINGS.md, "Linux
            # gate primitives"). So every rule below that refuses is disjoint
            # from every rule that notifies.
            for name, arg in SENDS.items():
                _rule(ctx, ERROR | EPERM, name, [Arg(arg, MASKED, FASTOPEN, FASTOPEN)])
            for domain in (INET, INET6):
                for kind in range(KINDS + 1):
                    if kind != STREAM:
                        # To the gate, which refuses it (EPERM) and says so:
                        # glibc's resolver makes its UDP socket through an
                        # internal call no preloaded reporter sees, and a
                        # program that looks names up itself should hear why
                        # it can't (5.6). Registers only: nothing to race.
                        # Without a gate the kernel answers ENOSYS: refused.
                        _rule(ctx, NOTIFY, "socket",
                              [Arg(0, EQ, domain, 0), Arg(1, MASKED, KINDS, kind)])
                # The protocol as an allowlist of 0 and TCP. Compared whole:
                # a value with upper bits set is >= TCP + 1 and refused.
                for proto in range(1, TCP):
                    _rule(ctx, ERROR | EPROTONOSUPPORT, "socket",
                          [Arg(0, EQ, domain, 0), Arg(2, EQ, proto, 0)])
                _rule(ctx, ERROR | EPROTONOSUPPORT, "socket",
                      [Arg(0, EQ, domain, 0), Arg(2, GE, TCP + 1, 0)])
            # Every connect, of any family: the gate tells unix from TCP by
            # the socket, not by the address the agent wrote (5.3, layer 3).
            _rule(ctx, NOTIFY, "connect")
            # A send that names an address (an unconnected unix datagram
            # socket sending to a path never calls connect). A NULL address
            # never leaves the kernel. Disjoint from the Fast Open refusal.
            _rule(ctx, NOTIFY, "sendto", [Arg(4, NE, 0, 0), Arg(3, MASKED, FASTOPEN, 0)])

        if watch and not named:
            # Unix sockets before Landlock ABI 9, with the network off or
            # limited to ports: every connect, and every send naming an
            # address, goes to the gate, which applies host mode's unix rules
            # and lets IP sockets through to Landlock's port rules (guard,
            # mode "off" and "ports"). Fast Open is refused outright here as
            # in ports mode, so the send rule can require it clear and stay
            # disjoint from that refusal.
            if policy.net is False:
                for name, arg in SENDS.items():
                    _rule(ctx, ERROR | EPERM, name, [Arg(arg, MASKED, FASTOPEN, FASTOPEN)])
            _rule(ctx, NOTIFY, "connect")
            _rule(ctx, NOTIFY, "sendto", [Arg(4, NE, 0, 0), Arg(3, MASKED, FASTOPEN, 0)])

        if meta:
            for name in METADATA:
                _notify_call(ctx, name)
            for request in ATTRIBUTES:
                _rule(ctx, NOTIFY, "ioctl", [Arg(1, MASKED, LOW, request)])
            for request in REFUSED_IOCTLS:
                _rule(ctx, ERROR | EPERM, "ioctl", [Arg(1, MASKED, LOW, request)])
            for name in SETATTR:
                _late_rule(ctx, ERROR | EPERM, name)

        if policy.exec is False:
            for name in BIRTH:
                _rule(ctx, ERROR | EPERM, name)

    except BaseException:
        api.seccomp_release(ctx)
        raise
    return int(ctx)


def program(policy: Policy, watch: bool = False, datagrams: bool = False, meta: bool = False) -> bytes:
    """The BPF program `load` would install for `policy`, for inspection:
    what the filter answers is read from here in tests, including paths no
    kernel here can take (a foreign architecture)."""
    import tempfile

    api = lib()
    ctx = _build(policy, watch, datagrams, meta)
    try:
        with tempfile.TemporaryFile() as out:
            rc = api.seccomp_export_bpf(ctx, out.fileno())
            if rc != 0:
                raise Failed(f"libseccomp could not export the filter: error {-rc}")
            out.seek(0)
            return out.read()
    finally:
        api.seccomp_release(ctx)


def load(policy: Policy, watch: bool = False, datagrams: bool = False, meta: bool = False) -> int | None:
    """Compile and install the syscall filter for `policy`.

    One-way. Once loaded the filter applies to this process and every thread
    and child it has, and cannot be removed.

    Returns the notification descriptor when `net` names hosts, or with
    `watch` (unix sockets checked by a gate, before Landlock ABI 9): every
    `connect()` then waits for an answer on it, so it must be handed to the
    gate at once and this process's copy closed (5.2, step 5). Otherwise
    returns None. `datagrams`: refuse unix datagram sockets (UNIX_KINDS).
    `meta`: the metadata calls wait on the descriptor too.
    """
    named = bool(policy.hosts()) or watch or meta
    api = lib()
    if named:
        notify._lib()  # raises, naming the fix, before anything is loaded
    _missed.clear()
    ctx = _build(policy, watch, datagrams, meta)
    try:
        ctypes.set_errno(0)
        rc = api.seccomp_load(ctx)
        if rc != 0:
            # libseccomp's rc can come from one of its earlier feature
            # probes (measured: -EFAULT when the kernel said EBUSY); errno
            # holds the kernel's answer to the load itself.
            code = ctypes.get_errno() or -rc
            if named and code == EBUSY:
                raise Unsupported(BUSY + " Nothing past the filesystem rules was applied.")
            raise Failed(
                f"the kernel refused the syscall filter (error {code}). "
                "The process is NOT confined."
            )
        if _missed:
            _refuse(sorted(set(_missed)))
        if not named:
            return None
        fd = int(api.seccomp_notify_fd(ctx))
        if fd < 0:
            raise Failed(
                "the syscall filter loaded but gave no notification descriptor, so no "
                "connection could ever be answered. The network is closed; nothing reaches it."
            )
        return fd
    finally:
        api.seccomp_release(ctx)
