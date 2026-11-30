# SPDX-License-Identifier: Apache-2.0
"""The Linux gate's decisions: every trapped connect, answered without the race.

DESIGN-host-allowlisting.md 5.3, layer 3. In host mode the seccomp filter
sends each `connect()`, and each `sendto()` that names an address, to the
gate. `Guard` answers them from one loop:

| The gate sees                                         | It does                      |
|-------------------------------------------------------|------------------------------|
| a socket it installed earlier                         | `EISCONN`, as the kernel would |
| TCP to the proxy (127.0.0.1:P, [::1]:P, mapped)        | swap, answer 0               |
| TCP to an address the policy lists (IP, CIDR, localhost) | swap, wait for the proxy's verdict, answer it |
| TCP anywhere else                                     | `EACCES`                     |
| TCP `AF_UNSPEC` (a disconnect)                         | install a new unconnected socket, answer 0 |
| an IP socket other than TCP (UDP: a name lookup)       | `EPERM`, and say so          |
| unix connect, path in a write-granted folder, not refused | pinned swap                |
| unix path anywhere else, or on the refused list        | `EACCES`                     |
| unix `sendto` naming a path                            | `EACCES`                     |
| unix `AF_UNSPEC` or unnamed (stream, seqpacket)        | `EINVAL`, as the kernel would |
| unix abstract name, before Landlock ABI 9              | `EACCES`, and say so         |
| route netlink connect                                  | the kernel's answer (0, `EPERM`, `EINVAL`) |
| a send on any socket that names no socket file         | let it run                   |
| a metadata call (chmod, chown, utime ...) in a write grant | done by the gate, on what it checked |
| the same anywhere else                                | `EPERM`, naming `--write`    |
| anything unreadable or unknown                        | `EACCES` (fail closed)       |

A *swap* is the gate opening its own connection to the proxy, writing the
PROXY v2 header naming what the agent dialled, and installing that socket at
the agent's descriptor number (`notify.addfd`).

A *pinned swap* does the same for a unix socket: the gate opens the socket
file it checked with no symlink allowed on the way (`notify.pin`), checks
that object (a socket; not one of the refused sockets, by inode, so a hard
link under another name is refused too), connects a new socket of the
agent's type to it through `/proc/self/fd/N`, and installs that. The agent's
own call never runs, so neither a racing thread nor a folder swapped for a
symlink after the check reaches anything else (CVE-2026-79994's pattern;
FINDINGS.md, "Checking the eight decisions"). What it costs: the listener
sees the gate as the connecting process (same user), options set before
`connect` are lost, and a socket bound before connecting is refused (its
address would be lost).

**No connect is let run** while the gate checks socket files (before Landlock
ABI 9). The kernel reads a call's address, and finds its descriptor, again
when a call it was told to continue runs (seccomp_unotify(2)): whatever
another thread has written, or put at that descriptor number, by then is
what runs. Any connect could then be a connect to a socket file, which
nothing but the gate checks there. So the gate answers every connect itself,
from its own copy of the address, acting only on objects it made or checked:
if another thread changes the address, the only effect is which row applied,
and the proxy re-checks every claim. Only sends run, where no address can
reach a socket file (`_decide`). From ABI 9 the kernel checks what a
continued call reaches (Landlock's socket-file rule, abstract-socket scope and
zero TCP ports), so a nameless unix connect runs there. In ports mode the
gate connects the agent's own socket itself (`_ports`); where it can't take
a copy of it, it lets the call run as before (`hlyn probe` says so).

**Reduced mode**: when the gate may not read the agent's memory (Yama
`ptrace_scope` 2 or 3, or a child of `hlyn.on()` at 1), it still knows the
socket from its inode. TCP is swapped into the proxy with a header saying
"destination unknown", so proxy-aware clients work; unix is refused.

Nothing here parses anything but fixed-layout kernel structures and sockaddrs.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import ipaddress
import json
import os
import re
import select
import shlex
import socket
import stat
import struct
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from .. import hosts, lines
from ..hosts import Rule
from ..wire import header
from . import notify, seccomp

# `typing` itself costs a helper's start ~5 ms, and every use here is an
# annotation; mypy reads this flag as it reads typing's.
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Literal

__all__ = ["REFUSED", "Config", "Guard"]

# Unix sockets never reachable in host mode, whatever folders are granted:
# the program behind each acts for its caller on the network or the machine
# (5.3). Regexes over the path, checked as written and resolved.
# The resolvers: a lookup through nss-resolve goes to systemd-resolved over
# Varlink and never touches UDP port 53; nscd queries DNS for its caller
# (FINDINGS.md, gap 8.2). A refusal here is a name lookup, and says so.
RESOLVERS: tuple[str, ...] = (
    r"^/run/systemd/resolve/",
    r"^/(var/)?run/nscd/",
)
REFUSED: tuple[str, ...] = (
    *RESOLVERS,
    # The D-Bus buses: systemd-resolved answers lookups over D-Bus too.
    r"^/(var/)?run/dbus/system_bus_socket$",
    r"^/run/user/[^/]+/bus$",
    # Container runtimes: an agent that reaches one controls the machine.
    r"/(docker|containerd|podman|crio)[^/]*\.sock$",
)
_REFUSED = tuple(re.compile(pattern) for pattern in REFUSED)

# Where the refused sockets live on common Linux systems, for `granted`.
PLACES: tuple[str, ...] = (
    "/run/systemd/resolve/*",
    "/run/nscd/socket",
    "/var/run/nscd/socket",
    "/run/dbus/system_bus_socket",
    "/run/user/*/bus",
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/user/*/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/run/user/*/podman/podman.sock",
    "/run/crio/crio.sock",
    "~/.docker/run/docker.sock",
)


def granted(writes: tuple[str, ...] | bool) -> list[str]:
    """Refused sockets that exist here and sit under a write grant.

    The gate refuses these whatever the grants, race-free. Where no gate
    runs (ports or `net=False` on Linux 7.1+, whose Landlock allows every
    socket in a write-granted folder), a grant such as `--write /run` hands
    the program the resolver, D-Bus or a container runtime: `jail.reaches`
    warns.
    """
    import glob

    if not writes:
        return []
    roots = None if isinstance(writes, bool) else [os.path.realpath(item) for item in writes]
    out = []
    for place in PLACES:
        for found in glob.glob(os.path.expanduser(place)):
            real = os.path.realpath(found)
            try:
                if not stat.S_ISSOCK(os.stat(real).st_mode):
                    continue
            except OSError:
                continue  # gone since the glob
            if not any(pattern.search(item) for pattern in _REFUSED for item in (found, real)):
                continue
            if roots is None or any(real == root or real.startswith(root.rstrip("/") + "/")
                                    for root in roots):
                out.append(real)
    return sorted(set(out))

# The metadata calls (seccomp.METADATA), by what names the file: a path, a
# path under a directory descriptor (AT_FDCWD or a descriptor), or a
# descriptor. (kind, directory-descriptor argument, path or descriptor
# argument, flags argument or None.)
SHAPES: dict[str, tuple[str, int | None, int, int | None]] = {
    "chmod": ("path", None, 0, None),
    "fchmodat": ("at", 0, 1, None),
    "fchmodat2": ("at", 0, 1, 3),
    "fchmod": ("fd", None, 0, None),
    "chown": ("path", None, 0, None),
    "lchown": ("link", None, 0, None),
    "fchownat": ("at", 0, 1, 4),
    "fchown": ("fd", None, 0, None),
    "utime": ("path", None, 0, None),
    "utimes": ("path", None, 0, None),
    "futimesat": ("at", 0, 1, None),
    "utimensat": ("at", 0, 1, 3),
    "setxattr": ("path", None, 0, None),
    "lsetxattr": ("link", None, 0, None),
    "fsetxattr": ("fd", None, 0, None),
    "setxattrat": ("at", 0, 1, 2),
    "removexattr": ("path", None, 0, None),
    "lremovexattr": ("link", None, 0, None),
    "fremovexattr": ("fd", None, 0, None),
    "removexattrat": ("at", 0, 1, 2),
    "ioctl": ("fd", None, 0, None),  # only the requests in seccomp.ATTRIBUTES arrive
}
AT_FDCWD = -100
NOFOLLOW = 0x100  # AT_SYMLINK_NOFOLLOW
EMPTY = 0x1000  # AT_EMPTY_PATH
UTIME_NOW = (1 << 30) - 1
UTIME_OMIT = (1 << 30) - 2
PATH_MAX = 4096
NAME_MAX = 255  # XATTR_NAME_MAX
VALUE_MAX = 65536  # XATTR_SIZE_MAX

# MSG_FASTOPEN. The filter refuses it; the gate checks the register again.
FASTOPEN = 0x20000000

# How many installed sockets to remember before dropping closed ones.
REMEMBER = 4096

# How long past the proxy's connect timeout the gate waits for a verdict.
SLACK = 2.0

# How long the gate waits on a unix listener whose queue is full, for an
# agent socket that blocks (a non-blocking one gets EAGAIN at once). The
# gate answers everyone from one loop, so this is short.
QUEUED = 1.0

# How long the inodes of the refused sockets found here are trusted.
FRESH = 1.0

_LOOPBACK = (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1"))


@dataclass
class Config:
    """What the gate needs to know about the run. Sent by the sealed process
    with the notification descriptor, before any agent code runs.

    `port` is the proxy's port for this run; `rules` the policy's host
    entries; `writes` the folders granted for write (`True`: everything);
    `connect` the proxy's connect timeout; `reduced` forces reduced mode
    (tests, and a gate that knows it can't read).

    `mode` is what `net` is: `"hosts"` (all of the table above), or `"off"`
    and `"ports"`, where the gate only checks unix sockets, on kernels
    whose Landlock can't (before ABI 9): IP sockets go on to Landlock's port
    rules, and there is no proxy (`port` 0).

    `ports` are the TCP ports `net` names in ports mode, which the gate
    checks as Landlock would when it connects for the agent (`_ports`).

    `meta`: the gate also answers the calls that change a file's mode,
    owner, times or attributes, which Landlock has no right for: it does
    them only inside the `writes` folders (`_metadata`). Mode `"meta"` is a
    gate that does only that. `anchors` are those folders as (path, device,
    inode) when the policy checked them: the gate opens each once and does a
    call only on what lies beneath that very folder, so a folder replaced
    since (renamed over) is not honoured.

    `socket_check` is who checks a unix connect's socket file, as `hlyn
    probe` says it: `"gate"` before Landlock ABI 9 (Linux 7.1), `"kernel"`
    from it. Where it is the gate, nothing else would check a call the gate
    let run, so no connect runs (the module's docstring)."""

    port: int
    rules: tuple[Rule, ...]
    writes: tuple[str, ...] | Literal[True] = ()
    connect: float = 10.0
    reduced: bool = False
    mode: str = "hosts"
    socket_check: str = "gate"
    ports: tuple[int, ...] = ()
    meta: bool = False
    anchors: tuple[tuple[str, int, int], ...] = ()

    def dumps(self) -> bytes:
        return json.dumps({
            "port": self.port,
            "rules": [str(rule) for rule in self.rules],
            "writes": self.writes if self.writes is True else list(self.writes),
            "connect": self.connect,
            "reduced": self.reduced,
            "mode": self.mode,
            "socket_check": self.socket_check,
            "ports": list(self.ports),
            "meta": self.meta,
            "anchors": [list(item) for item in self.anchors],
        }).encode()

    @classmethod
    def loads(cls, data: bytes) -> Config:
        raw = json.loads(data)
        writes = raw.get("writes", [])
        return cls(
            port=int(raw["port"]),
            rules=tuple(hosts.parse(item) for item in raw["rules"]),
            writes=True if writes is True else tuple(str(item) for item in writes),
            connect=float(raw.get("connect", 10.0)),
            reduced=bool(raw.get("reduced", False)),
            mode=str(raw.get("mode", "hosts")),
            # Missing means the stricter answer: the gate checks.
            socket_check="kernel" if raw.get("socket_check") == "kernel" else "gate",
            ports=tuple(int(port) for port in raw.get("ports", [])),
            meta=bool(raw.get("meta", False)),
            anchors=tuple((str(a), int(b), int(c)) for a, b, c in raw.get("anchors", [])),
        )


CHMODS = ("chmod", "fchmod", "fchmodat", "fchmodat2")


@dataclass
class _Subject:
    """What a metadata call names, once checked: `real` is its path (for the
    report), `path` what the gate does the call on (`/proc/self/fd/N` of a
    pinned descriptor, or, for a link itself, its name under `parent`)."""

    real: str
    path: str
    parent: int | None = None


def _int(value: int) -> int:
    """An int argument as the kernel reads it: the low 32 bits, signed."""
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value & 0x80000000 else value


def _id(value: int) -> int:
    """A uid or gid argument: 0xFFFFFFFF is "leave it" (-1)."""
    return -1 if value == 0xFFFFFFFF else value


@dataclass
class _Wait:
    """A direct connection waiting for the proxy's verdict byte (5.3)."""

    call: notify.Call
    sock: socket.socket
    target: int
    cloexec: bool
    until: float
    shown: str


@dataclass
class _Dial:
    """A connect the gate is making on the agent's own socket, for a
    blocking socket: answered when the socket connects or fails (`_ports`)."""

    call: notify.Call
    sock: socket.socket
    until: float | None
    data: bytes
    ino: int


@dataclass
class Guard:
    """Answers the notifications on `fd` until every task using the filter
    has exited. `tell(event)` receives each denial (5.9); it must not block.
    """

    fd: int
    config: Config
    tell: Callable[[dict[str, object]], None] | None = None
    mine: set[int] = field(default_factory=set)
    owed: set[int] = field(default_factory=set)
    waits: dict[int, _Wait] = field(default_factory=dict)
    dialing: dict[int, _Dial] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.notice = notify.Notice(self.fd)
        self._poll: select.poll | None = None
        self.connect_nr = seccomp._nr("connect")
        self.sendto_nr = seccomp._nr("sendto")
        self.socket_nr = seccomp._nr("socket")
        self.served = 0
        # The metadata calls this architecture has, by number (the old
        # libseccomp names are found as the filter finds them).
        self.meta_calls: dict[int, str] = {}
        if self.config.meta:
            for name in seccomp.METADATA:
                nr = seccomp._nr(name)
                if nr == seccomp.BAD:
                    nr = seccomp.LATE.get(name, seccomp.BAD)
                if nr != seccomp.BAD:
                    self.meta_calls[nr] = name
            self.meta_calls[seccomp._nr("ioctl")] = "ioctl"
        writes = self.config.writes
        self.writes: tuple[str, ...] | Literal[True] = (
            True if writes is True else tuple(os.path.realpath(item) for item in writes)
        )
        self._refused: tuple[float, set[tuple[int, int]]] = (0.0, set())
        self.anchors: list[tuple[str, int]] = []
        if self.config.meta and self.writes is not True:
            self._anchor()

    # -- the loop ---------------------------------------------------------

    def serve(self, stop: Callable[[], bool] | None = None, wake: int | None = None) -> None:
        """Answer notifications until the descriptor hangs up (no task uses
        the filter any more: FINDINGS.md, POLLHUP on exit) or `stop()`
        returns True. `stop` is asked on every pass; `wake` is a descriptor
        that becomes readable when it is worth asking (a signal's wake-up
        pipe), drained here."""
        poll = self._poll = select.poll()
        poll.register(self.fd, select.POLLIN)
        for fd in self.waits:
            poll.register(fd, select.POLLIN)
        for fd in self.dialing:
            poll.register(fd, select.POLLOUT)
        if wake is not None:
            poll.register(wake, select.POLLIN)
        try:
            while True:
                if stop is not None and stop():
                    return
                for fd, event in poll.poll(self._next()):
                    if fd == wake:
                        with contextlib.suppress(OSError):
                            os.read(wake, 512)
                    elif fd in self.dialing:
                        self._dialed(fd)
                    elif fd != self.fd:
                        self._verdict(fd)
                    elif event & select.POLLIN:
                        self.step()
                    elif event & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                        self.finish()
                        return
                self._expire()
                if isinstance(self.tell, Reporter):
                    self.tell.flush()
        finally:
            self._poll = None
            if stop is None:
                # Done for good: nothing is left to answer.
                for pending in self.waits.values():
                    pending.sock.close()
                self.waits.clear()
                for dial in self.dialing.values():
                    dial.sock.close()
                self.dialing.clear()
                self.notice.close()

    def finish(self) -> None:
        """Nothing uses the filter any more: send the report what is owed."""
        if isinstance(self.tell, Reporter):
            self.tell.flush(final=True)

    def _next(self) -> int:
        """Milliseconds until the nearest deadline, at most 1 s."""
        deadlines = [pending.until for pending in self.waits.values()]
        deadlines += [dial.until for dial in self.dialing.values() if dial.until is not None]
        if not deadlines:
            return 1000
        return min(1000, max(0, int((min(deadlines) - time.monotonic()) * 1000)) + 1)

    def step(self) -> None:
        """Receive one notification and answer it (or start its verdict wait)."""
        call = notify.receive(self.notice)
        if call is None:
            return
        self.served += 1
        try:
            self._decide(call)
        except Exception as exc:  # noqa: BLE001 - whatever it was, this call is refused and the gate goes on
            # Anything unexpected while deciding: refuse this call and keep
            # serving. Its registers are the agent's to choose, and a gate
            # that stopped would leave the agent waiting on it forever, or
            # running on without it. A failed answer means the call has gone.
            with contextlib.suppress(OSError):
                notify.answer(self.notice, call, error=errno.EACCES)
            if not isinstance(exc, OSError):  # an OSError is the call or process going away
                self._event(call, "gate-error", type(exc).__name__, None)

    # -- deciding ---------------------------------------------------------

    def _decide(self, call: notify.Call) -> None:
        if call.nr in self.meta_calls:
            self._metadata(call, self.meta_calls[call.nr])
            return
        if call.nr == self.socket_nr:
            # Only IP sockets other than TCP come here (the filter): refuse,
            # and say what it was, from the registers alone.
            sort = call.args[1] & seccomp.KINDS
            names = {int(socket.SOCK_DGRAM): "UDP", int(socket.SOCK_RAW): "raw IP"}
            shown = names.get(sort, f"IP socket type {sort}")
            self._event(call, "udp", shown, None)
            self._no(call, errno.EPERM)
            return
        if call.nr == self.connect_nr:
            pointer, size = call.args[1], call.args[2]
        elif call.nr == self.sendto_nr:
            if call.args[3] & FASTOPEN:
                self._no(call, errno.EPERM)
                return
            pointer, size = call.args[4], call.args[5]
        else:
            # Only connect and sendto are trapped; anything else here is a
            # foreign ABI's number (x32). Refuse.
            self._no(call, errno.EACCES)
            return
        target = call.args[0] & 0xFFFFFFFF
        size &= 0xFFFFFFFF
        sending = call.nr == self.sendto_nr
        ino = notify.inode(call.pid, target)
        if ino is None:
            # Not a socket, or no such descriptor: the kernel's own answers,
            # given here so nothing runs (a thread could dup2 a socket in).
            exists = os.path.lexists(f"/proc/{call.pid}/fd/{target}")
            self._no(call, errno.ENOTSOCK if exists else errno.EBADF)
            return
        # What the socket is, by the kernel's own name for its protocol. The
        # /proc/PID/net tables miss an unbound netlink socket (measured).
        proto = notify.proto(call.pid, target)
        if proto is None or notify.inode(call.pid, target) != ino:
            self._no(call, errno.EACCES)  # gone, or replaced while being looked at
            return
        kind = "unix" if proto.startswith("UNIX") else "netlink" if proto == "NETLINK" else "ip"
        if kind == "ip" and self.config.mode != "hosts":
            if sending:
                self._go(call)  # see below: a send's address reaches no socket file
            elif self.config.mode == "off":
                # No IP socket can be made with the network off, so this one
                # came from outside: refused, as Landlock refuses TCP here.
                self._no(call, errno.EACCES)
            else:
                self._ports(call, target, ino, pointer, size)
            return
        if size >= 1 << 31:
            # An addrlen the kernel reads as a negative int, and refuses (finding 39).
            self._no(call, errno.EINVAL)
            return
        data = None if self.config.reduced else notify.read(call.pid, pointer, size)
        if not notify.valid(self.fd, call):
            return  # gone: the thread was interrupted or killed
        address = notify.sockaddr(data) if data is not None else None

        if sending and kind != "unix":
            # On every socket the agent can hold, a send's address reaches no
            # socket file, whatever is written there or put at the descriptor
            # by the time it runs: TCP ignores it (Fast Open is refused by
            # the filter), route netlink reaches only the kernel without
            # CAP_NET_ADMIN, a unix stream socket refuses it and a seqpacket
            # one ignores it, and while the gate checks socket files no unix
            # datagram socket can be made (seccomp.UNIX_KINDS). From Landlock
            # ABI 9 the kernel checks a datagram's path itself.
            self._go(call)
            return
        if kind == "netlink":
            self._netlink(call, data, size)
            return
        if kind == "unix":
            self._unix(call, address, data is None, target, ino)
            return

        # An IP socket: TCP, since the filter allows no other kind.
        if address is not None and address.family == socket.AF_UNSPEC:
            self._disconnect(call, target, ino, proto, size)
            return
        if ino in self.owed:
            # The gate installed this socket, then a signal interrupted the
            # call before its answer; this is the same connect, restarted
            # (FINDINGS.md, "half"). It is connected: answer what it asked.
            self.owed.discard(ino)
            self.mine.add(ino)
            notify.answer(self.notice, call, value=0)
            return
        if ino in self.mine:
            self._no(call, errno.EISCONN)
            return
        if data is None:
            # Reduced mode: the address can't be read. The proxy serves only
            # CONNECT and plain HTTP on this connection.
            self._swap(call, target, socket.AF_INET, header(), wait=False, shown="(unknown address)")
            return
        if address is None:
            self._no(call, errno.EFAULT if not data else errno.EINVAL)
            return
        if address.family not in (socket.AF_INET, socket.AF_INET6) or address.ip is None:
            self._no(call, errno.EAFNOSUPPORT)
            return

        ip = hosts.unwrap(address.ip)
        port = address.port or 0
        shown = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
        if ip in _LOOPBACK and port == self.config.port:
            self._swap(call, target, address.family, header(ip, port), wait=False, shown=shown)
            return
        if hosts.match(self.config.rules, port=port, address=ip) is not None:
            self._swap(call, target, address.family, header(ip, port), wait=True, shown=shown)
            return
        self._event(call, "dns" if port == 53 else "direct", shown, None if port == 53 else _flag(ip, port))
        self._no(call, errno.EACCES)

    def _unix(self, call: notify.Call, address: notify.Address | None, reduced: bool,
              target: int, ino: int) -> None:
        """Unix sockets: a path needs a write grant on its folder and must
        not be one of the refused sockets; the gate then connects the object
        it checked and swaps it in (the module's pinned swap). Reduced mode
        refuses them all. A connect that names no path never runs while the
        gate checks socket files (see `_nameless`)."""
        if reduced or address is None:
            self._event(call, "unix", "(unknown path)", None,
                        detail="reduced mode: the gate can't read addresses here")
            self._no(call, errno.EACCES)
            return
        if address.family == socket.AF_UNSPEC or (address.family == socket.AF_UNIX and address.path is None):
            self._nameless(call, address, ino)
            return
        if address.family != socket.AF_UNIX or address.path is None:
            self._no(call, errno.EINVAL)
            return
        path = address.path
        if not os.path.isabs(path):
            base = notify.cwd(call.pid)
            if base is None:
                self._no(call, errno.EACCES)
                return
            path = os.path.join(base, path)
        # No lexical `normpath` first: the kernel resolves `..` after links, so
        # `/granted/link/../sock` is another socket than `/granted/sock` (33).
        real = os.path.realpath(path)
        if any(pattern.search(item) for pattern in _REFUSED for item in (path, real)):
            if not os.path.lexists(real):
                # Nothing listens there (glibc tries nscd's socket on every
                # lookup, running or not): the kernel's own answer, without
                # running the call, and nothing to report.
                self._no(call, errno.ENOENT)
                return
            self._refuse(call, real)
            return
        if not self._granted(real):
            self._event(call, "unix", real, f"--write {shlex.quote(os.path.dirname(real) or '/')}")
            self._no(call, errno.EACCES)
            return
        if call.nr == self.sendto_nr:
            # The kernel would resolve the path again after this check. Only
            # a send on a connected socket is safe; glibc's syslog, Python's
            # SysLogHandler and the like connect first.
            self._event(call, "unix-send", real, "--net-any",
                        detail="a datagram sent to a path can't be checked race-free: "
                               "connect the socket first")
            self._no(call, errno.EACCES)
            return
        found = notify.unixsock(call.pid, ino)
        if found is None:
            self._no(call, errno.EACCES)
            return
        sort, bound = found
        if ino in self.mine and sort != socket.SOCK_DGRAM:
            self._no(call, errno.EISCONN)
            return
        if bound:
            self._event(call, "unix-bound", real, "--net-any",
                        detail="a socket bound before connecting would lose its address "
                               "when the gate connects it")
            self._no(call, errno.EACCES)
            return
        try:
            pinned = notify.pin(real)
        except OSError as exc:
            # ENOENT and the like: the kernel's own answer. ELOOP: a symlink
            # appeared in a path that had none a moment ago.
            self._no(call, errno.EACCES if exc.errno == errno.ELOOP else (exc.errno or errno.EACCES))
            return
        try:
            info = os.fstat(pinned)
            if not stat.S_ISSOCK(info.st_mode):
                self._no(call, errno.ECONNREFUSED)  # what connect(2) says for a file that isn't a socket
                return
            if (info.st_dev, info.st_ino) in self._sockets():
                self._refuse(call, real)
                return
            flags = notify.fdflags(call.pid, target) or 0
            sock = socket.socket(socket.AF_UNIX, sort)
            try:
                sock.settimeout(0 if flags & os.O_NONBLOCK else QUEUED)
                sock.connect(f"/proc/self/fd/{pinned}")
            except TimeoutError:
                sock.close()
                self._no(call, errno.EAGAIN)
                return
            except OSError as exc:
                sock.close()
                self._no(call, exc.errno or errno.ECONNREFUSED)
                return
            self._install(call, sock, target, bool(flags & os.O_CLOEXEC), flags)
        finally:
            os.close(pinned)

    def _nameless(self, call: notify.Call, address: notify.Address, ino: int) -> None:
        """A unix connect or send that names no socket file: `AF_UNSPEC`, an
        unnamed address, or an abstract name.

        A send runs (see `_decide`). A connect is answered here while the
        gate checks socket files: a call let run is read again when it runs,
        and could name a socket file by then, which nothing else checks
        before Landlock ABI 9. The kernel's answer is fixed for most: a
        stream or seqpacket socket refuses `AF_UNSPEC` and an unnamed
        address with `EINVAL` (`unix_validate_addr`), and while the gate
        checks socket files no datagram socket can be made. An abstract name
        is refused: the gate can't connect one for the agent, since
        Landlock's abstract-socket scope applies to whoever connects, and
        the gate is outside the agent's domain. From ABI 9 each runs: the
        kernel then checks a socket file itself, and the scope an abstract
        name."""
        sending = call.nr == self.sendto_nr
        if sending or self.config.socket_check == "kernel":
            if address.family == socket.AF_UNSPEC and not sending:
                self.mine.discard(ino)  # a datagram socket's disconnect
            self._go(call)
            return
        if address.abstract is None:
            found = notify.unixsock(call.pid, ino)
            if found is not None and found[0] != socket.SOCK_DGRAM:
                self._no(call, errno.EINVAL)
                return
            # A datagram socket, which only a process outside can have
            # handed in here, or one no longer listed: refused.
            self._no(call, errno.EACCES)
            return
        shown = "@" + address.abstract.split(b"\0", 1)[0][:100].decode("utf-8", "replace")
        self._event(call, "unix-abstract", shown, "--net-any",
                    detail="a local socket named without a file can't be checked race-free before "
                           "Linux 7.1: name a socket file instead")
        self._no(call, errno.EACCES)

    def _netlink(self, call: notify.Call, data: bytes | None, size: int) -> None:
        """A route netlink connect, answered as the kernel answers it
        (`netlink_connect`), so it never runs. Naming the kernel, or
        `AF_UNSPEC` (which names it again), changes nothing a send can reach
        and is answered 0. Naming another socket or a group needs
        CAP_NET_ADMIN, and is refused as it is without it: the gate can't set
        a destination on the agent's socket without running the call. The
        one thing lost: the kernel binds an unbound socket here, which its
        first send then does instead."""
        if data is None:
            self._no(call, errno.EPERM)  # reduced mode: the address can't be read
            return
        if size >= 1 << 31 or size > notify.MOST or size < 2:
            self._no(call, errno.EINVAL)
            return
        if len(data) < size:
            self._no(call, errno.EFAULT)  # not all of it readable: the kernel's copy fails
            return
        (family,) = struct.unpack_from("=H", data)
        if family == socket.AF_UNSPEC:
            notify.answer(self.notice, call, value=0)
            return
        if family != seccomp.NETLINK or size < 12:
            self._no(call, errno.EINVAL)
            return
        portid, groups = struct.unpack_from("=II", data, 4)
        if portid or groups:
            self._no(call, errno.EPERM)
            return
        notify.answer(self.notice, call, value=0)

    def _disconnect(self, call: notify.Call, target: int, ino: int, proto: str, size: int) -> None:
        """A TCP `AF_UNSPEC` connect, which disconnects the socket. The gate
        does it without running the call: it installs a new, unconnected
        socket of the same family at the agent's descriptor, as it installs
        a connection. Every TCP connection here was installed by the gate
        (`mine`); any other TCP socket is unconnected, which a disconnect
        leaves as it is. As with any swap, options set on the old socket are
        lost. Landlock refuses an `AF_UNSPEC` shorter than a `sockaddr_in`
        (security/landlock/net.c), so the gate does too."""
        if size < 16:
            self._no(call, errno.EINVAL)
            return
        if ino not in self.mine and ino not in self.owed:
            notify.answer(self.notice, call, value=0)
            return
        self.mine.discard(ino)
        self.owed.discard(ino)
        family = socket.AF_INET6 if proto.endswith("v6") else socket.AF_INET
        flags = notify.fdflags(call.pid, target) or 0
        self._install(call, socket.socket(family, socket.SOCK_STREAM), target,
                      bool(flags & os.O_CLOEXEC), flags, remember=False)

    def _ports(self, call: notify.Call, target: int, ino: int, pointer: int, size: int) -> None:
        """Ports mode before Landlock ABI 9: an IP connect, which Landlock
        would check when it runs, but which can't be let run (the module's
        docstring). The gate makes it itself, on the agent's own socket:
        it takes a copy of the descriptor (`notify.grab`, pidfd_getfd(2)),
        checks that copy is the socket it looked at, checks the port against
        `net` as Landlock does (`_landlock`), and connects the copy with its
        own copy of the address. The agent's socket is then connected, with
        its options, bound address and flags as they were.

        Landlock can't check the gate's connect: the gate is outside the
        agent's domain, and confining the gate would also take away the
        access it reads the agent with (Landlock limits ptrace across
        domains). Where the copy can't be had -- Docker's default seccomp
        profile refuses pidfd_getfd without CAP_SYS_PTRACE, and Yama or a
        successor gate may refuse it -- or the address can't be read, the
        call is let run as before, and Landlock checks its port."""
        data = None if self.config.reduced else notify.read(call.pid, pointer, size)
        if not notify.valid(self.fd, call):
            return  # gone: the thread was interrupted or killed
        if data is None:
            self._go(call)
            return
        if size >= 1 << 31 or size > notify.MOST:
            self._no(call, errno.EINVAL)  # the kernel refuses it before any check
            return
        if len(data) < size:
            self._no(call, errno.EFAULT)
            return
        try:
            copy = notify.grab(call.pid, target)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                self._no(call, errno.EBADF)  # closed since it was looked at
            elif exc.errno != errno.ESRCH:
                self._go(call)  # no copy to be had here: as before (see above)
            return
        try:
            sock = socket.socket(fileno=copy)
        except OSError:
            # Not a socket any more (another descriptor put there since it was
            # looked at): refused, and the copy closed, never kept (finding 28).
            os.close(copy)
            self._no(call, errno.EACCES)
            return
        kept = False
        try:
            if os.fstat(copy).st_ino != ino or sock.family not in (socket.AF_INET, socket.AF_INET6):
                # Replaced while being looked at, or not an IP socket after
                # all: what was classified can have been another socket put
                # there and taken away again. What decides is the copy the
                # gate holds, the object it would act on.
                self._no(call, errno.EACCES)
                return
            code = _landlock(sock, data, size, self.config.ports)
            if code:
                self._no(call, code)
                return
            flags = fcntl.fcntl(copy, fcntl.F_GETFL)
            blocking = not flags & os.O_NONBLOCK
            if blocking:
                # The status flags belong to the open file, which the agent
                # shares: non-blocking only for this one call. Another of the
                # agent's threads using this socket in that moment would see
                # it non-blocking (a narrow cost; there is no per-call flag).
                fcntl.fcntl(copy, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            try:
                code = _connect(copy, data, size)
            finally:
                if blocking:
                    fcntl.fcntl(copy, fcntl.F_SETFL, flags)
            if blocking and code in (errno.EINPROGRESS, errno.EALREADY):
                # Answered when the connect finishes (`_dialed`), or at the
                # socket's send timeout, as the kernel would.
                timeout = struct.unpack("=qq", sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, 16))
                wait = timeout[0] + timeout[1] / 1e6
                self._stale(ino)
                until = time.monotonic() + wait if wait else None
                self.dialing[copy] = _Dial(call, sock, until, data[:size], ino)
                if self._poll is not None:
                    self._poll.register(copy, select.POLLOUT)
                kept = True
                return
            self._reply(call, code)
        finally:
            if not kept:
                sock.close()

    def _refuse(self, call: notify.Call, real: str) -> None:
        self._event(call, "unix", real, "--net-any",
                    detail="never allowed unless the network is open: "
                           "the program behind it acts for its caller")
        self._no(call, errno.EACCES)

    def _sockets(self) -> set[tuple[int, int]]:
        """The refused sockets that exist here, by (device, inode), found
        again at most once per `FRESH` seconds (a daemon restart makes a new
        one)."""
        when, found = self._refused
        now = time.monotonic()
        if now - when < FRESH:
            return found
        import glob

        found = set()
        for place in PLACES:
            for item in glob.glob(os.path.expanduser(place)):
                with contextlib.suppress(OSError):
                    info = os.stat(item)
                    if stat.S_ISSOCK(info.st_mode):
                        found.add((info.st_dev, info.st_ino))
        self._refused = (now, found)
        return found

    def _granted(self, real: str) -> bool:
        if self.writes is True:
            return True
        return any(real == item or real.startswith(item.rstrip("/") + "/") for item in self.writes)


    # -- metadata calls -----------------------------------------------------

    def _anchor(self) -> None:
        """Open each write grant once, with no link on the way, and keep it only if it is
        still what the policy checked. Later calls are resolved beneath these descriptors."""
        recorded = {path: (dev, ino) for path, dev, ino in self.config.anchors}
        for path in self.writes:  # type: ignore[union-attr]
            try:
                fd = notify.pin(path)
                info = os.fstat(fd)
            except OSError:
                continue  # gone, or a link now: not honoured
            if recorded.get(path, (info.st_dev, info.st_ino)) != (info.st_dev, info.st_ino):
                os.close(fd)  # replaced since it was checked: not honoured
                continue
            self.anchors.append((path, fd))

    def _root(self, real: str) -> tuple[int, str] | None:
        """The grant `real` lies in (the deepest) as (its descriptor, `real` relative to it)."""
        best: tuple[str, int] | None = None
        for path, fd in self.anchors:
            inside = real == path or real.startswith(path.rstrip("/") + "/")
            if inside and (best is None or len(path) > len(best[0])):
                best = (path, fd)
        if best is None:
            return None
        return best[1], os.path.relpath(real, best[0])

    @staticmethod
    def _beneath(root: tuple[int, str]) -> int:
        """An `O_PATH` descriptor for the file at `root`'s relative path, opened inside the
        grant's own descriptor. The caller closes it."""
        fd, rel = root
        if rel == ".":
            return os.dup(fd)
        return notify.pin(rel, under=fd, beneath=True)

    def _metadata(self, call: notify.Call, name: str) -> None:
        """A call that changes a file's mode, owner, times or attributes.
        Landlock has no right for these, so a confined program could change
        any file it can see. Done here instead, and only inside a write
        grant: the gate works out which object the call names, checks that
        object's path against the grants, and does the call itself on the
        object it checked, through a descriptor it holds. The agent's own
        call never runs, so a path swapped for a link, or a descriptor
        replaced, after the check reaches nothing else. Anything outside
        the grants is `EPERM`, as the kernel refuses a change it does not
        allow; anything the gate cannot read or check is refused too.

        What changes: the call is done by the gate, which has the agent's
        user, not its Landlock domain, and, for a root run, no more of
        root's capabilities than the command (caps.py: SYS_PTRACE, which it
        needs to read the call, and what --root gives back), so what the
        agent could not do itself it still cannot (the grant is checked
        first). A file
        reached by a path outside the grants but also by a hard link inside
        one is changed through the link only (`hlyn show` warns about
        those)."""
        kind, dirarg, subject, flagarg = SHAPES[name]
        args = call.args
        flags = args[flagarg] & 0xFFFFFFFF if flagarg is not None else 0
        held: list[int] = []
        try:
            where = self._subject(call, name, kind, dirarg, subject, flags, held)
            if isinstance(where, int):
                self._no(call, where)
                return
            code = self._change(call, name, where)
            if code is not None:
                self._no(call, code)
        finally:
            for fd in held:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _subject(self, call: notify.Call, name: str, kind: str, dirarg: int | None, subject: int,
                 flags: int, held: list[int]) -> _Subject | int:
        """The object a metadata call names, checked against the write
        grants: a `_Subject`, or the errno to answer. Descriptors opened on
        the way are appended to `held`, which the caller closes."""
        args = call.args
        refuse = errno.EPERM
        empty = False
        if kind == "fd":
            number = _int(args[subject])
            return self._by_descriptor(call, name, number, held)
        if kind == "link":
            flags |= NOFOLLOW
        if flags & ~(NOFOLLOW | EMPTY):
            return errno.EINVAL
        if self.config.reduced:
            self._event(call, "meta", "(unknown path)", None,
                        detail="reduced mode: the gate can't read paths here")
            return refuse
        pointer = args[subject]
        base = _int(args[dirarg]) if dirarg is not None else AT_FDCWD
        if pointer & notify.UNTAG == 0:
            # utimensat and futimesat name the descriptor alone when the path is NULL.
            if name in ("utimensat", "futimesat") and base != AT_FDCWD:
                return self._by_descriptor(call, name, base, held)
            return errno.EFAULT
        try:
            raw = notify.text(call.pid, pointer, PATH_MAX - 1)
        except OverflowError:
            return errno.ENAMETOOLONG
        if raw is None or not notify.valid(self.fd, call):
            return errno.EFAULT
        text = os.fsdecode(raw)
        if not text:
            empty = bool(flags & EMPTY) and name in ("fchownat", "fchmodat2", "setxattrat", "removexattrat")
            if not empty:
                return errno.ENOENT
            return self._by_descriptor(call, name, base, held) if base != AT_FDCWD else \
                self._by_path(call, name, ".", base, False, held)
        return self._by_path(call, name, text, base, not flags & NOFOLLOW, held)

    def _by_path(self, call: notify.Call, name: str, text: str, base: int, follow: bool,
                 held: list[int]) -> _Subject | int:
        if not os.path.isabs(text):
            folder = notify.cwd(call.pid) if base == AT_FDCWD else self._folder(call.pid, base)
            if folder is None:
                return errno.EBADF if base != AT_FDCWD else errno.EACCES
            text = os.path.join(folder, text)
        leaf = os.path.basename(text)
        link = None
        if not follow and leaf not in ("", ".", ".."):
            candidate = os.path.join(os.path.realpath(os.path.dirname(text) or "."), leaf)
            if os.path.islink(candidate):
                link = candidate
        real = link or os.path.realpath(text)
        root = self._root(real)
        if root is None:
            return self._outside(call, name, real)
        try:
            if link is None:
                fd = self._beneath(root)
                held.append(fd)
                return _Subject(real, f"/proc/self/fd/{fd}")
            where = self._root(os.path.dirname(link))
            if where is None:
                return self._outside(call, name, real)
            parent = self._beneath(where)
            held.append(parent)
            return _Subject(real, os.path.basename(link), parent)
        except OSError as exc:
            # ENOENT and the like are the kernel's own answers. ELOOP: a link
            # appeared where there was none a moment ago: refused.
            return errno.EACCES if exc.errno == errno.ELOOP else (exc.errno or errno.EACCES)

    def _by_descriptor(self, call: notify.Call, name: str, number: int, held: list[int]) -> _Subject | int:
        """The very file the agent's descriptor `number` refers to, checked
        by the path it was opened by."""
        fd = notify.hold(call.pid, number)
        if fd is None:
            return errno.EBADF
        held.append(fd)
        try:
            real = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return errno.EACCES
        if not notify.valid(self.fd, call):
            return errno.EACCES
        if not real.startswith("/") or real.endswith(" (deleted)"):
            # A pipe, a socket, or a file with no name left to check.
            self._event(call, "meta", real, None,
                        detail="a file with no path the gate can check")
            return errno.EPERM
        root = self._root(real)
        if root is None:
            return self._outside(call, name, real)
        try:
            check = self._beneath(root)
        except OSError:
            return errno.EPERM
        try:
            here, there = os.fstat(fd), os.fstat(check)
        finally:
            os.close(check)
        if (here.st_dev, here.st_ino) != (there.st_dev, there.st_ino):
            # The name it was opened by no longer leads to this file inside the grant.
            self._event(call, "meta", real, None, detail="the file is not where its name says")
            return errno.EPERM
        return _Subject(real, f"/proc/self/fd/{fd}")

    @staticmethod
    def _folder(pid: int, number: int) -> str | None:
        """The folder a directory descriptor of thread `pid` is open on."""
        try:
            folder = os.readlink(f"/proc/{pid}/fd/{number}")
        except OSError:
            return None
        return folder if folder.startswith("/") and not folder.endswith(" (deleted)") else None

    def _outside(self, call: notify.Call, name: str, real: str) -> int:
        self._event(call, "meta", real, f"--write {shlex.quote(os.path.dirname(real) or '/')}",
                    detail=f"{name} changes a file's mode, owner, times or attributes")
        return errno.EPERM

    def _change(self, call: notify.Call, name: str, where: _Subject) -> int | None:
        """Do the call on `where`: None once it is answered here (0 on
        success), or the errno to answer."""
        args = call.args

        def word(i: int) -> int:
            return args[i] & 0xFFFFFFFF  # an int argument: the half the kernel reads

        # Last check before anything changes: everything read from /proc on the
        # way (the path, its folder, a descriptor) belongs to this call only
        # while it waits. A call gone since then changes nothing (finding 32).
        if not notify.valid(self.fd, call):
            return None
        try:
            if name == "ioctl":
                return self._attributes(call, where)
            if name in CHMODS:
                mode = word(1 if name in ("chmod", "fchmod") else 2)
                if where.parent is not None:
                    return errno.EOPNOTSUPP  # fchmodat2 on a link: the kernel's answer
                # No set-ID file is left behind (HL-104): set-user-ID never (the
                # seal's filter refuses it first), set-group-ID only on a folder,
                # which is ordinary group sharing; the filter can't tell the two.
                if mode & 0o4000 or (mode & 0o2000 and not stat.S_ISDIR(os.stat(where.path).st_mode)):
                    return errno.EPERM
                os.chmod(where.path, mode & 0o7777)
            elif "chown" in name:
                first = 1 if name in ("chown", "lchown", "fchown") else 2
                uid, gid = (_id(word(first)), _id(word(first + 1)))
                if where.parent is not None:
                    os.chown(where.path, uid, gid, dir_fd=where.parent, follow_symlinks=False)
                else:
                    os.chown(where.path, uid, gid)
            elif name.startswith(("utime", "futimesat")):
                times = self._times(call, name)
                if isinstance(times, int):
                    return times
                self._set_times(where, times)
            elif "xattr" in name:
                return self._attribute(call, name, where)
            else:
                return errno.ENOSYS
        except OSError as exc:
            if exc.errno == errno.EPERM:
                self._without(call, name, where)
            return exc.errno or errno.EIO
        if not notify.valid(self.fd, call):
            return None  # the thread went: nothing waits for the answer
        notify.answer(self.notice, call, value=0)
        return None

    def _without(self, call: notify.Call, name: str, where: _Subject) -> None:
        """A change the kernel refused for want of a capability hlyn took
        away (caps.taken: root's, HL-104, or an ordinary user's, HL-111):
        said, naming --root owners, which
        gives back both: giving a file away needs chown, changing the mode or
        times of a file root no longer owns fowner (tar -x keeping owners
        needs both, measured)."""
        if "chown" in name:
            need = "chown"
        elif name in CHMODS or name.startswith(("utime", "futimesat")):
            need = "fowner"
        else:
            return
        from .. import caps

        if caps.NAMES.index(need) not in caps.taken or caps.NAMES.index(need) in caps.effective():
            return
        self._event(call, "meta-root", where.real, "--root owners",
                    detail=f"{name} needs {need}, which hlyn took from the command")

    def _attributes(self, call: notify.Call, where: _Subject) -> int | None:
        """The ioctls that set a file's attributes (chattr's flags, extended
        flags, the inode's generation), done on the file the gate holds: a
        regular file or a folder, reopened through the held descriptor. The
        value is read from the agent's memory once and used as read."""
        request = call.args[1] & 0xFFFFFFFF
        size = 28 if request == 0x401C5820 else 8  # struct fsxattr, or a long
        data = notify.whole(call.pid, call.args[2], size)
        if data is None:
            return errno.EFAULT
        try:
            held = os.open(where.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
        except OSError as exc:
            return exc.errno or errno.EACCES
        try:
            if not (stat.S_ISREG(os.fstat(held).st_mode) or stat.S_ISDIR(os.fstat(held).st_mode)):
                return errno.EPERM  # a device or pipe: the gate does not open those
            if not notify.valid(self.fd, call):
                return None
            fcntl.ioctl(held, request, data)
        except OSError as exc:
            return exc.errno or errno.EIO
        finally:
            os.close(held)
        notify.answer(self.notice, call, value=0)
        return None

    def _times(self, call: notify.Call, name: str) -> tuple[int | None, int | None] | int:
        """The (access, modification) times a utime-family call asks for, in
        nanoseconds: None for "now", -1 for "leave it" (`UTIME_OMIT`). Or
        the errno."""
        args = call.args
        pointer = args[2 if name in ("utimensat", "futimesat") else 1]
        if pointer & notify.UNTAG == 0:
            return (None, None)
        if name == "utime":
            data = notify.whole(call.pid, pointer, 16)
            if data is None:
                return errno.EFAULT
            a, m = struct.unpack("=qq", data)
            return (a * 10**9, m * 10**9)
        data = notify.whole(call.pid, pointer, 32)
        if data is None:
            return errno.EFAULT
        first, second, third, fourth = struct.unpack("=qqqq", data)
        if name == "utimensat":
            out: list[int | None] = []
            for seconds, nanos in ((first, second), (third, fourth)):
                if nanos == UTIME_NOW:
                    out.append(None)
                elif nanos == UTIME_OMIT:
                    out.append(-1)
                elif 0 <= nanos < 10**9:
                    out.append(seconds * 10**9 + nanos)
                else:
                    return errno.EINVAL
            return (out[0], out[1])
        if not (0 <= second < 10**6 and 0 <= fourth < 10**6):
            return errno.EINVAL
        return (first * 10**9 + second * 1000, third * 10**9 + fourth * 1000)

    @staticmethod
    def _set_times(where: _Subject, times: tuple[int | None, int | None]) -> None:
        access, modified = times
        follow = where.parent is None
        extra: dict[str, object] = {} if follow else {"dir_fd": where.parent, "follow_symlinks": False}
        if access is None and modified is None:
            os.utime(where.path, None, **extra)  # type: ignore[arg-type]
            return
        if access is None or modified is None or access == -1 or modified == -1:
            now = time.time_ns()
            current = os.stat(where.path, **extra)  # type: ignore[arg-type]
            access = current.st_atime_ns if access == -1 else now if access is None else access
            modified = current.st_mtime_ns if modified == -1 else now if modified is None else modified
        os.utime(where.path, ns=(access, modified), **extra)  # type: ignore[arg-type]

    def _attribute(self, call: notify.Call, name: str, where: _Subject) -> int | None:
        """setxattr or removexattr, on a file (not a link: the kernel allows
        no user attribute on one, and answers `EPERM`)."""
        args = call.args
        at = name.endswith("at")
        first = 3 if at else 1  # where the attribute's name is
        if where.parent is not None:
            return errno.EPERM
        try:
            raw = notify.text(call.pid, args[first], NAME_MAX)
        except OverflowError:
            return errno.ERANGE
        if raw is None or not raw:
            return errno.EFAULT if raw is None else errno.ERANGE
        attribute = raw
        if name.startswith(("remove", "fremove", "lremove")):
            if not notify.valid(self.fd, call):
                return None
            os.removexattr(where.path, attribute)
            notify.answer(self.notice, call, value=0)
            return None
        if at:
            # setxattrat's value, size and flags are in a struct the agent points to.
            if (args[5] & 0xFFFFFFFF) < 16:
                return errno.EINVAL
            block = notify.whole(call.pid, args[4], 16)
            if block is None:
                return errno.EFAULT
            pointer, size, kind = struct.unpack("=QII", block)
        else:
            pointer, size, kind = args[2], args[3], args[4] & 0xFFFFFFFF
        if size > VALUE_MAX:
            return errno.E2BIG
        value = notify.whole(call.pid, pointer, size) if size else b""
        if value is None:
            return errno.EFAULT
        if not notify.valid(self.fd, call):
            return None
        os.setxattr(where.path, attribute, value, kind)
        notify.answer(self.notice, call, value=0)
        return None

    # -- answering --------------------------------------------------------

    def _no(self, call: notify.Call, code: int) -> None:
        notify.answer(self.notice, call, error=code)

    def _reply(self, call: notify.Call, code: int) -> None:
        """Answer 0, or fail with errno `code`."""
        if code:
            self._no(call, code)
        else:
            notify.answer(self.notice, call, value=0)

    def _go(self, call: notify.Call) -> None:
        notify.answer(self.notice, call, go=True)

    def _swap(
        self, call: notify.Call, target: int, family: int, head: bytes, *, wait: bool, shown: str
    ) -> None:
        """Connect to the proxy, write `head`, and install the connection at
        the agent's descriptor. With `wait`, first wait for the proxy's
        verdict on the real destination (5.3); the call stays blocked."""
        flags = notify.fdflags(call.pid, target) or 0
        try:
            sock = self._dial(family)
            sock.sendall(head)
        except OSError:
            # The proxy is gone: the network fails closed, never open.
            self._event(call, "proxy-gone", shown, None)
            self._no(call, errno.ECONNREFUSED)
            return
        cloexec = bool(flags & os.O_CLOEXEC)
        if wait:
            sock.setblocking(False)
            self.waits[sock.fileno()] = _Wait(call, sock, target, cloexec,
                                              time.monotonic() + self.config.connect + SLACK, shown)
            if self._poll is not None:
                self._poll.register(sock.fileno(), select.POLLIN)
            return
        self._install(call, sock, target, cloexec, flags)

    def _dial(self, family: int) -> socket.socket:
        """A connection to the proxy, of the agent's socket family so the
        agent's own calls on it (getpeername) answer in the form it expects."""
        port = self.config.port
        if family == socket.AF_INET6:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            try:
                sock.connect(("::1", port))
            except OSError:
                sock.close()
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                sock.connect(("::ffff:127.0.0.1", port))
            return sock
        return socket.create_connection(("127.0.0.1", port))

    def _install(
        self, call: notify.Call, sock: socket.socket, target: int, cloexec: bool, flags: int,
        remember: bool = True,
    ) -> None:
        """Install `sock` at the agent's descriptor `target` and answer 0.
        `remember`: it is a connection (a second connect is `EISCONN`)."""
        try:
            if flags & os.O_NONBLOCK:
                # Status flags belong to the open file, which the agent now
                # shares: its non-blocking socket stays non-blocking.
                sock.setblocking(False)
            else:
                sock.setblocking(True)
            ino = os.fstat(sock.fileno()).st_ino
            try:
                notify.addfd(self.fd, call, sock.fileno(), target, cloexec)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.EINTR):
                    return  # interrupted or killed before the install: nothing installed
                # Any other failure (EBADF: `target` past the agent's limit on
                # open files; EMFILE, ENOMEM, EBUSY) left the call waiting for
                # ever: it is answered, and said (finding 38).
                self._no(call, errno.ECONNREFUSED)
                self._event(call, "gate-error", f"addfd: {exc.strerror or exc}", None)
                return
            if not notify.answer(self.notice, call, value=0):
                # Installed, then interrupted before the answer: the call
                # restarts on a socket that is already connected (or, for a
                # disconnect, on one the restart finds unconnected).
                if remember:
                    self.owed.add(ino)
            elif remember:
                self._remember(ino, call.pid)
        finally:
            sock.close()

    def _remember(self, ino: int, pid: int) -> None:
        self.mine.add(ino)
        if len(self.mine) > REMEMBER:
            live = notify.tcp(pid) | notify.unix(pid)
            self.mine &= live
            self.owed &= live

    def _forget(self, fd: int) -> None:
        if self._poll is not None:
            with contextlib.suppress(KeyError, ValueError):
                self._poll.unregister(fd)

    def _verdict(self, fd: int) -> None:
        pending = self.waits.pop(fd, None)
        self._forget(fd)
        if pending is None:
            return
        try:
            byte = pending.sock.recv(1)
        except OSError:
            byte = b""
        if byte == b"\x00":
            flags = notify.fdflags(pending.call.pid, pending.target) or 0
            self._install(pending.call, pending.sock, pending.target, pending.cloexec, flags)
            return
        pending.sock.close()
        code = byte[0] if byte else errno.ECONNREFUSED
        with contextlib.suppress(OSError):
            self._no(pending.call, code)

    def _expire(self) -> None:
        now = time.monotonic()
        for fd, pending in list(self.waits.items()):
            if pending.until <= now:
                del self.waits[fd]
                self._forget(fd)
                pending.sock.close()
                with contextlib.suppress(OSError):
                    self._no(pending.call, errno.ETIMEDOUT)
        for fd, dial in list(self.dialing.items()):
            if dial.until is not None and dial.until <= now:
                # The socket's send timeout passed: a blocking connect's
                # answer then, as the kernel gives it (`__inet_stream_connect`).
                del self.dialing[fd]
                self._forget(fd)
                dial.sock.close()
                with contextlib.suppress(OSError):
                    self._no(dial.call, errno.EINPROGRESS)
            elif not notify.valid(self.fd, dial.call):
                # The thread was interrupted or killed: its call is gone, and
                # the gate's copy of the socket shouldn't keep it alive.
                del self.dialing[fd]
                self._forget(fd)
                dial.sock.close()

    def _stale(self, ino: int) -> None:
        """Drop waits on socket `ino` whose call has gone: a signal restarts
        an interrupted connect as a new call, which waits on its own."""
        for fd, dial in list(self.dialing.items()):
            if dial.ino == ino and not notify.valid(self.fd, dial.call):
                del self.dialing[fd]
                self._forget(fd)
                dial.sock.close()

    def _dialed(self, fd: int) -> None:
        """A connect the gate made for a blocking socket has finished (or
        failed). The gate connects once more, as the kernel's blocking
        connect does after its wait (`__inet_stream_connect`): that answers
        0 or the connect's error, and leaves the socket connected, or
        unconnected, as the agent's own blocking call would have. Without
        it the socket stays "connecting", and the agent's next connect is
        answered 0 instead of `EISCONN` (measured)."""
        dial = self.dialing.pop(fd, None)
        self._forget(fd)
        if dial is None:
            return
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            code = _connect(fd, dial.data, len(dial.data))
        finally:
            fcntl.fcntl(fd, fcntl.F_SETFL, flags)
        if code in (errno.EINPROGRESS, errno.EALREADY):
            self.dialing[fd] = dial  # not finished after all: wait on
            if self._poll is not None:
                self._poll.register(fd, select.POLLOUT)
            return
        dial.sock.close()
        with contextlib.suppress(OSError):
            self._reply(dial.call, code)

    def _event(self, call: notify.Call, why: str, target: str, allow: str | None, **more: object) -> None:
        if self.tell is None:
            return
        with contextlib.suppress(Exception):
            self.tell({"kind": "net", "target": target, "allow": allow, "why": why, "source": "gate",
                       "pid": call.pid, **more})


class Reporter:
    """Where the gate's refusals go (DESIGN-host-allowlisting.md 4.6, 5.9).

    - `log`: hlyn's JSON log. One `deny` record per refusal, in the same form
      the proxy writes, with the program's name; repeats collapse the way
      every hlyn log does (1st, 2nd, 4th, 8th ... occurrence, `log.line`).
    - `events`: the pipe `hlyn run` reads for its report. The first of each
      distinct refusal goes at once; repeats are counted and sent as one
      line with a `count` now and then, and when the gate finishes.

    It never blocks the gate and never raises (`Guard._event` would drop the
    refusal unseen): a line that can't be written now waits in a short queue,
    and past that is dropped and counted, in refusals, not lines. Distinct
    refusals sent to the report are capped (`LIMIT`); every refusal of one
    not kept is counted in `more`, and still logged (the log's own cap,
    `log.LIMIT`, bounds what it remembers). So a flood of connects to
    distinct addresses (matrix row 28) costs the gate a fixed amount of
    memory, and the connects it answers keep their pace. Whatever is lost is
    said in the final `more` line, which may wait a moment for room (`LAST`).
    """

    LIMIT = 1000  # distinct refusals kept, as report.LIMIT
    QUEUE = 256  # log lines waiting for a writable log
    EVERY = 0.5  # seconds between sending repeat counts
    LAST = 1.0  # seconds the final `more` line may wait for room in the pipe

    def __init__(self, log: int | None = None, events: int | None = None) -> None:
        import collections

        self.log = log
        self.events = events
        self.seen: dict[str, int] = {}  # log.line's repeat tally
        self.counts: dict[tuple[str, str], int] = {}  # sent to the report so far
        self.owed: dict[tuple[str, str], dict[str, object]] = {}  # repeats not yet sent
        self.more = 0  # refusals of a kind not kept, past LIMIT (every one, as the report says)
        self.dropped = 0  # refusals whose report line found no room in the pipe
        self.unlogged = 0  # refusals whose log line couldn't be written
        self.queue: collections.deque[bytes] = collections.deque()
        self.logging = log is not None  # a log was asked for, even after it failed
        self.plain = log is not None and lines.plain(log)
        self.since: float | None = None  # when a full disk first kept the oldest line waiting
        self.sent = time.monotonic()
        if events is not None:
            with contextlib.suppress(OSError):
                os.set_blocking(events, False)

    def __call__(self, event: dict[str, object]) -> None:
        try:
            self._take(event)
        except Exception:  # noqa: BLE001 - whatever it was, this refusal is counted as lost, never dropped unseen
            self.dropped += 1
            if self.logging:
                self.unlogged += 1
        self.flush()

    def _take(self, event: dict[str, object]) -> None:
        pid = event.pop("pid", None)
        by = self._name(pid) if isinstance(pid, int) else ""
        key = (str(event.get("why")), str(event.get("target")))
        if key not in self.counts:
            if len(self.counts) >= self.LIMIT:
                # Counted for the report, and still logged below: the log
                # keeps its own, larger cap (`log.LIMIT`).
                self.more += 1
            else:
                self.counts[key] = 1
                self._send({**event, "by": by, "count": 1})
        else:
            self.counts[key] += 1
            waiting = self.owed.setdefault(key, {**event, "by": by, "count": 0})
            waiting["count"] = int(waiting["count"]) + 1  # type: ignore[call-overload]
        if self.log is not None:
            from .. import log

            fields = {"what": "net", **{k: v for k, v in event.items() if k != "kind"}, "by": by}
            text = log.line("deny", fields, self.seen, pid=os.getpid())
            if text is not None:
                if len(self.queue) >= self.QUEUE:
                    self.unlogged += 1
                else:
                    self.queue.append((text + "\n").encode())
        elif self.logging:
            self.unlogged += 1  # the log failed for good: every refusal since is counted

    def flush(self, final: bool = False) -> None:
        """Write what can be written without waiting; with `final`, send
        every repeat count still owed, then what was lost. Never raises."""
        try:
            self._flush(final)
        except Exception:  # noqa: BLE001 - the gate's loop calls this; it must go on answering
            # What it may lose is the repeats it still owed: counted, not dropped unseen.
            self.dropped += sum(n for w in self.owed.values() if isinstance(n := w.get("count"), int))
            self.owed.clear()

    def _flush(self, final: bool) -> None:
        if self.owed and (final or time.monotonic() - self.sent >= self.EVERY):
            for waiting in self.owed.values():
                self._send(waiting)
            self.owed.clear()
            self.sent = time.monotonic()
        if final and self.log is not None:
            from .. import log

            # Each repeat's final count, where the last line written said less
            # (`log.line` writes the 1st, 2nd, 4th ...; finding 43).
            for text in log.rollup(self.seen):
                if len(self.queue) >= self.QUEUE:
                    self.unlogged += 1
                else:
                    self.queue.append((text + "\n").encode())
        self._write_log()
        if final:
            if self.queue:  # left unwritten as the gate finishes
                self.unlogged += len(self.queue)
                self.queue.clear()
            if self.unlogged and self.events is None:  # no report to say it in (hlyn.run(fn), hlyn.spawn)
                with contextlib.suppress(OSError):
                    os.write(2, f"hlyn: {self.unlogged} of the gate's records were not written to the "
                                f"log.\n".encode())
            if self.more or self.dropped or self.unlogged:
                self._send({"kind": "more", "count": self.more, "dropped": self.dropped,
                            "unlogged": self.unlogged}, wait=self.LAST)

    def _write_log(self) -> None:
        """Queued log lines, as far as the log takes them now. Into a file each
        goes whole or waits whole (`lines.put`); a short write into a pipe
        keeps the rest of its line first in the queue. A full disk or an I/O
        error may pass, so the line waits for the next try; any other error
        means the log is gone, and its lines and every later refusal are
        counted (`unlogged`), never dropped unseen (ares 2026-11-18)."""
        while self.queue and self.log is not None and self._writable(self.log):
            try:
                if self.plain:
                    lines.put(self.log, self.queue[0])
                    written = len(self.queue[0])
                else:
                    written = os.write(self.log, self.queue[0])
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno in lines.PASSING:
                    if self.since is None:
                        self.since = time.monotonic()
                    waited = time.monotonic() - self.since + 0.001
                    self._send({"kind": "full", "by": "gate", "seconds": waited})
                    return
                self.unlogged += len(self.queue)
                self.queue.clear()
                self.log = None
                return
            if written < len(self.queue[0]):
                self.queue[0] = self.queue[0][written:]
            else:
                self.queue.popleft()
        if self.since is not None and not self.queue:
            self.since = None
            self._send({"kind": "full", "by": "gate", "seconds": 0})

    def successor(self, pid: int) -> None:
        """Tell `hlyn run` the gate left a successor, by pid and start time:
        not one of the run's own processes (`tree.Helpers.hear`). Waits up to
        a second for room: lost, the successor would be counted as a program
        the command left running."""
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                start = int(fh.read().rpartition(b")")[2].split()[19])
        except (OSError, ValueError, IndexError):
            return  # gone already
        self._send({"kind": "successor", "pid": pid, "start": start}, wait=1.0)

    def _send(self, event: dict[str, object], wait: float = 0.0) -> None:
        """One line to the report, a single atomic write. A full pipe drops it,
        and the refusals it carried are counted (`dropped`): the gate never
        waits on a reader, except for its last line (`wait`)."""
        if self.events is None:
            return
        line = _fit(event) + b"\n"
        if wait:
            poll = select.poll()
            poll.register(self.events, select.POLLOUT)
            poll.poll(int(wait * 1000))
        try:
            os.write(self.events, line)
        except BlockingIOError:
            if event.get("kind") not in ("more", "full", "successor"):
                count = event.get("count", 1)
                self.dropped += count if isinstance(count, int) and count > 0 else 1
        except OSError:
            self.events = None

    @staticmethod
    def _writable(fd: int) -> bool:
        poll = select.poll()
        poll.register(fd, select.POLLOUT)
        return any(event & select.POLLOUT for _, event in poll.poll(0))

    @staticmethod
    def _name(pid: int) -> str:
        """The program's name, from /proc (the thread's own `comm`), read
        each time: a cache by pid named a reused pid's new program after the
        old one. The agent sets its own name, so any bytes are kept as text
        (`\\xff`), never an error that would lose the refusal."""
        try:
            with open(f"/proc/{pid}/comm", "rb") as fh:
                return fh.read(64).strip().decode("utf-8", "backslashreplace")[:32]
        except OSError:
            return ""


def _flag(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> str | None:
    """The `--net` flag that would allow a direct connection to `ip:port`:
    `localhost:PORT` for loopback, the way a local service is named (4.2)."""
    if ip in _LOOPBACK:
        return f"--net localhost:{port}"
    shown = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    try:
        return hosts.parse(shown).flag()
    except Exception:  # noqa: BLE001 - no flag is better than a wrong one
        return None


# One write to a pipe of at most this many bytes arrives whole, never
# interleaved with another writer's (pipe(7): PIPE_BUF, 4096 on Linux).
PIPE = getattr(select, "PIPE_BUF", 512)


def _fit(event: dict[str, object]) -> bytes:
    """`event` as one JSON line that is a single atomic pipe write
    (`Reporter._send`), in UTF-8. Past the limit its detail and flag go, and
    its target is shortened as text and marked with "…" (the report then
    builds no flag from it: a shortened path names another folder). Never
    by cutting the encoded line, which could leave a line that isn't JSON
    and that the report drops (review, 2026-09-30)."""
    def encode(item: dict[str, object]) -> bytes:
        # A path from the agent may hold bytes that aren't UTF-8, decoded as lone
        # surrogates (`os.fsdecode`). `backslashreplace` writes each as `\\udcff`
        # inside its JSON string: a valid escape that reads back as the same text.
        text = json.dumps(item, separators=(",", ":"), ensure_ascii=False)
        return text.encode("utf-8", "backslashreplace")

    line = encode(event)
    if len(line) < PIPE:
        return line
    event = {**event, "detail": None, "allow": None}
    target = str(event.get("target", ""))
    while target:
        target = target[: len(target) // 2]
        event["target"] = target + "…"
        line = encode(event)
        if len(line) < PIPE:
            return line
    return encode({"kind": event.get("kind"), "why": event.get("why"), "target": "…", "allow": None,
                   "source": event.get("source")})


def _landlock(sock: socket.socket, data: bytes, size: int, ports: Sequence[int]) -> int:
    """Landlock's check of a TCP connect, `current_check_access_socket` in
    security/landlock/net.c (v6.12), for a connect the gate makes for the
    agent in ports mode: 0, or the errno Landlock would give. Only stream
    sockets are checked; `AF_UNSPEC` (a disconnect) is always allowed; the
    address must be long enough for its family and of the socket's family;
    the port must be one `net` names."""
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return errno.EAFNOSUPPORT  # never an IP connect: `_ports` checks this first
    if sock.type != socket.SOCK_STREAM:
        return 0
    if size < 2:
        return errno.EINVAL
    (family,) = struct.unpack_from("=H", data)
    if family in (socket.AF_UNSPEC, socket.AF_INET):
        if size < 16:
            return errno.EINVAL
    elif family == socket.AF_INET6:
        if size < 24:
            return errno.EINVAL
    else:
        return 0
    if family == socket.AF_UNSPEC:
        return 0
    if family != sock.family:
        return errno.EINVAL
    (port,) = struct.unpack_from("!H", data, 2)
    return 0 if port in ports else errno.EACCES


def _connect(fd: int, data: bytes, size: int) -> int:
    """connect(2) on this process's descriptor `fd` with exactly the
    address bytes given: 0, or its errno."""
    buf = ctypes.create_string_buffer(data[:size], max(size, 1))
    if notify._libc().connect(fd, buf, ctypes.c_uint32(size)) != 0:
        return ctypes.get_errno() or errno.EIO
    return 0


def rules(items: Sequence[str]) -> tuple[Rule, ...]:
    """Host entries from their canonical text, as `Config.loads` reads them."""
    return tuple(hosts.parse(item) for item in items)
