# SPDX-License-Identifier: Apache-2.0
"""What the boundary refused, in words someone can act on.

When the kernel refuses a call, the program gets `Operation not permitted` and
nothing else hears about it. If the program swallows the error, falls back or
retries, the person running it sees an agent behaving oddly and no reason why
-- and reaches for `--preset debug`, which turns the product off. `hlyn run`
therefore listens for refusals while the command runs and, at the end, says
what was blocked and which flag would allow it:

    hlyn: blocked 2 things
      read   /etc/app/config.json   allow with --read /etc/app/config.json
      net    TCP 5432 (127.0.0.1)   allow with --net 5432

This module is the platform-neutral half: it turns raw refusals into that
list. How refusals are heard differs per platform and lives with each backend
(`core/oslog.py` on macOS, `core/preload.py` on Linux); both hand over
`Denial` records and nothing else.

Three rules shape it.

**Suggest, never grant.** A refusal can be the boundary working: a
prompt-injected agent reaching for `~/.ssh` is refused on purpose, and turning
that into a one-paste grant would hand the attacker the key. So credentials are
named as credentials and get no suggested flag.

**Believe nothing the policy already allows.** On Linux the records come from
inside the confined program, which can write anything to its end of the pipe.
Every refusal is checked against the policy and against the file's own
permissions before it is shown, so a record claiming a path was blocked when
the policy grants it -- or when nobody could open it, confined or not -- is
dropped rather than turned into advice.

**Everything shown came from outside.** Paths and process names are sanitised
before they reach a terminal, so a file named with escape sequences cannot
repaint the user's screen.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import shutil
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, TextIO

from .policy import Policy, under
from .secret import credential, secret, secret_file

__all__ = [
    "HOSTED", "REASONS", "SERVICES", "WHY", "Denial", "Entry", "Listener", "Quiet", "Report",
    "credential", "removed", "safe", "secret",
]


# ---------------------------------------------------------------------------
# what a listener hands over
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Denial:
    """One refusal, as heard.

    `kind` is the policy field that would allow it -- read, write, exec, net --
    or `bind` for listening on a port, or `other` for something no field
    covers. `target` is a path, `PORT ADDRESS` for IP, `unix:PATH` for a local
    socket, or `socket:N` for a socket that could not be created at all.
    """

    kind: str
    target: str
    op: str = ""
    by: str = ""
    pid: int = 0
    count: int = 1
    # "kernel": from the OS; "program": from inside the agent; "proxy": from
    # hlyn's proxy (host mode), where `op` is its reason (4.6's `why`) and
    # `allow` the flag it suggests, checked before use (see `_host`).
    source: str = "kernel"
    allow: str = ""


class Listener(Protocol):
    """How a backend hears refusals. See `core/oslog.py` and `core/preload.py`.

    Used in this order: `grant` and `env` shape the child before it seals,
    `start` runs before the fork, `read` whenever `fileno` is readable,
    `finish` once the command has exited, `close` always.
    """

    source: str
    tag: str | None
    why: str | None

    def grant(self, plan: Policy) -> Policy: ...
    def env(self, keep: Mapping[str, str]) -> dict[str, str]: ...
    def start(self) -> None: ...
    def fileno(self) -> int | None: ...
    def read(self) -> list[Denial]: ...
    def finish(self) -> list[Denial]: ...
    def close(self) -> None: ...


class Quiet:
    """A listener that hears nothing, and says why."""

    source = "none"
    tag: str | None = None

    def __init__(self, why: str | None = None) -> None:
        self.why = why

    def grant(self, plan: Policy) -> Policy:
        return plan

    def env(self, keep: Mapping[str, str]) -> dict[str, str]:
        return {}

    def start(self) -> None:
        pass

    def fileno(self) -> int | None:
        return None

    def read(self) -> list[Denial]:
        return []

    def finish(self) -> list[Denial]:
        return []

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# judgements about a single target
# ---------------------------------------------------------------------------

# Probes every program makes and nothing can act on: the dynamic loader
# looking for DTrace on macOS, CPython listing its open descriptors before
# starting a subprocess (it falls back to closing them one by one), and
# CPython's allocator reading the kernel's overcommit setting during
# interpreter start-up on Linux -- still happens with `-I -S`, before any
# user or site code runs, so it is not something the program did. Exact
# paths only, so a real read beneath either is still reported.
NOISE: frozenset[tuple[str, str]] = frozenset({
    ("read", "/dev/dtracehelper"),
    ("read", "/dev/fd"),
    ("read", "/proc/sys/vm/overcommit_memory"),
    # Claude Code (Bun) lists /dev while starting, and carries on. Granting
    # it would also expose the terminals of the person's other sessions.
    ("read", "/dev"),
})

# macOS services refused under net=False because each one goes on the network
# for its caller (FINDINGS.md, "the blanket mach-lookup grant"). The profile
# in core/mac.py refuses exactly these; the report says what each one does.
SERVICES: dict[str, str] = {
    "com.apple.trustd.agent": "checks certificates, and fetches URLs named inside them",
    "com.apple.dnssd.service": "looks up host names",
}

# The same services when `net` names hosts, where no flag lifts the refusal
# (DESIGN-host-allowlisting.md 5.4): what to tell the user instead.
HOSTED: dict[str, str] = {
    "com.apple.trustd.agent": (
        "this program checks certificates through macOS's trustd, which fetches URLs on its "
        "behalf and would carry data past --net. It can't run with --net hosts on macOS yet"
    ),
    "com.apple.dnssd.service": (
        "this program looked up a host name itself. With --net hosts the proxy looks up names: "
        "it has to use HTTPS_PROXY"
    ),
}

# macOS services outside the allowlist that a user will meet (core/mac.py):
# what each is, and what allows it. Every other refused service is plumbing.
SHARED: dict[str, tuple[str, str]] = {
    "com.apple.SecurityServer": (
        "the keychain",
        "allowed when the agent may read a keychain file, e.g. --read ~/Library/Keychains/login.keychain-db "
        "(a credential: only if it should have your passwords)",
    ),
    "com.apple.pasteboard.1": (
        "the pasteboard",
        "shared with every other program, so only an open network allows it (--net-any)",
    ),
}

# What each of the proxy's reasons (4.6) means, for the report.
WHY: dict[str, str] = {
    "not-listed": "",
    "private-address": "the name resolves to a private address, never reached by name",
    "sni-mismatch": "its TLS named a different host than it asked for, so hlyn closed the connection",
    "dns": "DNS: the proxy looks up names for programs, so they never need it",
    "resolve-failed": "the name didn't resolve",
    "direct": "connected directly instead of through HTTPS_PROXY",
    "proxy-gone": "hlyn's proxy had stopped, so the network was closed; nothing got through",
    "busy": "the proxy was at its limit of connections at once",
    "own-unknown": "hlyn couldn't read this machine's addresses, so it couldn't check where the name leads",
}

# The note on a refused metadata address (`hosts.metadata`): never a flag.
METADATA_NOTE = (
    "A cloud metadata address: it hands out this machine's own credentials, so hlyn doesn't offer to "
    "allow it. Claude Code goes there when it has none of its own. Pass yours: --env AWS_ACCESS_KEY_ID "
    "--env AWS_SECRET_ACCESS_KEY (and --env AWS_SESSION_TOKEN if they are temporary)."
)

# Every machine key `--json` can carry as `why` on a `net` entry (4.6): the
# proxy's reasons (WHY), the gate's own (`unix*`, `udp`, `gate-error`), and the
# ones both say. Stable: scripts match on these, never on the prose.
REASONS: tuple[str, ...] = (
    *WHY, "udp", "unix", "unix-send", "unix-bound", "unix-abstract", "meta", "meta-root", "gate-error",
)

# Why a resolver, D-Bus or container-runtime socket is never allowed while
# the network is limited, whatever the grants (5.3): with hosts, and on
# Linux before 7.1 with ports or no network too (core/linux.watched).
REFUSED_NOTE = ("never allowed unless the network is open: the program behind it acts for you, on the "
                "network or the machine (--net-any if you mean it)")


# A program that looked a name up itself: with hosts, names are looked up
# by the proxy, and a client that ignores HTTPS_PROXY has no other way out
# (5.6, 5.7). What fixes it is a client setting, not a flag.
LOOKUP = ("it looked up a name itself, ignoring HTTPS_PROXY; only the proxy looks names up here. "
          "Point the client at it (aiohttp: trust_env=True; urllib3: ProxyManager)")


# The system log's sockets on Linux (syslog and journald). Refused outside
# the write grants on Landlock ABI 9, like any socket file (5.3's residual).
LOGS = frozenset({
    "/dev/log",
    "/run/systemd/journal/dev-log",
    "/run/systemd/journal/socket",
    "/run/systemd/journal/stdout",
})


def _resolver(path: str) -> bool:
    """Whether `path` is the system resolver's socket (a name lookup)."""
    import re

    if sys.platform == "darwin":
        from .core.mac import RESOLVER

        return os.path.realpath(path) == RESOLVER or path == "/var/run/mDNSResponder"
    from .core.guard import RESOLVERS

    return any(re.search(pattern, item) for pattern in RESOLVERS for item in (path, os.path.realpath(path)))


def _refused(path: str) -> bool:
    """Whether host mode refuses a unix socket at `path` whatever the grants
    (core/mac.py's `REFUSED` on macOS, core/guard.py's on Linux)."""
    import re

    if sys.platform == "darwin":
        from .core.mac import REFUSED
    else:
        from .core.guard import REFUSED

    real = os.path.realpath(path)
    return any(re.search(pattern, item) for pattern in REFUSED for item in (path, real))


def removed(plan: Policy, env: Mapping[str, str]) -> list[str]:
    """Environment variables `plan` strips, secret-looking names first.

    Names only, never values. hlyn's own variables are left out: they are how
    it finds its libraries, not something the agent was using.
    """
    if plan.env is True:
        return []
    keep = plan.keep(env)
    gone = [name for name in env if name not in keep and not name.startswith("HLYN_") and name != "_"]
    return sorted(gone, key=lambda name: (not secret(name), name))


def safe(text: str) -> str:
    """`text` with anything a terminal would interpret made visible instead.

    Covers control characters, escape sequences, bidirectional overrides and
    the undecodable bytes a path can carry. What remains is exactly what
    `str.isprintable` accepts, plus the ordinary space.
    """
    if text.isprintable():
        return text
    out = []
    for ch in text:
        if ch.isprintable():
            out.append(ch)
        elif ord(ch) <= 0xFF:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(f"\\u{ord(ch):04x}")
    return "".join(out)


def tilde(path: str) -> str:
    """`path` with the home directory written as `~`, the way people type it."""
    home = os.path.expanduser("~")
    if home not in ("", "/") and under(path, home):
        return "~" + path[len(home.rstrip(os.sep)):]
    return path


def ansi_c(text: str) -> str:
    """`text` as a shell `$'...'` string: printable, so a terminal shows it as
    it is, and still typed back as exactly these bytes. A path is the agent's
    to choose, escape sequences and newlines included; `shlex.quote` would pass
    those to the terminal (ares 2026-11-18). Each byte of anything a terminal
    could interpret is written `\\xHH`, which bash (3.2 on macOS too), zsh and
    ksh read (dash, Debian's /bin/sh, has no `$'...'`); a byte that wasn't
    UTF-8 (`os.fsdecode`) is that byte again."""
    out = []
    for ch in text:
        if ch in "\\'":
            out.append("\\" + ch)
        elif ch.isprintable():
            out.append(ch)
        else:
            try:
                raw = ch.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:  # a lone surrogate no file name can hold
                raw = ch.encode("utf-8", "surrogatepass")
            out.extend(f"\\x{byte:02x}" for byte in raw)
    return "$'" + "".join(out) + "'"


def flag(name: str, value: str) -> str:
    """A flag as it would be typed, quoted if the shell needs it.

    `~` is left unquoted so it reads naturally; hlyn expands it itself, so the
    flag works whether or not the shell does.
    """
    shown = tilde(value)
    if not shown.isprintable():
        return f"{name} {ansi_c(shown)}"
    quoted = shlex.quote(shown)
    if quoted != shown and (
        shown == "~" or (shown.startswith("~/") and shlex.quote(shown[2:]) == shown[2:])
    ):
        quoted = shown
    return f"{name} {quoted}"


# Calls that act on a directory entry rather than the file: removing, making,
# renaming or linking one needs write on the directory that holds it.
ENTRY = frozenset({
    "unlink", "rmdir", "rename", "mkdir", "link", "symlink",
    "file-write-create", "file-write-unlink",
})

# Socket families, as `socket:N` reports them.
FAMILY = {2: "IPv4", 10: "IPv6", 17: "raw packets", 16: "netlink", 31: "Bluetooth", 40: "vsock"}


# ---------------------------------------------------------------------------
# a refusal, understood
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Entry:
    """One line of the report: a refused target and what would allow it."""

    kind: str
    target: str  # as shown
    allow: str | None  # the flag that allows it, if there is one to suggest
    note: str = ""  # said instead of, or as well as, a flag
    credential: bool = False
    count: int = 0
    by: set[str] = field(default_factory=set)
    source: str = "kernel"
    # Worth listing when the command failed, not worth a report of its own
    # when it succeeded: see `Report._listing`.
    quiet: bool = False
    counts: dict[Any, int] = field(default_factory=dict)  # see `Report.add`
    folded: int = 0
    # The machine key for a network refusal, one of `REASONS`; None when no
    # connection-level reason applies (a path, a macOS service ...).
    why: str | None = None

    def json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "allow": self.allow,
            "why": self.why,
            "note": self.note or None,
            "credential": self.credential,
            "quiet": self.quiet,
            "count": self.count,
            "by": sorted(self.by),
            "source": self.source,
        }


# What the agent can read about its refusals while it runs: see `Blocked`.
BLOCKED = "hlyn-blocked.txt"  # in the agent's scratch folder
BLOCKED_ENV = "HLYN_BLOCKED"  # the variable that holds its path
BLOCKED_LINES = 50  # refusals listed before it says the rest are in the person's report


class Blocked:
    """The refusals heard so far, one short line each, in a file in the
    agent's scratch folder -- so the agent can learn during the run why a
    call failed and which flag its user would add, instead of retrying a bare
    "Permission denied". The kernel can carry no message; this is the message.

    Written only by hlyn's own, unconfined process, through the one
    descriptor it opens before the agent exists (`start`): the path is never
    opened again, so an agent that deletes the file or plants a link in its
    place changes nothing hlyn does, and hlyn never reads the file back. The
    agent may edit it; that only misleads the agent. It tells the agent no
    more than the person's report holds: the same targets and flags, and a
    credential is "kept closed" with no flag, as there.
    """

    HEADER = (
        "# hlyn refused these, newest last. You can't change that from inside the environment.\n"
        "# If you need one, tell the user the flag on its line: they decide.\n"
    )

    def __init__(self, fd: int, path: str, hide: Callable[[Any], bool] | None = None) -> None:
        self.fd = fd
        self.path = path
        self.hide = hide
        self.seen: set[tuple[str, str]] = set()  # at most BLOCKED_LINES

    @classmethod
    def start(cls, folder: str, hide: Callable[[Any], bool] | None = None) -> Blocked | None:
        """Make the file in `folder`, or None if that can't be done (the
        agent then simply has no file). Any old file of that name is
        unlinked first, not opened: an earlier run's agent may have left a
        link there, and truncating it would reach what it points at."""
        path = os.path.join(folder, BLOCKED)
        try:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path, flags, 0o600)
        except OSError:
            return None
        made = cls(fd, path, hide)
        made._write(cls.HEADER)
        return made

    def add(self, entry: Entry) -> None:
        """List a refusal the first time it is heard. Left out: what the
        report leaves out (OS plumbing, quiet ones, `hide`)."""
        if self.fd < 0 or entry.kind == "system" or entry.quiet or (self.hide and self.hide(entry)):
            return
        key = (entry.kind, entry.target)
        if key in self.seen:
            return
        if len(self.seen) >= BLOCKED_LINES:
            self._write(f"# {BLOCKED_LINES} listed; more were refused. The person's report lists them all.\n")
            self.close()
            return
        self.seen.add(key)
        if entry.credential:
            right = "kept closed: a credential"
        elif entry.allow:
            right = f"allow with {entry.allow}"
        else:
            right = entry.note or "no flag allows this"
        line = safe(f"{entry.kind:<6}{entry.target}  ->  {right}")[:400]
        self._write(line.replace("\n", " ") + "\n")

    def _write(self, text: str) -> None:
        try:
            os.write(self.fd, text.encode("utf-8", "replace"))
        except OSError:
            self.close()  # a full disk: no more lines, and the run goes on

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


ORDER = {"read": 0, "write": 1, "exec": 2, "net": 3, "bind": 4, "other": 5}

# How many distinct refusals one run keeps. An agent walking a tree it cannot
# read produces them without end, and a report is not the place to find out
# how much memory that takes.
LIMIT = 1000

# How many lines the human report shows before pointing at --json.
ROWS = 20

# How many flags the "to allow all of these" line lists before summing up.
ALL = 8


def _natural(text: str) -> list[object]:
    """A sort key that orders numbers by value: 10.0.0.2 before 10.0.0.10."""
    import re

    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text)]


class Report:
    """Everything refused during one run, grouped, checked and explained.

    `plan` is the policy the user asked for -- not the one with hlyn's own
    listening grants added -- because it is the one suggestions extend.
    """

    def __init__(
        self,
        plan: Policy,
        env: Mapping[str, str] | None = None,
        which: Callable[[str], str | None] = shutil.which,
        cwd: str | None = None,
    ) -> None:
        self.plan = plan
        self.cwd = os.path.realpath(cwd or os.getcwd())
        self.env = removed(plan, os.environ if env is None else env)
        self.which = which
        self.entries: dict[tuple[str, str], Entry] = {}
        self.dropped = 0  # refusals the policy explains away: see `verify`
        self.system = 0  # refusals of OS plumbing no flag allows: see `judge`
        self.more = 0  # refusals not kept: every one past LIMIT distinct kinds, and the gate's dropped lines
        self.stopped = ""  # why hlyn stopped the command, if it did
        self.terminal: list[str] = []  # what was done to put the terminal back after (terminal.put_back)
        self.leftovers: dict[str, Any] | None = None  # what the command left running, and what became of it
        self.locks: list[str] = []  # git lock files a stop left (locks.left)
        self.limited: dict[str, Any] = {}  # limit -> what the kernel refused under it ({"processes": ...})
        self.unwritten = 0  # records of every writer that never reached the log file
        self.sealed: bool | None = None  # whether the log file was sealed at the end; None: no file
        self.waits: dict[str, float] = {}  # helper -> seconds its oldest log line has waited (`full.py`)
        self.unlogged = 0  # log records a helper couldn't write (its log was full)
        self.why: str | None = None  # set when listening was degraded
        self.unheard = False  # nothing at all came from the command: said even when it succeeded (HL-109)
        # --no-report: the person asked for no list of what was blocked. The
        # kernel's listener is off, but hlyn's proxy and gate still report
        # refusals, so the list is held back here; `json` keeps all of it.
        self.silent = False
        self.blocked: Blocked | None = None  # the agent's own list, written as refusals arrive
        self._reads = plan.reads()
        self._writes = plan.writes()
        self._runs = plan.runs()
        self._gated: bool | None = None  # see `_gate_names`

    # -- taking denials in -------------------------------------------------

    def add(self, denial: Denial) -> Entry | None:
        """File one refusal. Returns its entry, or None if it was dropped
        (the policy explains it away). Past `LIMIT` distinct entries a new
        one is counted in `more` and not kept, but still returned, so the
        caller can log it: the log has its own, larger cap (`log.LIMIT`)."""
        made = self.judge(denial)
        if made is None:
            self.dropped += 1
            return None
        key = (made.kind, made.target)
        entry = self.entries.get(key)
        if entry is None:
            if len(self.entries) >= LIMIT:
                self.more += 1
                return made
            entry = self.entries[key] = made
        if denial.by:
            entry.by.add(safe(denial.by)[:32])
        seen = max(1, denial.count)
        if denial.source == "program":
            # Running totals per process and target (1, 2, 4, 8 ...), so the
            # largest heard is that process's total.
            which = (denial.pid, denial.target)
            entry.counts[which] = max(entry.counts.get(which, 0), seen)
        else:
            # One event per refusal, or a batch the OS folded together.
            entry.counts[0] = entry.counts.get(0, 0) + seen
        if len(entry.counts) > 256:
            # A fork-heavy retry loop: fold the oldest total into a plain sum
            # rather than keep one per process forever.
            first = next(iter(entry.counts))
            entry.folded += entry.counts.pop(first)
        entry.count = entry.folded + sum(entry.counts.values())
        return entry

    def judge(self, denial: Denial) -> Entry | None:
        """What a refusal means and how to allow it, or None to drop it."""
        kind, target = denial.kind, denial.target
        if denial.source in ("proxy", "gate"):
            entry = self._host(denial) if denial.source == "proxy" else self._gate(denial)
            if entry is not None and denial.op in REASONS:
                entry.why = denial.op  # the machine key, never the prose
            return entry
        if kind in ("read", "write", "exec"):
            return self._path(denial)
        if kind == "net" and target.startswith("socket:"):
            return self._socket(denial)
        if kind == "net" and target.startswith("unix:"):
            return self._local(denial)
        if kind in ("net", "bind"):
            return self._port(denial)
        if kind == "system" and denial.op == "mach-lookup" and target in HOSTED and self.plan.hosts():
            return Entry("net", f"macOS service {target}", None, HOSTED[target], source=denial.source)
        if kind == "system" and denial.op == "mach-lookup" and target in SERVICES:
            # Not plumbing: a service that would reach the network for the
            # program. Refused only while the network is off, so naming a
            # port (which allows HTTPS) lifts it.
            return Entry("net", f"macOS service {target}", "--net 443",
                         f"{SERVICES[target]} on the program's behalf; refused while net is off",
                         source=denial.source)
        if kind == "system" and denial.op == "mach-lookup" and target in SHARED:
            what, note = SHARED[target]
            return Entry("system", f"{what} ({target})", None, note, source=denial.source)
        if kind == "system" and denial.op == "lsopen":
            # macOS: `open`, or LaunchServices called directly. Never allowed
            # in any mode: the app, or the browser for a URL, would run outside
            # the environment, and a URL carries whatever the program puts in it.
            return Entry("exec", "opening an app or URL (open, LaunchServices)", None,
                         "never allowed: it would run outside the environment. "
                         "Open it yourself, outside hlyn",
                         source=denial.source)
        if kind == "system":
            # The OS's own plumbing (macOS): counted, shown with --json, left
            # out of the list, since no flag allows it and a list full of
            # unactionable lines teaches people to stop reading it.
            self.system += 1
            return None
        text = safe(f"{denial.op} {target}".strip())
        return Entry("other", text, None, "not something a policy field allows", source=denial.source)

    def _path(self, denial: Denial) -> Entry | None:
        kind, raw = denial.kind, denial.target
        if kind == "exec" and "/" not in raw:
            found = self.which(raw)
            if not found:
                return None  # nothing by that name, so nothing was refused
            raw = found
        if not raw.startswith("/"):
            return None  # relative to a descriptor that could not be named
        path = os.path.normpath(raw)
        if kind == "exec":
            path = os.path.realpath(path)
        if (kind, path) in NOISE:
            return None
        if not self.verify(kind, path, denial.op):
            return None

        target = safe(tilde(path))
        if under(path, "/proc"):
            # Closed on purpose: /proc/self/environ still holds every variable
            # the scrub removed (see `policy.runtime`). And a grant would not
            # follow the process anyway -- /proc/self names a different file
            # in every process. CPython reads /proc/self/stat on each fork and
            # carries on, so this is quiet unless the command failed.
            return Entry(kind, target, None,
                         "under /proc, which hlyn keeps closed: it holds the environment hlyn removed",
                         quiet=True, source=denial.source)
        if kind == "write" and "/__pycache__/" in path:
            # Python caching compiled bytecode beside a module it imported.
            # Refused, it compiles in memory and carries on; allowing it would
            # mean write access to the installed packages.
            return Entry(kind, target, None, "Python's bytecode cache: it runs fine without it",
                         quiet=True, source=denial.source)
        if kind == "read" and os.path.isdir(path):
            listing = self._listing(path, target, denial.source)
            if listing is not None:
                return listing
        if secret_file(path):  # by name, and for .pem and .key by what the file holds
            return Entry(
                kind, target, None,
                "a credential: not suggested. Grant it yourself only if the agent should have it",
                credential=True, source=denial.source,
            )
        grant = path
        if kind == "write" and (denial.op in ENTRY or not os.path.exists(path)):
            # Making or removing an entry needs the directory, and a path that
            # does not exist cannot be granted at all.
            grant = os.path.dirname(path) or "/"
            if credential(grant):
                return Entry(kind, target, None, "inside a credential directory: not suggested",
                             credential=True, source=denial.source)
            if os.path.realpath(grant) == os.path.realpath(os.path.expanduser("~")):
                # A file made or replaced directly in the home folder (Claude
                # Code saving ~/.claude.json through a temporary file beside
                # it). The only grant is the whole home folder.
                return Entry(kind, target, None,
                             "in your home folder: a grant would expose everything inside",
                             quiet=True, source=denial.source)
        return Entry(kind, target, flag(f"--{kind}", grant), source=denial.source)

    def _listing(self, path: str, target: str, source: str) -> Entry | None:
        """A refused listing of the start folder, a folder above it, or home.

        Programs do this on their own while starting -- macOS Python lists the
        working directory and the home folder on every launch, then carries
        on -- so it is not worth a report when the command succeeded. And a
        read grant is a whole tree, so suggesting `--read ~` to allow a
        listing would grant everything in the home folder to fix nothing.
        """
        real = os.path.realpath(path)
        home = os.path.realpath(os.path.expanduser("~"))
        if real == self.cwd:
            return Entry("read", target, flag("--read", path),
                         "the folder it was started in", quiet=True, source=source)
        # macOS: the start folder is also /System/Volumes/Data/<its path> (the
        # data volume, behind a firmlink), and Bun lists /System,
        # /System/Volumes and /System/Volumes/Data on the way up. A grant of
        # the last would be the whole disk (FINDINGS.md, "hlyn opencode").
        data = "/System/Volumes/Data" + self.cwd if sys.platform == "darwin" else self.cwd
        if under(self.cwd, real) or under(data, real) or real == home:
            where = "your home folder" if real == home else "a folder above the one it started in"
            return Entry("read", target, None,
                         f"{where}: listing only; a grant would expose everything inside",
                         quiet=True, source=source)
        return None

    def _host(self, denial: Denial) -> Entry | None:
        """A block by hlyn's proxy (host mode, 4.6). Its words are checked,
        not trusted: the proxy reads what the agent sends, so a suggested flag
        is used only if it parses as an entry and says exactly that."""
        from .error import Invalid
        from .hosts import credentials_at, parse

        why = denial.op
        if why not in WHY:
            return None
        target = safe(denial.target)[:300] or "a connection"
        if credentials_at(denial.target):
            return Entry("net", target, None, METADATA_NOTE, source="proxy")
        allow = denial.allow if denial.allow.startswith("--net ") else None
        if allow is not None:
            try:
                allow = allow if parse(allow[len("--net "):]).flag() == allow else None
            except Invalid:
                allow = None
        if why in ("sni-mismatch", "resolve-failed", "busy", "dns", "own-unknown"):
            allow = None  # nothing to add to net would fix these
        note = WHY[why]
        if why == "not-listed" and allow is None:
            # The name the agent sent isn't one an entry can be written for.
            note = "the name isn't one hlyn can check, so no --net entry can allow it"
        return Entry("net", target, allow, note, source="proxy")

    def _gate(self, denial: Denial) -> Entry | None:
        """A refusal by the Linux gate (5.3, 5.9): a direct connection, a
        unix socket, DNS. The gate is outside the environment, but the address
        and path it reports came from the agent's memory, so they are
        cleaned and every flag is built or checked here."""
        why, where = denial.op, denial.target
        if where.endswith("…") and why.startswith("unix"):
            # Shortened by the gate to fit one pipe write: its folder isn't
            # the socket's, so no flag is built from it.
            return Entry("net", f"local socket {safe(tilde(where))[:300]}", None,
                         "a local socket with a path too long to report whole", source="gate")
        if why == "unix":
            if where == "(unknown path)":
                return Entry("net", "a local socket", None,
                             "the gate can't read connection addresses here (Yama ptrace_scope 2 or 3), "
                             "so local sockets are refused; see hlyn probe", source="gate")
            shown = f"local socket {safe(tilde(where))[:300]}"
            if denial.allow == "--net-any" or _refused(where):
                # With hosts a lookup has the proxy; otherwise there is none.
                lookup = _resolver(where) and self.plan.hosts()
                return Entry("net", shown, None, LOOKUP if lookup else REFUSED_NOTE, source="gate")
            return Entry("net", shown, flag("--write", os.path.dirname(where) or "/"),
                         "a local socket needs write access to its folder", source="gate")
        if why in ("unix-send", "unix-bound", "unix-abstract"):
            shown = f"local socket {safe(tilde(where))[:300]}"
            note = {
                "unix-send": "a datagram sent to a path can't be checked race-free while the network is "
                             "limited: the program must connect the socket first (--net-any if you trust it)",
                "unix-bound": "a socket bound before connecting can't be connected race-free while the "
                              "network is limited: hlyn connects a new one, which would lose the address "
                              "(--net-any if you trust it)",
                "unix-abstract": "a local socket named without a file (an abstract name) can't be checked "
                                 "race-free before Linux 7.1 while the network is limited: use a socket "
                                 "file in a folder you grant with --write (--net-any if you trust it)",
            }[why]
            return Entry("net", shown, None, note, source="gate")
        if why == "meta":
            if where == "(unknown path)":
                return Entry("write", "a file's mode, owner or times", None,
                             "the gate can't read paths here (Yama ptrace_scope 2 or 3), so changing "
                             "them is refused; see hlyn probe", source="gate")
            shown = safe(tilde(where))[:300]
            if where.endswith("…") or denial.allow is None:
                return Entry("write", shown, None,
                             "a file with no path the gate can check: its mode, owner and times "
                             "can't be changed", source="gate")
            return Entry("write", shown, flag("--write", os.path.dirname(where) or "/"),
                         "changing its mode, owner, times or attributes needs write access to its "
                         "folder", source="gate")
        if why == "meta-root":
            return Entry("write", safe(tilde(where))[:300], denial.allow,
                         "hlyn took that power from the command", source="gate")
        if why == "udp":
            return Entry("net", f"a name lookup or QUIC ({safe(where)[:20]})", None, LOOKUP, source="gate")
        if why == "gate-error":
            return Entry("net", "a connection the gate couldn't check", None,
                         f"refused, as the gate refuses anything it can't check ({safe(where)[:40]}). "
                         "This is a bug in hlyn: please report it with the log's deny record", source="gate")
        if why in ("direct", "dns", "proxy-gone"):
            entry = self._host(Denial("net", where, op=why, allow=denial.allow, source="proxy"))
            if entry is not None:
                entry.source = "gate"
            return entry
        return None

    def _port(self, denial: Denial) -> Entry | None:
        head, _, rest = denial.target.partition(" ")
        if not head.isdigit():
            return None
        port = int(head)
        if port == 0:
            # Nothing can listen on port 0, so no connect to it succeeds, and
            # no entry names it (1-65535): nothing to allow. Seen from pip
            # on macOS.
            return None
        net = self.plan.net
        anywhere = rest in ("", "*", "0.0.0.0", "::")  # noqa: S104 - read from a report, not bound
        shown = f"TCP {port}" + ("" if anywhere else f" ({safe(rest)})")
        if self.plan.hosts() and sys.platform == "linux" and denial.op not in ("sendto", "sendmsg"):
            # Host mode on Linux: the gate refused this connect, and reports
            # it itself, from outside the environment (`_gate`). The preloaded
            # reporter's copy of it would be the same line twice.
            return None
        if self.plan.hosts():
            # Host mode: a program connected directly rather than through the
            # proxy. On macOS only localhost entries are reachable that way
            # (5.4), so that is the only flag that could help. On Linux the
            # gate reaches any listed address directly (5.3), so the address
            # itself is the flag -- except DNS: the proxy resolves names.
            local = rest in ("127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1")
            if local:
                return Entry("net", shown, f"--net localhost:{port}", WHY["direct"], source=denial.source,
                             why="direct")
            if sys.platform == "darwin":
                # Seatbelt reports `remote:*:PORT` without the address, so a
                # local service can't be told from anywhere else: no flag, but
                # the one that would help if it was local.
                return Entry("net", shown, None,
                             WHY["direct"] + "; on macOS a program must use the proxy for anything but "
                             "localhost entries: if it was a service on this machine, allow it with "
                             f"--net localhost:{port}", source=denial.source, why="direct")
            if port == 53:
                return Entry("net", shown, None, WHY["dns"], source=denial.source, why="dns")
            from .error import Invalid
            from .hosts import parse

            try:
                flag = parse(f"[{rest}]:{port}" if ":" in rest else f"{rest}:{port}").flag()
            except Invalid:
                flag = None
            return Entry("net", shown, flag, WHY["direct"], source=denial.source, why="direct")
        if denial.op in ("sendto", "sendmsg"):
            # TCP Fast Open, which hlyn refuses whenever ports are named: Linux
            # before 7.2 lets it past Landlock's port rules, allowed port or not.
            if net is True:
                return None
            return Entry("net", f"TCP Fast Open to port {port}" + ("" if anywhere else f" ({safe(rest)})"),
                         "--net-any",
                         "Fast Open gets past port rules, so only the whole network allows it; "
                         "without it the program can connect normally", source=denial.source)
        if denial.kind == "bind":
            if net is True:
                return None
            return Entry("bind", f"listen on {port}", "--net-any",
                         "listening for connections needs the whole network", source=denial.source)
        if net is True:
            return None
        if isinstance(net, tuple) and port in net:
            if denial.source == "program":
                return None  # a TCP port the policy allows: not hlyn's refusal
            # macOS names ports as TCP rules, so a refusal on an allowed port
            # is another protocol -- UDP, usually DNS or QUIC.
            return Entry("net", f"UDP or other traffic to port {port}", "--net-any",
                         "only the whole network allows traffic other than TCP", source=denial.source)
        return Entry("net", shown, f"--net {port}", source=denial.source)

    def _socket(self, denial: Denial) -> Entry | None:
        try:
            family = int(denial.target.partition(":")[2])
        except ValueError:
            return None
        name = FAMILY.get(family, f"family {family}")
        if family == 1:
            # The only unix sockets refused are datagram ones, while the
            # network is limited on Linux before 7.1 (seccomp.UNIX_KINDS).
            if self.plan.net is True:
                return None
            return Entry("net", "a unix datagram socket (system log, sd_notify)", "--net-any",
                         "its sends can't be checked before Linux 7.1; from 7.1 it may reach "
                         "sockets in write-granted folders", source=denial.source)
        if family in (2, 10) and self.plan.hosts():
            # Host mode allows only TCP (5.3), so a refused IP socket is UDP:
            # a name looked up by the program itself, or QUIC (5.6, 5.7).
            return Entry("net", "a name lookup or QUIC (UDP)", None, LOOKUP, source=denial.source, why="udp")
        if family in (2, 10, 17):
            if self.plan.net is not False:
                return None  # the network is open, so something else refused it
            return Entry("net", f"any network ({name})", "--net-any",
                         "or --net PORT for just the port it needs", source=denial.source)
        return Entry("other", f"a {name} socket", None, "hlyn never allows this kind of socket",
                     source=denial.source)

    def _local(self, denial: Denial) -> Entry | None:
        where = denial.target[len("unix:"):]
        if where.startswith("@"):
            if denial.source == "program" and self._gate_names():
                return None  # the gate refused it before it ran, and says so itself (`_gate`)
            return Entry("other", f"local socket {safe(where)}", None,
                         "belongs to a process outside this agent; hlyn never allows reaching it",
                         source=denial.source)
        if denial.source == "program":
            return self._socket_file(where, denial)
        if self.plan.net is True:
            return None
        if self.plan.hosts():
            # Host mode: a unix socket needs a write grant on its folder
            # (5.3, 5.4), except the always-refused ones.
            if _refused(where):
                return Entry("net", f"local socket {safe(tilde(where))}", None,
                             LOOKUP if _resolver(where) else REFUSED_NOTE, source=denial.source,
                             why="unix")
            return Entry("net", f"local socket {safe(tilde(where))}",
                         flag("--write", os.path.dirname(where) or "/"),
                         "a local socket needs write access to its folder", source=denial.source,
                         why="unix")
        return Entry("net", f"local socket {safe(tilde(where))}", "--net-any",
                     "on macOS only the whole network allows local sockets", source=denial.source)

    def _gate_names(self) -> bool:
        """Whether a gate checks this run's unix sockets and refuses every
        abstract name (Linux before Landlock ABI 9, the network not open:
        `guard.Guard._nameless`). Then a refused abstract name the program
        reports is the gate's refusal, not Landlock's scope, and the gate
        reports it itself. Asked once per report."""
        if self._gated is None:
            self._gated = False
            if sys.platform == "linux" and self.plan.net is not True:
                from .core import landlock, linux

                self._gated = landlock.abi() < 9 and (bool(self.plan.hosts()) or linux.watched(self.plan))
        return self._gated

    def _socket_file(self, where: str, denial: Denial) -> Entry | None:
        """A unix socket file the preloaded reporter heard refused (Linux).

        Landlock decides these only from ABI 9 (Linux 7.1+) and only while it
        handles the network (the shim's `bonus`); before that the refusal is
        the file's own permissions. In host mode the gate reports its own
        refusals (`_gate`), so this copy would be the same line twice.
        """
        if self.plan.net is True or self.plan.hosts() or not where.startswith("/"):
            return None
        from .core import landlock

        if landlock.abi() < 9 or self._writes is True:
            return None
        real = os.path.realpath(where)
        if any(under(real, os.path.realpath(item)) for item in self._writes or ()):
            return None  # granted, so something else refused it
        if os.path.exists(real) and not os.access(real, os.W_OK):
            return None  # its own permissions refuse this process too
        folder = os.path.dirname(real) or "/"
        note = "a local socket needs write access to its folder"
        log = where in LOGS or real in LOGS
        if log:
            # syslog() in nearly every program: it carries on without it.
            note = "the system log; programs carry on without it"
        elif _refused(where):
            note = ("the program behind it acts for you, on the network or the machine; "
                    "allowing its folder hands that over")
        return Entry("net", f"local socket {safe(tilde(where))}", flag("--write", tilde(folder)), note,
                     quiet=log, source=denial.source)

    def verify(self, kind: str, path: str, op: str) -> bool:
        """Whether a refusal of `path` can have come from this policy.

        False when the policy grants it (so the refusal came from somewhere
        else, or was invented), and when the file's own permissions refuse
        this unconfined process too (so allowing it in the policy would change
        nothing).
        """
        grants = {"read": self._reads, "write": self._writes, "exec": self._runs}[kind]
        if grants is True:
            return False
        real = os.path.realpath(path)
        if grants and any(under(real, os.path.realpath(item)) for item in grants):
            return False
        mode = {"read": os.R_OK, "write": os.W_OK, "exec": os.X_OK}[kind]
        if os.path.exists(real) and not (kind == "write" and op in ENTRY):
            return os.access(real, mode)
        parent = os.path.dirname(real)
        return not os.path.isdir(parent) or os.access(parent, os.W_OK | os.X_OK)

    # -- saying it -----------------------------------------------------------

    def items(self) -> list[Entry]:
        return sorted(
            self.entries.values(),
            key=lambda e: (not e.credential, e.quiet, ORDER.get(e.kind, 9), _natural(e.target)),
        )

    def refusals(self) -> int:
        """Every refusal heard, repeats and those past the list's end included."""
        return sum(entry.count for entry in self.entries.values()) + self.more

    def json(self, code: int | None = None) -> dict[str, Any]:
        return {
            "exit": code,
            "blocked": [entry.json() for entry in self.items()],
            "more": self.more,
            "unlogged": self.unlogged,
            "stopped": self.stopped or None,
            "terminal": self.terminal or None,
            "leftovers": self.leftovers,
            "locks": self.locks or None,
            "limited": self.limited or None,
            "record": None if self.sealed is None else {"unwritten": self.unwritten, "sealed": self.sealed},
            "system": self.system,
            "removed_env": self.env,
            "why": self.why,
        }

    def text(self, code: int, cmd: Iterable[str] = ()) -> str:
        """The report for a person, or "" when there is nothing worth saying.

        A failed run gets everything that might explain it. A successful run
        that was refused something gets the list too, because a program that
        quietly worked around a refusal is behaving differently from the one
        that was tested. A successful run with nothing refused prints nothing.
        """
        import signal

        cmd = list(cmd)
        items = [] if self.silent else self.items()
        if not code:
            items = [e for e in items if not e.quiet]
        out: list[str] = []

        count = len(items) + self.more
        things = f"{count} thing{'s' if count != 1 else ''}"
        if code == -signal.SIGSYS:
            out.append(
                "hlyn: the kernel stopped the command: it made a system call hlyn never allows "
                "(e.g. ptrace, mount, loading kernel modules, or a call made through another "
                "architecture's convention)."
            )
            if items:
                # A program crashing after a refusal often ends here: Bun's
                # crash handler reads its own memory with process_vm_readv,
                # which is killed, after /proc/self was refused (FINDINGS.md,
                # "hlyn opencode"; HL-73). The refusal is the cause to show.
                out.append(f"      Before that, hlyn blocked {things}. A program that crashes after a "
                           f"refusal ends this way, so one of these is likely the cause:")
                out.extend(self._listed(items, cmd))
        elif items:
            said = f"signal {-code}" if code < 0 else f"code {code}"
            if self.stopped:
                out.append(f"hlyn: before it was stopped, hlyn blocked {things}:")
            elif code:
                out.append(f"hlyn: the command exited with {said}. hlyn blocked {things}:")
            else:
                out.append(
                    f"hlyn: the command finished, but hlyn blocked {things} it may have worked around:"
                )
            out.extend(self._listed(items, cmd))
        elif not code and self.unheard and self.why:
            # Nothing heard, yet a program always is (its start): it may have
            # worked around refusals no one will see.
            out.append(f"hlyn: the command finished, but what hlyn blocked could not be listed: {self.why}.")
        elif code and not self.stopped:  # stopped by hlyn: said when it was
            said = f"signal {-code}" if code < 0 else f"code {code}"
            out.append(f"hlyn: the command exited with {said}.")
            if self.why:
                out.append(f"      Blocked actions could not be listed: {self.why}.")
            out.append(
                "      If it was blocked, the error above names the path, program or port.\n"
                "      Allow it with --read, --write, --exec or --net."
            )
            if cmd and os.path.basename(cmd[0]).startswith("python"):
                out.append(f"      Or draft the policy it needs with: hlyn watch -- {shlex.join(cmd)}")

        if code and code != -signal.SIGSYS and self.env and not self.stopped:
            out.append(self._removed())
        if items and self.why:
            out.append(f"hlyn: this list may be incomplete: {self.why}.")
        out.extend(self._capped(code))
        out.extend(self._left())
        out.extend(self._screen())
        return "\n".join(out) + "\n" if out else ""

    def _capped(self, code: int) -> list[str]:
        """Where --processes is kept with no count of what it refused (the
        run's user namespace, HL-17.28), a command that failed is told the
        flag that may be why: the report can't say whether it was. Not when
        hlyn stopped it: that message names its reason."""
        uncounted = {} if self.silent else self.limited.get("processes") or {}
        if not code or self.stopped or "refused" not in uncounted or uncounted["refused"] is not None:
            return []
        limit = uncounted["limit"]
        return [f"hlyn: if a process couldn't start (\"Cannot fork\", \"Resource temporarily unavailable\"), "
                f"the run reached --processes {limit}.", f"      Allow more with --processes {limit * 2}"]

    def _left(self) -> list[str]:
        """Rows on what the command left running: ended, kept, or not ended."""
        got = {} if self.silent else self.leftovers or {}
        count, names = got.get("value") or 0, ", ".join(got.get("names") or [])
        programs = f"{count} program{'s' if count != 1 else ''}"
        from .locks import rows as lock_rows

        rows = [] if self.silent else lock_rows(self.locks)
        capped = {} if self.silent else self.limited.get("processes") or {}
        if capped.get("refused"):
            refused, limit = capped["refused"], capped["limit"]
            plural = "es" if refused != 1 else ""
            rows += [f"hlyn: {refused} new process{plural} couldn't start: the run reached "
                     f"--processes {limit}.", f"      Allow more with --processes {limit * 2}"]
        if got.get("kept") and count:
            # The command's process group where any is in it: a chain's pids
            # are gone before they are read, its group isn't. SIGTERM first,
            # as hlyn's own ending does (T36), then SIGKILL: a program that
            # catches SIGTERM (an interpreter runs its handler later, after
            # a fork already under way) can go on in a child that never
            # heard it; SIGKILL can't be caught (HL-113). A group is named
            # as `-TERM -N` and `-KILL -N`: the forms every shell measured
            # takes (dash refuses `kill -9 -- -N`, bash `kill -s KILL -N`).
            group = got.get("group")
            pids = [str(pid) for pid in got.get("pids") or []]
            targets = " ".join([f"-{group}", *pids] if group else pids)
            listed = len(got.get("names") or [])
            more = f" and {count - listed} more" if count > listed else ""
            rows += [f"hlyn: kept running, still confined: {programs} ({names}{more}).",
                     f"      Stop them with: kill {'-TERM ' if group else ''}{targets}",
                     f"      If any remain:  kill -KILL {targets}"]
        elif got.get("ended"):
            # What the ending ended, not the count before it: one scan there
            # can miss a fork-and-exit chain the ending then finds (HL-89).
            # Its names only where the two agree; the record keeps both.
            ended = got["ended"]
            which = names if count == ended else ""
            said = f"{ended} program{'s' if ended != 1 else ''} the command left running"
            rows += [f"hlyn: ended {said}{': ' + which if which else ''}.",
                     "      Keep them with --keep-running"]
            if got.get("ended_by") == "scans":
                # Found by scanning, not by the run's cgroup: one that leaves
                # the command's group in every new process can outrun the
                # scans (HL-116, SECURITY.md). Said only when some were
                # ended, with why there was no cgroup and where to look.
                why = got.get("cgroup_why") or "none here"
                rows += [f"      Found by scans, not a cgroup ({why}):",
                         "      a chain that leaves its group can outrun them. See: hlyn probe"]
        if got.get("survivors"):
            rows += [f"hlyn: couldn't end: {', '.join(got['survivors'])}."]
        if got.get("unended"):
            rows += [f"hlyn: couldn't end what the command left running: {got['unended']}."]
        return rows

    def _screen(self) -> list[str]:
        """A row when hlyn couldn't be sure the terminal is as it was."""
        if self.silent:
            return []
        doubts = ("the terminal didn't", "the terminal could")
        unsure = [said for said in self.terminal if said.startswith(doubts)]
        if not unsure:
            return []
        return [f"hlyn: {unsure[0]}.", "      If the screen looks wrong, run: reset"]

    def _listed(self, items: list[Entry], cmd: list[str]) -> list[str]:
        """The refusals as rows, then what allows them all, for `text`."""
        out = self._rows(items, cmd)
        if self.more:
            out.append(f"  and {self.more} more refusals past the first {LIMIT}, not listed.")
        if self.unlogged and not isinstance(self.plan.log, str):  # a log file: `log.missing` says it
            out.append(f"  {self.unlogged} of these couldn't be written to hlyn's log: it wasn't being "
                       f"read fast enough (a log file keeps up: --log PATH).")
        combined = [e.allow for e in items if e.allow and not e.quiet]
        unique = list(dict.fromkeys(combined))
        if 1 < len(unique) <= ALL:
            out.append(f"  to allow all of these: {' '.join(unique)}")
        elif len(unique) > ALL:
            out.append(f"  {len(unique)} different flags would allow these. Add --json to see each, "
                       f"and allow only what the command should reach.")
        if any(e.kind == "net" and e.allow and e.allow.startswith("--net ") and not e.allow[6:].isdigit()
               for e in items):
            # 4.6: the agent picks where it tries to go.
            out.append("  Only allow hosts you recognise: an injected agent chooses where it "
                       "tries to go.")
        return out

    def brief(self, code: int, cmd: Iterable[str] = (), log: str | None = None,
              hide: Callable[[Entry], bool] | None = None, stream: TextIO | None = None,
              who: Callable[[Entry], str] | None = None, name: str = "Claude Code",
              verb: str = "hlyn claude") -> str:
        """`text`, as a table for `hlyn claude` and `hlyn opencode` (`name` is
        the agent, `verb` the command to run it): one line per refusal fitted
        to the window, the flag that allows it on the right, then a single
        line to start with next time. `hide` drops refusals the caller
        expects (Claude Code asking the keychain after hlyn signed it in);
        `--json` and the record keep them. `who` names what started a
        refusal when it can ("the github plugin"), so a person who did nothing
        sees where it came from."""
        import signal

        from .term import Paint, squeeze, width

        if code and (self.silent or not self.items()):
            return self.text(code, cmd)
        items = [] if self.silent else [e for e in self.items() if not (hide and hide(e))]
        if not code:
            items = [e for e in items if not e.quiet]
        killed = code == -signal.SIGSYS
        if not items:
            if killed:
                return self.text(code, cmd)
            return "".join(f"{row}\n" for row in [*self._capped(code), *self._left(), *self._screen()])
        stream = stream or sys.stderr
        paint, cols = Paint(stream), width(stream)
        count = len(items) + self.more
        ending = {0: "ended", -signal.SIGSYS: "was stopped by the kernel"}.get(code)
        if self.stopped:
            ending = "was stopped by hlyn"
        how = ending or (f"stopped (signal {-code})" if code < 0 else f"exited with code {code}")
        lines = ["", paint(f"{name} {how}. hlyn blocked "
                           f"{count} thing{'s' if count != 1 else ''}:", "bold"), ""]
        words = {"read": "read", "write": "write", "exec": "run", "net": "network", "bind": "listen"}
        import textwrap

        from .term import table

        grid: list[tuple[str, str, list[str | list[str]]]] = []
        below: dict[str, list[str]] = {}  # notes too long for a cell, said once in full under the table
        room = max(20, cols // 3)
        for e in items:
            source = who(e) if who else ""
            right = source or e.allow or ("kept closed: a credential" if e.credential else (e.note or ""))
            target = e.target.removesuffix(":443") if e.kind == "net" else e.target
            if not (source or e.allow or e.credential or e.quiet) and len(right) > room:
                below.setdefault(right, []).append(target)
                right = "see below"
            grid.append(("✗", "red", [words.get(e.kind, e.kind), target, right]))
        lines += table(["what", "blocked", "from · to allow"], grid, cols, paint, flex=1)
        if killed:
            # The kill is what the person saw; the refusal before it is the
            # likely cause (`text`, HL-73).
            said = textwrap.wrap("It made a system call hlyn never allows. A program that crashes after a "
                                 "refusal ends this way, so one of these is likely the cause.", cols - 4)
            lines += [paint(f"  {row}", "dim") for row in said]
        for note, targets in below.items():
            heading = squeeze(", ".join(targets), cols - 4)
            said = textwrap.wrap(note, cols - 6)
            lines += ["", f"  {paint(heading, 'bold')}", *(f"    {row}" for row in said)]
        if self.more:
            lines.append(paint(f"     and {self.more} more, past the first {LIMIT}", "dim"))
        allows = list(dict.fromkeys(e.allow for e in items if e.allow and not e.quiet))
        if allows:
            lines.append("")
            again = f"{verb} " + " ".join(allows)
            if len(again) + 15 <= cols:
                lines.append(f"  to allow:  {paint(again, 'bold')}")
            else:
                lines.append(f"  to allow: add the flags above you trust to {verb}")
            if any(a.startswith("--net ") and not a[6:].isdigit() for a in allows):
                lines.append(paint("  allow only hosts you recognise", "dim"))
        if log:
            lines.append(paint(f"  every refusal: {tilde(log)}", "dim"))
        if items and self.why:
            lines.append(paint(f"  this list may be incomplete: {self.why}", "dim"))
        return "\n".join([*lines, *self._capped(code), *self._left(), *self._screen()]) + "\n"

    def _group(self, items: list[Entry]) -> list[Entry]:
        """Entries sharing one suggested flag, folded into a single line.

        A program refused 6,400 files in one folder needs one line saying so,
        not 6,400 lines saying `--write` that folder again.
        """
        out: list[Entry] = []
        together: dict[tuple[str, str, bool], list[Entry]] = {}
        for e in items:
            if e.kind not in ("read", "write", "exec"):
                # Only paths fold: "N paths under X" means nothing for a
                # socket or a service, and their flags may name no folder.
                out.append(e)
            elif e.allow and not e.quiet:
                together.setdefault((e.kind, e.allow, False), []).append(e)
            elif e.quiet and not e.allow and e.note:
                # The same harmless thing, many times: one line.
                together.setdefault((e.kind, e.note, True), []).append(e)
            else:
                out.append(e)
        for (kind, said, quiet), group in together.items():
            if len(group) == 1:
                out.append(group[0])
                continue
            if quiet:
                paths = [os.path.expanduser(e.target) for e in group]
                try:
                    where = safe(tilde(os.path.commonpath(paths)))
                except ValueError:
                    where = "several places"
                merged = Entry(kind, f"{len(group)} paths under {where}", None, said, quiet=True,
                               source=group[0].source)
            else:
                where = said.split(" ", 1)[1]
                merged = Entry(kind, f"{len(group)} paths under {where}", said, source=group[0].source)
            for e in group:
                merged.by |= e.by
                merged.count += e.count
            out.append(merged)
        return sorted(out, key=lambda e: (not e.credential, e.quiet, ORDER.get(e.kind, 9),
                                          _natural(e.target)))

    def _rows(self, items: list[Entry], cmd: list[str]) -> list[str]:
        items = self._group(items)
        hidden = max(0, len(items) - ROWS)
        items = items[:ROWS]
        width = min(max(len(e.target) for e in items), 44)
        mine = self._names(cmd)
        rows = []
        last = None
        for e in items:
            # A reason said on the line above isn't said again: thirty
            # addresses dialled directly need the explanation once.
            repeat = bool(e.note) and e.note == last
            note = "" if repeat else e.note
            last = e.note
            if e.allow:
                said = f"allow with {e.allow}" + (f" ({note})" if note else "")
            else:
                said = "same as above" if repeat else (note or "refused; no flag allows it")
            extra = []
            # Only processes other than the command itself are named: saying
            # "by python" on every line of a Python agent's report is noise.
            others = sorted(name for name in e.by if not self._same(name, mine))
            if others:
                extra.append("by " + ", ".join(others[:3]) + (" and others" if len(others) > 3 else ""))
            if e.count > 1:
                extra.append(f"{e.count}+ times" if e.source == "program" else f"{e.count} times")
            tail = f"  [{'; '.join(extra)}]" if extra else ""
            rows.append(f"  {e.kind:<6} {e.target:<{width}}  {said}{tail}")
        if hidden:
            lines = f"line{'s' if hidden != 1 else ''}"
            rows.append(f"  and {hidden} more {lines}. Add --json to see all of them.")
        return rows

    def _names(self, cmd: list[str]) -> set[str]:
        """What the command's own process can be called in a report.

        The kernel names a process after its executable, cut to 15 characters,
        and macOS after the bundle (`Python` for `python3`), so `python3` may
        appear as `python3.13` or `Python`.
        """
        if not cmd:
            return set()
        names = {os.path.basename(cmd[0])}
        found = self.which(cmd[0])
        if found:
            names.add(os.path.basename(os.path.realpath(found)))
        return {name[:15].lower() for name in names if name}

    @staticmethod
    def _same(name: str, mine: set[str]) -> bool:
        low = name.lower()
        return any(low == m or m.startswith(low) or low.startswith(m) for m in mine)

    def _removed(self) -> str:
        names = self.env
        secrets = [n for n in names if secret(n)]
        shown = secrets[:3] or names[:3]
        lead = "including" if secrets else "e.g."
        example = shown[0]
        count = len(names)
        return (
            f"hlyn: removed {count} environment variable{'s' if count != 1 else ''} "
            f"({lead} {', '.join(safe(n) for n in shown)}).\n"
            f"      Keep one with --env NAME, e.g. --env {safe(example)}"
        )
