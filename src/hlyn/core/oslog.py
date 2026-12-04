# SPDX-License-Identifier: Apache-2.0
"""Hearing refusals on macOS: Seatbelt's own reports, from the system log.

Seatbelt writes every refusal to the unified log, from the kernel, naming the
process, the operation and the path:

    Sandbox: python3(4211) deny(1) file-read-data /Users/k/.ssh/id_ed25519

Four things about reading it were found by measurement, not documentation
(see FINDINGS.md):

- **Only a live stream has them in time.** `log show` returns them only
  seconds later, a few at a time (measured 2026-12-04; once it returned none);
  `log stream` has them as they come, without root. So the stream is started
  before the command and read while it runs.
- **The stream says it is ready before it is.** It prints its header and then
  misses whatever happens in the next moments. So readiness is proven by
  writing a marker to the log and waiting to see it come back; the same
  marker, written after the command exits, proves the stream has caught up.
- **Every refusal carries our tag.** The profile's `(deny default)` is given
  `(with message TAG)`, and Seatbelt appends TAG to each report it makes --
  for the command and for every process it starts, since they inherit the
  environment. That scopes the stream to this run exactly, with no process-tree
  bookkeeping, and the tag is written by the kernel: the agent cannot forge a
  report from the `Sandbox` sender.
- **It is best-effort.** A few percent of reports never arrive, more when the
  log daemon is busy. When the end marker is late, the report says the list
  may be incomplete; a report that simply went missing cannot be detected.
- **A program can go unreported whole.** Every program starting under the
  profile is refused /dev/dtracehelper (90 runs of 90: Python, Rust, C), so
  every run hears from the command at least once; a program just built, run
  the first time, was heard from not at all, three runs in a row (HL-109).
  `cli` says so when the command's pid is not in `heard`.
- **A burst loses most of them, silently.** The system log passes Seatbelt's
  reports on at about 100 in 10 ms; past that it drops them with no notice,
  no loss event, and the same ones for every reader (two streams side by
  side heard the same 554 of 3000; HL-91). What does arrive comes crowded at
  that rate, so a run that crowds `BURST` reports into `WINDOW` says its list
  may be incomplete. `log show` is no remedy: it fills in for more than 10 s
  after the run (36 of 300 at +0.8 s, 222 at +10.8 s).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import select
import signal
import subprocess
import time
from collections.abc import Mapping
from datetime import datetime

from ..policy import Policy
from ..report import Denial

__all__ = ["Listener", "burst", "crowded", "parse", "when"]

LOG = "/usr/bin/log"
LOGGER = "/usr/bin/logger"

READY = 3.0  # seconds to wait for the stream to prove it is connected
CAUGHT = 2.0  # seconds to wait for it to catch up after the command exits
# After our end marker, how long the stream must stay quiet before it is
# taken as caught up. The marker goes through syslog and can overtake kernel
# refusal reports still on their way: measured 2026-11-23 on macOS 27, the
# last came up to 9 ms after it, and stopping at the marker lost the tail of
# every burst (17-24 of 42 listed; HL-79). 50 ms: with 30, 50 and 80 ms,
# idle and with the CPU saturated, no run missed a refusal the system log
# carried (54 runs); 150 ms cost 195 ms at the end of every run, 50 ms 83.
SETTLE = 0.05
# A burst: this many of the run's reports within WINDOW seconds of each other
# (the kernel's own times). Measured 2026-12-04, macOS 27 arm64, 500 refusals
# at each spacing: 500 us apart or more, none lost and at most 21 in 10 ms;
# 200 us, 0-3 lost and 51 in 10 ms; closer, up to 381 lost and 80-114 (CPU
# saturated: 416). Between the two, so a run that lost none is rarely told so.
BURST = 40
WINDOW = 0.01

# The kernel writes `Sandbox: NAME(PID) deny(N) OP TARGET`, and the agent picks
# both NAME (any program it can run) and TARGET (any path it tries). So the
# first `(PID) deny(N) OP` is the kernel's: text forged inside a path always
# comes after it. A name made to look like one is a limit, said in FINDINGS.
# A path may hold any character, a newline included (measured, macOS 27).
LINE = re.compile(
    r"(?:(?P<times>\d+) duplicate reports? for )?Sandbox: (?P<name>.+?)\((?P<pid>\d+)\) "
    r"deny\(\d+\) (?P<op>\S+)(?: (?P<target>.*))?",
    re.DOTALL,
)
ADDRESS = re.compile(r"^(?:remote|local):(?P<host>.*):(?P<port>\d+)$")

# Seatbelt reports paths after resolving them, so /etc arrives as
# /private/etc. People type the short form, and it is what they should see.
PRIVATE = ("/private/etc", "/private/tmp", "/private/var")


def short(path: str) -> str:
    """`/private/etc/hosts` as `/etc/hosts`. On macOS those are the same file."""
    for item in PRIVATE:
        if path == item or path.startswith(item + "/"):
            return path[len("/private"):]
    return path


def kind(op: str) -> str:
    """The policy field a Seatbelt operation belongs to."""
    if op.startswith("file-read"):
        return "read"
    if op.startswith("file-write"):
        return "write"
    if op.startswith("process-exec"):
        return "exec"
    if op == "network-outbound":
        return "net"
    if op in ("network-bind", "network-inbound"):
        return "bind"
    # Mach services, sysctl, shared memory, IOKit, preferences: the operating
    # system's own plumbing, which no policy field grants.
    return "system"


def parse(line: str, tag: str) -> Denial | None:
    """One refusal from one line of `log stream --style ndjson`, or None."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    message = event.get("eventMessage")
    sender = event.get("senderImagePath")
    if not isinstance(message, str) or not isinstance(sender, str):
        return None
    # Only Seatbelt itself, never a process that wrote something similar.
    if not sender.endswith("/Sandbox") or event.get("processImagePath") != "/kernel":
        return None
    body, _, last = message.rpartition("\n")
    if last != tag:
        return None
    found = LINE.fullmatch(body)
    if not found:
        return None
    op = found["op"]
    target = found["target"] or ""
    what = kind(op)
    if what in ("read", "write", "exec"):
        target = short(target)
    elif what in ("net", "bind"):
        address = ADDRESS.match(target)
        if address:
            host = address["host"]
            target = address["port"] + ("" if host in ("*", "") else f" {host}")
        elif target.startswith("/"):
            target = "unix:" + short(target)
    return Denial(
        kind=what,
        target=target,
        op=op,
        by=found["name"],
        pid=int(found["pid"]),
        count=int(found["times"] or 1),
        source="kernel",
    )


# `log stream` would outlive a hlyn killed with -9: started in a session of its
# own, it gets no signal, and nothing it filters for comes after, so it never
# writes to the closed pipe either (HL-86). So a shell starts it and waits on
# a pipe only hlyn writes to: when hlyn is gone, by any means, the pipe reads
# end-of-file and the shell ends the stream. The shell lets go of the stream's
# output, so hlyn still sees end-of-file when the stream itself exits.
LIFELINE = 'exec 3<&0 0</dev/null; "$0" "$@" & stream=$!; exec >&-; read -r _ <&3; kill "$stream" 2>/dev/null'

def when(line: str) -> float | None:
    """The time the system log gave one event, in seconds, or None."""
    try:
        stamp = json.loads(line).get("timestamp")
        return datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S.%f%z").timestamp()
    except (ValueError, TypeError, AttributeError):
        return None


def crowded(times: list[float]) -> int:
    """The most of `times` within `WINDOW` seconds of each other."""
    ordered, most, first = sorted(times), 0, 0
    for last, at in enumerate(ordered):
        while at - ordered[first] >= WINDOW:
            first += 1
        most = max(most, last - first + 1)
    return most


def burst(times: list[float]) -> str | None:
    """Why a list of refusals heard at `times` may be incomplete, or None."""
    most = crowded(times)
    if most < BURST:
        return None
    return (f"refusals came faster than macOS reports them ({most} in {WINDOW * 1000:.0f} ms), "
            "and it drops the rest without saying")


class Listener:
    """Streams Seatbelt's reports for one tagged run."""

    source = "kernel"

    def __init__(self) -> None:
        self.tag: str | None = "hlyn-" + secrets.token_hex(12)
        self.why: str | None = None
        self._mark = f"{self.tag}-mark"
        self._stream: subprocess.Popen[bytes] | None = None
        self._rest = b""
        self._held: list[Denial] = []
        self._writers: set[int] = set()  # the processes that wrote our markers
        self._times: list[float] = []  # when each refusal heard was made: a burst loses some (`BURST`)
        self.heard: set[int] = set()  # the processes any report came from (`cli`: the command among them)
        if not (os.access(LOG, os.X_OK) and os.access(LOGGER, os.X_OK)):
            self.why = "the system log tools are missing"
            self.tag = None

    def grant(self, plan: Policy) -> Policy:
        return plan  # nothing the command has to reach: the kernel reports for it

    def env(self, keep: Mapping[str, str]) -> dict[str, str]:
        return {}

    def start(self) -> None:
        if self.tag is None:
            return
        predicate = (
            f'(sender == "Sandbox" AND eventMessage CONTAINS "{self.tag}") '
            f'OR eventMessage CONTAINS "{self._mark}"'
        )
        try:
            # In a session of its own: Ctrl-C and Ctrl-Z at a terminal go to
            # the whole foreground job, and would otherwise end or stop the
            # stream along with the command, losing the report of what it was
            # refused (tests/test_terminal.py). It is ended by `finish`, or,
            # when hlyn dies without it (kill -9), by its lifeline (HL-86).
            self._stream = subprocess.Popen(  # noqa: S603 - fixed programs, fixed arguments
                ["/bin/sh", "-c", LIFELINE, LOG, "stream", "--style", "ndjson", "--predicate", predicate],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            self._fail(f"the system log could not be read ({exc.strerror})")
            return
        if self._stream.stdout is None:  # cannot happen with stdout=PIPE; typed as optional
            self._fail("the system log could not be read")
            return
        os.set_blocking(self._stream.stdout.fileno(), False)
        if not self._wait("start", READY, again=True):
            self._fail("the system log did not respond in time")

    def _fail(self, why: str) -> None:
        self.why = why
        self.tag = None  # no tag in the profile: nothing would read it
        self._kill()

    def _say(self, word: str) -> None:
        """Writes our marker into the system log.

        Through the C library's `syslog` rather than by running `logger`:
        the same log, measured equally reliable, without starting a process
        each time -- which is most of what waiting for the stream used to cost.
        """
        text = f"{self._mark} {word}"
        try:
            import syslog

            syslog.syslog(syslog.LOG_NOTICE, text)
            syslog.closelog()  # nothing of ours left open for the command to inherit
            self._writers.add(os.getpid())
        except Exception:  # noqa: BLE001 - fall back to the program that does the same
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                writer = subprocess.Popen(  # noqa: S603 - fixed program; the marker is our own hex
                    [LOGGER, text],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                self._writers.add(writer.pid)  # its marker counts: we started it
                writer.wait(timeout=2)

    def _wait(self, word: str, limit: float, again: bool) -> bool:
        """Reads until our marker `word` comes back, holding any refusals seen.

        With `again`, the marker is repeated until it arrives: a stream that
        is not connected yet drops it, which is the whole point of waiting.
        """
        want = f"{self._mark} {word}"
        end = time.monotonic() + limit
        next_say = 0.0
        if not again:
            self._say(word)
        while time.monotonic() < end:
            if again and time.monotonic() >= next_say:
                self._say(word)
                next_say = time.monotonic() + 0.03
            for line in self._lines(0.01):
                if self._ours(line, want):
                    return True
                found = self._take(line)
                if found is not None:
                    self._held.append(found)
        return False

    def _ours(self, line: str, want: str) -> bool:
        """Whether `line` is our marker, written by this process. The agent can
        write to the system log too, and a marker it forged would end the wait
        and hide that the stream fell behind (measured: the stream gives the
        writer's `processID`: this process for `syslog`, `logger`'s for the fallback)."""
        try:
            event = json.loads(line)
        except ValueError:
            return False
        return (isinstance(event, dict) and event.get("eventMessage") == want
                and event.get("processID") in self._writers)

    def _lines(self, timeout: float) -> list[str]:
        stream = self._stream
        if stream is None or stream.stdout is None:
            return []
        fd = stream.stdout.fileno()
        try:
            ready, _, _ = select.select([fd], [], [], timeout)
        except (OSError, ValueError):
            return []
        if not ready:
            return []
        try:
            chunk = os.read(fd, 1 << 16)
        except BlockingIOError:
            return []
        except OSError:
            return []
        if not chunk:
            return []
        *lines, self._rest = (self._rest + chunk).split(b"\n")
        if len(self._rest) > 1 << 16:
            self._rest = b""
        return [line.decode("utf-8", "replace") for line in lines]

    def fileno(self) -> int | None:
        stream = self._stream
        if stream is None or stream.stdout is None:
            return None
        return stream.stdout.fileno()

    def read(self) -> list[Denial]:
        out, self._held = self._held, []
        for line in self._lines(0):
            found = self._take(line)
            if found is not None:
                out.append(found)
        return out

    def _take(self, line: str) -> Denial | None:
        """One refusal from `line`, its time kept to tell a burst."""
        found = parse(line, self.tag or "")
        if found is not None:
            self.heard.add(found.pid)
            at = when(line)
            if at is not None:
                self._times.append(at)
        return found

    def finish(self) -> list[Denial]:
        if self._stream is None:
            return self.read()
        out = self.read()
        end = time.monotonic() + CAUGHT
        if not self._wait("end", CAUGHT, again=False) or not self._settle(end):
            self.why = "the system log fell behind"
        if self.why is None:
            self.why = burst(self._times)
        out.extend(self._held)
        self._held = []
        self._kill()
        return out

    def _settle(self, end: float) -> bool:
        """Read until the stream has been quiet for `SETTLE` seconds, holding
        what it brings; False if refusals were still coming at `end`."""
        quiet = time.monotonic() + SETTLE
        while time.monotonic() < quiet:
            if time.monotonic() >= end:
                return False
            for line in self._lines(0.02):
                found = self._take(line)
                if found is not None:
                    self._held.append(found)
                    quiet = time.monotonic() + SETTLE
        return True

    def _kill(self) -> None:
        stream, self._stream = self._stream, None
        if stream is None:
            return
        with contextlib.suppress(OSError):
            os.killpg(stream.pid, signal.SIGKILL)  # the lifeline and the stream: a group of their own
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            stream.wait(timeout=2)
        for end in (stream.stdin, stream.stdout):
            if end is not None:
                with contextlib.suppress(OSError):
                    end.close()

    def close(self) -> None:
        self._kill()
