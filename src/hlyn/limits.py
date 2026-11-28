# SPDX-License-Identifier: Apache-2.0
"""Resource limits: the values people give them, read one way, and their flags.

Every limit takes a size (KB, MB or GB, as powers of 1024), a time (s, m or
h) or a count, read here and nowhere else; `--seal-every` reads its words
here too (`amount`) and keeps its own messages. A value that can't be read is
refused in two short rows, what is wrong and then what works, with the
person's own number in the example.

A flag is added (`flags`) in the same change as the code that enforces it,
never before: a limit that parses and does nothing would be a promise nobody
keeps (DESIGN-resource-limits.md §1, §13e). Design: §2 (flags), §8 (the
`limits` row).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any

SIZES = {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30}
TIMES = {"s": 1, "m": 60, "h": 3600}

# The largest of each that is read. More is surely a slip of the keyboard,
# and every one of these still fits the kernel's 64-bit limits.
SIZE_MOST = 1 << 50  # 1048576GB
FILES_MOST = 1 << 20  # Linux's default nr_open: no process can hold more
TIME_MOST = 366 * 24 * 3600  # 8784h, a year

# Sizes in other tools' spellings (Docker's 512m and 4g, ls's 4K) and in
# terabytes, as what they are here. In a size, m is not minutes: it is
# refused with this. A time in days is said back in hours (`seconds`).
_SPELT = {"k": (1, "KB"), "kib": (1, "KB"), "m": (1, "MB"), "mib": (1, "MB"), "g": (1, "GB"),
          "gib": (1, "GB"), "t": (1024, "GB"), "tb": (1024, "GB"), "tib": (1024, "GB")}

_MARGIN = " " * len("hlyn: ")  # the second row lines up under the first's words


def amount(word: str) -> tuple[int, str] | None:
    """A whole number and the letters after it, in lower case ("" for none),
    or None if `word` is not that. Spaces around it are allowed, not inside.
    At most 18 digits: past that it is no amount anyone means, and Python
    itself refuses to read a number of more than 4300."""
    found = re.fullmatch(r"([0-9]{1,18})([a-z]*)", word.strip().lower())
    return (int(found.group(1)), found.group(2)) if found else None


def size(flag: str, word: str, most: int = SIZE_MOST) -> int:
    """`word` as a number of bytes (512MB), or ValueError naming `flag`."""
    got = amount(word)
    _check_long(flag, word, f"{most // SIZES['gb']}GB")
    if got is not None and got[1] in SIZES:
        return _within(flag, word, got[0] * SIZES[got[1]], SIZES["kb"], most, f"{most // SIZES['gb']}GB")
    number, unit = got if got is not None else (0, "")
    times, said = _SPELT.get(unit, (1, "MB"))
    example = _whole(word, SIZES) or f"{number * times or 512}{said}"
    why = ("isn't a size: m is minutes here" if unit == "m"
           else "needs a unit" if got is not None and not unit else "isn't a size")
    raise _refused(flag, word, why, "Use KB, MB or GB:", example)


def seconds(flag: str, word: str, most: int = TIME_MOST) -> int:
    """`word` as a number of seconds (30s, 5m, 2h), or ValueError naming `flag`."""
    got = amount(word)
    _check_long(flag, word, f"{most // TIMES['h']}h")
    if got is not None and got[1] in TIMES:
        return _within(flag, word, got[0] * TIMES[got[1]], 1, most, f"{most // TIMES['h']}h")
    number, unit = got if got is not None else (0, "")
    if got is not None and not unit:
        raise _refused(flag, word, "needs a unit", "Use s, m or h:", f"{number}s")
    example = f"{number * 24}h" if unit == "d" and number else _whole(word, TIMES) or f"{number or 30}m"
    raise _refused(flag, word, "isn't a time", "Use s, m or h:", example)


def count(flag: str, word: str, most: int) -> int:
    """`word` as a whole number (256), or ValueError naming `flag`."""
    got = amount(word)
    _check_long(flag, word, str(most))
    if got is not None and not got[1]:
        return _within(flag, word, got[0], 1, most, str(most))
    number, unit = got if got is not None else (0, "")
    example = number * 1000 if unit == "k" else number or 100
    raise _refused(flag, word, "isn't a whole number", "Use one with no unit:", str(example))


def _refused(flag: str, word: str, why: str, use: str, example: str) -> ValueError:
    """Two rows: what is wrong with the value, then what works, as a flag to type."""
    return ValueError(f"{flag} {_shown(word)} {why}.\n{_MARGIN}{use} {flag} {example}")


def _check_long(flag: str, word: str, most_said: str) -> None:
    """A number of more digits than `amount` reads is too large, whatever its unit."""
    if re.fullmatch(r"[0-9]{19,}[a-z]*", word.strip().lower()):
        raise _refused(flag, word, "is too large", "The most is", most_said)


def _within(flag: str, word: str, value: int, least: int, most: int, most_said: str) -> int:
    if value < least:
        raise _refused(flag, word, "is too small", "The least is", f"1{_unit(word)}")
    if value > most:
        raise _refused(flag, word, "is too large", "The most is", most_said)
    return value


def _whole(word: str, units: dict[str, int]) -> str | None:
    """A number with a fraction (1.5GB) as the same amount in whole units of
    the next size down (1536MB), or None."""
    found = re.fullmatch(r"([0-9]{1,9})\.([0-9]{1,9})([a-z]+)", word.strip().lower())
    if found is None or found.group(3) not in units:
        return None
    whole, part, unit = found.groups()
    tenths, left = divmod(int(part) * units[unit], 10 ** len(part))
    value = int(whole) * units[unit] + tenths
    for name, size in sorted(units.items(), key=lambda item: -item[1]):
        if not left and value and value % size == 0:
            return f"{value // size}{name.upper() if name.endswith('b') else name}"
    return None


def _unit(word: str) -> str:
    got = amount(word)
    return got[1].upper() if got and got[1] in SIZES else got[1] if got else ""


def _shown(word: str) -> str:
    """The word as typed, safe to print: no terminal control characters, and
    not so long the message wraps out of sight."""
    word = word.strip()
    shown = word if word.isprintable() and word else repr(word)
    return shown if len(shown) <= 24 else shown[:21] + "..."


@dataclass(frozen=True)
class Limits:
    """The limits a run was given. Each is added with the code that enforces it."""

    log_full: str = "stop"  # or "continue": go on while the record can't be written
    keep_running: bool = False  # leave what the command started running when it ends (T36)
    file_size: int | None = None  # bytes: no file the command writes grows past it (RLIMIT_FSIZE)
    files: int | None = None  # descriptors each process may hold open at once (RLIMIT_NOFILE)
    core_dumps: bool = False  # let a crash write a core file of the command's memory (T30)
    time: int | None = None  # seconds the run may last (--time), then it is stopped
    idle: int | None = None  # seconds nothing in the run may change (--idle), then it is stopped
    processes: int | None = None  # processes the run may have at once (--processes)
    memory: int | None = None  # bytes the run may hold at once, the whole tree (--memory): cgroup memory.max
    memory_why: str = ""  # Linux: why not the cgroup, where --memory is watched instead (HL-17.33)
    locked: str | None = None  # a memory watcher's lock: "" locked, else why not; None: no watcher (T20)
    cpu: int | None = None  # CPU seconds the whole run may use (--cpu), then it is stopped
    disk_floor: int | None = None  # bytes free the run's filesystems keep (--disk-floor), else stopped
    scratch: int | None = None  # bytes of the run's own scratch folder, a tmpfs (--scratch, HL-17.39)
    scratch_at: str = ""  # where it is, for the record
    nproc: int | None = None  # the kernel's cap where --processes is counted in the run's user namespace
    backstop: int | None = None  # macOS: the kernel's cap between hlyn's counts (RLIMIT_NPROC), if set
    backstop_why: str = ""  # macOS: why there is no backstop
    nproc_why: str = ""  # why it is counted there: what kept the run from a cgroup

    @property
    def unrecorded(self) -> bool:
        return self.log_full == "continue"

    def rows(self) -> list[dict[str, Any]]:
        """The record's `limits` row: each limit, its value, and what enforces it."""
        from . import full

        log_full = "continue" if self.unrecorded else f"stop after {full.LIMIT:.0f}s"
        left = "kept running" if self.keep_running else "ended when the command ends"
        rows = [{"limit": "log-full", "value": log_full, "by": "watched by hlyn"},
                {"limit": "leftovers", "value": left, "by": "hlyn"}]
        if self.file_size is not None:
            rows.append({"limit": "file-size", "value": said(self.file_size), "by": "kernel (RLIMIT_FSIZE)"})
        if self.files is not None:
            rows.append({"limit": "files", "value": str(self.files), "by": "kernel (RLIMIT_NOFILE)"})
        if self.time is not None:
            rows.append({"limit": "time", "value": said_time(self.time), "by": "watched by hlyn"})
        if self.idle is not None:
            rows.append({"limit": "idle", "value": said_time(self.idle), "by": "watched by hlyn"})
        if self.processes is not None:
            counted = ("kernel (RLIMIT_NPROC in the run's user namespace; "
                       "hlyn's 2 helpers there not counted in it)")
            why = f"; no cgroup: {self.nproc_why}" if self.nproc_why else ""
            by = "kernel (cgroup pids.max)" if self.nproc is None else counted + why
            if sys.platform == "darwin":
                by = ("watched by hlyn every 1 s, stopped past it; " + (
                    "kernel backstop near it (RLIMIT_NPROC), shared with the user's other processes"
                    if self.backstop is not None else
                    f"no kernel backstop: {self.backstop_why or 'not worked out for this run'}"))
            rows.append({"limit": "processes", "value": str(self.processes), "by": by})
        if self.memory is not None:
            by = "kernel (cgroup memory.max, swap off: the whole run ended together past it)"
            if self.memory_why:
                by = (f"watched by hlyn (the run's RSS, confirmed by PSS past it), then ended; "
                      f"no cgroup: {self.memory_why}")
            if sys.platform == "darwin":
                by = ("watched by hlyn (the run's footprints, confirmed by proportional shares past it), "
                      "then ended")
            rows.append({"limit": "memory", "value": said(self.memory), "by": by})
        if self.scratch is not None:
            rows.append({"limit": "scratch", "value": said(self.scratch),
                         "by": f"kernel (a tmpfs of the run's own as TMPDIR, {self.scratch // 4096} files "
                               "at most; counts as memory; the agent's other writes in its folder aren't "
                               "capped)"})
        if self.disk_floor is not None:
            rows.append({"limit": "disk-floor", "value": said(self.disk_floor),
                         "by": "watched by hlyn (statvfs on the filesystems it writes to), stopped at once"})
        if self.cpu is not None:  # how it is counted is said in the stop and the usage row (HL-17.37)
            rows.append({"limit": "cpu", "value": said_time(self.cpu),
                         "by": "watched by hlyn every 1 s (the whole run's CPU), stopped past it"})
        if self.locked is not None:  # the memory watcher in memory or not (T20)
            rows.append({"limit": "watcher", "value": "locked in memory" if not self.locked else "not locked",
                         "by": "mlockall" + (f": {self.locked}" if self.locked else "")})
        if self.nproc is not None:  # what the namespace changes for the command (T38, measured)
            rows.append({"limit": "namespace", "value": "the run's own user and pid namespace",
                         "by": "made for --processes; in it, other users' files and groups show as nobody"})
        if sys.platform == "linux":
            rows.append({"limit": "out-of-memory", "value": "the agent goes first",
                         "by": "kernel (oom_score_adj 1000 on the command)"})
        mac = "; macOS's own crash reports are not covered" if sys.platform == "darwin" else ""
        by = f"kernel (RLIMIT_CORE){mac}"
        rows.append({"limit": "crash-dumps", "value": "allowed" if self.core_dumps else "off", "by": by})
        return rows

    def told(self, now: float) -> str:
        """`HLYN_LIMITS`, for the command and the hooks of its harness: when
        --time stops it (seconds since the epoch, or null) and each limit's
        value, as the record's `limits` row says them. Values only: no path,
        no variable, nothing the run's flags didn't say."""
        deadline = None if self.time is None else round(now + self.time, 3)
        values = {row["limit"]: row["value"] for row in self.rows()}
        return json.dumps({"v": 1, "deadline": deadline, "limits": values}, separators=(",", ":"))

    @staticmethod
    def first() -> None:
        """Linux, in the command's own process before the seal (after it,
        /proc is not the command's to write): when memory runs out, the
        kernel ends the agent before anything else of the user's, the editor
        or the shell it was started from (hlyn and its gate stay at 0). Its
        children inherit it; Landlock keeps it from writing a lower one."""
        if sys.platform != "linux":
            return
        try:
            with open("/proc/self/oom_score_adj", "w") as fh:
                fh.write("1000")
        except OSError as exc:
            print(f"hlyn: couldn't make the agent the first to go when memory runs out: {exc.strerror}",
                  file=sys.stderr)

    def apply(self) -> None:
        """In the command's own process, before exec: the limits the kernel
        keeps for it. SIGXFSZ is ignored on purpose (not left to whatever the
        launching program did): a write past --file-size then fails with
        EFBIG, which the agent can report, instead of killing it."""
        import resource
        import signal

        if sys.platform == "linux" and os.geteuid() == 0:
            _without_sys_resource()
        if self.file_size is not None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.file_size, self.file_size))
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        if self.files is not None:  # soft = hard: the command can't raise it back
            resource.setrlimit(resource.RLIMIT_NOFILE, (self.files, self.files))
        if self.nproc is not None:
            # Only in the run's own user namespace, made just before (T1): the
            # same cap outside it meets the user's every process, and every
            # fork would fail. Without it, the command doesn't start.
            from . import nproc, procns
            from .error import Error

            if not procns.inside or not nproc.own():
                raise Error("--processes is counted in the run's own user namespace, and the command "
                            "isn't in one.\n      Run without --processes")
            resource.setrlimit(resource.RLIMIT_NPROC, (self.nproc, self.nproc))
        if self.backstop is not None and sys.platform == "darwin":
            # The backstop between two of hlyn's counts (HL-17.29), as the
            # launcher worked it out (`processes.plan`): shared and approximate.
            from . import processes

            processes.backstop(self.backstop)
        if not self.core_dumps:
            # 1, not 0: a core file needs a page, so 1 writes none, and the
            # kernel skips a piped core (core_pattern "|...") only at exactly
            # 1. Hard too, so the command can't raise it. A hard limit already
            # 0 can't be raised to 1: then 0 (no core file; a piped one may
            # still be made, HL-83).
            _, hard = resource.getrlimit(resource.RLIMIT_CORE)
            least = 1 if hard == resource.RLIM_INFINITY or hard >= 1 else 0
            resource.setrlimit(resource.RLIMIT_CORE, (least, least))


def _without_sys_resource() -> None:
    """Linux, as root, just before exec: CAP_SYS_RESOURCE out of the command's
    bounding set. With it a process raises its own hard limits, so a command
    run as root undid --file-size, --files and the core limit (measured on the
    root test bed, 2026-11-28: raised (524288, 1048576) to unlimited). After
    exec, root's capabilities are what the bounding set allows
    (capabilities(7)), so the command never has it. Refused, the command
    doesn't start: its limits would be its own to lift."""
    import ctypes
    import ctypes.util

    from .error import Error

    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    if libc.prctl(24, 24, 0, 0, 0) != 0:  # PR_CAPBSET_DROP, CAP_SYS_RESOURCE
        err = ctypes.get_errno()
        raise Error(f"couldn't take CAP_SYS_RESOURCE from the command ({os.strerror(err)}): as root it "
                    "could raise its own limits.\n      Run hlyn as an ordinary user")


DEFAULT = Limits()  # what a run gets with no limit flag
PROCESSES_MOST = 4194304  # the kernel's own most (pid_max)
ENV = "HLYN_LIMITS"  # the variable the command finds them in (`Limits.told`)


def flags(p: argparse.ArgumentParser) -> None:
    """The limit flags built so far, on a command that starts a run."""
    p.add_argument("--log-full", choices=("stop", "continue"), default="stop",
                   help="when the record can't be written for 5 seconds (a full disk): stop the "
                        "command (the default), or continue without those records, counting them")
    p.add_argument("--file-size", metavar="SIZE",
                   help="no file the command writes may grow past SIZE (64MB): a write past it fails")
    p.add_argument("--time", metavar="TIME",
                   help="stop the command once it has run this long (30s, 5m, 2h): asked first, "
                        "then ended 10 s later")
    p.add_argument("--idle", metavar="TIME",
                   help="stop the command once nothing in it has run for this long (5m): no process "
                        "used the CPU, started or ended; asked first, then ended 10 s later")
    p.add_argument("--processes", metavar="N",
                   help="the run may have at most N processes and threads at once: one more fails to "
                        "start (macOS: counted each second, the run stopped past it; the record says how "
                        "it was held)")
    p.add_argument("--cpu", metavar="TIME",
                   help="stop the command once every process of it together has used this much CPU "
                        "(30s, 10m): asked first, then ended 10 s later")
    p.add_argument("--scratch", metavar="SIZE",
                   help="give the command a scratch folder of its own, SIZE at most (64MB), as its TMPDIR: "
                        "a write past it fails (Linux; it counts as memory)")
    p.add_argument("--disk-floor", metavar="SIZE",
                   help="stop the command at once if free space on a filesystem it writes to falls below "
                        "SIZE (1GB)")
    p.add_argument("--memory", metavar="SIZE",
                   help="the run may hold at most SIZE of memory at once, every process of it together "
                        "(512MB, 4GB): past it the whole run is ended, by the kernel where the run has a "
                        "cgroup of its own, else by hlyn, which watches it (the record says which)")
    p.add_argument("--files", metavar="N",
                   help="each of the command's processes may hold at most N files and sockets open at once")
    p.add_argument("--core-dumps", action="store_true",
                   help="let a crash of the command write a core file (a copy of its memory, secrets in it "
                        "included); off by default")
    p.add_argument("--keep-running", action="store_true",
                   help="leave running what the command started and left behind (they stay confined); "
                        "by default hlyn ends them when the command ends")


def read(args: argparse.Namespace) -> Limits:
    """The limits the parsed flags give."""
    from .error import Invalid

    try:
        file_size = None if args.file_size is None else size("--file-size", args.file_size)
        files = None if args.files is None else count("--files", args.files, _most_files())
        limit = None if args.time is None else seconds("--time", args.time)
        idle = None if args.idle is None else seconds("--idle", args.idle)
        processes = None if args.processes is None else count("--processes", args.processes, PROCESSES_MOST)
        memory = None if args.memory is None else size("--memory", args.memory)
        cpu = None if args.cpu is None else seconds("--cpu", args.cpu)
        floor = None if args.disk_floor is None else size("--disk-floor", args.disk_floor)
        scratch = None if args.scratch is None else size("--scratch", args.scratch)
    except ValueError as exc:
        raise Invalid(str(exc)) from None
    return Limits(log_full=args.log_full, keep_running=args.keep_running, file_size=file_size, files=files,
                  core_dumps=args.core_dumps, time=limit, idle=idle,
                  processes=processes, memory=memory, cpu=cpu, disk_floor=floor, scratch=scratch)


def _most_files() -> int:
    """The most --files can be: what this process may raise its own limit to
    (the hard limit, capped by the kernel's own: macOS's RLIM_INFINITY is not
    a number setrlimit takes for open files)."""
    import resource

    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    most = min(hard if hard != resource.RLIM_INFINITY else FILES_MOST, FILES_MOST)
    if sys.platform == "darwin":  # setrlimit refuses more than the kernel's own per-process cap
        import ctypes

        cap, room = ctypes.c_int(0), ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        if libc.sysctlbyname(b"kern.maxfilesperproc", ctypes.byref(cap), ctypes.byref(room), None, 0) == 0:
            most = min(most, cap.value)
    return most


def said_time(value: int) -> str:
    """A number of seconds as people write it: the largest unit it is whole in."""
    for unit, size in (("h", 3600), ("m", 60)):
        if value % size == 0:
            return f"{value // size}{unit}"
    return f"{value}s"


def said(value: int) -> str:
    """A number of bytes as people write it: the largest unit it is whole in."""
    for unit in ("GB", "MB", "KB"):
        if value % SIZES[unit.lower()] == 0:
            return f"{value // SIZES[unit.lower()]}{unit}"
    return f"{value} bytes"
