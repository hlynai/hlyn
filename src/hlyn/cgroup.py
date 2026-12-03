# SPDX-License-Identifier: Apache-2.0
"""Linux: the run's own cgroup, through the user's systemd (HL-17.25; tier C,
DESIGN-resource-limits.md §4b).

A cgroup is the only place Linux caps a whole run's memory and processes and
ends all of it at once. An ordinary user may not make one; systemd makes one
for them: a transient scope with `Delegate=yes` (`systemd-run --user --scope
-p Delegate=yes CMD` asks for one around CMD) is a group of its own that the
user may divide. hlyn asks with systemd's own tools rather than speaking D-Bus
itself: `busctl` puts hlyn's running process in a new scope (the call
`systemd-run` makes, `StartTransientUnit`, with this pid: 17 ms measured), so
nothing is exec'd again and a failure leaves hlyn running to fall back. It
checks what it got, as runc and crun do, before relying on it:
- a user manager is there: `$XDG_RUNTIME_DIR/systemd/private` is a socket
  (runc looks for `$XDG_RUNTIME_DIR/bus`, a different socket that proves less);
- inside, `/proc/self/cgroup` names a scope (cgroup v2), the scope's folder is
  this user's (delegated), and `cgroup.controllers` lists what was really
  delegated (crun re-reads it rather than trusting the request).
Where any of this fails, the reason is said and hlyn falls back to the next
tier (the run's namespaces, or a subreaper: `tree.py`).

In the scope (`Group`), hlyn moves itself to `hlyn/` and only then enables
the controllers (a group with processes of its own can't hand any down:
EBUSY); the command alone writes itself into `run/` before its seal, so the
gate, the proxy and procns's pid 1 stay out of the run's limits, its OOM kill
and its freeze (T4). The agent can't write its own limits or leave `run/`:
those files are its user's, so only the seal (no write grant on
/sys/fs/cgroup) stops it, and a limit is refused where a grant covers them
(T43).
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from typing import Literal

ROOT = "/sys/fs/cgroup"
WANTED = ("memory", "pids")  # what the run's limits need of a delegated group
WAIT = 15  # seconds `systemd-run` or `busctl` may take to answer (13 and 17 ms measured)
MOVED = 2.0  # seconds a process may take to show in its new scope after systemd's answer
SETTLED = 3.0  # seconds the scope may take to be handed over whole after that: owner, then controllers
BUSY = 1000  # tries at enabling the controllers while the kernel says EBUSY (crun: 1000 x 1 ms)
# Seconds systemd may take to answer for a group made only to end the run
# (`ending`): every run on a machine with a user manager asks, and falling
# back costs nothing but exactness, so a slow bus can't hold each run 15 s.
QUICK = 2


def manager(env: Mapping[str, str] = os.environ,
            which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Why the user's systemd can't make a scope here, or None when it can
    be asked: `systemd-run` is installed and a user manager listens."""
    if sys.platform != "linux":
        return "cgroups are Linux's"
    for tool in ("systemd-run", "busctl"):
        if which(tool) is None:
            return f"{tool} is not installed"
    runtime = env.get("XDG_RUNTIME_DIR")
    if not runtime:
        return "no user session: $XDG_RUNTIME_DIR is not set"
    private = os.path.join(runtime, "systemd", "private")
    if not _socket(private):
        return f"no user manager: {private} is not there (systemd --user is not running for this user)"
    # A scope is asked for on the session bus: systemd's private socket
    # refuses it (measured: "Invalid request descriptor", it tracks the job
    # by the caller's bus name), and so does systemd-run without a bus.
    bus, unix = env.get("DBUS_SESSION_BUS_ADDRESS", ""), "unix:path="
    if bus and not bus.startswith(unix):
        return None  # another kind of address (abstract, tcp): busctl will say if it fails
    path = bus[len(unix):].split(",")[0] if bus else os.path.join(runtime, "bus")
    if not _socket(path):
        return f"no user bus: {path} is not there (dbus-user-session is not installed or not running)"
    return None


def _socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def wrap(argv: list[str]) -> list[str]:
    """`argv` started in a new delegated scope of its own."""
    return ["systemd-run", "--user", "--scope", "--quiet", "--property=Delegate=yes", "--", *argv]


def attach(pid: int, wait: float = WAIT) -> str | None:
    """Put the running process `pid` in a new delegated scope of its own
    (`busctl`, on the session bus), systemd given `wait` seconds to answer.
    Why not, or None once `/proc/PID/cgroup` names the new scope."""
    name = f"hlyn-{pid}-{secrets.token_hex(4)}.scope"
    argv = ["busctl", "--user", "call", "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit",
            "ssa(sv)a(sa(sv))", name, "fail", "4", "PIDs", "au", "1", str(pid), "Delegate", "b", "true",
            # The controllers asked for by name: without a unit that needs them,
            # systemd may not have them on the parent slice yet (measured).
            "MemoryAccounting", "b", "true", "TasksAccounting", "b", "true", "0"]
    try:
        done = subprocess.run(  # noqa: S603 - systemd's own tool, fixed arguments and this pid
            argv, capture_output=True, text=True, timeout=wait, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"systemd did not answer: {exc}"
    if done.returncode != 0:
        said = done.stderr.strip().splitlines()
        return f"systemd would not make a scope: {said[-1] if said else f'busctl exit {done.returncode}'}"
    end = time.monotonic() + MOVED
    while time.monotonic() < end:
        with contextlib.suppress(OSError), open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
            if fh.read().rstrip().endswith("/" + name):
                return None
        time.sleep(0.002)
    return f"systemd made the scope {name}, but the process was not moved into it in {MOVED:.0f} s"


def here(proc: str = "/proc/self/cgroup", root: str = ROOT) -> dict[str, object]:
    """The group `proc` names (this process's, by default), as `attach`
    should have made it: `{"ok": True, "path", "controllers"}` when it is a
    scope delegated to this user, else `{"ok": False, "why"}`."""
    try:
        with open(proc, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        return {"ok": False, "why": f"can't read {proc}: {exc.strerror}"}
    path = next((line[3:] for line in lines if line.startswith("0::")), None)
    if path is None:
        return {"ok": False, "why": "this machine's cgroups are not version 2, which hlyn needs"}
    if not path.endswith(".scope"):
        return {"ok": False, "why": f"not in a scope of its own: {path}"}
    folder = root + path
    try:
        owner = os.stat(folder).st_uid
        with open(os.path.join(folder, "cgroup.controllers"), encoding="utf-8") as fh:
            controllers = fh.read().split()
    except OSError as exc:
        return {"ok": False, "why": f"can't read the scope {folder}: {exc.strerror}"}
    if owner != os.getuid() or not os.access(folder, os.W_OK):
        return {"ok": False, "why": f"the scope {path} was not delegated to this user"}
    offered = ""
    with contextlib.suppress(OSError), open(os.path.join(os.path.dirname(folder), "cgroup.subtree_control"),
                                            encoding="utf-8") as fh:
        offered = fh.read().strip()
    return {"ok": True, "path": path, "controllers": controllers, "offered": offered}


def _settled(proc: str = "/proc/self/cgroup", wanted: tuple[str, ...] = WANTED) -> dict[str, object]:
    """`here`, once the scope is handed over whole, or what it says after
    SETTLED seconds: systemd moves the process in first, then gives the
    scope's folder to the user and its controllers (measured, now and then on
    a fresh user manager: the folder still root's, or "delegated without
    memory, pids"). Only a failure waits."""
    end = time.monotonic() + SETTLED
    got = here(proc)
    while _checked(got, wanted) is not None and time.monotonic() < end:
        time.sleep(0.01)
        got = here(proc)
    return got


def _checked(got: dict[str, object], wanted: tuple[str, ...] = WANTED) -> str | None:
    """Why a scope `here` saw can't serve: delegated to this user with the
    controllers `wanted` (a run's limits need memory and pids; ending it,
    none: `cgroup.kill` is the core's own). None when it can."""
    if not got.get("ok"):
        return str(got.get("why"))
    controllers = got.get("controllers")
    missing = [name for name in wanted if not isinstance(controllers, list) or name not in controllers]
    if not missing:
        return None
    return (f"the scope was delegated without {', '.join(missing)} "
            f"(its slice hands down: {got.get('offered') or 'nothing'})")


def probe(tried: bool = True) -> dict[str, object]:
    """For `hlyn probe`: whether runs can have a cgroup of their own here
    (`cgroup`), why not (`cgroup_why`), and what it can limit
    (`cgroup_controllers`). `tried` puts a throwaway process in a scope and
    checks it; otherwise only the user manager is looked for."""
    why = manager()
    if why is not None:
        return {"cgroup": False, "cgroup_why": why}
    if not tried:
        return {"cgroup": True, "cgroup_why": "a user manager is there; not tried (--quick)"}
    try:
        probe_ = subprocess.Popen(["/bin/sleep", "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
    except OSError as exc:
        return {"cgroup": False, "cgroup_why": f"no process to try a scope with: {exc}"}
    try:
        failed = attach(probe_.pid)
        got = {"ok": False, "why": failed} if failed else _settled(f"/proc/{probe_.pid}/cgroup")
    finally:
        probe_.kill()
        probe_.wait()
    out: dict[str, object] = {"cgroup": _checked(got) is None}
    controllers = got.get("controllers")
    if isinstance(controllers, list):
        out["cgroup_controllers"] = [str(name) for name in controllers]
    if not out["cgroup"]:
        out["cgroup_why"] = _checked(got)
    return out


class Group:
    """The run's scope, divided: `hlyn/` holds hlyn's own processes, `run/`
    the command and what it starts (T4)."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        self.hlyn = os.path.join(folder, "hlyn")
        self.run = os.path.join(folder, "run")

    @classmethod
    def make(cls, wanted: tuple[str, ...] = WANTED, wait: float = WAIT) -> Group | str:
        """Put this process in a scope of its own and divide it, with the
        controllers `wanted` handed down to its groups, or why not. `wait`:
        the seconds systemd may take to answer."""
        why = manager() or attach(os.getpid(), wait=wait)
        if why is not None:
            return why
        got = _settled(wanted=wanted)
        why = _checked(got, wanted)
        if why is not None:
            return why
        group = cls(ROOT + str(got["path"]))
        try:
            os.mkdir(group.hlyn)
            with open(os.path.join(group.hlyn, "cgroup.procs"), "w", encoding="ascii") as fh:
                fh.write(str(os.getpid()))
            if wanted:
                group._enable(wanted)
            os.mkdir(group.run)
        except OSError as exc:
            return f"hlyn couldn't divide its scope {group.folder}: {exc.strerror or exc}"
        return group

    def _enable(self, wanted: tuple[str, ...] = WANTED) -> None:
        """Hand the controllers `wanted` down to the scope's groups, once no
        process is in the scope's own (until then the kernel says EBUSY)."""
        for _ in range(BUSY):
            try:
                with open(os.path.join(self.folder, "cgroup.subtree_control"), "w", encoding="ascii") as fh:
                    fh.write(" ".join(f"+{name}" for name in wanted))
                return
            except OSError as exc:
                if exc.errno != errno.EBUSY:
                    raise
                time.sleep(0.001)
        raise OSError(errno.EBUSY, f"the kernel still said EBUSY after {BUSY} tries")

    def limit(self, name: str, value: str) -> None:
        """Write one of `run/`'s limit files (`pids.max`, `memory.max`)."""
        with open(os.path.join(self.run, name), "w", encoding="ascii") as fh:
            fh.write(value)

    def join(self) -> None:
        """Put the calling process in `run/`: the command, before its seal."""
        with open(os.path.join(self.run, "cgroup.procs"), "w", encoding="ascii") as fh:
            fh.write("0")

    def read(self, name: str) -> str:
        """One of `run/`'s files, as text ("" if it can't be read)."""
        try:
            with open(os.path.join(self.run, name), encoding="ascii") as fh:
                return fh.read()
        except OSError:
            return ""

    def members(self, found_one: Callable[[int, int], object] | None = None) -> list[tuple[int, int]]:
        """The run's live processes by its cgroup (pid, start time), where the
        launcher can't be a subreaper (HL-118): every process in `run/` is
        the run's, whoever its parent; hlyn's own are in `hlyn/`. One that
        has exited, the held command among them, is left out, unless other
        threads of it still run (`tree.members` does the same)."""
        from . import tree

        found: list[tuple[int, int]] = []
        for word in self.read("cgroup.procs").split():
            if not word.isdigit():
                continue
            pid = int(word)
            got = tree.stat(pid)
            if got is None or (got[1] in ("Z", "X") and not tree._threads(pid)):
                continue
            found.append((pid, got[2]))
            if found_one is not None:
                found_one(pid, got[2])
        return found

    def send(self, pid: int, start: int, number: int) -> bool:
        """Signal `pid` only while it is the process that started at `start`
        and is still in `run/`, checked through a pidfd taken first, so a pid
        reused meanwhile is never reached (systemd's way); where pidfds aren't
        (before Linux 5.3), the same checks, then kill(2)."""
        from . import tree

        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return False
        except (AttributeError, OSError):
            fd = -1
        try:
            if not tree.still(pid, start) or not self._holds(pid):
                return False
            if fd >= 0:
                signal.pidfd_send_signal(fd, number)
            else:
                os.kill(pid, number)
            return True
        except ProcessLookupError:
            return False
        finally:
            if fd >= 0:
                os.close(fd)

    def _holds(self, pid: int) -> bool:
        """Whether `pid` is in `run/` now, by its own /proc/PID/cgroup."""
        try:
            with open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return False
        here = next((line[3:] for line in lines if line.startswith("0::")), None)
        return here is not None and ROOT + here == self.run

    def populated(self) -> bool:
        """Whether any process is still in `run/` (`cgroup.events`)."""
        return "populated 1" in self.read("cgroup.events")

    def end(self, wait: float = 1.0) -> list[str]:
        """End every process in `run/` at once, as DESIGN §5 step 3 has it:
        no new one may start (`pids.max` 0, as systemd does), `cgroup.kill`
        (the kernel kills each, and a child forked meanwhile as it lands:
        `cgroup_post_fork`; leaving the process group or the session doesn't
        leave the cgroup), then up to `wait` seconds for `cgroup.events` to
        say `populated 0`. If not, each thread in `cgroup.threads` is killed
        (a process whose main thread had exited survived `cgroup.kill` 3 of 3,
        Linux 7.0) and it waits again. Only `run/`: hlyn's own processes are
        in `hlyn/` (T37). The pids still there, as text; none when all went
        (survivors are said, never assumed gone)."""
        with contextlib.suppress(OSError):
            self.limit("pids.max", "0")
        try:
            with open(os.path.join(self.run, "cgroup.kill"), "w", encoding="ascii") as fh:
                fh.write("1")
        except OSError as exc:
            return [f"cgroup.kill: {exc.strerror or exc}"]
        if self._emptied(wait):
            return []
        for tid in self.read("cgroup.threads").split():
            with contextlib.suppress(OSError, ValueError):
                os.kill(int(tid), 9)  # SIGKILL to one thread ends its whole process
        if self._emptied(wait):
            return []
        return self.read("cgroup.procs").split() or ["populated, with no process listed"]

    def _emptied(self, wait: float) -> bool:
        """Whether `run/` says `populated 0` within `wait` seconds (a look
        every 10 ms)."""
        for _ in range(round(wait / 0.01)):
            if "populated 0" in self.read("cgroup.events"):
                return True
            time.sleep(0.01)
        return "populated 0" in self.read("cgroup.events")

    def close(self, kept: bool = False) -> str | None:
        """Remove `run/` once the run is over; with programs kept running
        (--keep-running) it stays, theirs, and the scope is marked `kept/`
        so `sweep` leaves it. Why it couldn't be, or None."""
        if kept:
            with contextlib.suppress(OSError):
                os.mkdir(os.path.join(self.folder, KEPT))
            return None
        for _ in range(100):
            try:
                os.rmdir(self.run)
                return None
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno != errno.EBUSY:
                    return f"its group {self.run} was left: {exc.strerror}"
                time.sleep(0.01)
        return f"its group {self.run} was left: processes are still in it"


def ending(writes: tuple[str, ...] | Literal[True], kept: bool) -> Group | str:
    """A run with no limit that needs a cgroup still has one where the
    user's systemd can make it, only to end the run (HL-116): `cgroup.kill`
    ends every process in `run/` at once, a fork-and-exit chain that left
    the command's process group and outruns every scan too. No controller is
    needed for that, so none is asked for (a scope delegated without memory
    would cost each run SETTLED seconds, then be lost), and systemd is given
    QUICK seconds: without the group a run is ended as before, by its
    process group and /proc scans. Why not, said in the record:
    - `kept` (--keep-running): nothing is ended at the command's end, and
      a scope kept for its programs would never be swept (`kept/`);
    - a write grant covering /sys/fs/cgroup: the command could move itself
      out of `run/`, so its kill would end what remains and claim all (T43).
    The group, or why not."""
    if kept:
        return "--keep-running: what the command leaves is left where it is"
    covering = [w for w in writes if w == ROOT or ROOT.startswith(w.rstrip("/") + "/")] \
        if writes is not True else ["(everything)"]
    if covering:
        return f"--write {covering[0]} covers {ROOT}, where the command could leave its group"
    return Group.make(wanted=(), wait=QUICK)


KEPT = "kept"  # an empty group in a scope whose programs --keep-running kept: not swept
_SCOPE = re.compile(r"hlyn-\d+-[0-9a-f]{8}\.scope")  # `attach`'s names
GONE = 1.0  # seconds the processes of a swept run may take to go after cgroup.kill


def _procs(folder: str) -> list[str] | None:
    """The processes in one group (not its children), or None if it can't be read."""
    try:
        with open(os.path.join(folder, "cgroup.procs"), encoding="ascii") as fh:
            return fh.read().split()
    except OSError:
        return None


def sweep(base: str | None = None) -> list[str]:
    """Before a run: what runs killed outright left in the cgroup tier
    (HL-17.15, T26). A run's scope holds hlyn in `hlyn/` and the command in
    `run/`; killed outright, hlyn leaves `run/` with its programs (frozen,
    if mid-stop) and the scope stays. A scope is a leftover when its `hlyn/`
    is empty and nothing is in the scope's own group (a run starting now is
    still there, or has no `hlyn/` yet), and it isn't marked `kept/`. Its
    `run/` is ended with `cgroup.kill` (frozen processes too) and removed;
    systemd then ends the scope. What was done, as one row; never raises."""
    if base is None:
        uid = os.getuid()
        base = f"{ROOT}/user.slice/user-{uid}.slice/user@{uid}.service"
    runs, ended = 0, 0
    for folder, folders, _ in os.walk(base):
        if folder[len(base):].count(os.sep) >= 3:  # scopes sit in app.slice or the like: deep enough
            folders[:] = []
            continue
        for name in [n for n in folders if _SCOPE.fullmatch(n)]:
            scope = os.path.join(folder, name)
            hlyn, run = os.path.join(scope, "hlyn"), os.path.join(scope, "run")
            if os.path.isdir(os.path.join(scope, KEPT)) or _procs(scope) != [] or _procs(hlyn) != []:
                continue  # kept, starting, or its hlyn still there
            left = _procs(run)
            if left is None:
                continue
            try:
                if left:
                    with open(os.path.join(run, "cgroup.kill"), "w", encoding="ascii") as fh:
                        fh.write("1")
            except OSError:
                continue  # tried again before the next run
            runs += 1
            ended += len(left)
            # Removed once its processes are gone: EBUSY while they exit
            # (measured: the first rmdir after the kill was refused). Left to
            # systemd, which removes the scope once it is empty, if not.
            end = time.monotonic() + GONE
            while time.monotonic() < end:
                try:
                    os.rmdir(run)
                    break
                except FileNotFoundError:
                    break
                except OSError as exc:
                    if exc.errno != errno.EBUSY:
                        break
                    time.sleep(0.01)
    if not runs:
        return []
    said = f"cleaned up after {runs} run{'s' if runs != 1 else ''} killed outright"
    if ended:
        said += f", ending {ended} program{'s' if ended != 1 else ''} it left behind"
    return [said]


def main() -> None:
    """Inside a scope: what `here` sees, as JSON."""
    print(json.dumps(here()))
