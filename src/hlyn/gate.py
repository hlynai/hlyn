# SPDX-License-Identifier: Apache-2.0
"""The gate: the sealed program's unconfined parent (DESIGN-host-allowlisting.md 5.2).

Wherever hlyn forks anyway, the process about to be sealed forks once more:
the child is sealed and carries on, and the parent becomes the gate. On Linux
the gate will answer the kernel's connection checks (phase 4), which needs an
ancestor of the whole sealed tree. On both platforms it is what makes a
forked layout look like the process it replaced:

- **Signals are forwarded.** Every signal the gate can catch is passed to the
  child, the pattern `tini` and `dumb-init` use as a container's init.
- **The exit status is the child's.** An exit code is exited with; a death
  by signal is reproduced by the gate dying of the same signal (with core
  dumps off, so the gate never leaves one of its own).
- **The terminal goes with the child.** A command run from a terminal is put
  in its own process group and given the terminal (tini's `isolate_child`),
  so Ctrl-C reaches it once, not once directly and again through the gate.
  Stopping it (Ctrl-Z) stops the gate too, so the shell sees its job stop;
  continuing the gate hands the terminal back and continues the child.

`become(body, ...)` forks: the child runs `body`, which seals and never
returns; the parent turns into a fresh interpreter running `main` here (5.1),
so none of the caller's threads or locks come with it.

**On Linux the gate also answers the kernel's connection checks** (5.3,
`core/guard.py`). The sealed child hands it the seccomp notification
descriptor over a socket pair made before the fork (`hand`), then closes its
own copy before any agent code runs (5.2, step 5). The gate serves those
notifications and relays signals in one single-threaded loop. When the
command exits while programs it started still use the filter, the gate forks
a successor to keep answering them and exits with the command's status, so
whoever waits on the gate isn't held up by background processes. The
successor is no longer their ancestor: where Yama allows only ancestors to
read memory, they get reduced mode (5.3).

`detached()` starts a gate with no child, for `hlyn.on()`: it answers the
calling process's connections and exits when nothing uses the filter.
"""

from __future__ import annotations

import contextlib
import os
import select
import signal
import socket
import sys
from collections.abc import Callable, Sequence

from . import waitid
from .pgroup import give as _give
from .pgroup import terminal as _terminal

# `typing` itself costs a helper's start ~5 ms, and every use here is an
# annotation; mypy reads this flag as it reads typing's.
TYPE_CHECKING = False
if TYPE_CHECKING:
    import ctypes
    from typing import NoReturn

    from .core.guard import Config, Guard

__all__ = ["become", "detached", "drop", "hand", "main", "prepare", "relay"]

# Signals the gate never forwards: the two it can't catch, the one that
# reports on the child itself, and the terminal's stop signals for
# background reads and writes, which only ever concern the gate's own use
# of the terminal. SIGCONT is forwarded, by its own handler.
KEEP = {signal.SIGKILL, signal.SIGSTOP, signal.SIGCHLD, signal.SIGTTIN, signal.SIGTTOU}

# Signals whose default action dumps core: on macOS a process that dies of
# one gets a crash report and a "quit unexpectedly" dialog (measured).
REPORTED = {signal.SIGQUIT, signal.SIGILL, signal.SIGTRAP, signal.SIGABRT, signal.SIGFPE,
            signal.SIGBUS, signal.SIGSEGV, signal.SIGSYS}

# Whether the gate has work beyond waiting and passing on signals on this
# platform. On Linux it answers the kernel's connection checks (5.3); on
# macOS it has none. A gate that only waits needs no fresh interpreter:
# `waitpid` and `_exit` are safe straight after `fork`, whatever the
# caller's threads held -- the hazard a fresh interpreter avoids (5.1).
DUTY = sys.platform == "linux"

# In the process about to be sealed: its end of the socket pair to its gate,
# and the gate's pid. Set by `become` and `detached`, used once by `hand`.
_handoff: socket.socket | None = None
pid: int | None = None

# How long the sealed process waits for its gate to take the descriptor.
TAKE = 15.0


def _all() -> set[signal.Signals]:
    return set(signal.valid_signals()) - {signal.SIGKILL, signal.SIGSTOP}


def become(
    body: Callable[[], object],
    *,
    forward: bool,
    isolate: bool,
    group: bool = False,
    close: Sequence[int] = (),
    fresh: bool = True,
    log: int | None = None,
    events: int | None = None,
    hold: int | None = None,
) -> NoReturn:
    """Fork. The child runs `body`, which must seal and exec or exit; the
    parent becomes the gate for it and exits as the child does.

    `forward` passes signals on (for `spawn` and `hlyn run`, where the
    original process stands for the command). `isolate` gives the child its
    own process group, and the terminal when there is one in the foreground.
    `group` gives it its own process group without the terminal: signals
    sent to the caller's group, the terminal's Ctrl-C among them, then reach
    the child only through the gate (with `forward`), and nothing the child
    sends to its group reaches the gate or the caller (5.2, "the helpers
    also leave the caller's process group").
    `close` lists descriptors the gate must not keep: whatever the child
    alone should hold, such as the proxy's lifetime pipe.

    `fresh=False` lets the gate answer connection checks in this forked
    process instead of a fresh interpreter, which saves an interpreter start
    per call. Only for a caller that had one thread when it forked (the
    caller says so): then no lock was held by a thread fork didn't copy, the
    hazard a fresh interpreter avoids (5.1). The modules it needs must be
    imported and libseccomp loaded before the fork (`prepare`).

    `log` and `events` are descriptors the gate reports its refusals to
    (`core/guard.Reporter`): hlyn's log, and `hlyn run`'s report pipe. The
    gate takes them over; the child never has them.

    `hold` (macOS, `hlyn run`): a socket on which the gate says the child's
    pid, then one byte when the child has exited, which it then holds,
    unreaped, until the other end closes (`relay`), so its process group
    stays the run's while the launcher ends what the child left (HL-117).
    The child never has it.

    Every signal is blocked across the fork and the exec that follows, so
    one sent in between waits for the gate's handlers instead of killing it
    and leaving the child without a parent.
    """
    import resource  # noqa: F401 - loaded now: relay() needs it, and nothing may be imported after fork

    from . import caps, helpers

    lib = _powered()  # loaded before the fork; the gate gives up its capabilities there (`_powerless`)

    global _handoff, pid

    tty = _terminal() if isolate else None
    agent_end = gate_end = None
    if DUTY:
        # The sealed child's notification descriptor comes back over this
        # (see `hand`). Made before the fork, so neither side can miss it.
        agent_end, gate_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    # Built before the fork: after it, the parent does as little as possible.
    whole = group and not isolate  # the child's group, which no terminal signals: the gate does
    argv = helpers.command("gate", "--child", "0", *(["--forward"] if forward else []),
                          *(["--terminal"] if tty is not None else []),
                          *(["--group"] if whole else []),
                          *(["--notify", str(gate_end.fileno())] if gate_end is not None else []),
                          *(["--log", str(log)] if log is not None else []),
                          *(["--events", str(events)] if events is not None else []),
                          *(["--hold", str(hold)] if hold is not None else []))
    where = {key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL")}
    if getattr(sys, "frozen", False):
        where = dict(os.environ)
    me = os.getpid()
    before = signal.pthread_sigmask(signal.SIG_BLOCK, _all())
    child = os.fork()
    if child == 0:
        code = 1
        try:
            if gate_end is not None:
                gate_end.close()
                _handoff, pid = agent_end, me
            for fd in (log, events, hold):
                if fd is not None:
                    os.close(fd)
            signal.pthread_sigmask(signal.SIG_SETMASK, before)
            if isolate or group:
                os.setpgid(0, 0)
                if tty is not None:
                    _give(tty, os.getpgrp())
            body()
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
        except BaseException:  # noqa: BLE001 - reported, then this child exits
            import traceback

            traceback.print_exc()
        finally:
            os._exit(code)
    if isolate or group:
        # Both sides set the group, as shells do, so neither order loses.
        with contextlib.suppress(OSError):
            os.setpgid(child, child)
    if lib is not None and not _powerless(lib, caps.kept):
        with contextlib.suppress(OSError):
            os.kill(child, signal.SIGKILL)
        os._exit(1)
    for fd in close:
        with contextlib.suppress(OSError):
            os.close(fd)
    if not forward and not DUTY:
        # Nothing to do but wait: stay in this process (see DUTY).
        os._exit(relay(child, forward=False, terminal=None, hold=hold))
    if agent_end is not None and gate_end is not None:
        agent_end.close()
        if not fresh:
            import gc

            # No finalizer of the caller's objects may run here: one that
            # closed a descriptor number the gate has since reused would
            # close the gate's socket instead.
            gc.disable()
            guard = _take(gate_end.detach(), _reporter(log, events), child if forward else 0, tty, whole)
            os._exit(relay(child, forward=forward, terminal=tty, guard=guard, whole=whole, hold=hold))
        gate_end.set_inheritable(True)
    for fd in (log, events, hold):  # across the exec only: the gate's, and made so here
        if fd is not None:
            os.set_inheritable(fd, True)
    argv[argv.index("--child") + 1] = str(child)
    try:
        os.execve(argv[0], argv, where)  # noqa: S606 - our own helper, argument vector built above
    except OSError:
        # No fresh interpreter to be had: be the gate in this process. The
        # caller's other threads, if any, live on beside it until it exits.
        guard = (_take(gate_end.detach(), _reporter(log, events), child if forward else 0, tty, whole)
                 if gate_end is not None else None)
        os._exit(relay(child, forward=forward, terminal=tty, guard=guard, whole=whole, hold=hold))


def _powerless(lib: ctypes.CDLL, keep: tuple[int, ...] | None = ()) -> bool:
    """A gate gives up its capabilities before it serves (caps.py, HL-104,
    HL-111): it does metadata calls for the command, and with all of root's
    it gave files away and set file capabilities the command no longer
    could. It keeps what --root gives back, and SYS_PTRACE where
    held (it reads the command's calls). False, said, if that failed: the
    gate then doesn't serve, and the run doesn't go on."""
    from . import caps
    from .error import Error

    if keep is None:  # --root-any: the command keeps root's powers, so may its gate
        return True
    try:
        caps.drop(lib, keep=keep, optional=(caps.SYS_PTRACE,))
    except Error as exc:
        print(f"hlyn: {exc}", file=sys.stderr)
        return False
    return True


def _powered() -> ctypes.CDLL | None:
    """The C library when this gate has capabilities to give up (Linux: as
    root, or an ordinary user holding one, HL-111), else None."""
    from . import caps

    if sys.platform != "linux":
        return None
    lib = caps.libc()
    # root: even holding nothing now, its command's exec would take the bounding set whole
    return lib if os.geteuid() == 0 or caps.holds(lib) else None


def detached(log: int | None = None) -> int:
    """Start a gate with no child, for `hlyn.on()` (5.2), and return its pid.

    It is started detached (a double fork, so the caller's `waitpid(-1)` or
    SIGCHLD handler never sees it) and takes the notification descriptor
    through `hand`, as `become`'s gate does. It exits once nothing uses the
    filter, or at once if the seal never happens. Its refusals go to `log`.
    """
    global _handoff, pid
    import subprocess

    from . import helpers

    agent_end, gate_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    if DUTY and _alone():
        started = _forked(gate_end, log)
        gate_end.close()
        if started is None:
            agent_end.close()
            raise _refused("the gate would not start (fork failed)")
        _handoff, pid = agent_end, started
        return started
    argv = helpers.command("gate", "--child", "0", "--detach", "--notify", str(gate_end.fileno()),
                           *(["--log", str(log)] if log is not None else []))
    try:
        process = subprocess.Popen(  # noqa: S603 - our own helper, argument vector built above
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            pass_fds=[gate_end.fileno(), *([log] if log is not None else [])], start_new_session=True,
            cwd="/",
        )
    except OSError as exc:
        agent_end.close()
        raise _refused(f"the gate would not start ({exc.strerror or exc})") from None
    finally:
        gate_end.close()
    said = process.stdout.readline() if process.stdout is not None else b""
    process.wait()
    try:
        started = int(said)
    except ValueError:
        agent_end.close()
        raise _refused(f"the gate didn't say its pid ({said[:80]!r})") from None
    _handoff, pid = agent_end, started
    return started


def _alone() -> bool:
    """Whether this process has one thread (Linux), so a plain fork can serve
    as the gate: no lock can have been held by a thread fork didn't copy."""
    from .core.landlock import crowd

    return len(crowd()) <= 1


def _forked(gate_end: socket.socket, log: int | None) -> int | None:
    """`detached`'s gate without a fresh interpreter, for a caller with one
    thread: a double fork, the grandchild keeping only its end of the
    socket pair and the log (`_only`), so it holds none of the caller's
    files, pipes or sockets. Returns its pid, or None."""
    import gc

    prepare()
    tell = _reporter(log, None)
    lib = _powered()
    read, write = os.pipe()
    first = os.fork()
    if first == 0:
        try:
            os.setsid()
            second = os.fork()
            if second:
                os.write(write, f"{second}\n".encode())
                os._exit(0)
            # No finalizer of the caller's objects may run here: one that
            # closed a descriptor number the gate has since reused would
            # close the gate's socket instead (as in `become`).
            gc.disable()
            for number in _all():
                with contextlib.suppress(OSError, ValueError):
                    signal.signal(number, signal.SIG_DFL)
            _quiet()  # this is the gate itself: SIGIO and SIGURG ignored, as in `helpers.main`
            _only({gate_end.fileno(), *([log] if log is not None else [])})
            if lib is not None and not _powerless(lib):
                os._exit(1)
            guard = _take(gate_end.detach(), tell)
            if guard is not None:
                guard.serve()
        finally:
            os._exit(0)
    os.close(write)
    with os.fdopen(read, "rb") as fh:
        said = fh.readline()
    with contextlib.suppress(ChildProcessError):
        os.waitpid(first, 0)
    try:
        return int(said)
    except ValueError:
        return None


def _refused(why: str) -> Exception:
    from .error import Unsupported

    return Unsupported(f"can't start the network gate: {why}. Nothing was sealed.")


def hand(fd: int, config: Config) -> None:
    """In the sealed process: give the gate the notification descriptor `fd`
    and the run's `config`, wait for it to say it has them, and close this
    process's copies. Called straight after the filter loads, before any
    agent code runs: a copy left here would let the agent answer its own
    connection checks (5.2, step 5; matrix row 19).

    Raises `Failed` if there is no gate or it doesn't answer; the network is
    then closed (every connect fails), never open.
    """
    global _handoff
    from .error import Failed

    chan, _handoff = _handoff, None
    try:
        if chan is None:
            raise Failed("no gate was started to answer this process's connections. "
                          "The network is closed; nothing reaches it.")
        chan.settimeout(TAKE)
        try:
            socket.send_fds(chan, [config.dumps()], [fd])
            took = chan.recv(1)
        except OSError as exc:
            raise Failed(f"the gate didn't take the connection checks ({exc}). "
                         "The network is closed; nothing reaches it.") from None
        if took != b"k":
            raise Failed("the gate exited before taking the connection checks. "
                         "The network is closed; nothing reaches it.")
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        if chan is not None:
            chan.close()


def _reporter(log: int | None, events: int | None) -> object:
    from .core.guard import Reporter

    return Reporter(log, events) if log is not None or events is not None else None


def _held(chan: socket.socket, child: int, terminal: int | None, whole: bool) -> None:
    """Wait for the sealed process to hand its descriptor over, mirroring its
    stops meanwhile, as `relay` does after.

    Every signal is still blocked here (`become`), so the gate can't hear a
    stop: stopped before it sealed, the command never hands anything over,
    the gate never stops with it, and nothing ever wakes either (HL-107:
    6 of 60 test runs; a Ctrl-Z in the first moments of a run is the same).
    So the socket is polled, and each tick collects a stop (`waitid` with
    WSTOPPED alone: an exit is left to be reaped, and arrives here as the
    socket's end-of-file). The gate stops itself; SIGCONT is all that resumes
    it, and with no handler yet it wakes the command as `resumed` would."""
    while not select.select([chan], [], [], 0.05)[0]:
        try:
            got = os.waitid(os.P_PID, child, os.WSTOPPED | os.WNOHANG)
        except ChildProcessError:
            return  # reaped elsewhere: the socket says the rest
        if got is None:
            continue
        os.kill(os.getpid(), signal.SIGSTOP)
        # Continued. The SIGCONT stays pending while blocked; taken here, or
        # `resumed` would wake the command again later, undoing a stop it
        # made since (HL-87's lost Ctrl-Z).
        signal.sigtimedwait({signal.SIGCONT}, 0)
        if terminal is not None:
            _give(terminal, child)
        with contextlib.suppress(ProcessLookupError, PermissionError):
            if whole:
                os.killpg(child, signal.SIGCONT)
            else:
                os.kill(child, signal.SIGCONT)


def _take(fd: int, tell: object = None, child: int = 0, terminal: int | None = None,
          whole: bool = False) -> Guard | None:
    """In the gate: receive the descriptor and config from the sealed
    process, say so, and return the guard that answers them, reporting to
    `tell`. `None` if the process ended without sealing (its end closed with
    nothing sent). With `child`, a forwarding gate's, its stops are mirrored
    while it waits (`_held`)."""
    from .core.guard import Config, Guard

    chan = socket.socket(fileno=fd)
    fds: list[int] = []
    try:
        if child:
            _held(chan, child, terminal, whole)
        data, fds, _, _ = socket.recv_fds(chan, 65536, 1)
        if not fds:
            return None
        guard = Guard(fds[0], Config.loads(data), tell=tell)  # type: ignore[arg-type]
        chan.sendall(b"k")
        return guard
    except (OSError, ValueError, KeyError):
        # Unanswerable: close the descriptor, so every trapped call fails
        # (ENOSYS) instead of waiting forever. The sealed side gets no "k"
        # and says so.
        for got in fds:
            with contextlib.suppress(OSError):
                os.close(got)
        return None
    finally:
        chan.close()


def drop() -> None:
    """Let go of a gate that won't be handed anything (the seal failed): it
    sees the socket close and exits."""
    global _handoff, pid
    if _handoff is not None:
        _handoff.close()
    _handoff, pid = None, None


def _quiet() -> None:
    """Ignore SIGIO and SIGURG in this gate, which never uses async I/O.

    Their default for SIGIO is to kill, and before Linux 7.2 a sealed agent
    could send them past Landlock's signal scope (F_SETOWN + O_ASYNC,
    CVE-2026-72183). Only ever called in a gate process, never in a process
    that goes on to run the agent: ignored dispositions survive exec.
    """
    for number in (signal.SIGIO, signal.SIGURG):
        signal.signal(number, signal.SIG_IGN)


def relay(child: int, *, forward: bool, terminal: int | None, guard: Guard | None = None,
          whole: bool = False, hold: int | None = None) -> int:
    """Wait for `child`, forwarding signals, and die or exit as it does.
    With `guard`, answer the child's connection checks meanwhile (Linux).
    `whole`: the child leads a process group no terminal signals (`become`'s
    `group`), so a signal is passed to all of it, as the terminal would have,
    and what the child started ends with it.

    `hold` (no `guard`): the child's exit is seen without reaping it, said
    on `hold`, and held until its other end closes (`_held_until`).

    Returns only when dying by the child's signal didn't take (a signal
    whose default is to be ignored), with 128 + the signal, as shells report.
    """
    group = None
    live = [True]  # forwarding to the child: never once it is reaped, when its pid may be another's
    if terminal is not None:
        try:
            group = os.getpgid(child)
        except ProcessLookupError:
            # Already exited: a quick command, and macOS answers ESRCH for a
            # child not yet waited for. Its group is named by its own pid
            # (`become` sets it on both sides). Asking crashed the gate and
            # turned `echo`'s exit 0 into 1, with a traceback, on a terminal.
            group = child
    _quiet()  # a gate kept in the caller's own process too; `forward` overrides below

    def pass_on(number: int, _frame: object) -> None:
        if not live[0]:
            return
        with contextlib.suppress(ProcessLookupError, PermissionError):
            if whole:
                os.killpg(child, number)
            else:
                os.kill(child, number)

    def resumed(number: int, _frame: object) -> None:
        # The shell continued this job: give the child back the terminal
        # before waking it, so its first read doesn't stop it again.
        if terminal is not None and group is not None:
            _give(terminal, group)
        pass_on(number, _frame)

    if forward:
        for number in _all() - KEEP:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(number, resumed if number == signal.SIGCONT else pass_on)
    if guard is not None:
        found = _serve(child, forward, guard)
        if found is None:
            return 1  # reaped elsewhere: nothing left to report
        status = found
    elif hold is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, set())
        held = _held_until(child, hold, forward, terminal, live)
        if held is None:
            return 1  # reaped elsewhere: nothing left to report
        status = held
    else:
        signal.pthread_sigmask(signal.SIG_SETMASK, set())
        while True:
            try:
                _, status = os.waitpid(child, os.WUNTRACED)
            except ChildProcessError:
                return 1  # reaped elsewhere: nothing left to report
            if os.WIFSTOPPED(status):
                if forward:
                    # Stop with it, so the shell sees the job stop and takes the
                    # terminal back. SIGCONT on the gate resumes both (above).
                    os.kill(os.getpid(), signal.SIGSTOP)
                continue
            break

    if terminal is not None:
        _give(terminal, os.getpgrp())
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    death = os.WTERMSIG(status)
    if sys.platform == "darwin" and death in REPORTED:
        # Dying of it would have macOS show "Python quit unexpectedly",
        # blaming hlyn for the command's crash (the command's own report is
        # already made). Exit as a shell reports that death instead.
        return 128 + death
    import resource

    with contextlib.suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # SIGKILL's and SIGSTOP's handlers can't be set, and needn't be: they
    # always take their default action.
    with contextlib.suppress(OSError, ValueError):
        signal.signal(death, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {death})
    os.kill(os.getpid(), death)
    return 128 + death


def _held_until(child: int, hold: int, forward: bool, terminal: int | None, live: list[bool]) -> int | None:
    """Wait for `child` without reaping its exit (`waitid`, WNOWAIT): a stop
    is taken (stops only, so an exit meanwhile is never reaped here) and,
    with `forward`, this gate stops with it, as `relay` does. Says the
    child's pid on `hold` first, then one byte at its exit; gives the
    terminal back to hlyn's group then (the launcher ends what is left with
    it); and reaps only once the launcher's end closes: its release, or
    its death. Returns the wait status, or None if it was reaped elsewhere."""
    with contextlib.suppress(OSError):
        os.write(hold, f"{child}\n".encode())
    while True:
        try:
            seen = waitid.child(child, os.WEXITED | os.WSTOPPED | os.WNOWAIT)
        except ChildProcessError:
            return None
        if seen is not None and seen.si_code in waitid.EXITS:
            break
        try:
            taken = waitid.child(child, os.WSTOPPED | os.WNOHANG)
        except ChildProcessError:
            continue  # exited meanwhile (Linux answers a zombie so): seen above next time
        if taken is not None and forward:
            os.kill(os.getpid(), signal.SIGSTOP)  # the shell sees the job stop; SIGCONT resumes both
    if terminal is not None:
        _give(terminal, os.getpgrp())
    with contextlib.suppress(OSError):
        os.write(hold, b"x")
    while True:  # until the launcher's end closes (EOF), or can't be read
        try:
            if not os.read(hold, 64):
                break
        except OSError:
            break
    live[0] = False
    try:
        _, status = os.waitpid(child, 0)
    except ChildProcessError:
        return None
    return status


def _serve(child: int, forward: bool, guard: Guard) -> int | None:
    """Answer connection checks until `child` exits; return its wait status
    (`None` if it was reaped elsewhere). Hands the checks to a successor if
    programs it started still use the filter (see the module docstring)."""
    wake_r, wake_w = os.pipe()
    for fd in (wake_r, wake_w):
        os.set_blocking(fd, False)
    signal.set_wakeup_fd(wake_w)
    signal.signal(signal.SIGCHLD, lambda *_: None)
    signal.pthread_sigmask(signal.SIG_SETMASK, set())
    status: list[int | None] = []

    def done() -> bool:
        while True:
            try:
                found, got = os.waitpid(child, os.WNOHANG | os.WUNTRACED)
            except ChildProcessError:
                status.append(None)
                return True
            if not found:
                return False
            if os.WIFSTOPPED(got):
                if forward:
                    os.kill(os.getpid(), signal.SIGSTOP)
                continue
            status.append(got)
            return True

    guard.serve(stop=done, wake=wake_r)
    signal.set_wakeup_fd(-1)
    for fd in (wake_r, wake_w):
        os.close(fd)
    if not status:
        # Every task using the filter has gone; the child among them.
        try:
            _, got = os.waitpid(child, 0)
        except ChildProcessError:
            return None
        return got
    if _hung(guard.fd):
        guard.finish()  # the command was the last program using the filter
        return status[0]
    successor = os.fork()
    if successor == 0:
        # The successor: the command has exited, programs it started have
        # not. Keep answering them; exit when they have all gone. It holds
        # nothing of its caller's: not its terminal, pipes or files.
        for number in _all() - KEEP:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(number, signal.SIG_DFL)
        _quiet()
        with contextlib.suppress(OSError):
            os.setsid()
        # Its refusals still go to the log and the report's pipe.
        told = [getattr(guard.tell, name, None) for name in ("log", "events")]
        _only({guard.fd, *guard.waits, *guard.dialing, *(fd for fd in told if isinstance(fd, int))})
        guard.serve()
        os._exit(0)
    announce = getattr(guard.tell, "successor", None)  # a Reporter's, already loaded: nothing imported now
    if announce is not None:
        announce(successor)  # before this gate exits, so `hlyn run` reads it before its status
    return status[0]


def _only(keep: set[int]) -> None:
    """Close every descriptor but `keep`; standard input, output and error
    become /dev/null."""
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        if fd != null:
            os.dup2(null, fd)
    try:
        held = [int(name) for name in os.listdir("/proc/self/fd")]
    except OSError:
        held = list(range(3, 4096))
    for fd in held:
        if fd > 2 and fd not in keep:
            with contextlib.suppress(OSError):
                os.close(fd)


def prepare() -> None:
    """Load, before a fork, everything a gate serving in the forked process
    needs (see `become`'s `fresh`): after the fork nothing may be imported
    or dlopen'd, since another thread may have held those locks."""
    if DUTY:
        from .core import guard, notify

        del guard
        notify._lib()
        notify._sizes()


def _hung(fd: int) -> bool:
    """Whether no task uses the filter any more (the descriptor hung up)."""
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return any(event & (select.POLLHUP | select.POLLERR) for _, event in poll.poll(0))


def main(argv: Sequence[str] | None = None) -> int:
    """`gate --child PID [--forward] [--terminal] [--notify FD] [--detach]`:
    be the gate for PID (0: none, for `hlyn.on()`)."""
    import argparse

    parser = argparse.ArgumentParser(prog="hlyn gate", description="hlyn's gate (internal).")
    parser.add_argument("--child", type=int, required=True)
    parser.add_argument("--forward", action="store_true")
    parser.add_argument("--terminal", action="store_true")
    parser.add_argument("--group", action="store_true")
    parser.add_argument("--notify", type=int, default=None)
    parser.add_argument("--detach", action="store_true")
    parser.add_argument("--log", type=int, default=None)
    parser.add_argument("--events", type=int, default=None)
    parser.add_argument("--hold", type=int, default=None)
    args = parser.parse_args(argv)
    if args.detach:
        # The classic double fork, with the caller's as the first: say the
        # real pid, then let the first process exit.
        started = os.fork()
        if started:
            os.write(1, f"{started}\n".encode())
            os._exit(0)
        with contextlib.suppress(OSError):
            os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 1)  # the pipe the pid went out on: let it close
        os.close(null)
        lib = _powered()
        if lib is not None and not _powerless(lib):  # hlyn.on()'s gate: nothing kept but SYS_PTRACE
            return 1
    terminal = 0 if args.terminal else None
    guard = (_take(args.notify, _reporter(args.log, args.events), args.child if args.forward else 0, terminal,
                   args.group) if args.notify is not None else None)
    if args.child == 0:
        if guard is not None:
            guard.serve()
        return 0
    return relay(args.child, forward=args.forward, terminal=terminal, guard=guard, whole=args.group,
                 hold=args.hold)
