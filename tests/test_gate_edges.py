# SPDX-License-Identifier: Apache-2.0
"""Linux gate and filter edges from the review of 2026-11-18 (ares part 1,
findings 7, 17, 22, 23, 39). Each prints what it saw and has its allowed twin.
"""

from __future__ import annotations

import errno
import os
import socket
import struct
import sys

import pytest
from conftest import enforces

linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux only")


def test_a_short_ipv4_address_is_not_read_as_one():
    """Finding 39: 8 bytes of an AF_INET address were accepted, where the
    kernel needs 16 and refuses shorter (EINVAL). 16 is the twin."""
    from hlyn.core import notify

    head = struct.pack("=H", socket.AF_INET) + struct.pack("!H", 443) + bytes([1, 1, 1, 1])
    print(notify.sockaddr(head), notify.sockaddr(head + bytes(8)))
    assert notify.sockaddr(head) is None
    assert notify.sockaddr(head + bytes(8)).port == 443


@linux
@pytest.mark.parametrize("name", [b"bad\xff", b"plain"])
def test_a_path_that_isnt_utf8_can_be_pinned(tmp_path, name):
    """Finding 23: `pin` encoded the path strictly, so a name that wasn't
    UTF-8 raised, and the gate refused it as its own error."""
    from hlyn.core import notify

    path = os.path.join(os.fsencode(tmp_path), name)
    os.mkdir(path)
    fd = notify.pin(os.fsdecode(path))
    print(name, "->", os.readlink(f"/proc/self/fd/{fd}"))
    assert os.readlink(f"/proc/self/fd/{fd}").encode("utf-8", "surrogateescape") == path
    os.close(fd)


@linux
def test_open_sockets_are_found_when_proc_cant_be_listed(monkeypatch):
    """Finding 7: with /proc/self/fd unlisted, the scan said "no sockets" and
    the seal went ahead. Now every descriptor is tried; the twin is /proc."""
    from hlyn.core import linux as backend

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        def hidden(path):
            raise PermissionError(errno.EACCES, "hidden", path)

        found_with_proc = backend._held(lambda family, kind: family == socket.AF_INET)
        monkeypatch.setattr(backend.os, "listdir", hidden)
        found_without = backend._held(lambda family, kind: family == socket.AF_INET)
        print("with /proc:", found_with_proc, "without:", found_without)
        assert sock.fileno() in found_with_proc and sock.fileno() in found_without
    finally:
        sock.close()


CONFINED = r"""
import ctypes, errno, os, socket, sys
def attempt(kind, proto):
    try:
        socket.socket(socket.AF_INET, kind, proto).close()
        return "made"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
print("stream-tcp", attempt(socket.SOCK_STREAM, 0))
print("stream-sctp", attempt(socket.SOCK_STREAM, 132))
print("seqpacket", attempt(socket.SOCK_SEQPACKET, 0))
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
rc = libc.syscall(469, -100, sys.argv[1].encode(), None, 0, 0)  # file_setattr, empty attributes
print("file_setattr", "ok" if rc == 0 else errno.errorcode.get(ctypes.get_errno()))
"""


def confined(tmp_path, *args):
    import subprocess

    from conftest import SRC

    target = tmp_path / "target"
    target.write_text("x")
    script = tmp_path / "probe.py"
    script.write_text(CONFINED)
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", *args, "--read", str(tmp_path),
                           "--no-report", "--", sys.executable, str(script), str(target)],
                          capture_output=True, text=True, check=False, env={**os.environ, "PYTHONPATH": SRC})
    print(done.stdout, done.stderr[-800:])
    return dict(line.split(" ", 1) for line in done.stdout.splitlines() if " " in line)


@linux
@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
def test_ports_mode_refuses_sctp_which_landlock_cant_check(tmp_path):
    """Finding 17: with the network limited to ports, an SCTP socket (or a
    SOCK_SEQPACKET one, SCTP by default) reached any port: Landlock's port
    rules are TCP's. Now the kernel-without-SCTP answer; TCP is the twin.
    And finding 22: with writes limited, Linux 6.17's file_setattr is
    refused (EPERM) rather than left open."""
    said = confined(tmp_path, "--net", "443", "--exec", sys.executable)
    assert said["stream-tcp"] == "made"
    assert said["stream-sctp"] == "EPROTONOSUPPORT" and said["seqpacket"] == "EPROTONOSUPPORT"
    assert said["file_setattr"] == "EPERM"


@linux
@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
def test_with_the_network_open_sctp_works_and_unconfined_file_setattr_isnt_refused(tmp_path):
    """The allowed twins: with --net-any, SCTP and SOCK_SEQPACKET sockets are
    made (this kernel has SCTP); and file_setattr outside hlyn gets the
    kernel's own answer, never EPERM. Inside a write grant it is still
    refused: the gate doesn't perform it for the agent (FINDINGS)."""
    import subprocess

    said = confined(tmp_path, "--net-any", "--exec", sys.executable)
    assert said["stream-sctp"] == "made" and said["seqpacket"] == "made"
    done = subprocess.run([sys.executable, str(tmp_path / "probe.py"), str(tmp_path / "target")],
                          capture_output=True, text=True, check=False)
    print("unconfined:", done.stdout)
    assert "file_setattr EPERM" not in done.stdout and "file_setattr" in done.stdout


REFUSE = r"""
import ctypes, errno
from hlyn.core import seccomp
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def call(nr):
    return "ok" if libc.syscall(nr, 0, 0, 0, 0, 0) == 0 else errno.errorcode.get(ctypes.get_errno())
print("before", call(1000))
libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS, as the main filter sets it
seccomp._refuse([1000])
print("after", call(1000), "other", call(1001))
"""


@linux
def test_a_call_libseccomp_cant_name_is_refused_by_hlyns_own_filter():
    """Finding 18: a call this libseccomp refused even by number was left
    open. `_refuse` answers EPERM to it; before, and for any other number,
    the kernel's own ENOSYS (the twin)."""
    import subprocess

    from conftest import SRC

    done = subprocess.run([sys.executable, "-c", REFUSE], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(done.stdout, done.stderr[-500:])
    assert done.stdout.split() == ["before", "ENOSYS", "after", "EPERM", "other", "ENOSYS"]


NO_GATE = r"""
from hlyn import Policy
from hlyn.core import linux, notify
from hlyn.error import Unsupported
notify.ready = lambda: False
for name, plan in (("limited", Policy(write=["/tmp"], net=False)), ("open", Policy(write=True, net=True))):
    try:
        linux.load(plan)
        print(name, "sealed")
    except Unsupported as exc:
        print(name, "refused:", str(exc)[:60])
"""


@linux
@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
def test_a_seal_that_needs_the_gate_is_refused_where_no_gate_can_run(tmp_path):
    """Finding 19: with no seccomp notification at all, the seal went on
    without checking unix sockets or metadata changes. Now it is refused,
    naming the fix; a policy that needs no gate (writes and network open)
    still seals."""
    import subprocess

    from conftest import SRC

    done = subprocess.run([sys.executable, "-c", NO_GATE], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp_path)
    print(done.stdout, done.stderr[-500:])
    lines = done.stdout.splitlines()
    assert lines[0].startswith("limited refused: this machine can't run hlyn's gate")
    assert lines[1] == "open sealed"


THROUGH_LOAD = r"""
import ctypes, errno, os
from hlyn import Policy
from hlyn.core import seccomp
api = seccomp.lib()
real_add = api.seccomp_rule_add_array
def add(ctx, action, nr, count, block):  # a libseccomp that refuses fchmodat2's number
    return -14 if nr == 452 else real_add(ctx, action, nr, count, block)
class Lib:
    def __getattr__(self, name):
        return add if name == "seccomp_rule_add_array" else getattr(api, name)
seccomp.lib = lambda: Lib()
real_nr = seccomp._nr
seccomp._nr = lambda name: seccomp.BAD if name == "fchmodat2" else real_nr(name)
fd = seccomp.load(Policy(write=["/tmp"], net=True), meta=True)
os.close(fd)  # no gate: anything still sent to it is ENOSYS
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
rc = libc.syscall(452, -100, b"/nonexistent", 0o600, 0)
print("fchmodat2", errno.errorcode.get(ctypes.get_errno()))
"""


@linux
def test_loading_a_policy_refuses_what_libseccomp_couldnt_name():
    """Finding 18, through `load`: with a libseccomp that refuses
    fchmodat2's number, the call is EPERM (hlyn's own filter), not left open
    or sent to a gate that may not be there."""
    import subprocess

    from conftest import SRC

    done = subprocess.run([sys.executable, "-c", THROUGH_LOAD], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(done.stdout, done.stderr[-800:])
    assert done.stdout.strip() == "fchmodat2 EPERM"
