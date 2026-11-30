# SPDX-License-Identifier: Apache-2.0
"""Linux: what a command can't do under hlyn that the same user can without
it (HL-104). As root: the six powers that reached past Landlock and seccomp
(the host clock, the network it shares, another process's priority, files
made undeletable, given away, or given file capabilities) are gone; the
twin, root unconfined, has each. For every user: no set-ID file is made, any
way; the twins (a plain mode, a group-shared folder) still work. Each probe
asks with arguments the kernel rejects for another reason, or acts on a file
it made, so nothing outside changes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import textwrap

import pytest
from conftest import SRC, enforces, has_cap

pytestmark = pytest.mark.skipif(sys.platform != "linux" or not enforces(),
                                reason="Landlock, seccomp and capabilities are Linux's")
ROOT = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0,
                          reason="Linux as root (tools/linuxtest.sh; CI's root step)")

PROBE = textwrap.dedent(r"""
    import ctypes, errno, fcntl, os, socket, struct, sys
    name, here = sys.argv[1], sys.argv[2]
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ARM = os.uname().machine == "aarch64"

    def call(nr, *args):
        ctypes.set_errno(0)
        got = libc.syscall(ctypes.c_long(nr), *args)
        return "ok" if got >= 0 else errno.errorcode[ctypes.get_errno()]

    def made(base, mode=0o644):
        path = os.path.join(here, base)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode)
        os.close(fd)
        return path

    def bits(path):
        mode = os.stat(path).st_mode
        os.unlink(path)
        return f"kept {oct(mode & 0o6000)}" if mode & 0o6000 else "none"

    def clock():  # adjtimex(ADJ_TICK, tick 1): EPERM before its range check, EINVAL past it
        timex = ctypes.create_string_buffer(256)
        struct.pack_into("I", timex, 0, 0x4000)
        struct.pack_into("q", timex, 72, 1)
        return call(171 if ARM else 159, timex)

    def network():  # RTM_NEWADDR on an interface that doesn't exist: EPERM or ENODEV
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        local = struct.pack("HH4s", 8, 2, bytes([10, 255, 255, 254]))  # IFA_LOCAL 10.255.255.254
        body = struct.pack("BBBBI", 2, 32, 0, 0, 999999) + local
        sock.sendto(struct.pack("IHHII", 16 + len(body), 20, 5, 1, 0) + body, (0, 0))
        code = struct.unpack_from("i", sock.recv(4096), 16)[0]
        return "ack" if code == 0 else errno.errorcode[-code]

    def priority():  # the parent's priority raised by one, then put back
        pid = os.getppid()
        was = os.getpriority(os.PRIO_PROCESS, pid)
        os.setpriority(os.PRIO_PROCESS, pid, was - 1)
        os.setpriority(os.PRIO_PROCESS, pid, was)
        return "ok"

    def immutable():
        path = made("imm")
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.ioctl(fd, 0x40086602, struct.pack("i", 0x10))
            fcntl.ioctl(fd, 0x40086602, struct.pack("i", 0))
            return "ok"
        finally:
            os.close(fd)
            os.unlink(path)

    def give():
        path = made("given")
        try:
            os.chown(path, 65534, 65534)
            return "ok"
        finally:
            os.unlink(path)

    def file_capability():
        path = made("fcap")
        try:
            os.setxattr(path, "security.capability", struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0))
            return "ok"
        finally:
            os.unlink(path)

    def give_away():  # a file of its own given to another user (uid 1234): needs CAP_CHOWN
        path = made("away")
        try:
            os.chown(path, 1234, 1234)
            return "ok"
        finally:
            os.unlink(path)

    def chmod_theirs():  # a file another user owns (made so by the test, as root)
        os.chmod(os.path.join(here, "theirs"), 0o600)
        return "ok"

    def chmod_setuid():
        path = made("su")
        os.chmod(path, 0o4755)
        return bits(path)

    def chmod_setgid_file():
        path = made("sg")
        os.chmod(path, 0o2755)
        return bits(path)

    def chmod_plain():
        path = made("plain")
        os.chmod(path, 0o755)
        return bits(path)

    def setgid_folder():
        path = os.path.join(here, "shared")
        os.mkdir(path)
        os.chmod(path, 0o2775)
        mode = os.stat(path).st_mode
        os.rmdir(path)
        return "kept 0o2000" if mode & 0o2000 else "none"

    def fchmod_setuid():
        path = made("fsu")
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fchmod(fd, 0o4755)
        finally:
            os.close(fd)
        return bits(path)

    def create_setuid():
        return bits(made("csu", 0o4755))

    def create_setgid():
        return bits(made("csg", 0o2755))

    def openat2_setuid():
        how = ctypes.create_string_buffer(struct.pack("QQQ", os.O_CREAT | os.O_WRONLY, 0o4755, 0))
        path = os.path.join(here, "o2")
        ctypes.set_errno(0)
        fd = libc.syscall(ctypes.c_long(437), ctypes.c_long(-100), ctypes.c_char_p(path.encode()), how,
                          ctypes.c_long(24))
        if fd < 0:
            return errno.errorcode[ctypes.get_errno()]
        os.close(fd)
        return bits(path)

    def mknod_setuid():
        path = os.path.join(here, "node")
        os.mknod(path, 0o100000 | 0o4755)
        return bits(path)

    try:
        print(globals()[name](), flush=True)
    except OSError as exc:
        print(errno.errorcode[exc.errno], flush=True)
""")


@pytest.fixture
def here():
    """A folder on tmpfs where there is one (/dev/shm: it has chattr's flags;
    Docker's overlay /tmp doesn't), else the usual temporary folder."""
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    with tempfile.TemporaryDirectory(dir=base) as path:
        yield path


def probe(name: str, here: str, confined: bool, *flags: str) -> str:
    argv = [sys.executable, "-c", PROBE, name, here]
    if confined:
        argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--write", here, *flags,
                "--", *argv]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    lines = done.stdout.strip().splitlines()
    got = lines[-1] if lines else f"no answer, exit {done.returncode}"
    print(f"{name} {'under hlyn ' + ' '.join(flags) if confined else 'unconfined'}: {got}; "
          f"said {done.stderr[-200:]!r}")
    return got


NEEDS = {"clock": 25, "network": 12, "priority": 23, "immutable": 9, "give": 0, "file_capability": 31}


def holds_it(name: str) -> None:
    """The twin needs root to hold the power in the first place: Docker's
    stock root has no sys_time, net_admin, sys_nice or linux_immutable."""
    if not has_cap(NEEDS[name], "CapBnd"):
        pytest.skip(f"this root doesn't hold the capability {name} needs (Docker's stock set; "
                    "tools/linuxtest.sh)")


# (probe, root unconfined: past its check, under hlyn: refused)
POWERS = [("clock", "EINVAL", "EPERM"), ("network", "ENODEV", "EPERM"), ("priority", "ok", "EACCES"),
          ("immutable", "ok", "EPERM"), ("give", "ok", "EPERM"), ("file_capability", "ok", "EPERM")]


@ROOT
@pytest.mark.parametrize(("name", "free", "held"), POWERS, ids=[p[0] for p in POWERS])
def test_as_root_the_command_has_none_of_roots_powers(here, name, free, held):
    """Each with its twin: root unconfined is past the permission check;
    under hlyn the same call is refused."""
    holds_it(name)
    assert probe(name, here, confined=False) == free
    assert probe(name, here, confined=True) == held


KEPT = [("clock", "sys_time", "EINVAL"), ("network", "net_admin", "ENODEV"), ("priority", "sys_nice", "ok"),
        ("immutable", "linux_immutable", "ok"), ("give", "owners", "ok"),
        ("file_capability", "setfcap", "ok")]


@ROOT
@pytest.mark.parametrize(("name", "kept", "free"), KEPT, ids=[p[0] for p in KEPT])
def test_as_root_root_gives_back_just_the_power_named(here, name, kept, free):
    """The allowed twin under hlyn itself: --root POWER gives back that one
    power (for the command, and for the gate where it does the call), and
    only it: with another given back instead, still refused."""
    holds_it(name)
    assert probe(name, here, True, "--root", kept) == free
    other = "sys_nice" if kept != "sys_nice" else "owners"
    assert probe(name, here, True, "--root", other) != free


@ROOT
@pytest.mark.parametrize(("name", "free"), [("clock", "EINVAL"), ("give", "ok"), ("file_capability", "ok")],
                         ids=["clock", "give", "file_capability"])
def test_as_root_root_any_gives_back_every_power(here, name, free):
    """--root-any: the command, and its gate, keep root's powers (the escape
    hatch, as --net-any is for the network)."""
    holds_it(name)
    assert probe(name, here, True, "--root-any") == free


@ROOT
@pytest.mark.parametrize(("flags", "warned"), [((), True), (("--root", "write-all"), False),
                                             (("--root-any",), False)], ids=["none", "write-all", "root-any"])
def test_as_root_a_grant_root_cant_use_by_its_permissions_is_warned(here, flags, warned):
    """Another user's private folder (mode 700) granted to a root run: the
    start says so and names --root write-all; with that, or --root-any,
    nothing is said and the command reads it."""
    theirs = os.path.join(here, "theirs")
    os.mkdir(theirs, 0o700)
    with open(os.path.join(theirs, "f"), "w") as fh:
        fh.write("hi\n")
    os.chown(os.path.join(theirs, "f"), 1234, 1234)
    os.chown(theirs, 1234, 1234)
    read = f"print(open({os.path.join(theirs, 'f')!r}).read().strip())"
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--write", theirs, *flags,
            "--", sys.executable, "-c", read]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(flags, done.stdout, done.stderr[-600:])
    said = ("run as root, the command has none of root's powers, so it can't use this by their "
            f"permissions alone:\n  {theirs}\n  Give that back with --root write-all")
    assert (said in done.stderr) is warned
    assert (done.stdout.strip() == "hi") is not warned


def reported(name: str, here: str, *flags: str) -> tuple[str, str]:
    """The probe under hlyn with its report on: what it printed, and hlyn's words."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", here, *flags, "--",
            sys.executable, "-c", PROBE, name, here]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(f"{name} {' '.join(flags)}: printed {done.stdout!r}; said {done.stderr!r}")
    return done.stdout.strip(), done.stderr


@ROOT
@pytest.mark.parametrize("name", ["give", "chmod_theirs"],
                         ids=["give-a-file-away", "change-another-users-file"])
def test_as_root_the_report_names_the_flag_that_would_allow_it(here, name):
    """Refused for want of a power hlyn took, the report says which flag gives
    it back; the twin: with that flag kept, it works and nothing is said."""
    theirs = os.path.join(here, "theirs")
    open(theirs, "w").close()
    os.chown(theirs, 1234, 1234)
    printed, said = reported(name, here)
    assert printed == "EPERM" and "allow with --root owners" in said
    printed, said = reported(name, here, "--root", "owners")
    assert printed == "ok" and "--root" not in said


SETID = [("chmod_setuid", "kept 0o4000", "EPERM"), ("chmod_setgid_file", "kept 0o2000", "EPERM"),
         ("fchmod_setuid", "kept 0o4000", "EPERM"), ("create_setuid", "kept 0o4000", "EPERM"),
         ("create_setgid", "kept 0o2000", "EPERM"), ("openat2_setuid", "kept 0o4000", "ENOSYS"),
         ("mknod_setuid", "kept 0o4000", "EPERM")]


@pytest.mark.parametrize(("name", "free", "held"), SETID, ids=[p[0] for p in SETID])
def test_no_set_id_file_is_made_any_way(here, name, free, held):
    """Unconfined, the same user's file keeps the bit (the twin: hlyn is what
    refuses it); under hlyn, refused. openat2 is refused for a root run only:
    an ordinary user's keeps it, for a nested hlyn (seccomp.setid)."""
    if name == "openat2_setuid" and os.geteuid() != 0:
        pytest.skip("openat2 is refused for a root run only (a nested hlyn needs it); not promised here")
    assert probe(name, here, confined=False) == free
    assert probe(name, here, confined=True) == held


@pytest.mark.parametrize(("name", "want"), [("chmod_plain", "none"), ("setgid_folder", "kept 0o2000")],
                         ids=["a-plain-mode", "a-group-shared-folder"])
def test_ordinary_modes_and_group_shared_folders_still_work(here, name, want):
    assert probe(name, here, confined=True) == want


# Becomes nobody (65534) holding the named capabilities as ambient ones, as
# systemd's AmbientCapabilities= or `capsh --addamb` leave a service, then
# execs the rest of its arguments (HL-111).
AMBIENT = textwrap.dedent(r"""
    import ctypes, os, sys
    libc = ctypes.CDLL(None, use_errno=True)
    caps = [int(n) for n in sys.argv[1].split(",")]
    libc.prctl(8, 1, 0, 0, 0)  # PR_SET_KEEPCAPS: setuid keeps the permitted set
    os.setgroups([])
    os.setresgid(65534, 65534, 65534)
    os.setresuid(65534, 65534, 65534)
    bits = sum(1 << cap for cap in caps)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)(bits, bits, bits, 0, 0, 0)
    assert libc.capset(header, data) == 0, os.strerror(ctypes.get_errno())
    for cap in caps:
        assert libc.prctl(47, 2, cap, 0, 0) == 0, os.strerror(ctypes.get_errno())  # PR_CAP_AMBIENT_RAISE
    os.execv(sys.argv[2], sys.argv[2:])
""")

# (probe, the capability it needs, nobody holding it unconfined: past the check, under hlyn: refused)
AMBIENTS = [("give_away", 0, "ok", "EPERM"), ("network", 12, "ENODEV", "EPERM")]


def as_nobody(name: str, where: tuple[str, str], cap: int, confined: bool, *flags: str) -> str:
    """`probe`, run by nobody holding `cap` as an ambient capability, with
    hlyn from `where`'s source."""
    here, src = where
    argv = [sys.executable, "-c", PROBE, name, here]
    if confined:
        argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--write", here, *flags,
                "--", *argv]
    done = subprocess.run([sys.executable, "-c", AMBIENT, str(cap), *argv], capture_output=True, text=True,
                          timeout=60, check=False, cwd="/",
                          env={**os.environ, "PYTHONPATH": src, "HOME": here})
    lines = done.stdout.strip().splitlines()
    got = lines[-1] if lines else f"no answer, exit {done.returncode}"
    how = "under hlyn " + " ".join(flags) if confined else "unconfined"
    print(f"{name} as nobody holding capability {cap} {how}: {got}; said {done.stderr[-300:]!r}")
    return got


@pytest.fixture
def nobodys(here):
    """`here` made nobody's, and hlyn's source where nobody can read it (on CI
    the checkout is under the runner's home, which nobody can't search)."""
    os.chown(here, 65534, 65534)
    with tempfile.TemporaryDirectory() as base:
        os.chown(base, 65534, 65534)  # nobody's, to reach the copy (copytree's folders are 755)
        yield here, copy_hlyn(base)


@ROOT
@pytest.mark.parametrize(("name", "cap", "free", "held"), AMBIENTS, ids=[a[0] for a in AMBIENTS])
def test_an_ordinary_users_ambient_capabilities_are_gone_under_hlyn(nobodys, name, cap, free, held):
    """HL-111: an ambient capability survives exec, NO_NEW_PRIVS or not, and
    hlyn dropped capabilities for root only: nobody holding CAP_NET_ADMIN
    kept it under hlyn run. The twin, nobody unconfined, is past the check;
    under hlyn, refused (give_away: the gate does the chown, so it shows the
    gate dropped them too); with --root naming it, or --root-any, kept."""
    if not has_cap(cap, "CapBnd"):
        pytest.skip(f"this root doesn't hold capability {cap} to pass on (Docker's stock set: no net_admin)")
    assert as_nobody(name, nobodys, cap, confined=False) == free
    assert as_nobody(name, nobodys, cap, confined=True) == held
    assert as_nobody(name, nobodys, cap, True, "--root", NAMES[cap]) == free
    assert as_nobody(name, nobodys, cap, True, "--root-any") == free


NAMES = {0: "chown", 12: "net_admin"}


@ROOT
@pytest.mark.parametrize(("cap", "named"), [(0, True), (12, False)], ids=["held-chown", "held-net_admin"])
def test_an_ordinary_users_taken_chown_is_said_naming_root_owners(nobodys, cap, named):
    """A file given away by nobody who held CAP_CHOWN, refused under hlyn: the
    report names --root owners, as for root (it was keyed on root alone).
    The twin: nobody holding only net_admin is refused the same chown by its
    own lack, not hlyn's, and no flag is named."""
    if not has_cap(cap, "CapBnd"):
        pytest.skip(f"this root doesn't hold capability {cap} to pass on (Docker's stock set: no net_admin)")
    here, src = nobodys
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", here, "--",
            sys.executable, "-c", PROBE, "give_away", here]
    env = {**os.environ, "PYTHONPATH": src, "HOME": here}
    done = subprocess.run([sys.executable, "-c", AMBIENT, str(cap), *argv], capture_output=True, text=True,
                          timeout=60, check=False, cwd="/", env=env)
    print(f"give_away as nobody holding {cap}: printed {done.stdout!r}; said {done.stderr!r}")
    assert done.stdout.strip() == "EPERM"
    assert ("allow with --root owners" in done.stderr) is named


def _noexec(path: str) -> bool:
    return bool(os.statvfs(path).f_flag & os.ST_NOEXEC)


@pytest.fixture
def noexec():
    """A folder on a noexec mount: a small tmpfs of the test's own where root
    can mount (CI's root step), else Docker's /dev/shm, which is noexec."""
    with tempfile.TemporaryDirectory() as base:
        made = subprocess.run(["mount", "-t", "tmpfs", "-o", "noexec,size=4m", "tmpfs", base],
                              capture_output=True, text=True, check=False)
        if made.returncode == 0:
            try:
                yield base
            finally:
                subprocess.run(["umount", base], check=False)
            return
        print(f"no tmpfs of its own ({made.stderr.strip()}); trying /dev/shm")
    if not os.path.isdir("/dev/shm") or not _noexec("/dev/shm"):
        pytest.skip("needs a noexec mount: root that can mount, or Docker's /dev/shm")
    yield "/dev/shm"


@pytest.fixture
def private_install():
    """hlyn as `pip install --user` leaves it under an Ubuntu home: the source
    and the built report library, in a folder only its owner (uid 1234) can
    search (700 here; to root, neither owner nor in its group, an Ubuntu
    home's 750 is the same). Under /tmp, not /dev/shm: Docker mounts that noexec,
    and the library must map from where it lies."""
    with tempfile.TemporaryDirectory() as base:
        home = os.path.join(base, "home")
        tree = os.path.join(home, "w")
        copy_hlyn(tree)
        for folder, _, files in os.walk(home):
            os.chown(folder, 1234, 1234)
            for name in files:
                os.chown(os.path.join(folder, name), 1234, 1234)
        os.chmod(home, 0o700)
        yield os.path.join(tree, "src")


def copy_hlyn(tree: str) -> str:
    """hlyn's source and built native libraries copied to `tree`, laid out
    as the checkout is; returns the copy's src."""
    repo = os.path.dirname(SRC)
    shutil.copytree(SRC, os.path.join(tree, "src"))
    for built in ("native/report/target/release", "native/target/release"):
        got = os.path.join(repo, built)
        if os.path.isdir(got):
            os.makedirs(os.path.join(tree, built))
            for name in os.listdir(got):
                if name.endswith(".so"):
                    shutil.copy2(os.path.join(got, name), os.path.join(tree, built, name))
    return os.path.join(tree, "src")


def told(src: str, outside: str, *flags: str, env: dict[str, str] | None = None) -> tuple[str, str]:
    """A refused read under hlyn run from `src`, with its report on: what the
    command printed, and hlyn's words."""
    read = (f"try: open({outside!r}).read(); print('read it')\n"
            "except OSError as e: print('refused', e.errno)")
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", *flags, "--", sys.executable, "-c", read]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, **(env or {}), "PYTHONPATH": src}, cwd="/")
    print(f"hlyn from {src} {' '.join(flags)}: printed {done.stdout!r}; said {done.stderr!r}")
    return done.stdout.strip(), done.stderr


@ROOT
@pytest.mark.parametrize("where", ["the checkout", "a user's private home"])
def test_as_root_a_refusal_is_reported_wherever_hlyn_is_installed(here, private_install, where):
    """HL-108: hlyn under a home only its owner can search, run as root. The
    command has none of root's powers, so ld.so couldn't open the report
    library there and every refusal went unheard ("cannot be preloaded ...
    ignored", exit 0). The library is copied into the run's own folder; the
    twin is the checkout (root's own on the test beds; under /home/runner on
    CI, where it takes the same copy)."""
    src = SRC if where == "the checkout" else private_install
    secret = os.path.join(here, "secret.txt")
    with open(secret, "w") as fh:
        fh.write("s\n")
    printed, said = told(src, secret)
    assert printed == "refused 13"
    assert "ld.so" not in said
    assert f"read   {secret}  allow with --read {secret}" in said


@ROOT
def test_as_root_a_report_library_that_cant_be_reached_is_said(here, private_install, noexec):
    """The fallback: the run's folder on a noexec mount (TMPDIR there) can't
    map a copy, so the original is used, which the command can't open from
    the private home. The start says so and names
    the --root word this root can give (read-all, or write-all where root
    lacks dac_read_search); with it given back, the refusal is named again."""
    assert _noexec(noexec)
    secret = os.path.join(here, "secret.txt")
    with open(secret, "w") as fh:
        fh.write("s\n")
    shm = {"TMPDIR": noexec}
    word = "read-all" if has_cap(2, "CapBnd") else "write-all"  # Docker's stock root: dac_override only
    printed, said = told(private_install, secret, env=shm)
    assert printed == "refused 13"
    assert ("run as root, the command has none of root's powers, so it can't open hlyn's report library:\n"
            f"  {os.path.dirname(private_install)}/native/report/target/release/libhlyn_report.so\n"
            f"  Refusals won't be listed. Give that back with --root {word}, or install") in said
    printed, said = told(private_install, secret, "--root", word, env=shm)
    assert printed == "refused 13"
    assert "report library" not in said and "ld.so" not in said
    assert f"read   {secret}  allow with --read {secret}" in said
