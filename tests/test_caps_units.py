# SPDX-License-Identifier: Apache-2.0
"""caps.py as units, on any machine: a root command's capabilities go, in
setpriv's order, and a refusal at any step stops the command (HL-104). The C
library is stood in for; the real drop on the root bed is in
test_limits_escape.py and test_caps.py."""

from __future__ import annotations

import errno

import pytest

from hlyn import caps
from hlyn.error import Error

SETPCAP = 8


class Libc:
    """prctl and capget/capset as a kernel with `last` + 1 capabilities, all
    held; `refuse` names a call (and, for a drop, the capability) to fail."""

    def __init__(self, last: int = 40, refuse: tuple = ()) -> None:
        self.last, self.refuse = last, refuse
        self.held = set(range(last + 1))
        self.calls: list[tuple] = []

    def prctl(self, option, arg, *rest):
        if option == 23:  # PR_CAPBSET_READ
            return -1 if arg > self.last else int(arg in self.held)
        self.calls.append(("prctl", option, arg))
        if self.refuse == ("prctl", option, arg) or self.refuse == ("prctl", option):
            return -1
        if option == 24:
            self.held.discard(arg)
        return 0

    def capget(self, header, data):
        self.calls.append(("capget",))
        for word in range(6):  # every set held (low words all 32 capabilities, high words the rest)
            data[word] = 0xFFFFFFFF if word < 3 else 0x1FF
        return -1 if self.refuse == ("capget",) else 0

    def capset(self, header, data):
        self.calls.append(("capset", *data))
        if self.refuse == ("capset",):
            return -1
        return 0


def test_every_capability_goes_setpcap_last_then_ambient_and_the_rest():
    lib = Libc()
    caps.drop(lib)
    drops = [arg for kind, *rest in lib.calls if kind == "prctl" and rest[0] == 24 for arg in rest[1:]]
    print(lib.calls[-4:], "dropped", len(drops))
    assert sorted(drops) == list(range(41)) and drops[-1] == SETPCAP and lib.held == set()
    assert lib.calls[-3:] == [("prctl", 47, 4), ("capget",), ("capset", 0, 0, 0, 0, 0, 0)]


def test_the_gate_keeps_sys_ptrace_alone():
    """The gate's drop: every capability but SYS_PTRACE (19) out of the
    bounding set, and 19 alone left effective and permitted, none
    inheritable."""
    lib = Libc()
    caps.drop(lib, keep=(caps.SYS_PTRACE,))
    print(lib.calls[-1], sorted(lib.held))
    assert lib.held == {19} and lib.calls[-1] == ("capset", 1 << 19, 1 << 19, 0, 0, 0, 0)


def test_the_last_capability_is_asked_of_the_kernel_not_assumed():
    """A kernel with 38 capabilities (an older one): 0-37 dropped, nothing
    past them asked to drop."""
    lib = Libc(last=37)
    caps.drop(lib)
    drops = sorted(rest[1] for kind, *rest in lib.calls if kind == "prctl" and rest[0] == 24)
    assert drops == list(range(38))


@pytest.mark.parametrize(("refuse", "what"), [
    (("prctl", 24, 21), "capability 21"), (("prctl", 24, SETPCAP), "capability 8"),
    (("prctl", 47), "the ambient set"), (("capget",), "reading its sets"),
    (("capset",), "its own sets")],
    ids=["a-capability", "setpcap", "ambient", "capget", "capset"])
def test_a_refusal_at_any_step_stops_the_command_naming_it(monkeypatch, refuse, what):
    monkeypatch.setattr(caps.ctypes, "get_errno", lambda: errno.EPERM)
    with pytest.raises(Error) as stopped:
        caps.drop(Libc(refuse=refuse))
    print(stopped.value)
    assert str(stopped.value) == (f"couldn't take the command's capabilities away ({what}: Operation not "
                                  "permitted): as root it could undo what hlyn confines.\n"
                                  "      Run hlyn as an ordinary user")


def test_bounding_lists_what_is_held():
    lib = Libc(last=5)
    lib.held = {0, 3, 5}
    assert caps.bounding(lib) == [0, 3, 5]


@pytest.mark.parametrize(("given", "want"), [
    ([], ()), (["chown"], (0,)), (["CAP_CHOWN", "fowner", "chown"], (0, 3)), (["net_bind_service"], (10,)),
    (["checkpoint_restore"], (40,))], ids=["none", "one", "prefix-case-repeat", "by-name", "the-last"])
def test_capability_names_become_their_numbers(given, want):
    """capabilities(7)'s names, with or without CAP_, any case, repeats once."""
    import argparse

    got = caps.chosen(argparse.Namespace(capability=given))
    print(given, "->", got)
    assert got == want


def test_a_name_that_is_not_a_capability_is_refused_naming_some():
    import argparse

    from hlyn.error import Invalid

    with pytest.raises(Invalid) as refused:
        caps.chosen(argparse.Namespace(capability=["chwon"]))
    print(refused.value)
    assert str(refused.value) == ("--capability chwon: not a capability. Names are those of capabilities(7), "
                                  "e.g. chown, fowner, net_bind_service")
