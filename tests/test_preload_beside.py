# SPDX-License-Identifier: Apache-2.0
"""preload.beside as a unit (HL-108): the report library is copied into the
run's own folder, so a root command with none of root's powers can open it
wherever hlyn is installed; on a noexec mount, or when the copy fails, the
original stays. The end to end, as root: test_caps.py."""

from __future__ import annotations

import os
import sys
from collections import namedtuple

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the preloaded reporter is Linux's")


@pytest.fixture
def lib(tmp_path):
    path = tmp_path / "lib" / "libhlyn_report.so"
    path.parent.mkdir()
    path.write_bytes(b"\x7fELF not really")
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    return str(path), str(box)


def test_the_library_is_copied_into_the_runs_folder(lib):
    from hlyn.core import preload

    path, box = lib
    got = preload.beside(path, box)
    print(got, oct(os.stat(got).st_mode))
    assert got == os.path.join(box, "libhlyn_report.so")
    with open(got, "rb") as fh:
        assert fh.read() == b"\x7fELF not really"
    assert os.stat(got).st_mode & 0o777 == 0o500


def test_on_a_noexec_mount_the_original_stays(lib, monkeypatch):
    from hlyn.core import preload

    path, box = lib
    Stat = namedtuple("Stat", "f_flag")
    monkeypatch.setattr(preload.os, "statvfs", lambda _: Stat(os.ST_NOEXEC))
    got = preload.beside(path, box)
    print(got, os.listdir(box))
    assert got == path and os.listdir(box) == []


def test_a_copy_that_fails_leaves_the_original(lib):
    from hlyn.core import preload

    path, box = lib
    got = preload.beside(path, os.path.join(box, "missing"))
    print(got)
    assert got == path
