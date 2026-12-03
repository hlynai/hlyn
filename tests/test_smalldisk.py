# SPDX-License-Identifier: Apache-2.0
"""The small disk's `hdiutil create`, tried again only while the image is
busy (HL-114), against an `hdiutil` of the test's own put first on PATH: it
says what GitHub's runner said for its first N calls, then hands over to the
real one."""

from __future__ import annotations

import os
import stat
import sys

import pytest
import smalldisk

pytestmark = pytest.mark.skipif(sys.platform != "darwin",
                                reason="the small disk is an hdiutil image on macOS only")

BUSY = "hdiutil: create: returning 49168\nhdiutil: create failed - Resource busy"


def _fake(folder, fails: int, words: str) -> str:
    """An `hdiutil` that fails `fails` times saying `words`, then runs the real one."""
    bin_dir = folder / "bin"
    bin_dir.mkdir()
    count = folder / "calls"
    script = bin_dir / "hdiutil"
    script.write_text(
        "#!/bin/sh\n"
        f"echo x >> '{count}'\n"
        f"if [ \"$(wc -l < '{count}')\" -le {fails} ]; then\n"
        f"  printf '%s\\n' '{words}' >&2; touch \"$(eval echo \\${{$#}})\"; exit 1\n"
        "fi\n"
        "exec /usr/bin/hdiutil \"$@\"\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(bin_dir)


def _calls(folder) -> int:
    path = folder / "calls"
    return len(path.read_text().splitlines()) if path.exists() else 0


@pytest.mark.parametrize("fails", [0, 2, smalldisk.TRIES - 1],
                         ids=["at-once", "busy-twice", "busy-till-last"])
def test_a_busy_create_is_tried_again_and_makes_the_image(tmp_path, monkeypatch, fails):
    monkeypatch.setenv("PATH", _fake(tmp_path, fails, BUSY) + os.pathsep + os.environ["PATH"])
    image = str(tmp_path / "disk.dmg")
    smalldisk._create(image)
    print(f"busy {fails} times: {_calls(tmp_path)} calls; image made {os.path.getsize(image)} bytes")
    assert _calls(tmp_path) == fails + 1 and os.path.getsize(image) == 2 * 1024 * 1024


def test_busy_every_time_fails_naming_each_try(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", _fake(tmp_path, 99, BUSY) + os.pathsep + os.environ["PATH"])
    with pytest.raises(pytest.fail.Exception) as failed:
        smalldisk._create(str(tmp_path / "disk.dmg"))
    print(f"{_calls(tmp_path)} calls; said {failed.value}")
    assert _calls(tmp_path) == smalldisk.TRIES and f"failed {smalldisk.TRIES} times" in str(failed.value)


def test_another_failure_is_not_tried_again(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", _fake(tmp_path, 99, "hdiutil: create failed - No space left on device")
                       + os.pathsep + os.environ["PATH"])
    with pytest.raises(pytest.fail.Exception) as failed:
        smalldisk._create(str(tmp_path / "disk.dmg"))
    print(f"{_calls(tmp_path)} calls; said {failed.value}")
    assert _calls(tmp_path) == 1 and "No space left" in str(failed.value)
