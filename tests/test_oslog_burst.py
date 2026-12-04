# SPDX-License-Identifier: Apache-2.0
"""macOS: a burst of refusals loses most of their reports, and says so (HL-91).

The system log passes Seatbelt's reports on at about 100 in 10 ms and drops
the rest without a word: no notice, no loss event, the same ones for every
reader (FINDINGS, "macOS report: a burst"). What arrives comes crowded, so a
run whose reports crowd `oslog.BURST` into `oslog.WINDOW` says its list may
be incomplete, in the report and in the record's `usage` row. Refused 3000
times in a burst, hlyn listed 664-684 and said nothing before this.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SRC, enforces

from hlyn import usage
from hlyn.core import oslog


def test_the_most_within_ten_ms_is_counted_exactly():
    cases = {
        "none": ([], 0),
        "one": ([5.0], 1),
        "forty in 9.75 ms": ([i * 0.00025 for i in range(40)], 40),
        "a hundred 1.1 ms apart": ([i * 0.0011 for i in range(100)], 10),
        "10 ms apart exactly is apart": ([0.0, 0.01], 1),
        "out of order": ([0.009, 0.0, 0.5, 0.004], 3),
    }
    for name, (times, want) in cases.items():
        got = oslog.crowded(times)
        print(f"{name}: {got}")
        assert got == want, name


def test_a_burst_says_why_and_a_spaced_run_says_nothing():
    crowded = [i * 0.0002 for i in range(oslog.BURST)]  # BURST of them in under 10 ms
    spaced = [i * 0.0005 for i in range(500)]  # 500 us apart: none lost there (measured), 20 in 10 ms
    said, quiet = oslog.burst(crowded), oslog.burst(spaced)
    print(f"crowded: {said!r}\nspaced: {quiet!r}")
    assert said == (f"refusals came faster than macOS reports them ({oslog.BURST} in 10 ms), "
                    "and it drops the rest without saying")
    assert quiet is None
    assert oslog.burst(crowded[1:]) is None  # one fewer than BURST is not a burst


def test_the_time_is_the_system_logs_own():
    line = json.dumps({"timestamp": "2026-12-04 17:20:00.633791+0530", "eventMessage": "x"})
    got = oslog.when(line)
    print(f"when: {got!r}")
    assert got == 1796385000.633791
    for bad in ["not json", json.dumps({"eventMessage": "x"}), json.dumps({"timestamp": "yesterday"}),
                json.dumps(["a list"])]:
        assert oslog.when(bad) is None, bad


def test_the_record_says_why_its_refusals_may_be_short():
    run = usage.Run()
    run.unlisted = ("refusals came faster than macOS reports them (126 in 10 ms), "
                    "and it drops the rest without saying")
    said, quiet = run.row(674, 0), usage.Run().row(300, 0)
    print(f"said: {said}\nquiet: {quiet}")
    assert said["refusals"] == 674 and said["refusals_incomplete"] == run.unlisted
    assert quiet["refusals"] == 300 and "refusals_incomplete" not in quiet


SCRIPT = (
    "import sys, time\n"
    "count, gap = int(sys.argv[2]), float(sys.argv[3])\n"
    "for n in range(count):\n"
    "    try:\n"
    "        open(sys.argv[1] + '/q%d' % n).read()\n"
    "    except OSError:\n"
    "        pass\n"
    "    if gap:\n"
    "        time.sleep(gap)\n"
)


def _run(tmp_path: Path, name: str, count: int, gap: float) -> tuple[dict, dict]:
    """hlyn's JSON report and the record's usage row, for `count` refused reads `gap` s apart."""
    folder = tmp_path / name
    folder.mkdir()
    for n in range(count):
        (folder / f"q{n}").write_text("x")
    script, record = tmp_path / f"{name}.py", tmp_path / f"{name}.log"
    script.write_text(SCRIPT)
    hlyn = [sys.executable, "-c", "from hlyn.cli import main; raise SystemExit(main())"]
    done = subprocess.run(
        [*hlyn, "run", "--log", str(record), "--json", "--read", str(script),
         "--", sys.executable, str(script), str(folder), str(count), str(gap)],
        env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True, timeout=180, check=False)
    report = json.loads(done.stderr.strip().splitlines()[-1])
    rows = [json.loads(line) for line in record.read_text().splitlines()]
    row = next(row for row in rows if row.get("kind") == "usage")
    reads = sum(item.get("count", 1) for item in report["blocked"] if item["kind"] == "read")
    print(f"{name}: {count} refused, {gap * 1000:g} ms apart: exit {done.returncode}, listed {reads}, "
          f"why {report['why']!r}; record refusals {row['refusals']}, "
          f"refusals_incomplete {row.get('refusals_incomplete')!r}")
    return report, row


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS's system log")
def test_a_burst_of_refusals_is_said_to_be_incomplete_in_the_report_and_the_record(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    report, row = _run(tmp_path, "burst", 3000, 0)
    assert report["why"] is not None
    assert report["why"].startswith("refusals came faster than macOS reports them")
    assert row["refusals_incomplete"] == report["why"]
    assert row["refusals"] < 3000  # what the system log dropped: the reason for the note


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS's system log")
def test_the_same_refusals_spaced_out_are_listed_without_a_note(tmp_path):
    """The twin: refusals the system log keeps up with get no note."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    report, row = _run(tmp_path, "spaced", 300, 0.002)
    assert report["why"] is None
    assert "refusals_incomplete" not in row
    assert row["refusals"] > 0  # heard at all: a run that heard nothing would pass vacuously
