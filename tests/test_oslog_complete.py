# SPDX-License-Identifier: Apache-2.0
"""macOS: the report lists every refusal the system log carried (HL-79).

macOS drops some refusal reports itself when they come in a burst; hlyn
can't list what was never reported. What it can do is list everything that
was: an independent `log stream` running beside each run is the oracle, and
hlyn's refusals for the run's own files must include all of the oracle's
(either reader can lose lines; neither invents one). The
listener once stopped at its end marker, which can overtake kernel reports
still on their way, and lost the tail of every burst (17-24 of 42 listed).

Only a run alone is judged this way: with four runs at once a single
`log stream` itself loses lines (it heard 0 of a run's refusals while hlyn
heard 90), so it can't be the oracle there; `log stream` says nothing when
it drops (no notice in its output, measured).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import SRC, enforces

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS's system log")

COUNT = 90
SCRIPT = (
    "import sys\n"
    f"for n in range({COUNT}):\n"
    "    try:\n"
    "        open(sys.argv[1] + '/q%02d.txt' % n).read()\n"
    "    except OSError:\n"
    "        pass\n"
)


def _folder(base: Path, name: str) -> Path:
    where = base / name
    where.mkdir()
    for n in range(COUNT):
        (where / f"q{n:02}.txt").write_text("x")
    return Path(os.path.realpath(where))


def _hlyn(script: Path, folder: Path) -> set[str]:
    done = subprocess.run(
        [sys.executable, "-c", "from hlyn.cli import main; raise SystemExit(main())", "run", "--no-log",
         "--json", "--read", str(script), "--", sys.executable, str(script), str(folder)],
        env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True, timeout=120, check=False)
    report = json.loads(done.stderr.strip().splitlines()[-1])
    return {os.path.basename(item["target"]) for item in report["blocked"]
            if item["kind"] == "read" and os.path.realpath(os.path.dirname(item["target"])) == str(folder)}


class Oracle:
    """`log stream` for the Sandbox reports that name `under`, started and
    connected before the runs. Filtered by the log service, as hlyn's own
    stream is: unfiltered, it fell behind with four runs at once and heard
    less than hlyn did."""

    def __init__(self, under: Path) -> None:
        self.stream = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
                                        f'sender == "Sandbox" AND eventMessage CONTAINS "{under}"'],
                                       stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, text=True)
        time.sleep(2)  # `log stream` drops what comes before it connects

    def seen(self, folders: list[Path]) -> dict[Path, set[str]]:
        time.sleep(3)  # long after hlyn stopped listening
        self.stream.terminate()
        out, _ = self.stream.communicate(timeout=10)
        found: dict[Path, set[str]] = {folder: set() for folder in folders}
        for line in out.splitlines():
            try:
                message = json.loads(line).get("eventMessage", "")
            except ValueError:
                continue
            for folder in folders:
                mark = f"deny(1) file-read-data {folder}/"
                if mark in message:
                    found[folder].add(message.split(mark, 1)[1].split()[0])
        return found


def test_every_refusal_the_system_log_carried_is_listed(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    script = tmp_path / "burst.py"
    script.write_text(SCRIPT)
    # Three runs: the marker overtakes the tail often, not always (planted: 1 of 2 runs caught it).
    results = []
    for n in range(3):
        folder = _folder(tmp_path, f"run{n}")
        oracle = Oracle(folder)
        ours = _hlyn(script, folder)
        theirs = oracle.seen([folder])[folder]
        print(f"run {n}: the system log carried {len(theirs)} of {COUNT}, hlyn listed {len(ours)}; "
              f"missing {sorted(theirs - ours)[:8]}")
        results.append((ours, theirs))
    assert all(theirs for _, theirs in results), "the oracle heard nothing: it can't judge a run"
    # Every reader of the log can lose lines and none invents one: hlyn must have all the oracle saw,
    # and may have more (measured on CI's macOS 15: the oracle 70 of 90, hlyn 88-90).
    assert all(theirs <= ours for ours, theirs in results)
