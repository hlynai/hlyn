# SPDX-License-Identifier: Apache-2.0
"""CI's plants run (.github/workflows/plants.yml): which plants files a push
reaches (tools/plantpick.py), the bed refused where it would pass by
skipping (tools/plant.py --ci), and the coverage read from every job's
summary (tools/plantcover.py). Each never picks fewer than it must: when
the change can't be told, all."""

from __future__ import annotations

import json
import os
import runpy
import subprocess

import pytest
from conftest import SRC

ROOT = os.path.dirname(SRC)
PICK = runpy.run_path(os.path.join(ROOT, "tools", "plantpick.py"))
PLANT = runpy.run_path(os.path.join(ROOT, "tools", "plant.py"))
COVER = runpy.run_path(os.path.join(ROOT, "tools", "plantcover.py"))


@pytest.mark.parametrize(("files", "want"), [
    (["tests/smalldisk.py"], ["smalldisk"]),  # a file its plants edit
    (["tests/test_smalldisk.py"], ["smalldisk"]),  # a test file in its ARGS
    (["tools/plants/smalldisk.py"], ["smalldisk"]),  # the plants file itself
    (["README.md", "src/hlyn/py.typed"], []),  # nothing a plant reaches: the twin
], ids=["planted-file", "its-tests", "itself", "nothing"])
def test_a_push_picks_the_plants_files_it_reaches(files, want):
    got, why = PICK["pick"](files)
    print(f"{files} -> {got} {why!r}")
    assert (got, why) == (want, "")


@pytest.mark.parametrize("changed", ["tools/plant.py", "tests/conftest.py"])
def test_a_change_to_the_harness_or_the_beds_picks_every_plants_file(changed):
    got, why = PICK["pick"]([changed, "README.md"])
    folder = os.path.join(ROOT, "tools", "plants")
    every = sorted(name[:-3] for name in os.listdir(folder) if name.endswith(".py"))
    print(f"{len(got)} of {len(every)}: {why}")
    assert got == every and len(every) > 30 and why == f"{changed} changed"


def _repo(tmp_path) -> tuple[str, str, str]:
    """A repository of two commits: the first's hash, the second's, the folder."""
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    folder = str(tmp_path)
    subprocess.run(["git", "init", "-q", folder], check=True)
    hashes = []
    for name in ("a.txt", "b.txt"):
        (tmp_path / name).write_text(name)
        subprocess.run([*git, "-C", folder, "add", name], check=True)
        subprocess.run([*git, "-C", folder, "commit", "-q", "-m", name], check=True)
        head = subprocess.run(["git", "-C", folder, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True)
        hashes.append(head.stdout.strip())
    return hashes[0], hashes[1], folder


def test_what_changed_since_a_known_commit_or_why_it_cant_be_told(tmp_path):
    """The changed files since a commit here; all zeros (a new branch), a
    commit this clone lacks (a force push, a shallow clone) or none: a
    reason, so every plants file is picked."""
    first, _, folder = _repo(tmp_path)
    said = {since: PICK["changed"](since, folder) for since in (first, "0" * 40, "1" * 40, "")}
    for since, got in said.items():
        print(f"{since or '(none)'}: {got!r}")
    assert said[first] == ["b.txt"]
    assert said["0" * 40] == said[""] == "no earlier commit to compare with (a new branch, or a run by hand)"
    assert said["1" * 40] == f"{'1' * 40} isn't in this clone (a force push, or a shallow clone)"
    every, why = PICK["pick"](said["1" * 40])
    assert len(every) > 30 and why == said["1" * 40]


@pytest.mark.parametrize(("has", "system", "built", "want"), [
    ("", "darwin", False, "HLYN_BED_HAS doesn't say seal"),
    ("cgroup", "linux", True, "HLYN_BED_HAS doesn't say seal"),
    ("seal,cgroup", "linux", False, "not built: native/target/release/libhlyn.so, "
                                    "native/report/target/release/libhlyn_report.so"),
    ("seal,cgroup", "linux", True, ""),
    ("seal", "darwin", False, ""),
], ids=["says-nothing", "no-seal", "linux-unbuilt", "linux-fit", "macos-fit"])
def test_ci_refuses_a_bed_that_would_pass_every_plant_by_skipping(monkeypatch, tmp_path, has, system, built,
                                                                  want):
    """`--ci`: a bed that says nothing (a missing feature skips) or a Linux
    one without the native libraries (every confined test skips) would read
    each plant `elsewhere` and pass. The twins: a fit bed of each system."""
    monkeypatch.setenv("HLYN_BED_HAS", has)
    if built:
        for part in PLANT["BUILT"]:
            os.makedirs(os.path.dirname(tmp_path / part), exist_ok=True)
            (tmp_path / part).write_bytes(b"")
    got = PLANT["unfit"](str(tmp_path), system)
    print(f"{has!r} {system} built {built}: {got!r}")
    assert got.startswith(want) if want else got == ""
    assert bool(got) == bool(want)


def test_ci_refused_runs_nothing_and_exits_2(monkeypatch, capsys):
    monkeypatch.setenv("HLYN_BED_HAS", "")
    code = PLANT["main"](["--ci", os.path.join(ROOT, "tools", "plants", "smalldisk.py")])
    said = capsys.readouterr()
    print(f"exit {code}; stdout {said.out!r}; stderr {said.err!r}")
    assert code == 2 and said.out == "" and said.err.startswith("REFUSED  HLYN_BED_HAS doesn't say seal")


def _summary(tmp_path, name: str, system: str, results: list[tuple[str, str]]) -> str:
    path = tmp_path / f"{system}-{name}.json"
    path.write_text(json.dumps({"file": "x.py", "system": system, "bed": ["seal"],
                                "results": [{"name": n, "verdict": v, "why": ""} for n, v in results]}))
    return str(path)


def test_cover_lists_each_plant_on_each_bed_and_those_no_bed_ran(tmp_path, capsys):
    paths = [_summary(tmp_path, "x", "linux", [("no plant", "passes"), ("a", "caught"), ("b", "elsewhere"),
                                               ("c", "elsewhere")]),
             _summary(tmp_path, "x", "darwin", [("no plant", "passes"), ("a", "elsewhere"), ("b", "caught"),
                                                ("c", "elsewhere")])]
    code = COVER["main"](paths)
    out = capsys.readouterr().out
    print(out)
    assert code == 0
    assert out.splitlines() == ["linux[seal]  darwin[seal]",
                                "ok       -        x.py: a",
                                "-        ok       x.py: b",
                                "-        -        x.py: c",
                                "",
                                "2 of 3 plants caught on a bed here; 1 run on none of them:",
                                "  -  x.py: c"]


@pytest.mark.parametrize("bad", ["missed", "broken", "refused", "unreadable"])
def test_cover_fails_on_any_plant_not_caught_or_a_summary_unread(tmp_path, capsys, bad):
    """The twin of the above: one bad verdict, or a summary that can't be
    read, on any bed fails the whole."""
    good = _summary(tmp_path, "x", "darwin", [("a", "caught")])
    if bad == "unreadable":
        other = str(tmp_path / "cut.json")
        (tmp_path / "cut.json").write_text('{"file": ')
    else:
        other = _summary(tmp_path, "x", "linux", [("a", bad)])
    code = COVER["main"]([good, other])
    print(capsys.readouterr().out)
    assert code == 1
