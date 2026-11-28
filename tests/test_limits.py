# SPDX-License-Identifier: Apache-2.0
"""The values people give limits, read one way (`limits.py`, HL-17.7).

One reader of numbers and units for every flag, `--seal-every` included,
whose messages stay as they were (T41). Each refusal names the flag and
says what works, in short rows, using the person's own number."""

from __future__ import annotations

import pytest

from hlyn import cli, limits, seal

_SEAL = ("isn't a time or a size. Use a whole number with s, m or h (30s, 5m), or KB, MB or GB "
         "(64MB), or end to seal only when the run ends")

# What `seal.every` gave for each of these before `limits.py` existed
# (39a7336, run 2026-11-26): the values, and each message byte for byte.
EVERY = [
    (["30s"], (30, None)), (["5m"], (300, None)), (["1h"], (3600, None)),
    (["64MB"], (None, 67108864)), (["64mb"], (None, 67108864)), (["2Kb"], (None, 2048)),
    (["1GB"], (None, 1073741824)), ([" 5m "], (300, None)), (["5M"], (300, None)),
    (["end"], (None, None)), ([], (None, None)), (["1m", "8MB"], (60, 8388608)),
    (["90s", "1m"], (60, None)), (["8MB", "1MB"], (None, 1048576)), (["end", "30s"], (30, None)),
]
REFUSED = ["0s", "5x", "1.5m", "-1s", "", "5", "MB", "5 m", "\uff15m", "1tb", "1d", "5ms"]


@pytest.mark.parametrize(("words", "want"), EVERY)
def test_seal_every_reads_what_it_read_before(words, want):
    got = seal.every(words)
    print(words, "->", got)
    assert got == want and [type(v) for v in got] == [type(v) for v in want]


@pytest.mark.parametrize("word", REFUSED)
def test_seal_every_refuses_with_the_words_it_used_before(word):
    with pytest.raises(ValueError) as refused:
        seal.every([word])
    print(refused.value)
    assert str(refused.value) == f"--seal-every: {word!r} {_SEAL}"


@pytest.mark.parametrize("word", ["1" + "0" * 18 + "s", "9" * 5000 + "s"])
def test_seal_every_refuses_a_number_too_long_to_mean_anything(word):
    """Changed on purpose with `limits.amount`: 19 digits were read (10**18
    seconds), and 5000 raised Python's own "Exceeds the limit (4300 digits)"."""
    with pytest.raises(ValueError) as refused:
        seal.every([word])
    print(str(refused.value)[:60], "...")
    assert str(refused.value) == f"--seal-every: {word!r} {_SEAL}"


# The readers. Each case: the flag's reader, what was typed, and what comes
# back: the number, or the two rows printed after "hlyn: ".
FILES = 1 << 20


def files(flag, word):
    return limits.count(flag, word, FILES)


def procs(flag, word):
    return limits.count(flag, word, limits.PROCESSES_MOST)


READ = [
    (limits.size, "--memory", "512MB", 512 << 20),
    (limits.size, "--memory", "4GB", 4 << 30),
    (limits.size, "--memory", " 64kb ", 64 << 10),
    (limits.size, "--memory", "1KB", 1024),
    (limits.size, "--memory", "1048576GB", 1 << 50),
    (limits.seconds, "--time", "30s", 30),
    (limits.seconds, "--time", "5m", 300),
    (limits.seconds, "--time", "5M", 300),
    (limits.seconds, "--time", "2h", 7200),
    (limits.seconds, "--time", "1s", 1),
    (limits.seconds, "--time", "8784h", 8784 * 3600),
    (files, "--files", "256", 256),
    (files, "--files", "1", 1),
    (files, "--files", str(FILES), FILES),
    (procs, "--processes", "4194304", 4194304),
]

REFUSE = [
    # m is minutes: Docker's 512m is refused, never read as a time.
    (limits.size, "--memory", "512m", "isn't a size: m is minutes here.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "4g", "isn't a size.", "Use KB, MB or GB: --memory 4GB"),
    (limits.size, "--memory", "4G", "isn't a size.", "Use KB, MB or GB: --memory 4GB"),
    (limits.size, "--memory", "8k", "isn't a size.", "Use KB, MB or GB: --memory 8KB"),
    (limits.size, "--memory", "2GiB", "isn't a size.", "Use KB, MB or GB: --memory 2GB"),
    (limits.size, "--memory", "512", "needs a unit.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "5h", "isn't a size.", "Use KB, MB or GB: --memory 5MB"),
    (limits.size, "--memory", "1.5GB", "isn't a size.", "Use KB, MB or GB: --memory 1536MB"),
    (limits.size, "--memory", "0.5MB", "isn't a size.", "Use KB, MB or GB: --memory 512KB"),
    (limits.size, "--memory", "0.3KB", "isn't a size.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "1TB", "isn't a size.", "Use KB, MB or GB: --memory 1024GB"),
    (limits.size, "--memory", "2t", "isn't a size.", "Use KB, MB or GB: --memory 2048GB"),
    (limits.size, "--memory", "4kib", "isn't a size.", "Use KB, MB or GB: --memory 4KB"),
    (limits.size, "--memory", "512mib", "isn't a size.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "2tib", "isn't a size.", "Use KB, MB or GB: --memory 2048GB"),
    (limits.size, "--memory", "1.25GB", "isn't a size.", "Use KB, MB or GB: --memory 1280MB"),
    (limits.size, "--memory", "3d", "isn't a size.", "Use KB, MB or GB: --memory 3MB"),
    (limits.size, "--memory", "abc", "isn't a size.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "", "'' isn't a size.", "Use KB, MB or GB: --memory 512MB"),
    (limits.size, "--memory", "0MB", "is too small.", "The least is --memory 1MB"),
    (limits.size, "--memory", "1048577GB", "is too large.", "The most is --memory 1048576GB"),
    (limits.size, "--memory", "9" * 20 + "GB", "is too large.", "The most is --memory 1048576GB"),
    (limits.seconds, "--time", "30", "needs a unit.", "Use s, m or h: --time 30s"),
    (limits.seconds, "--time", "5MB", "isn't a time.", "Use s, m or h: --time 5m"),
    (limits.seconds, "--time", "1.5h", "isn't a time.", "Use s, m or h: --time 90m"),
    (limits.seconds, "--time", "1.5m", "isn't a time.", "Use s, m or h: --time 90s"),
    (limits.seconds, "--time", "1.5s", "isn't a time.", "Use s, m or h: --time 30m"),
    (limits.seconds, "--time", "1d", "isn't a time.", "Use s, m or h: --time 24h"),
    (limits.seconds, "--time", "0d", "isn't a time.", "Use s, m or h: --time 30m"),
    (limits.seconds, "--time", "-1s", "isn't a time.", "Use s, m or h: --time 30m"),
    (limits.seconds, "--time", "0s", "is too small.", "The least is --time 1s"),
    (limits.seconds, "--time", "8785h", "is too large.", "The most is --time 8784h"),
    (limits.seconds, "--time", "9" * 19 + "s", "is too large.", "The most is --time 8784h"),
    (files, "--files", "10k", "isn't a whole number.", "Use one with no unit: --files 10000"),
    (files, "--files", "1e6", "isn't a whole number.", "Use one with no unit: --files 100"),
    (files, "--files", "4.5", "isn't a whole number.", "Use one with no unit: --files 100"),
    (files, "--files", "64MB", "isn't a whole number.", "Use one with no unit: --files 64"),
    (files, "--files", "0", "is too small.", "The least is --files 1"),
    (files, "--files", str(FILES + 1), "is too large.", f"The most is --files {FILES}"),
    (procs, "--processes", "4194305", "is too large.", "The most is --processes 4194304"),
]


@pytest.mark.parametrize(("reader", "flag", "word", "want"), READ)
def test_a_value_that_works_is_read_exactly(reader, flag, word, want):
    got = reader(flag, word)
    print(f"{flag} {word!r} -> {got}")
    assert got == want and type(got) is int


@pytest.mark.parametrize(("reader", "flag", "word", "why", "use"), REFUSE)
def test_a_value_that_doesnt_is_refused_in_two_rows_naming_the_flag(reader, flag, word, why, use):
    with pytest.raises(ValueError) as refused:
        reader(flag, word)
    said = f"hlyn: {refused.value}"
    print(said)
    shown = word.strip() if why[0] != "'" else ""
    first = f"hlyn: {flag} {shown} {why}" if shown else f"hlyn: {flag} {why}"
    assert said.split("\n") == [first, f"      {use}"]
    assert all(len(row) <= 60 for row in said.split("\n")), "each row fits 60 columns"


def test_what_was_typed_is_shown_safely_and_briefly():
    """A value is printed back, so it can't carry terminal control codes, and
    a long one is cut, not wrapped over the screen."""
    with pytest.raises(ValueError) as coloured:
        limits.size("--memory", "\x1b[31m4GB")
    with pytest.raises(ValueError) as long:
        limits.size("--memory", "x" * 400)
    print(coloured.value, long.value, sep="\n")
    assert str(coloured.value).startswith("--memory '\\x1b[31m4GB' isn't a size.")
    assert "\x1b" not in str(coloured.value)
    assert str(long.value).startswith("--memory " + "x" * 21 + "... isn't a size.")


# `--log-full`, moved here from cli.py (T42): on every command that starts a
# run, as before, and read into the run's limits.
@pytest.mark.parametrize("verb", [["run", "--", "true"], ["claude"], ["opencode"], ["show"]])
@pytest.mark.parametrize(("given", "unrecorded", "value"), [
    ([], False, "stop after 5s"), (["--log-full", "stop"], False, "stop after 5s"),
    (["--log-full", "continue"], True, "continue")])
def test_log_full_is_read_on_every_command_that_starts_a_run(verb, given, unrecorded, value):
    args = cli.build().parse_args([verb[0], *given, *verb[1:]])
    chosen = limits.read(args)
    print(verb[0], given, "->", chosen, chosen.rows())
    assert chosen.unrecorded is unrecorded
    assert chosen.rows()[0] == {"limit": "log-full", "value": value, "by": "watched by hlyn"}


def test_log_full_refuses_anything_else_naming_the_flag(capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.build().parse_args(["run", "--log-full", "maybe", "--", "true"])
    said = capsys.readouterr().err
    print(said)
    assert stopped.value.code == 2
    # Python 3.12 lists the choices bare, 3.13 quotes them ('stop', 'continue').
    assert "argument --log-full: invalid choice: 'maybe' (choose from " in said
    assert "stop" in said.rsplit("choose from", 1)[1] and "continue" in said.rsplit("choose from", 1)[1]


def test_a_run_given_no_limit_gets_the_defaults():
    print(limits.DEFAULT, limits.DEFAULT.rows())
    assert limits.read(cli.build().parse_args(["run", "--", "true"])) == limits.DEFAULT


@pytest.mark.parametrize("verb", [["run", "--", "true"], ["claude"], ["opencode"], ["show"]])
@pytest.mark.parametrize(("given", "kept", "value"), [
    ([], False, "ended when the command ends"), (["--keep-running"], True, "kept running")])
def test_keep_running_is_read_on_every_command_that_starts_a_run(verb, given, kept, value):
    """By default what the command leaves is ended (T36); --keep-running
    leaves it, and the record's limits row says which."""
    chosen = limits.read(cli.build().parse_args([verb[0], *given, *verb[1:]]))
    print(verb[0], given, "->", chosen.rows()[1])
    assert chosen.keep_running is kept
    assert chosen.rows()[1] == {"limit": "leftovers", "value": value, "by": "hlyn"}


@pytest.mark.parametrize(("word", "shown"), [
    ("a" * 24, "a" * 24), ("a" * 25, "a" * 21 + "..."), ("\x1b[2J", "'\\x1b[2J'")],
    ids=["24", "25", "control"])
def test_what_was_typed_is_shown_whole_up_to_24_characters(word, shown):
    with pytest.raises(ValueError) as refused:
        files("--files", word)
    print(refused.value)
    assert str(refused.value).startswith(f"--files {shown} isn't a whole number.")


def test_every_limit_flag_is_read_into_its_field():
    """The flags as typed, each landing in its own field."""
    args = cli.build().parse_args(["run", "--processes", "64", "--memory", "512MB", "--cpu", "30s",
                                   "--disk-floor", "1GB", "--scratch", "64MB", "--idle", "5m",
                                   "--files", "256", "--file-size", "1MB", "--time", "2h", "--", "true"])
    got = limits.read(args)
    print(got)
    assert got == limits.Limits(processes=64, memory=512 << 20, cpu=30, disk_floor=1 << 30, scratch=64 << 20,
                                idle=300, files=256, file_size=1 << 20, time=7200)


def test_limits_cannot_be_changed_once_read():
    """DEFAULT is shared by every run given no flag: a change to it would be
    every later run's."""
    import dataclasses

    field = "memory"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(limits.DEFAULT, field, 1)
    assert limits.DEFAULT.memory is None


@pytest.mark.parametrize(("hard", "most"), [(4096, 4096), (1 << 30, 1 << 20), ("infinity", 1 << 20)])
def test_most_files_is_the_hard_limit_capped_by_the_kernels(monkeypatch, hard, most):
    import resource

    hard = resource.RLIM_INFINITY if hard == "infinity" else hard
    monkeypatch.setattr(limits.sys, "platform", "linux")
    monkeypatch.setattr(resource, "getrlimit", lambda which: (256, hard))
    got = limits._most_files()
    print(f"hard {hard}: {got}")
    assert got == most


@pytest.mark.skipif(limits.sys.platform != "darwin", reason="kern.maxfilesperproc is macOS's")
def test_most_files_on_macos_is_capped_by_kern_maxfilesperproc():
    """As sysctl(8) reads it, not as the code reads it."""
    import resource
    import subprocess

    cap = int(subprocess.run(["sysctl", "-n", "kern.maxfilesperproc"], capture_output=True, text=True,
                             check=True).stdout)
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    got = limits._most_files()
    print(f"kern.maxfilesperproc {cap}, hard {hard}: {got}")
    assert got == min(cap, 1 << 20, hard if hard != resource.RLIM_INFINITY else 1 << 20)


@pytest.mark.parametrize(("flag", "word", "said"), [
    ("--time", "30", "--time 30 needs a unit."), ("--idle", "5", "--idle 5 needs a unit."),
    ("--cpu", "30", "--cpu 30 needs a unit."), ("--processes", "1k", "--processes 1k isn't a whole number."),
    ("--memory", "512", "--memory 512 needs a unit."), ("--disk-floor", "1", "--disk-floor 1 needs a unit."),
    ("--scratch", "64", "--scratch 64 needs a unit."), ("--files", "x", "--files x isn't a whole number."),
    ("--file-size", "9", "--file-size 9 needs a unit.")])
def test_each_flags_refusal_names_that_flag(flag, word, said):
    """Read from the command line: the refusal names the flag typed, so the
    person knows which one to change."""
    from hlyn.error import Invalid

    with pytest.raises(Invalid) as refused:
        limits.read(cli.build().parse_args(["run", flag, word, "--", "true"]))
    print(refused.value)
    assert str(refused.value).split("\n")[0] == said
