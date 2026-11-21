# hlyn

A kernel-enforced environment for AI agents: Landlock, seccomp and a user-notify gate on Linux; Seatbelt on macOS; a proxy that checks hostnames. Everything not allowed is refused, and a report names the flag that would allow it.
- Code: `src/hlyn/` (OS layers in `core/`), `native/` (Rust), `tests/`, `tools/`.
- Docs: `DESIGN-host-allowlisting.md` (the contract), `RESEARCH-…` (evidence behind decisions), `FINDINGS.md` (verified memory), `REMAINING.md` (detail behind older tasks), `backlog/` (every pending item, one task per file: `backlog task list --plain`). All of these are private maintainer notes, not in the public repository; the public threat model is in `README.md` and `SECURITY.md`.

## First priority: robust and reliable
Robust and reliable comes before everything else: before features, speed of delivery and deadlines. People trust hlyn to contain their agents and to keep a true record of what they did.
- **Nothing is done until it's proven:** tests that can fail, real runs on every OS we support, fuzzing for every parser, and the evidence rules below. "It worked on my run" is not proof.
- **Every failure is designed:** for each bad input, crash, missing kernel feature or broken file we know what happens, and a test shows it. Nothing fails open; nothing is lost silently.
- **Say what is not proven.** Every "done" lists what wasn't checked and why; a gap is a task, not a footnote.
- When reliability and anything else conflict, reliability wins, and the user is told what it costs.

## Battle-tested first
hlyn is security software, and bugs hide in code only we have run. A kernel facility, standard or widely used library has been attacked and debugged by thousands; our own copy by nobody.
- Before building anything non-trivial, search for a proven, maintained solution. For security code this is required.
- If one exists, **use it as it is**. Don't rewrite, port or duplicate it; copy its pattern only if it truly can't be used directly.
- Custom code only fills the gap it leaves, small and built on top of it.
- Record in the design doc or commit what was considered and why it didn't fit. "Easier to write our own" isn't a reason. When unsure, ask the user.

## Product rules
- One line (`hlyn.on()` / `hlyn run -- cmd`) gives a safe, working minimum with strict defaults; each extra need is one obvious argument.
- Two kinds of names:
  - **Names people work with** (modules, commands, flags, fields, messages): plain English, one word where possible, guessable from the name alone.
  - **Names that make the market** (the product, the category, a new behaviour we create, a problem we name): a word we own, never the market's stock phrases ("AI security platform", "copilot for…", "guardrails"). Before choosing one, write down: what new behaviour it creates, what people should call it, what problem it names, and the one sentence someone should repeat after hearing it. `hlyn` is owned; `seal`, `verify`, `--net-any` are plain.
- Every message says what to do next: a refusal names the flag or field that changes the outcome.
- Human output by default, `--json` on every command that prints data.
- **Understood at a glance.** Anything a person reads (a screen, a report, an error, a prompt) is a table or short rows with a mark, never paragraphs; the answer first, detail after; examples from the person's own situation; nothing repeated that hasn't changed. Check the real output at 60 and 100 columns.
- **Say "environment", never "sandbox"**, in code, comments, docs, messages, tests and commits: "the agent's environment", "outside the environment", "confined" for the adjective. Exceptions, kept exact: `sandbox_init`, `sandbox-exec`, `(target same-sandbox)`, the macOS log sender `Sandbox`, other products' names (Docker Sandboxes, sandbox-runtime), URLs, verbatim quotes, and the PyPI search keyword in `pyproject.toml`.

## Code
- **The proper fix, not the workaround.** If the right fix is bigger than the quick one, say so and do the right one; a workaround in a security tool becomes the hole.
- **Follow what is there.** One way to do each thing: match the neighbouring module's naming, comment density and idiom before inventing a new one.
- **Small modules.** New work goes in a module of its own, not onto the end of an already large file (`guard.py`, `jail.py`, `cli.py`); no catch-all files.
- **Repeated work is a script.** A mechanical change (a rename, a migration, a check run by hand more than once) becomes a script or codemod in `tools/`, not a sequence of hand edits.
- **Patterns are reported, not quietly swept.** A bad pattern or a workaround met along the way is fixed where the task needs it and listed at the end, so the user decides whether it needs a rule. The same mistake a second time comes with a proposed check that would have stopped it (a lint rule, a type, a test, a script), added once the user agrees. A check in code beats another line in this file.
- **Find it before asking.** Before asking the user something, look for the answer in the code, the logs, the git history or by running it. Ask only for what is truly theirs: a decision, a credential, a machine.

## Checks before done
Run what CI runs, and fix the code until it passes. A green test run is not enough: on 2026-10-19 the release stopped on lint that the tests never saw.
- `ruff check .` and `mypy --platform linux` (CI type-checks for Linux; on macOS plain `mypy` also flags Linux-only calls such as `os.setxattr`). Install them in a scratch venv, never globally.
- When `native/` changed: `cargo clippy --release -- -D warnings` and `cargo test --lib` in `native/`, and `clippy` plus `cargo test` in `native/report/` (`.github/workflows/release.yml`, "check").
- **A pre-commit hook runs the lint step** (`tools/install-hooks.sh` once per checkout; `HLYN_LINT` names the scratch environment with ruff and mypy). Never pipe a check into `tail` in an `&&` chain: the pipe hides its exit code.
- **No silencing.** Don't add `noqa`, `type: ignore` or a ruff `ignore` to get past a check. Where a rule is truly wrong for one line, the line says why, as the existing ones do (`# noqa: BLE001 - whatever it was, this call is refused and the gate goes on`).

## Evidence
- **A bug is reproduced first.** Reproduce it, fix it, then run the same reproduction and show it no longer fails. A report that might be the reporter's setup or data is first checked against current `main`.
- **Done means shown running.** Run the real thing (CLI command, library call, the FINDINGS reproduction) and show its full output next to the test log. Code only read or unit-tested is not done; never claim "fixed" from reading code.
- **Tests show behaviour, in full.** Run `pytest -vv -rA` (the config adds `-q`) and paste the output. Tests print what they observed: the confined program's output, the report text, the errno. A pass showing the wrong behaviour is a failure; a count of passes is not evidence.
- **Triple-check every test, fuzz target and harness** before counting it. A test checks behaviour, never restates the implementation. A weak test that passes is worse than none: it gets quoted as proof.
  1. It can fail: plant the bug in a copy, watch it fail, remove it, watch it pass (`tools/fuzzcheck.sh` does this for fuzz targets).
  2. Nothing passes vacuously: `all()` over a possibly empty list, a limit inputs never reach, a check the types already guarantee, a runner watching only one failure mode.
  3. It measures the real thing at real scale: exact values from the input, not a plausible range; long runs bounded in memory.
- **A refusal has an allowed twin.** A test that shows something is refused also shows the same kind of action working when it is permitted (an unconfined run, or a grant that allows it). `tests/promises.py` maps every promise in `SECURITY.md` to its tests and its twin; `tests/test_promises.py` fails when one is missing. Add the entry in the same change as the promise.
- **Where tests run:** Linux via `tools/linuxtest.sh -vv -rA` (Docker Desktop's VM; Docker must be running); macOS via `python3 -m pytest -vv -rA`; x86_64 Linux in CI.
- **No user-global state.** Experiments touch only what they create (a test once locked the real login keychain).

## Finishing
End every task with three short lists, in plain words: what changed; how it was checked (the commands and what they showed); what was not checked, and why. Patterns met along the way (see Code) go last.

## Git
- Commit locally as checkpoints; never push without asking.
- The sole author is the user: **no `Co-Authored-By` or "Generated with" lines** in commits or PR text (the user's rule, 2026-10-03; it overrides any default attribution).
- Stage files by name, never `git add -A` (it once swept in a neighbouring project).
- Before a push to `hlynai/hlyn`: the checks above, then every new commit audited for private notes, secrets and personal paths, and every remote ref listed. A tag that is already public is moved only with the user's yes.

## FINDINGS.md
The project's memory of what has been *proven*, including dead ends. Sessions start cold; a lesson left only in a chat is lost and paid for again.
- **Read first.** Before changing or debugging an area, `grep -n -i <area> FINDINGS.md` and read the entry. Listed dead ends stay dead unless their premise changed; say which.
- **Write an entry**, before the commit, when you learned what the code doesn't show: debugging that took more than one try, a measurement that decided something, a test found weak. A first-try fix goes in the commit message instead.
- **Shape:** `## <Area>: <what happened> (<fixed|measured|found> YYYY-MM-DD; REMAINING #n)`, then Symptom (exact error or output), Root cause (mechanism, file/function), Didn't work (each attempt and why: the most valuable part), Fix, Where measured (OS, kernel, architecture), Verify (a pasteable command, its output, the test that pins it).
- **Trustworthy:** only what was run is fact; mark the rest *(unverified)*. Exact numbers with scale. Strike stale entries with a note, never delete.

## Agents
Defaults; the user can change them.
- **When:** independent parts (broad searches, separate research questions, parallel measurements), about five at a time. Connected work stays in the lead session.
- **Models:** the lead runs on Opus 5.5; every agent on Sonnet 5.5 (`model: "sonnet"`).
- **Code:** agents research and the lead writes code. When the user asks for agents that write code, each gets its own worktree (`isolation: "worktree"`) and disjoint files, and every brief starts from a pinned base: "`git reset --hard <hash>`; confirm `git log --oneline -1`" (worktrees can start far behind local `main`).
- **The brief** carries everything: the goal and why; the FINDINGS entries and dead ends; the files it owns; that all CLAUDE.md rules apply; what to return (full output, sources as URL or `file:line`, each claim *measured* or *read*); when to stop and ask (anything that widens what hlyn allows, writes user-global state, or breaks documented behaviour).
- **Checking:** a report is a claim until the lead re-runs its commands, reads every diff line, re-plants one bug and runs both suites on the merged `main`. Agents return doc text; only the lead edits FINDINGS, REMAINING, README and the design doc.
