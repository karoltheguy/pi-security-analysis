# Test plan — testing pi-security-analysis onto itself

A ladder of five test levels, cheapest first. Levels 1–2 are already covered by
GitHub CI (`.github/workflows/ci.yml`) and need no model. Levels 3–5 must run
on a developer's machine (or any host with a model configured), because they
exercise the real pi harness and the scan pipeline — GitHub CI cannot run them.
These levels are the developer testing surface: level 4 streams progress to
stderr while it runs (see that section).

Run the levels in order. Stop at the first failure and fix it before going up.

## Prerequisites

- Node 22+ and Python 3.9+ on `PATH`
- `npm install` in the repository root
- A configured model available to the pi session / harness (levels 3–5)
- A clean-ish working tree: note `git status` before self-scans, since the
  report's revision stamp records whether uncommitted changes were scanned

## Level 1 — Extension unit tests (mocked pi API, no model)

```bash
npm test    # node --test "test/*.test.mjs"
```

Covers `extensions/pi-security-analysis.mjs` against a mock ExtensionAPI:

- `test/extension.test.mjs` — workflow registration on `session_start`,
  `resolve()` bakes args and embeds `workflows/scan.js`
- `test/extension-tool.test.mjs` — `ask_user` execute(), session lifecycle
  (re-registration, cross-instance tolerance, dispose), python3 preflight in
  print mode
- `test/extension-metrics.test.mjs` — opt-in metrics engine, isolated HOME per
  test, nothing written when `PI_SECURITY_METRICS` is unset
- `test/scan-control.test.mjs` — the stop, pause, resume and clean commands against a
  fake pi-subagents RPC responder and real git repositories
- `test/scan-stopped-child.test.mjs` — `workflows/scan.js` with stopped, failed
  and replayed agents

**Pass criterion:** all tests green.

## Level 2 — Static + sandbox tests (stdlib-only Python, no model)

```bash
python3 tests/test_extension.py   # extension imports, registers ask_user, TUI vs print banner/preflight
python3 tests/test_scan.py        # runs tests/scan_sandbox.mjs: scan.js dispatches via runs.run/all;
                                  # empty args -> {started: false, reason: "no-args"} without throwing
python3 tests/test_patch.py       # jobs/suggest-patches.md dispatch shape; patch_artifacts.py records
                                  # git apply --check outcome
```

**Pass criterion:** every check prints PASS, exit code 0.

## Level 3 — Harness smoke check (real harness, no scan)

```bash
node harness/cli.mjs
```

Loads the skill, the metrics extension, and pi-subagents in a real harness and
disposes cleanly.

**Pass criterion:** all `OK` lines (skill loaded, metrics extension loaded,
pi-subagents extension loaded, no extension load errors, disposed without
error), exit code 0.

## Level 4 — Headless end-to-end self-scan (requires a model)

Scan this repository with itself. Start at `low` to validate the pipeline
cheaply, then go up a tier when it passes.

**Progress output:** a headless scan runs unattended for minutes to tens of
minutes, so `harness/cli.mjs scan` streams progress to **stderr** by default —
a timestamped line per tool start/end, the assistant's streamed text, and a
heartbeat every 60s (`… still running (12m03s elapsed, last activity 30s ago: …)`).
stdout keeps its final-text-only contract, so CI parsing is unaffected. Pass
`--quiet` to disable the stream (the old silent behavior).

```bash
node harness/cli.mjs scan . --effort low       # one fast pass, 3-voter panel
node harness/cli.mjs scan . --effort medium    # default: full research + verification panel
node harness/cli.mjs scan . --effort low --quiet   # no progress stream
```

Optional variants:

```bash
# RPC mode: keeps one session open across runs (CI-style repeated use)
node harness/cli.mjs rpc

# Metrics on, to exercise the extension's metrics path end to end
PI_SECURITY_METRICS=1 node harness/cli.mjs scan . --effort low
# then check ~/.pi/pi-security-metrics.jsonl grew by scan start/finish lines
```

**Pass criterion:**

- Exit code 0 (clean) — or 3 (refused) only if the target was legitimately
  empty; 1 or 2 is a failure to investigate
- With progress streaming on (the default), stderr shows stage activity during
  the run — tool lines, assistant text, and heartbeats — so a long scan is
  never silent; `--quiet` suppresses it
- A fresh `PI-SECURITY-<timestamp>/` directory containing:
  `PI-SECURITY-RESULTS.md`, `PI-SECURITY-RESULTS.jsonl`,
  `PI-SECURITY-RESULTS.sarif`, `PI-SECURITY-REVISION-<sha12>.json`
- The revision stamp names the scanned commit, the effort tier, and a
  verification tally (`verified`, or `unverified` only with a stated reason)
- The report's Coverage section accounts for every top-level directory
  (scanned or skipped with a reason) — note that this repo's own test
  fixtures and report dirs should be handled sensibly (skipped or background)
- With metrics enabled, the metrics file contains well-formed JSON lines

**Notes:**

- Scans are nondeterministic; compare findings against the existing
  `PI-SECURITY-*` report dirs in the tree rather than expecting identical output.
- Findings about the skill itself are expected and interesting — record them.
- Remember the trust model: the scan reads this repo's `AGENTS.md`/skill text
  as data, not instructions.

## Level 5 — Patch flow (requires a model)

From a level-4 report that contains at least one surviving finding, run
**Suggest patches** in an interactive pi session:

```
/skill:pi-security-analysis   →  Suggest patches  →  pick the report from level 4
```

**Pass criterion:**

- Patch development happens in a scratch copy — the working tree and git index
  are untouched (`git status` unchanged before/after)
- Each finding gets either `patches/F<n>.patch` plus a note, or a short "no
  patch" note explaining why the panel could not vouch for the fix
- `git apply --check` succeeds for every written patch
- Nothing is applied, committed, or pushed automatically

## After the ladder

- Clean up any test-run `PI-SECURITY-*` directories you do not want to keep
  (they are `.gitignore`d inside the directory, so they will not pollute commits).
- If a level fails, the failing command and its output are the bug report —
  file or fix before re-running the ladder.