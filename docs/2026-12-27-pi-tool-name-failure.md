# Pi scan failure analysis — subagent tool-name mismatch (2026-12-27)

## What happened

A whole-repository scan of `~/quadletmanager` (Pi 1.12.0, pi-security-analysis 0.18.0,
pi-subagents 0.91.0) was launched through the `pi-security-analysis.scan` workflow.
Every child agent died at launch:

```
Agent 'scan-inventory' requested unavailable child tools: Read, Glob, Grep.
The `tools` field is a strict allowlist; it does not load extension code.
```

The workflow retried `scan-inventory` 5 times (initial + 4 backoff retries at
8s/25s/90s/180s), each retry failing identically, then fell through to a
single-component fallback whose researchers were also tool-less ("Subagent stopped" /
"no file-access tools"). No findings, no report. Two workflow runs
(`f5c31c4c…`, `aed18818…`) behaved the same way.

The headless harness tests passed earlier because **they never dispatch a child
agent**: `harness/test.mjs` and `npm test` (`test/*.test.mjs`) only assert that the
skill, extension, and workflow resource load and that `ask_user` is registered.
A full `harness/cli.mjs scan` run uses the identical child-launch path and would
fail identically — nothing in the harness maps or renames tools.

## Root cause

All 8 agent files in `agents/*.md` declare **Claude Code-style, capitalized tool
names** in their `tools:` frontmatter:

| File | `tools:` (verbatim) |
|---|---|
| `agents/explore.md:4` | `Read, Glob, Grep, Bash` |
| `agents/patch-generator.md:5` | `Read, Glob, Grep, Bash, Edit, Write, subagent` |
| `agents/patch-verifier.md:5` | `Read, Glob, Grep, Bash` |
| `agents/pi-security-analysis.md:5` | `Read, Glob, Grep, Bash, Write, Edit, subagent` |
| `agents/scan-inventory.md:4` | `Read, Glob, Grep` |
| `agents/scan-loader.md:4` | `Read` |
| `agents/scan-researcher.md:5` | `Read, Glob, Grep, Bash, subagent` |
| `agents/scan-verifier.md:5` | `Read, Glob, Grep, Bash` |

Pi 1.12.0's builtin tool names are **lowercase** and there is **no `Glob` tool at
all** — `find` is the glob-pattern file finder
(`@earendil-works/pi-coding-agent/dist/core/tools/index.d.ts:23`:
`type ToolName = "read" | "bash" | "powershell" | "edit" | "write" | "grep" | "find" | "ls"`).

pi-subagents matches `tools` entries against the child's registered tool names with
an exact, case-sensitive `Set.has` — no aliasing, no case folding anywhere in
pi-subagents or pi-coding-agent (its only "aliases" concept is agent-name aliases;
its Claude Code adapter is for launching the external CLI, not for naming Pi tools).
Unmatched names are **not rejected at load time**; they silently shrink the child's
tool surface, and the run then fails at `agent_start`:

- check: `pi-subagents/src/runs/shared/child-runtime-config.js:29-45`
  (`evaluateChildToolDiagnostic`)
- throw site: `pi-subagents/src/runs/shared/subagent-prompt-runtime.js:773-782`
- message: `pi-subagents/src/runs/shared/tool-availability.js:27-38`
  (`formatChildToolDiagnostic`, background/async branch — the observed text)
- frontmatter → requirements: `pi-subagents/src/runs/shared/child-tool-plan.js`
  (path-like entries become extension loads; plain names pass through verbatim)

Runtime-injected tools (`structured_output`, `contact_supervisor`) are exempt, which
is why the doomed children still "ran" a turn or two and even asked the supervisor
questions — with no file tools, they could not do the job.

`subagentOnlyExtensions` is **not** part of the fix: it exists only for
extension-provided tool providers. Pi builtins are registered in every child.

Git history: the capitalized `tools:` lines have been there since the initial commit
(`ac03686`); they were presumably written against Claude Code's tool surface and
never validated against Pi's.

## Fix

Rename in all 8 `agents/*.md` frontmatter (and reword the bodies that name the
tools, so the model is not told about nonexistent tools):

| Claude Code name | Pi name | Note |
|---|---|---|
| `Read` | `read` | |
| `Glob` | `find` | Pi has no Glob; `find` searches by glob pattern, respects .gitignore |
| `Grep` | `grep` | |
| `Bash` | `bash` | |
| `Edit` | `edit` | |
| `Write` | `write` | |
| `subagent` | `subagent` | already correct (expands to the nine fanout tools) |

Prose references to tool names in agent bodies, `role.md`, and `jobs/*.md`
(e.g. "Use Bash ONLY for read-only operations", "Glob for filename patterns",
"run git … as a Bash call") should be reworded to the Pi names for coherence;
they are not dispatch inputs but mislead the model. `workflows/scan.js`, the
extension, and the harness need **no changes** (scan.js contains no tool names at
all; the extension registers only `ask_user`).

Durable home for the fix: this repo (upstream). The installed copy under
`~/.pi/agent/npm/node_modules/pi-security-analysis/` is overwritten on update —
after fixing here, republish/reinstall (or `npm pack` + local install) so Pi
picks it up.

## Test plan

1. **Static**: `grep -rn "tools:" agents/` shows only lowercase Pi names;
   `npm test` still green (it was green before and after — it does not cover this).
2. **Child-launch smoke test (the missing coverage)**: dispatch one child per
   restricted agent with a trivial task and assert it returns without the
   unavailable-tools diagnostic:
   - `scan-loader`: read one small file, return its content.
   - `scan-inventory`: partition a tiny directory (a few files) into components.
   - `scan-researcher`: one-line finding on a deliberately vulnerable snippet.
   - `scan-verifier`: vote on an obvious false positive.
   - `explore`: answer "where is X defined" in a small tree.
   Automate as `test/child-tools.test.mjs`: parse each agent's frontmatter,
   assert every declared name is in Pi's `ToolName` set ∪ {`subagent`,
   `structured_output`, `contact_supervisor`}, and (stronger) boot a child via
   the SDK and check `getAllTools()` contains the declared names.
3. **Headless end-to-end**: `harness/cli.mjs scan <small-fixture-repo> --effort low`
   on a repo with ≤5 files (the proportionate single-researcher shape) and confirm
   a `PI-SECURITY-*` report directory with a stamped `verification.status` is
   produced. Then one `medium` run on a real repo.
4. **In-Pi end-to-end**: rerun the original quadletmanager whole-repo `medium`
   scan; expect the inventory stage to return components and researchers to read
   files.

## Verification performed (2026-12-27, after applying the fix)

- Fix applied to all 8 `agents/*.md` in this repo (frontmatter renamed; body prose
  reworded where it named the old tools). Changes are **uncommitted** in the working
  tree; the installed copy at
  `~/.pi/agent/npm/node_modules/pi-security-analysis/agents/` was synced from the
  repo so the live Pi session picks them up.
- `npm ci --ignore-scripts` + `npm test`: **25/25 pass** (before installing deps the
  suite failed 24/24 with `Cannot find package 'pi-subagents'` — a checkout
  environment issue, not related to the tool names).
- Live child-dispatch smoke tests in Pi 1.12.0:
  - `scan-loader` (tools: `read`) — launched, read `package.json` and the fixed
    `scan-inventory.md`, returned correct values. No unavailable-tools diagnostic.
  - `scan-inventory` (tools: `read, find, grep`) — launched, used find/grep/read
    over `agents/`, returned a valid components JSON. No unavailable-tools diagnostic.
- Still to run per the test plan above: `harness/cli.mjs scan` end-to-end on a
  small fixture repo, then a real `medium` whole-repo scan (the original
  quadletmanager scan that failed).

## Secondary observations (not blockers)

- The dispatch retry ladder (`workflows/scan.js:566-591`, `BACKOFF_STAGES`) retries
  a **deterministic configuration error** 4 more times with up to 3 minutes of
  backoff each — burning budget for nothing. Consider failing fast (or
  classifying the error) when a child dies on the tool-allowlist diagnostic.
- The inventory fallback path let the workflow continue into researcher dispatch
  with researchers that also could not read anything; the final message was
  effectively "nothing was examined". Worth surfacing tool-launch failures as a
  hard stop instead.
- `harness/print-test.mjs:93,100` uses a synthetic `toolName: "Bash"` fixture —
  cosmetic, but rename for consistency.