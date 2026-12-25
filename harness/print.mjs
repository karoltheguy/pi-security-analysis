#!/usr/bin/env node
// harness/print.mjs — headless `scan` subcommand: parses the job arguments,
// builds the one-shot invocation text (a specific job request that skips the
// front-desk menu, with the effort tier, the scope when given, and explicit
// cost acknowledgment so the fixed step-3 confirmation is skipped), and boots
// the one-shot session via the SDK's createAgentSessionRuntime() with the same
// resources as runtime.mjs.
//
// The session loop is driven here (not via the SDK's runPrintMode) because of
// the completion gate for issue #39: a one-shot scan whose model turn ends
// without report products exits 3 — either the model skipped the delivery
// pipeline (save_result.py → PI-SECURITY-RESULTS.md → render_report.py) after
// presenting findings, or it never ran the recipe at all. After the scan turn,
// if the repo has no products, one extra prompt is sent to the SAME session
// forcing completion (the delivery pipeline when a PI-SECURITY-* run directory
// exists, the recipe from step 4 otherwise), then the outcome is re-checked.
// Exit codes: 0 clean run, 1 failure, 2 bad args,
// 3 refused (clean stop without products, e.g. an unattended gate, an empty
// scope, or a delivery gate that could not complete).
// Optional SARIF upload hook: set PI_SECURITY_SARIF_UPLOAD to a command; it runs
// exactly once after a clean run (exit 0) with the SARIF product path as its
// single argument. It never fires on exit 1 or 3, and its failure never
// changes the exit code.
// Progress: a scan runs unattended for minutes to tens of minutes, so by
// default the run streams progress to stderr — tool starts/ends, the
// assistant's streamed text, and a heartbeat every 60s — while stdout keeps
// its final-text-only contract for CI. `--quiet` disables the stream.

import { parseArgs } from "node:util";
import { spawn } from "node:child_process";
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { createAgentSessionRuntime } from "./runtime.mjs";

const USAGE =
  "usage: scan <repo> --effort <low|medium|high|max> [--scope <dirs>] [--quiet]";
const TIERS = ["low", "medium", "high", "max"];

const PRODUCTS = ["PI-SECURITY-RESULTS.jsonl", "PI-SECURITY-RESULTS.sarif"];
const RUN_SUBDIR = ".pi-security-analysis-run";

// Report-directory shape the Python scripts enforce (REPORT_DIR_RE in
// scripts/patch_artifacts.py): PI-SECURITY- followed by digits and hyphens.
// Directory names come out of the *scanned* repository, so a looser filter
// lets a planted name carry shell metacharacters into the SARIF upload hook
// (F1 of the 2026-12-25 self-scan); this class excludes them entirely.
const REPORT_DIR_RE = /^PI-SECURITY-[0-9][0-9-]*$/;

// PI-SECURITY-* product directory names in repoDir, newest last
// (timestamps sort lexicographically: PI-SECURITY-YYYYMMDD-HHMMSS). Names are
// validated against REPORT_DIR_RE — a scanned repo can plant anything, and a
// planted name must never reach the SARIF upload hook's shell. Stale
// directories from earlier runs are kept in the list; callers pick.
function productDirs(repoDir) {
  try {
    return fs
      .readdirSync(repoDir)
      .filter((e) => REPORT_DIR_RE.test(e))
      .sort();
  } catch {
    return [];
  }
}

function hasAllProducts(dir) {
  let products;
  try {
    products = fs.readdirSync(dir);
  } catch {
    return false;
  }
  return (
    products.includes(PRODUCTS[0]) &&
    products.includes(PRODUCTS[1]) &&
    products.some((p) => p.startsWith("PI-SECURITY-REVISION-") && p.endsWith(".json"))
  );
}

// The PI-SECURITY-* product directory in repoDir, or undefined if there is
// none. When several exist (stale runs), the newest one holding all three
// products wins; otherwise the newest directory by name.
export function findProductDir(repoDir) {
  const dirs = productDirs(repoDir);
  if (dirs.length === 0) return undefined;
  const withProducts = dirs.filter((d) => hasAllProducts(path.join(repoDir, d)));
  const picked = withProducts.length > 0 ? withProducts : dirs;
  return picked[picked.length - 1];
}

// Whether repoDir holds any PI-SECURITY-* product directory with all three
// products (RESULTS.jsonl, RESULTS.sarif, REVISION-*.json).
export function productsPresent(repoDir) {
  return productDirs(repoDir).some((d) => hasAllProducts(path.join(repoDir, d)));
}

// The most recent PI-SECURITY-*/<RUN_SUBDIR> run directory in repoDir, or
// undefined if no scan run directory exists. Its presence is the harness's
// evidence that the analysis ran but the delivery pipeline did not finish.
export function findRunDir(repoDir) {
  const dirs = productDirs(repoDir);
  for (let i = dirs.length - 1; i >= 0; i--) {
    const runDir = path.join(repoDir, dirs[i], RUN_SUBDIR);
    try {
      if (fs.statSync(runDir).isDirectory()) return runDir;
    } catch {
      // render_report.py removes the run dir when it completes; keep looking.
    }
  }
  return undefined;
}

// Outcome mapping (unit-testable): the run errored (threw, or a turn ended
// with stopReason error/aborted) → 1; it completed without error and the
// scanned repo has a PI-SECURITY-* product directory with all three products
// → 0; it completed without error but produced no products (the agent stopped
// cleanly, e.g. an unattended gate it could not resolve) → 3.
export function mapOutcome({ errored, productsPresent }) {
  if (errored) return 1;
  return productsPresent ? 0 : 3;
}

// The completion-gate decision (unit-testable): gate whenever the scan
// produced no products. The harness prompt always carries the cost
// acknowledgment, so a refused confirmation cannot legitimately end a run
// without products — every product-less clean stop is a compliance gap:
// either the recipe never ran (no run directory) or the analysis ran and the
// delivery steps were skipped (run directory present). The gate prompt adapts
// to which evidence exists.
export function needsDeliveryGate({ productsPresent }) {
  return !productsPresent;
}

// The gate prompt: forces the scan or its delivery on the same session, which
// still holds the earlier turn's context. Absolute paths keep the model from
// hunting for them. Two variants by evidence: no run directory → the recipe
// never ran, so the gate restarts it from step 4; a run directory → the
// analysis ran, so the gate completes the delivery pipeline.
export function buildGatePrompt({ repo, runDir, repoRoot }) {
  const scriptsDir = path.join(repoRoot, "scripts");
  const specPath = path.join(repoRoot, "specs", "report-spec.md");
  const deliverTail =
    `Do not end the turn until ${repo} holds a PI-SECURITY-* directory with PI-SECURITY-RESULTS.jsonl, ` +
    "PI-SECURITY-RESULTS.sarif, and PI-SECURITY-REVISION-*.json — or, if the scan genuinely cannot be completed, " +
    "say exactly why.\n\n" +
    "Exception: coverage.emptyScope (nothing to scan) renders no report — deliver that message and end the turn.";
  if (!runDir) {
    return (
      `The previous turn ended without running the scan: ${repo} holds no PI-SECURITY-* run directory, so ` +
      "jobs/scan-codebase.md was not followed. Run the scan now, in this session, before ending this turn:\n\n" +
      "1. Check that the subagent Workflow tool is among the tools you can call right now. If it truly is not, " +
      'stop with the recipe\'s "The scan pipeline is unavailable in this session" line and nothing else.\n' +
      `2. Follow jobs/scan-codebase.md from step 4: create the report directory in ${repo} ` +
      "(mkdir -p PI-SECURITY-<UTC YYYYMMDD-HHMMSS>/.pi-security-analysis-run whose first file is a .gitignore " +
      "containing `*, plus the top-level PI-SECURITY-<ts>/.gitignore), record the scan with " +
      `python3 ${scriptsDir}/write_scan_meta.py (step 5), then launch the pi-security-analysis.scan workflow ` +
      "(step 6) with the arguments the recipe specifies.\n" +
      "3. Block on the workflow result before ending the turn (a blocking wait such as bg_wait), then complete " +
      `delivery: run python3 ${scriptsDir}/save_result.py <output-file> <run dir> as a standalone Bash command ` +
      "(the output file is the path the completion notice names), follow its `next:` line exactly, write " +
      `<run dir>/PI-SECURITY-RESULTS.md per ${specPath}, and run python3 ${scriptsDir}/render_report.py ` +
      "<run dir> --products-dir PI-SECURITY-<ts>.\n\n" +
      deliverTail
    );
  }
  const productDir = path.basename(path.dirname(runDir));
  return (
    `The previous scan turn ended without writing the report products, but the run directory ${runDir} exists — ` +
    "the analysis ran and the delivery pipeline from jobs/scan-codebase.md (step 6) was skipped. " +
    "Complete the delivery now, before ending this turn:\n\n" +
    `1. Find the scan workflow's output file: the Workflow completion notice in the previous turn names it ` +
    "(a path under subagent-artifacts, e.g. .../outputs/<runId>/host/<key>.log). Run the saver on that exact file " +
    "as a standalone Bash command (never chain with &&, |, or ;):\n" +
    `   python3 ${scriptsDir}/save_result.py <output-file> ${runDir}\n` +
    "2. save_result.py prints one `next:` line — follow it exactly. It may require another Workflow call " +
    "(chained verification): run it, block on its result, and run save_result.py on the new output file, " +
    "repeating until the `next:` line says to write the report.\n" +
    `3. Write ${path.join(runDir, "PI-SECURITY-RESULTS.md")} from findings.json and coverage.json per ${specPath} — ` +
    "read the spec first; it is the contract for the report.\n" +
    `4. Run the renderer as a standalone Bash command:\n` +
    `   python3 ${scriptsDir}/render_report.py ${runDir} --products-dir ${productDir}\n` +
    `5. Confirm ${path.join(repo, productDir)} holds PI-SECURITY-RESULTS.jsonl, PI-SECURITY-RESULTS.sarif, and ` +
    "PI-SECURITY-REVISION-*.json. " +
    deliverTail
  );
}

// Whether the SARIF upload hook should run: the run exited 0 (clean, with
// products) and a non-empty hook command was configured.
export function shouldUploadSarif({ exitCode, hook }) {
  return exitCode === 0 && typeof hook === "string" && hook.length > 0;
}

// The last assistant message's text, stop reason, and error from the session,
// for output and diagnostics. Returns { text, stopReason, errorMessage } or
// undefined when nothing is readable (e.g. no assistant message exists).
function lastAssistantMessage(session) {
  let messages;
  try {
    messages = session.state.messages;
  } catch {
    return undefined;
  }
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (m && m.role === "assistant") {
      let text = "";
      for (const c of m.content ?? []) {
        if (c && c.type === "text") {
          text = c.text;
          break;
        }
      }
      return { text, stopReason: m.stopReason, errorMessage: m.errorMessage };
    }
  }
  return undefined;
}

// Progress reporter for headless runs (unit-testable): turns AgentSessionEvents
// into human-readable lines on a write sink (stderr by default). Streams the
// assistant's text deltas (throttled), notes every tool start/end, and emits a
// heartbeat line every heartbeatMs so a long scan never looks abandoned.
// stop() flushes buffered text and clears timers; safe to call twice.
export function createProgressReporter({
  write = (s) => process.stderr.write(s),
  heartbeatMs = 60_000,
  now = () => Date.now(),
} = {}) {
  const startedAt = now();
  let lastActivity = "session start";
  let lastActivityAt = startedAt;
  let textBuffer = "";
  let flushTimer = null;
  let atLineStart = true;
  let stopped = false;

  const stamp = () => {
    const d = new Date(now());
    const p = (n) => String(n).padStart(2, "0");
    return `[${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}]`;
  };
  const elapsed = () => {
    const s = Math.max(0, Math.round((now() - startedAt) / 1000));
    return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
  };
  const flushText = () => {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (!textBuffer) return;
    write(textBuffer);
    atLineStart = textBuffer.endsWith("\n");
    textBuffer = "";
  };
  const emitLine = (line) => {
    flushText();
    if (!atLineStart) write("\n");
    write(`${line}\n`);
    atLineStart = true;
  };
  const note = (what) => {
    lastActivity = what;
    lastActivityAt = now();
  };

  const heartbeat = setInterval(() => {
    if (stopped) return;
    const idle = Math.round((now() - lastActivityAt) / 1000);
    emitLine(
      `${stamp()} … still running (${elapsed()} elapsed, last activity ${idle}s ago: ${lastActivity})`,
    );
  }, heartbeatMs);
  if (typeof heartbeat.unref === "function") heartbeat.unref();

  return {
    handleEvent(event) {
      if (stopped || !event) return;
      switch (event.type) {
        case "tool_execution_start":
          note(`tool ${event.toolName} started`);
          emitLine(`${stamp()} → ${event.toolName}`);
          break;
        case "tool_execution_end": {
          note(`tool ${event.toolName} finished`);
          const dur =
            typeof event.durationMs === "number" ? ` (${(event.durationMs / 1000).toFixed(1)}s)` : "";
          emitLine(`${stamp()} ${event.isError ? "✗" : "✓"} ${event.toolName}${dur}`);
          break;
        }
        case "message_update": {
          const e = event.assistantMessageEvent;
          if (e && e.type === "text_delta" && typeof e.delta === "string" && e.delta) {
            note("assistant text");
            textBuffer += e.delta;
            if (!flushTimer) {
              flushTimer = setTimeout(flushText, 300);
              if (typeof flushTimer.unref === "function") flushTimer.unref();
            }
          }
          break;
        }
        default:
          break;
      }
    },
    stop() {
      if (stopped) return;
      stopped = true;
      clearInterval(heartbeat);
      flushText();
      if (!atLineStart) write("\n");
    },
  };
}

// The one-shot session loop, replacing the SDK's runPrintMode text mode so a
// completion gate can run between turns (runPrintMode disposes the runtime
// when it returns and sends its `messages` unconditionally, back to back).
// Mirrors runPrintMode's print-mode binding, signal cleanup, and text output
// contract; the gate adds one forced delivery turn when the scan stopped
// without products. Returns { errored, gated }.
async function runScanTurns({ runtime, scanPrompt, repo, repoRoot, progress }) {
  const session = runtime.session;

  // Progress streaming (dev-facing default): tool starts/ends, the assistant's
  // streamed text, and a heartbeat on stderr. stdout stays final-text-only.
  const unsubscribe = progress ? session.subscribe((event) => progress.handleEvent(event)) : () => {};

  // Same binding runPrintMode applies, so extensions see a non-interactive
  // session and extension command contexts resolve.
  await session.bindExtensions({
    mode: "print",
    commandContextActions: {
      waitForIdle: () => session.waitForIdle(),
      newSession: async (newSessionOptions) => runtime.newSession(newSessionOptions),
      fork: async (entryId, forkOptions) => {
        const result = await runtime.fork(entryId, forkOptions);
        return { cancelled: result.cancelled };
      },
      navigateTree: async (targetId, navigateOptions) => {
        const result = await session.navigateTree(targetId, {
          summarize: navigateOptions?.summarize,
          customInstructions: navigateOptions?.customInstructions,
          replaceInstructions: navigateOptions?.replaceInstructions,
          label: navigateOptions?.label,
        });
        return { cancelled: result.cancelled };
      },
      switchSession: async (sessionPath, switchOptions) => runtime.switchSession(sessionPath, switchOptions),
      reload: async () => {
        await session.reload();
      },
    },
    onError: (err) => {
      console.error(`Extension error (${err.extensionPath}): ${err.error}`);
    },
  });

  // SIGTERM/SIGHUP cleanup, mirroring runPrintMode. The SDK's
  // killTrackedDetachedChildren() is not exported (deep imports are blocked
  // by the package exports map), so tracked detached children are not killed
  // here; disposing the runtime tears down the session and its providers.
  const signalCleanup = [];
  const signals = ["SIGTERM"];
  if (process.platform !== "win32") signals.push("SIGHUP");
  for (const signal of signals) {
    const handler = () => {
      void runtime.dispose().finally(() => {
        process.exit(signal === "SIGHUP" ? 129 : 143);
      });
    };
    process.on(signal, handler);
    signalCleanup.push(() => process.off(signal, handler));
  }

  let gated = false;
  try {
    await session.prompt(scanPrompt);
    const afterScan = lastAssistantMessage(session);
    if (afterScan && (afterScan.stopReason === "error" || afterScan.stopReason === "aborted")) {
      return { errored: true, gated };
    }

    // Completion gate (issue #39): a clean stop without products is a
    // compliance gap — either the recipe never ran (no run directory) or the
    // delivery steps were skipped (run directory present). Force completion on
    // the same session, which still holds the earlier turn's context.
    const runDir = findRunDir(repo);
    if (needsDeliveryGate({ productsPresent: productsPresent(repo) })) {
      console.error(
        runDir
          ? "completion gate: the scan turn ended without report products — forcing the delivery pipeline"
          : "completion gate: the scan turn never started the scan — forcing the recipe from step 4",
      );
      await session.prompt(buildGatePrompt({ repo, runDir, repoRoot }));
      gated = true;
    }
    return { errored: false, gated };
  } finally {
    unsubscribe();
    if (progress) progress.stop();
    for (const cleanup of signalCleanup) cleanup();
  }
}

function usageError() {
  console.error(USAGE);
  process.exit(2);
}

// The main flow only runs when print.mjs is the CLI entry point: executed
// directly, or dynamically imported by cli.mjs for the `scan` subcommand.
// Importing print.mjs for the exported helpers (e.g. from print-test.mjs)
// must not run the CLI.
const isMain =
  process.argv[1] === fileURLToPath(import.meta.url) ||
  (path.basename(process.argv[1] ?? "") === "cli.mjs" && process.argv[2] === "scan");

if (isMain) {
  // `scan` is the subcommand name; the job args follow it.
  const { values, positionals } = parseArgs({
    args: process.argv.slice(3),
    options: {
      effort: { type: "string" },
      scope: { type: "string" },
      quiet: { type: "boolean", default: false },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) usageError();
  if (!values.effort) usageError();

  const repo = path.resolve(positionals[0]);
  let effort = values.effort;
  if (!TIERS.includes(effort)) {
    console.error(`unknown effort ${effort} -- using medium (tiers: ${TIERS.join(", ")})`);
    effort = "medium";
  }

  // A specific job request skips the front-desk menu (SKILL.md step 1); naming
  // the shape and the effort skips the sub-menu, and the explicit cost
  // acknowledgment is the "Yes" for the fixed step-3 confirmation
  // (jobs/scan-codebase.md step 3).
  const shape = values.scope ? `with scope ${values.scope}` : "the whole thing";
  const prompt =
    `scan ${repo} at ${effort} effort, ${shape}, ` +
    "and I understand it may take a while and use a significant number of tokens";

  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const progress = values.quiet
    ? undefined
    : createProgressReporter({ write: (s) => process.stderr.write(s) });
  if (progress) {
    process.stderr.write(
      "progress: streaming to stderr (tool calls, assistant text, heartbeat) — --quiet disables\n",
    );
  }
  const { runtime } = await createAgentSessionRuntime();
  try {
    const { errored, gated } = await runScanTurns({
      runtime,
      scanPrompt: prompt,
      repo,
      repoRoot,
      progress,
    });
    const exitCode = mapOutcome({
      errored,
      productsPresent: productsPresent(repo),
    });

    // Text-mode output contract (as runPrintMode): an errored/aborted final
    // message goes to stderr with no stdout; otherwise the final assistant
    // text goes to stdout.
    const last = lastAssistantMessage(runtime.session);
    if (last && (last.stopReason === "error" || last.stopReason === "aborted")) {
      console.error(last.errorMessage || `Request ${last.stopReason}`);
    } else if (last?.text) {
      process.stdout.write(`${last.text}\n`);
    }

    if (exitCode === 3) {
      console.error(
        gated
          ? "aborted: the completion gate ran but the report products are still missing"
          : "aborted: the run stopped cleanly without producing results — no scan run directory found (refused confirmation, or the scan never started)",
      );
      if (last) {
        const text = (last.text ?? "").trim().replace(/\s+/g, " ");
        console.error(
          `final message (stopReason=${last.stopReason ?? "unknown"}): ${text || "(no text)"}`,
        );
      }
    }
    process.exitCode = exitCode;

    // Optional SARIF upload hook (PI_SECURITY_SARIF_UPLOAD): after a clean run
    // (exit 0) it runs exactly once with the SARIF product path as its single
    // argument. It never fires on exit 1 or 3, and its failure never changes
    // the exit code. shell:true is the documented contract (the hook is a
    // command, possibly with arguments); the path is safe because
    // findProductDir only returns names matching REPORT_DIR_RE.
    const hook = process.env.PI_SECURITY_SARIF_UPLOAD;
    if (shouldUploadSarif({ exitCode, hook })) {
      const dir = findProductDir(repo);
      const sarifPath = path.join(repo, dir, "PI-SECURITY-RESULTS.sarif");
      await new Promise((resolve) => {
        const child = spawn(hook, [sarifPath], { shell: true });
        child.on("error", (err) => {
          console.error(`sarif upload hook failed: ${err.message}`);
          resolve();
        });
        child.on("exit", (code) => {
          if (code !== 0) console.error(`sarif upload hook exited with code ${code}`);
          resolve();
        });
      });
    }
  } catch (err) {
    console.error(err);
    process.exitCode = 1;
  } finally {
    await runtime.dispose();
  }
}