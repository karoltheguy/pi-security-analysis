// harness/print-test.mjs — tests for the `scan` CLI (plain node, no framework)
// Spawns `node cli.mjs scan <fixture-repo> --effort low` against a temporary
// fixture git repo and asserts the exit code and the PI-SECURITY-* product
// directory contents; also checks the bad-args path (exit 2 + usage on
// stderr), the refused-outcome mapping (mapOutcome: 3/0/1), the issue-#39
// completion-gate helpers (findProductDir/productsPresent/findRunDir with
// stale directories, needsDeliveryGate, buildGatePrompt), and the progress
// reporter (createProgressReporter: tool lines, streamed text, heartbeat).
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { mapOutcome, findProductDir, productsPresent, findRunDir, needsDeliveryGate, buildGatePrompt, createProgressReporter } from "./print.mjs";

const harnessDir = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.join(harnessDir, "cli.mjs");

function report(label, ok) {
  console.log(`${ok ? "OK  " : "FAIL"} ${label}`);
  return ok;
}

// Strip the pi-subagents env vars: with PI_SUBAGENT_CHILD=1 the pi-subagents
// extension skips registering the subagent tool and the scan stops at the
// recipe's "pipeline unavailable" branch.
function childEnv() {
  const env = { ...process.env };
  delete env.PI_SUBAGENT_CHILD;
  delete env.PI_SUBAGENT_PARENT_SESSION;
  return env;
}

function spawnCli(args, timeoutMs) {
  return new Promise((resolve) => {
    const child = execFile(
      process.execPath,
      [cliPath, ...args],
      {
        timeout: timeoutMs,
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
        env: childEnv(),
      },
      (err, out, errOut) => {
        resolve({
          stdout: out ?? "",
          stderr: errOut ?? "",
          code: err ? (typeof err.code === "number" ? err.code : 1) : 0,
        });
      },
    );
    child.on("error", (e) => resolve({ stdout: "", stderr: String(e), code: 1 }));
  });
}

let failed = false;

// --- refused-mapping unit check ---
failed = !report(
  "mapOutcome: clean completion, no products → 3",
  mapOutcome({ errored: false, productsPresent: false }) === 3,
) || failed;
failed = !report(
  "mapOutcome: products present → 0",
  mapOutcome({ errored: false, productsPresent: true }) === 0,
) || failed;
failed = !report(
  "mapOutcome: error → 1",
  mapOutcome({ errored: true, productsPresent: false }) === 1,
) || failed;

// --- progress-reporter unit checks (headless streaming) ---
{
  const lines = [];
  const write = (s) => lines.push(s);
  let t = 1_000_000;
  const now = () => t;
  const reporter = createProgressReporter({ write, heartbeatMs: 1000, now });

  reporter.handleEvent({ type: "tool_execution_start", toolName: "Workflow" });
  reporter.handleEvent({
    type: "message_update",
    assistantMessageEvent: { type: "text_delta", delta: "Scanning the repository\n" },
  });
  reporter.handleEvent({
    type: "message_update",
    assistantMessageEvent: { type: "text_delta", delta: "at low effort." },
  });
  reporter.handleEvent({ type: "tool_execution_end", toolName: "Workflow", isError: false, durationMs: 2500 });
  reporter.handleEvent({ type: "tool_execution_end", toolName: "Bash", isError: true });
  reporter.stop();
  const out = lines.join("");

  failed = !report("progress: tool start line names the tool", out.includes("→ Workflow")) || failed;
  failed = !report("progress: streamed assistant text appears", out.includes("Scanning the repository")) || failed;
  failed = !report("progress: tool end line carries the duration", out.includes("✓ Workflow (2.5s)")) || failed;
  failed = !report("progress: failed tool marked with ✗", out.includes("✗ Bash")) || failed;
  failed = !report("progress: stop() flushes buffered text", out.includes("at low effort.")) || failed;
  failed = !report("progress: every tool line starts on its own line", /^\[\d{2}:\d{2}:\d{2}\] /m.test(out)) || failed;

  // Heartbeat fires while the scan is idle (short real interval; the
  // reporter's own clock stays fake).
  const hb = [];
  const hbReporter = createProgressReporter({ write: (s) => hb.push(s), heartbeatMs: 20, now: () => 1500 });
  await new Promise((r) => setTimeout(r, 80)); // let the interval tick fire
  hbReporter.stop();
  failed = !report("progress: heartbeat line reports elapsed and last activity", hb.join("").includes("still running")) || failed;
}

// --- completion-gate helper unit checks (issue #39) ---
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-security-gate-"));
  const repoRoot = path.join(tmp, "repo-root");
  try {
    // Empty repo: nothing found; the gate still fires on a product-less stop
    // (the harness prompt always carries the cost acknowledgment, so a clean
    // stop without products is always a compliance gap).
    failed = !report("findRunDir: no PI-SECURITY dirs → undefined", findRunDir(tmp) === undefined) || failed;
    failed = !report("findProductDir: no PI-SECURITY dirs → undefined", findProductDir(tmp) === undefined) || failed;
    failed = !report(
      "needsDeliveryGate: no products, no run dir → true (recipe gate)",
      needsDeliveryGate({ productsPresent: false }) === true,
    ) || failed;
    failed = !report(
      "needsDeliveryGate: products present → false",
      needsDeliveryGate({ productsPresent: true }) === false,
    ) || failed;

    // Stale run dir (analysis ran, delivery never finished): gate fires.
    const stale = path.join(tmp, "PI-SECURITY-20260101-000000");
    fs.mkdirSync(path.join(stale, ".pi-security-analysis-run"), { recursive: true });
    failed = !report(
      "findRunDir: stale run dir found",
      findRunDir(tmp) === path.join(stale, ".pi-security-analysis-run"),
    ) || failed;
    failed = !report(
      "productsPresent: run dir without products → false",
      productsPresent(tmp) === false,
    ) || failed;
    failed = !report(
      "needsDeliveryGate: no products + run dir → true (delivery gate)",
      needsDeliveryGate({ productsPresent: false }) === true,
    ) || failed;

    // Newer run dir wins when several exist (the issue's repo had two).
    const fresh = path.join(tmp, "PI-SECURITY-20261225-183654");
    fs.mkdirSync(path.join(fresh, ".pi-security-analysis-run"), { recursive: true });
    failed = !report(
      "findRunDir: newest run dir wins",
      findRunDir(tmp) === path.join(fresh, ".pi-security-analysis-run"),
    ) || failed;

    // Delivered products: no gate, and findProductDir picks the product dir
    // even when a stale product-less dir sorts around it.
    fs.writeFileSync(path.join(fresh, "PI-SECURITY-RESULTS.jsonl"), "{}");
    fs.writeFileSync(path.join(fresh, "PI-SECURITY-RESULTS.sarif"), "{}");
    fs.writeFileSync(path.join(fresh, "PI-SECURITY-REVISION-20261225.json"), "{}");
    failed = !report("productsPresent: all three products → true", productsPresent(tmp) === true) || failed;
    failed = !report(
      "findProductDir: picks the delivered dir over the stale one",
      findProductDir(tmp) === "PI-SECURITY-20261225-183654",
    ) || failed;

    // F1 regression: a planted dir whose name carries shell metacharacters and
    // sorts last must be ignored — it must never reach the SARIF upload hook.
    const planted = path.join(tmp, "PI-SECURITY-zzz;touch pwned");
    fs.mkdirSync(planted, { recursive: true });
    fs.writeFileSync(path.join(planted, "PI-SECURITY-RESULTS.jsonl"), "{}");
    fs.writeFileSync(path.join(planted, "PI-SECURITY-RESULTS.sarif"), "{}");
    fs.writeFileSync(path.join(planted, "PI-SECURITY-REVISION-x.json"), "{}");
    failed = !report(
      "findProductDir: planted metacharacter dir is ignored",
      findProductDir(tmp) === "PI-SECURITY-20261225-183654",
    ) || failed;
    const plantedOnly = fs.mkdtempSync(path.join(os.tmpdir(), "pi-security-planted-"));
    const planted2 = path.join(plantedOnly, "PI-SECURITY-zzz;touch pwned");
    fs.mkdirSync(planted2);
    fs.writeFileSync(path.join(planted2, "PI-SECURITY-RESULTS.jsonl"), "{}");
    fs.writeFileSync(path.join(planted2, "PI-SECURITY-RESULTS.sarif"), "{}");
    fs.writeFileSync(path.join(planted2, "PI-SECURITY-REVISION-x.json"), "{}");
    failed = !report(
      "productsPresent: a planted metacharacter dir alone does not count",
      productsPresent(plantedOnly) === false,
    ) || failed;
    fs.rmSync(plantedOnly, { recursive: true, force: true });
    failed = !report(
      "needsDeliveryGate: products present → false even with a run dir",
      needsDeliveryGate({ productsPresent: true }) === false,
    ) || failed;

    // Delivery-variant gate prompt (run dir exists): absolute script paths,
    // run dir, spec, and the empty-scope exception must all appear.
    const gate = buildGatePrompt({ repo: tmp, runDir: findRunDir(tmp), repoRoot });
    failed = !report("gate prompt: names save_result.py with its path", gate.includes(`${repoRoot}/scripts/save_result.py`)) || failed;
    failed = !report("gate prompt: names render_report.py with its path", gate.includes(`${repoRoot}/scripts/render_report.py`)) || failed;
    failed = !report("gate prompt: names the run dir", gate.includes(path.join(tmp, "PI-SECURITY-20261225-183654", ".pi-security-analysis-run"))) || failed;
    failed = !report("gate prompt: points at the report spec", gate.includes(`${repoRoot}/specs/report-spec.md`)) || failed;
    failed = !report("gate prompt: forbids ending the turn before products exist", /do not end the turn until/i.test(gate)) || failed;
    failed = !report("gate prompt: carries the empty-scope exception", gate.includes("coverage.emptyScope")) || failed;
    failed = !report("gate prompt: delivery variant does not restart the recipe", !gate.includes("from step 4")) || failed;

    // Recipe-variant gate prompt (no run dir): restarts the scan from step 4.
    const recipeGate = buildGatePrompt({ repo: tmp, runDir: undefined, repoRoot });
    failed = !report("recipe gate: says the scan never started", recipeGate.includes("without running the scan")) || failed;
    failed = !report("recipe gate: points at jobs/scan-codebase.md step 4", recipeGate.includes("jobs/scan-codebase.md from step 4")) || failed;
    failed = !report("recipe gate: names write_scan_meta.py with its path", recipeGate.includes(`${repoRoot}/scripts/write_scan_meta.py`)) || failed;
    failed = !report("recipe gate: names save_result.py and render_report.py", recipeGate.includes(`${repoRoot}/scripts/save_result.py`) && recipeGate.includes(`${repoRoot}/scripts/render_report.py`)) || failed;
    failed = !report("recipe gate: carries the pipeline-unavailable stop", recipeGate.includes("The scan pipeline is unavailable in this session")) || failed;
    failed = !report("recipe gate: carries the empty-scope exception", recipeGate.includes("coverage.emptyScope")) || failed;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// --- bad-args case: `scan` with no repo argument ---
{
  const { stderr, code } = await spawnCli(["scan"], 30 * 1000);
  console.log("--- bad-args stderr ---\n" + stderr);
  failed = !report("bad args: child exited with code 2", code === 2) || failed;
  failed =
    !report(
      "bad args: usage text on stderr",
      stderr.includes("usage: scan <repo> --effort"),
    ) || failed;
}

// --- e2e: fixture git repo (temp dir, temporary identity) ---
const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "pi-security-fixture-"));

function git(args, cwd) {
  execFileSync("git", args, { cwd, encoding: "utf8", stdio: "pipe" });
}

try {
  fs.writeFileSync(path.join(fixture, "hello.py"), "def hello():\n    return \"hello\"\n");
  fs.writeFileSync(path.join(fixture, "README.md"), "# fixture\n");
  fs.writeFileSync(path.join(fixture, "notes.txt"), "trivial\n");

  git(["init"], fixture);
  git(["add", "-A"], fixture);
  git(
    ["-c", "user.name=test", "-c", "user.email=test@test", "commit", "-m", "fixture"],
    fixture,
  );

  // --- run the CLI as a child process ---
  const { stdout, stderr, code } = await spawnCli(
    ["scan", fixture, "--effort", "low"],
    30 * 60 * 1000,
  );
  console.log("--- child stdout ---\n" + stdout);
  console.log("--- child stderr ---\n" + stderr);

  // 1. child exits 0
  failed = !report("child exited with code 0", code === 0);

  // 2. PI-SECURITY-* product directory exists in the fixture repo
  const entries = fs.readdirSync(fixture);
  const productDir = entries.find((e) => e.startsWith("PI-SECURITY-"));
  failed = !report("PI-SECURITY-* product directory exists", Boolean(productDir)) || failed;

  // 3. product directory contains all three products
  const products = productDir
    ? fs.readdirSync(path.join(fixture, productDir))
    : [];
  failed = !report("PI-SECURITY-RESULTS.jsonl present", products.includes("PI-SECURITY-RESULTS.jsonl")) || failed;
  failed = !report("PI-SECURITY-RESULTS.sarif present", products.includes("PI-SECURITY-RESULTS.sarif")) || failed;
  failed = !report(
    "PI-SECURITY-REVISION-*.json present",
    products.some((p) => p.startsWith("PI-SECURITY-REVISION-") && p.endsWith(".json")),
  ) || failed;
} finally {
  fs.rmSync(fixture, { recursive: true, force: true });
}

process.exitCode = failed ? 1 : 0;
