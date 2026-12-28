// Unit tests for the opt-in usage-metrics engine of
// extensions/pi-security-analysis.mjs, exercised through the extension's
// public surface: load the extension with a mock ExtensionAPI, capture the
// tool_result handler, and feed it synthetic helper-run events.
//
// Each test loads a fresh module instance (cache-busting query) with HOME
// pointed at a temp directory, so the metrics file the instance writes to
// (~/.pi/pi-security-metrics.jsonl) is isolated per test.

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const SCRIPTS = join(REPO, "scripts");
const EXT = join(REPO, "extensions", "pi-security-analysis.mjs");

let instanceCount = 0;

// Load a fresh extension instance with HOME isolated in a temp dir; returns
// the metrics file path and the tool_result event sink.
async function loadInstance() {
  instanceCount += 1;
  const home = mkdtempSync(join(tmpdir(), "pi-sec-metrics-"));
  process.env.HOME = home;
  const mod = await import(`${pathToFileURL(EXT).href}?metrics-instance=${instanceCount}`);
  const handlers = {};
  mod.default({
    registerTool: () => {},
    registerCommand: () => {},
    events: { on: () => () => {}, emit: () => {} },
    on: (event, handler) => {
      handlers[event] = handler;
    },
  });
  return {
    metricsFile: join(home, ".pi", "pi-security-metrics.jsonl"),
    fire: handlers.tool_result,
  };
}

function readLines(metricsFile) {
  if (!existsSync(metricsFile)) return [];
  return readFileSync(metricsFile, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line).metrics);
}

function tmpDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

let sink;

beforeEach(async () => {
  sink = await loadInstance();
  process.env.PI_SECURITY_METRICS = "1";
});

test("writes nothing when PI_SECURITY_METRICS is not set", async () => {
  delete process.env.PI_SECURITY_METRICS;
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${tmpDir("root-")} --mode scan --effort low`,
    },
    isError: false,
    content: "",
  });
  assert.deepEqual(readLines(sink.metricsFile), []);
});

test("scan_started: records mode, effort and scope", async () => {
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${tmpDir("root-")} --mode scan --effort low`,
    },
    isError: false,
    content: "",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].ev, 1); // scan_started
  assert.equal(lines[0].mode, 1); // scan
  assert.equal(lines[0].effort, 1); // low
  assert.equal(lines[0].scoped, false);
});

test("scan_started: a non-repo scope entry marks the run scoped", async () => {
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${tmpDir("root-")} --mode changes --effort high --scope src,lib`,
    },
    isError: false,
    content: "",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].mode, 2); // changes
  assert.equal(lines[0].effort, 3); // high
  assert.equal(lines[0].scoped, true);
});

test("scan_started: a missing mode or effort writes nothing", async () => {
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${tmpDir("root-")} --effort low`,
    },
    isError: false,
    content: "",
  });
  assert.deepEqual(readLines(sink.metricsFile), []);
});

test("scan_finished: reads the revision stamp from the products dir", async () => {
  const products = tmpDir("products-");
  const stamp = {
    mode: "scan",
    effort: "medium",
    findings: { critical: 1, high: 2, medium: 3, low: 4 },
    verification: {
      status: "verified",
      candidates: 10,
      candidates_deduped: 8,
      researchers_dispatched: 4,
      researchers_returned: 3,
      incomplete_panel_candidates: 1,
      refused_findings: ["f1", "f2"],
    },
    run_shape: { verification_runs: 2, collapsed: "small-diff" },
    duration_s: 42,
  };
  writeFileSync(join(products, "PI-SECURITY-REVISION-abc123.json"), JSON.stringify(stamp));
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/render_report.py ${tmpDir("run-")} --products-dir ${products}`,
    },
    isError: false,
    content: "",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].ev, 2); // scan_finished
  assert.equal(lines[0].sev_critical, 1);
  assert.equal(lines[0].sev_high, 2);
  assert.equal(lines[0].sev_medium, 3);
  assert.equal(lines[0].sev_low, 4);
  assert.equal(lines[0].candidates, 10);
  assert.equal(lines[0].unverified_reason, 0); // status verified
  assert.equal(lines[0].researchers_lost, 1); // 4 dispatched - 3 returned
  assert.equal(lines[0].panels_short, 1);
  assert.equal(lines[0].findings_refused, 2);
  assert.equal(lines[0].collapsed, true);
  assert.equal(lines[0].duration_s, 42);
});

test("scan_finished: an unverified run carries the reason kind", async () => {
  const products = tmpDir("products-");
  const stamp = {
    mode: "scan",
    effort: "low",
    findings: {},
    verification: { status: "partial", reason_kind: "no-panel-completed", candidates: 0 },
    run_shape: {},
    duration_s: 1,
  };
  writeFileSync(join(products, "PI-SECURITY-REVISION-def456.json"), JSON.stringify(stamp));
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/render_report.py ${tmpDir("run-")} --products-dir ${products}`,
    },
    isError: false,
    content: "",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].unverified_reason, 7); // no-panel-completed
});

test("patches_written: counts statuses and apply-check outcomes", async () => {
  const patchesDir = tmpDir("patches-");
  writeFileSync(
    join(patchesDir, "patches.jsonl"),
    [
      JSON.stringify({ status: "patch_written", apply_check: "clean", untested: false }),
      JSON.stringify({ status: "patch_written", apply_check: "conflicts: F2", untested: true }),
      JSON.stringify({ status: "declined", apply_check: "clean" }),
      JSON.stringify({ status: "skipped_stale", apply_check: "" }),
      "",
    ].join("\n"),
  );
  sink.fire({
    input: {
      command: `python3 ${SCRIPTS}/patch_artifacts.py ${tmpDir("patchrun-")} ${patchesDir} ${tmpDir("root-")} --base HEAD`,
    },
    isError: false,
    content: "",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].ev, 3); // patches_written
  assert.equal(lines[0].units, 4);
  assert.equal(lines[0].patches_written, 2);
  assert.equal(lines[0].declined, 1);
  assert.equal(lines[0].skipped_stale, 1);
  assert.equal(lines[0].untested, 1);
  assert.equal(lines[0].apply_clean, 2);
  assert.equal(lines[0].apply_conflicts, 1);
});

test("step_failed: records the exit code of a failed helper run", async () => {
  sink.fire({
    input: { command: `python3 ${SCRIPTS}/save_result.py ${tmpDir("run-")} ${tmpDir("out-")}` },
    isError: true,
    content: "Exit code 3\nTraceback (most recent call last): ...",
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].ev, 4); // step_failed
  assert.equal(lines[0].step, 2); // save_result.py
  assert.equal(lines[0].exit_code, 3);
  assert.equal(lines[0].interrupted, false);
});

test("step_failed: a content block array and interruption flag", async () => {
  sink.fire({
    input: { command: `python3 ${SCRIPTS}/render_report.py ${tmpDir("run-")}` },
    isError: true,
    content: [{ type: "text", text: "Exit code 130" }, { type: "text", text: "interrupted" }],
    details: { is_interrupt: true },
  });
  const lines = readLines(sink.metricsFile);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].step, 3); // render_report.py
  assert.equal(lines[0].exit_code, 130);
  assert.equal(lines[0].interrupted, true);
});

test("ignores commands that are not a repo helper script run", async () => {
  const rejected = [
    `ls -la ${SCRIPTS}`,
    `python3 /tmp/evil/save_result.py a b`, // same name, outside the repo
    `python3 ${SCRIPTS}/unknown_script.py a b`,
    `echo \`python3 ${SCRIPTS}/save_result.py a b\``, // backticks
    `FOO=1 $(python3 ${SCRIPTS}/save_result.py a b)`, // command substitution
    `python3 "${SCRIPTS}/save_result.py a b`, // unterminated quote
    `python3 ${SCRIPTS}/write_scan_meta.py run root --mode scan --effort low --remove-scratch`,
  ];
  for (const command of rejected) {
    sink.fire({ input: { command }, isError: false, content: "" });
  }
  assert.deepEqual(readLines(sink.metricsFile), []);
});

test("appends one line per event, in order", async () => {
  const root = tmpDir("root-");
  sink.fire({
    input: { command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${root} --mode commit --effort max` },
    isError: false,
    content: "",
  });
  sink.fire({
    input: { command: `python3 ${SCRIPTS}/write_scan_meta.py ${tmpDir("run-")} ${root} --mode scan --effort low` },
    isError: true,
    content: "Exit code 1\nboom",
  });
  const lines = readLines(sink.metricsFile);
  assert.deepEqual(
    lines.map((line) => line.ev),
    [1, 4], // scan_started, then step_failed for the errored run
  );
});