// workflows/scan.js with children that were stopped or failed. pi-subagents
// resolves both with ok: false and the error text as `output`; the scan must
// treat neither as an answer. Also: what a scan resumed after a pause reuses.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const SOURCE = readFileSync(new URL("../workflows/scan.js", import.meta.url), "utf8").replace(/^export\s+/, "");
const AsyncFunction = (async () => {}).constructor;

const FINDING = {
  file: "a.js", line: 1, title: "t", rationale: "r", severity: "HIGH", confidence: "high", cweId: "CWE-79",
  evidence: "e", impact: "i", exploitScenario: "x", recommendation: "f", preconditions: [], snippet: "s", symbol: "y",
};
const ok = (structuredOutput) => ({ ok: true, structuredOutput });
const dead = (extra) => ({ ok: false, output: "Workflow stopped.", error: "Workflow stopped.", ...extra });

// Run a scan whose children answer through reply(key); no backoff is waited out.
async function scan(effort, reply, replay = {}) {
  const answers = {}; // full agent key -> answer, as a pause would save them
  const keys = [];
  const lines = [];
  const run = async (fullKey) => {
    const key = fullKey.replace(/-[0-9a-f]{32}$/, "");
    keys.push(key);
    const result = reply(key);
    if (result.ok) answers[fullKey] = result.structuredOutput;
    return result;
  };
  const runs = { run, all: (items) => Promise.all(items.map((item) => run(item.key))) };
  const args = { scanRoot: "/repo", runDir: "/repo/run", mode: "scan", effort, scope: null, range: null, fileCount: 10, topLevelDirs: ["src"] };
  const result = await new AsyncFunction("args", "emit", "runs", "setTimeout", "piSecurityScanReplay", SOURCE)(
    args, (line) => lines.push(line), runs, (done) => done(), replay,
  );
  return { answers, keys, lines, result };
}

const healthy = (key) => {
  if (key.startsWith("inventory")) return ok({ components: [{ name: "core", paths: ["src"], language: "js", role: "r" }], securityScanSkippedComponents: [] });
  if (key.startsWith("panel")) return ok({ verdict: "TRUE_POSITIVE", reasoning: "r", severity: "HIGH" });
  if (key.startsWith("model")) return ok({});
  return ok({ findings: [FINDING], coverage: { filesRead: [], notReached: [] } });
};

test("a healthy scan keeps its finding", async () => {
  const { result } = await scan("low", healthy);
  assert.equal(result.findings.length, 1);
});

test("a stopped agent is not retried", async () => {
  const { keys, lines } = await scan("medium", (key) => (key.startsWith("inventory") ? dead({ stopped: true }) : healthy(key)));
  assert.deepEqual(keys.filter((key) => key.startsWith("inventory")), ["inventory"]);
  assert.ok(lines.some((line) => line.includes("inventory: stopped") && line.includes("/pi-security-stop")));
});

test("a failed agent is still retried", async () => {
  const { keys } = await scan("medium", (key) => (key === "inventory" ? dead() : healthy(key)));
  assert.deepEqual(keys.filter((key) => key.startsWith("inventory")), ["inventory", "inventory-retry1"]);
});

for (const [name, extra] of [["stopped", { stopped: true }], ["failed", {}]]) {
  test(`${name} verifiers cast no vote`, async () => {
    const { result } = await scan("low", (key) => (key.startsWith("panel") ? dead(extra) : healthy(key)));
    assert.equal(result.votes.panel_votes, 0);
    assert.equal(result.pending.length, 1, "the candidate must be handed on, not dropped as a false positive");
  });

  test(`${name} researchers are not counted as returned`, async () => {
    const { result } = await scan("low", (key) => (key.startsWith("research") ? dead(extra) : healthy(key)));
    assert.equal(result.votes.researchers_returned, 0);
  });
}

test("a resumed scan reuses every finished answer and reaches the same result", async () => {
  const first = await scan("medium", healthy);
  const resumed = await scan("medium", () => assert.fail("nothing should be launched"), first.answers);
  assert.deepEqual(resumed.keys, []);
  assert.deepEqual(resumed.result, first.result);
});

test("a resumed scan launches only what is missing", async () => {
  const { answers } = await scan("medium", healthy);
  const lost = Object.keys(answers).filter((key) => key.startsWith("sweep"));
  assert.equal(lost.length, 1);
  delete answers[lost[0]];
  const resumed = await scan("medium", healthy, answers);
  assert.deepEqual(resumed.keys, ["sweep-1"]);
});

test("a vote is not reused for another finding that took over its number", async () => {
  // The late researcher reports something more severe, which becomes C1.
  const { answers } = await scan("medium", healthy);
  delete answers[Object.keys(answers).find((key) => key.startsWith("sweep"))];
  const worse = { ...FINDING, file: "b.js", severity: "CRITICAL" };
  const { keys, result } = await scan("medium", (key) => (key.startsWith("sweep") ? ok({ findings: [worse] }) : healthy(key)), answers);
  assert.deepEqual(keys.filter((key) => key.startsWith("panel-C1")), ["panel-C1-v1", "panel-C1-v2", "panel-C1-v3"]);
  assert.equal(result.findings.length, 2);
});

test("an answer given on a retry is reused too", async () => {
  const { answers } = await scan("medium", (key) => (key === "inventory" ? dead() : healthy(key)));
  const resumed = await scan("medium", healthy, answers);
  assert.deepEqual(resumed.keys, []);
});
