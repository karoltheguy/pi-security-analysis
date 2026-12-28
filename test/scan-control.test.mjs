// /pi-security-stop, -pause, -resume and -clean against a fake pi-subagents: a real event bus, real
// status.json files, and an RPC responder that stops what it is told to.

import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerScanControl } from "../extensions/scan/scan-control.mjs";

// The records of paused scans go under the home directory.
process.env.HOME = mkdtempSync(join(tmpdir(), "scan-control-home-"));

const TIMING = { settleMs: 60, pollMs: 5, replyMs: 40, quietMs: 40 };

function setup({ onStop } = {}) {
  const root = mkdtempSync(join(tmpdir(), "stop-scan-"));
  const bus = new EventEmitter();
  const events = {
    emit: (channel, data) => bus.emit(channel, data),
    on: (channel, handler) => {
      bus.on(channel, handler);
      return () => bus.off(channel, handler);
    },
  };
  const log = []; // sendMessage and stop requests, in order
  const notices = [];
  const commands = {};
  const write = (id, status) => {
    mkdirSync(join(root, id), { recursive: true });
    writeFileSync(join(root, id, "status.json"), JSON.stringify({ runId: id, ...status }));
  };
  const setState = (id, state) => {
    write(id, { ...JSON.parse(readFileSync(join(root, id, "status.json"), "utf8")), state });
  };
  if (onStop) {
    events.on("subagents:rpc:v1:request", (request) => {
      if (request.method === "spawn") log.push(request.params);
      else log.push(`${request.method} ${request.params.id}`);
      const error = request.method === "spawn" ? null : onStop(request.params.id, setState);
      events.emit(`subagents:rpc:v1:reply:${request.requestId}`, error ? { success: false, error: { message: error } } : { success: true });
    });
  }
  const tracker = registerScanControl(
    {
      events,
      registerCommand: (name, def) => {
        commands[name] = def;
      },
      sendMessage: (message, options) => log.push({ message, options }),
    },
    TIMING,
  );
  const start = (id, name, children = []) => {
    for (const child of children) write(child, { state: "running" });
    write(id, { state: "running", workflow: { resource: { name } }, steps: children.map((runId) => ({ runId })) });
    events.emit("subagent:async-started", { id, asyncDir: join(root, id), mode: "workflow" });
  };
  // choose: the option a user picks in a dialog; absent means there is no UI.
  const command = (name, { args = "", cwd = "/", choose } = {}) =>
    commands[`pi-security-${name}`].handler(args, {
      cwd,
      hasUI: choose !== undefined,
      ui: {
        notify: (text, level) => notices.push({ text, level }),
        select: async (title, options) => {
          notices.push({ text: title, options });
          return options.find((option) => option.startsWith(choose));
        },
      },
    });
  const run = () => command("stop");
  return { command, events, log, notices, root, run, setState, start, tracker, write };
}

const SCAN = "pi-security-analysis.scan";

test("stops the workflow and tells the agent first, so it does not relaunch", async () => {
  const t = setup({
    onStop: (id, setState) => {
      for (const run of [id, "c1", "c2"]) setState(run, "stopped");
    },
  });
  t.start("wf", SCAN, ["c1", "c2"]);
  await t.run();
  assert.match(t.log[0].message.content, /do not relaunch/);
  assert.equal(t.log[0].options.triggerTurn, false);
  assert.deepEqual(t.log.slice(1), ["stop wf"]);
  assert.match(t.notices.at(-1).text, /all of its agents have stopped/);
});

test("stops children that outlive the workflow", async () => {
  const t = setup({ onStop: (id, setState) => setState(id, "stopped") });
  t.start("wf", SCAN, ["c1", "c2"]);
  await t.run();
  assert.deepEqual(t.log.slice(1), ["stop wf", "stop c1", "stop c2"]);
  assert.match(t.notices.at(-1).text, /cancelled/i);
});

test("reports what is still running instead of claiming success", async () => {
  const t = setup({
    onStop: (id, setState) => {
      if (id === "c1") return "no such run";
      setState(id, "stopped");
    },
  });
  t.start("wf", SCAN, ["c1"]);
  await t.run();
  assert.equal(t.notices.at(-1).level, "error");
  assert.match(t.notices.at(-1).text, /still running: c1.*no such run/);
});

test("reports an unanswered stop request", async () => {
  const t = setup();
  t.start("wf", SCAN);
  await t.run();
  assert.equal(t.notices.at(-1).level, "error");
  assert.match(t.notices.at(-1).text, /did not answer/);
});

test("stops the auto-resumed run, not the interrupted one", async () => {
  const t = setup({ onStop: (id, setState) => setState(id, "stopped") });
  t.start("wf", SCAN);
  t.setState("wf", "stopped");
  t.start("wf-resumed", SCAN);
  await t.run();
  assert.deepEqual(t.log.slice(1), ["stop wf-resumed"]);
});

test("leaves other workflows alone", async () => {
  const t = setup({ onStop: () => assert.fail("nothing should be stopped") });
  t.start("other", "somebody-else.workflow");
  await t.run();
  assert.deepEqual(t.log, []);
  assert.match(t.notices[0].text, /No security scan is running/);
});

test("tracking ends at shutdown and can start again", async () => {
  const t = setup({ onStop: (id, setState) => setState(id, "stopped") });
  t.tracker.untrack();
  t.start("missed", SCAN);
  t.tracker.track();
  t.start("seen", SCAN);
  await t.run();
  assert.deepEqual(t.log.slice(1), ["stop seen"]);
});

// --- pause and resume ------------------------------------------------------

const SOURCE = "return 1;";

// A scan of a real git repository, with one finished and one running agent.
function setupScan() {
  const t = setup({ onStop: (id, setState) => setState(id, "stopped") });
  const repo = mkdtempSync(join(tmpdir(), "scanned-"));
  const git = (...args) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args]);
  git("init", "-q");
  writeFileSync(join(repo, "a.js"), "one");
  git("add", ".");
  git("commit", "-qm", "one");
  const runDir = join(repo, "PI-SECURITY-1", ".pi-security-analysis-run");
  mkdirSync(runDir, { recursive: true });
  writeFileSync(join(repo, "PI-SECURITY-1", ".gitignore"), "*");
  const args = { scanRoot: repo, runDir, mode: "scan", effort: "low" };
  const launch = (id, launchArgs, extra = {}) => {
    const { script } = t.tracker.resolveScan(SOURCE, launchArgs);
    t.write("busy", { state: "running" });
    t.write(id, {
      state: "running",
      workflow: { resource: { name: SCAN }, scriptDigest: createHash("sha256").update(script).digest("hex"), ...extra },
      steps: [
        { runId: "done", status: "completed", label: "inventory" },
        { runId: "busy", status: "running", label: "research:core", startedAt: Date.now() - 23 * 60000 },
      ],
    });
    t.events.emit("subagent:async-started", { id, asyncDir: join(t.root, id), mode: "workflow" });
    return script;
  };
  const settle = (id, key, result) => appendFileSync(join(t.root, id, "workflow-children.jsonl"), JSON.stringify({ type: "settle", key, result }) + "\n");
  return { ...t, args, git, launch, repo, settle };
}

const replayOf = (script) => JSON.parse(script.match(/^const piSecurityScanReplay = (.*);$/m)[1]);
const spawned = (t) => t.log.find((entry) => entry.workflow)?.args;

test("pause warns with the work it would lose, and does nothing if declined", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  await t.command("pause", { choose: "Keep scanning" });
  assert.match(t.notices[0].text, /1 agent\(s\) are still running/);
  assert.match(t.notices[0].text, /throws away their work and the tokens/);
  assert.match(t.notices[0].text, /research:core \(23 min\)/);
  assert.match(t.notices[0].text, /Do not change the code/);
  assert.equal(t.notices[0].options.length, 3);
  assert.deepEqual(t.log, []);
});

test("pause without a UI warns and waits for an explicit choice", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  await t.command("pause");
  assert.match(t.notices[0].text, /throws away their work[\s\S]*pause finish or \/pi-security-pause now/);
  assert.deepEqual(t.log, []);
});

test("pause saves finished answers only, and resume launches with them", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  t.settle("wf", "inventory-1", { ok: true, structuredOutput: { components: [] } });
  t.settle("wf", "dead-1", { ok: false, output: "Subagent stopped." });
  await t.command("pause", { choose: "Pause now" });
  assert.match(t.log[0].message.content, /only the user's \/pi-security-resume/);
  assert.match(t.notices.at(-1).text, /paused; 1 finished agent\(s\) kept/);

  await t.command("resume", { cwd: t.repo });
  assert.deepEqual(spawned(t), { ...t.args, resume: 1 });
  assert.deepEqual(replayOf(t.tracker.resolveScan(SOURCE, spawned(t)).script), { "inventory-1": { components: [] } });
  assert.match(t.log.at(-1).message.content, /scan-codebase\.md/);
});

test("a second pause keeps the first one's answers", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  t.settle("wf", "a", { ok: true, structuredOutput: { n: 1 } });
  await t.command("pause", { args: "now" });
  t.launch("wf2", { ...t.args, resume: 1 });
  t.settle("wf2", "b", { ok: true, structuredOutput: { n: 2 } });
  await t.command("pause", { args: "now" });
  const { script } = t.tracker.resolveScan(SOURCE, { ...t.args, resume: 2 });
  assert.deepEqual(replayOf(script), { a: { n: 1 }, b: { n: 2 } });
});

test("pause keeps answers from before an auto-resume", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  t.settle("wf", "a", { ok: true, structuredOutput: { n: 1 } });
  t.setState("wf", "stopped");
  t.launch("wf2", t.args, { reusedFrom: "wf" });
  await t.command("pause", { args: "now" });
  assert.deepEqual(replayOf(t.tracker.resolveScan(SOURCE, { ...t.args, resume: 1 }).script), { a: { n: 1 } });
});

test("pause can let the running agents finish first", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  await t.command("pause", { choose: "Let the running" });
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.deepEqual(t.log, [], "nothing stops while the agent is still running");
  t.settle("wf", "late", { ok: true, structuredOutput: { n: 1 } });
  t.setState("busy", "complete");
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.match(t.notices.at(-1).text, /1 finished agent\(s\) kept/);
});

for (const [name, change] of [
  ["an edited file", (t) => writeFileSync(join(t.repo, "a.js"), "two")],
  ["a new untracked file", (t) => writeFileSync(join(t.repo, "b.js"), "new")],
  ["a new commit", (t) => t.git("commit", "-qm", "two", "--allow-empty")],
]) {
  test(`resume refuses after ${name}`, async () => {
    const t = setupScan();
    t.launch("wf", t.args);
    await t.command("pause", { args: "now" });
    change(t);
    await t.command("resume", { cwd: t.repo });
    assert.equal(t.notices.at(-1).level, "error");
    assert.match(t.notices.at(-1).text, /cannot resume/);
    assert.equal(spawned(t), undefined);
  });
}

test("a cancelled scan cannot be resumed", async () => {
  const t = setupScan();
  t.launch("wf", t.args);
  await t.command("pause", { args: "now" });
  t.launch("wf2", { ...t.args, resume: 1 });
  await t.command("stop");
  await t.command("resume", { cwd: t.repo });
  assert.match(t.notices.at(-1).text, /No paused security scan/);
});

test("a paused scan's record goes when its report directory does", async () => {
  const t = setupScan();
  const records = () => readdirSync(join(process.env.HOME, ".pi", "pi-security-paused")).length;
  t.launch("wf", t.args);
  await t.command("pause", { args: "now" });
  const before = records();
  rmSync(t.args.runDir, { recursive: true });
  await t.command("resume", { cwd: t.repo });
  assert.equal(records(), before - 1);
  assert.ok(existsSync(t.repo));
});

// --- deleting a cancelled scan's files ---------------------------------------

const WF = "11111111-1111-4111-8111-111111111111";
const AGENT = "22222222-2222-4222-8222-222222222222";
const OTHER = "33333333-3333-4333-8333-333333333333";

// A cancellable scan with a report folder and one agent's files, beside files
// of another run that must survive.
function setupLeftovers() {
  const t = setup({ onStop: () => null });
  const top = mkdtempSync(join(tmpdir(), "leftovers-"));
  const report = join(top, "repo", "PI-SECURITY-20270101-000000");
  const runDir = join(report, ".pi-security-analysis-run");
  const artifactsDir = join(top, "artifacts");
  const runsDir = join(top, "async-subagent-runs");
  const file = (...parts) => {
    mkdirSync(join(...parts.slice(0, -1)), { recursive: true });
    writeFileSync(join(...parts), "x");
    return join(...parts);
  };
  const status = (id, value) => writeFileSync(file(runsDir, id, "status.json"), JSON.stringify(value));
  file(report, ".gitignore");
  const mine = [
    file(runDir, "scan-meta.json"),
    file(artifactsDir, `${AGENT}_scan-researcher_output.md`),
    file(top, "session", AGENT, "session.jsonl"),
    file(top, "async-subagent-launches", WF, "launch.json"),
  ];
  const others = [file(artifactsDir, `${OTHER}_scout_output.md`), file(top, "session", OTHER, "session.jsonl"), file(runsDir, OTHER, "status.json")];
  const args = { scanRoot: join(top, "repo"), runDir, mode: "scan" };
  const { script } = t.tracker.resolveScan(SOURCE, args);
  const agent = { artifactsDir, sessionDir: join(top, "session", AGENT, `async-${AGENT}`) };
  status(AGENT, { state: "running", ...agent });
  const workflow = { resource: { name: SCAN }, scriptDigest: createHash("sha256").update(script).digest("hex") };
  status(WF, { state: "running", workflow, steps: [{ runId: AGENT, status: "running" }] });
  t.events.on("subagents:rpc:v1:request", () => {
    status(AGENT, { state: "stopped", ...agent });
    status(WF, { state: "stopped", workflow, steps: [{ runId: AGENT, status: "stopped" }] });
  });
  t.events.emit("subagent:async-started", { id: WF, asyncDir: join(runsDir, WF), mode: "workflow" });
  mine.push(join(runsDir, WF), join(runsDir, AGENT));
  const left = (paths) => paths.filter((path) => existsSync(path));
  return { ...t, file, left, mine, others, report, repo: args.scanRoot, setAgent: (extra) => status(AGENT, { state: "stopped", ...agent, ...extra }) };
}

test("stop offers to delete the files, and deletes only the scan's own", async () => {
  const t = setupLeftovers();
  await t.command("stop", { choose: "Delete" });
  const asked = t.notices.find((notice) => notice.options);
  assert.match(asked.text, /PI-SECURITY-20270101-000000, which has working files but no report/);
  assert.match(asked.options[0], /^Keep/);
  assert.deepEqual(t.left([...t.mine, t.report]), []);
  assert.deepEqual(t.left(t.others), t.others);
});

test("files are kept unless deletion is chosen, and clean deletes them later", async () => {
  const t = setupLeftovers();
  await t.command("stop", { choose: "no such option: the dialog was dismissed" });
  assert.deepEqual(t.left(t.mine), t.mine);
  await t.command("clean", { cwd: t.repo });
  assert.deepEqual(t.left(t.mine), t.mine, "without a UI, clean must be told yes");
  await t.command("clean", { cwd: t.repo, args: "yes" });
  assert.deepEqual(t.left(t.mine), []);
  await t.command("clean", { cwd: t.repo });
  assert.match(t.notices.at(-1).text, /No cancelled security scan/);
});

test("a folder with a file the scan did not write is kept", async () => {
  const t = setupLeftovers();
  const note = t.file(t.report, "my-notes.txt");
  await t.command("stop", { choose: "Delete" });
  assert.ok(existsSync(note));
  assert.match(t.notices.at(-1).text, /except: kept the report folder: .*my-notes\.txt/);
});

test("a run record pi-subagents has not closed is kept", async () => {
  const t = setupLeftovers();
  await t.command("stop");
  t.setAgent({ pid: process.pid, processTerminal: { state: "pending" } });
  await t.command("clean", { cwd: t.repo, args: "yes" });
  assert.equal(t.left(t.mine).length, 1);
  assert.match(t.notices.at(-1).text, /not closed yet/);
});

test("run records stay until pi-subagents has stopped polling them", async () => {
  const t = setupLeftovers();
  await t.command("stop");
  t.setAgent({}); // changed just now
  const done = t.command("clean", { cwd: t.repo, args: "yes" });
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(t.left(t.mine).length, 3, "both run records and the launch record");
  await done;
  assert.deepEqual(t.left(t.mine), []);
});
