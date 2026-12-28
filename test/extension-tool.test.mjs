// Unit tests for extensions/pi-security-analysis.mjs beyond the metrics
// engine: the ask_user tool's execute(), the session_start lifecycle
// (re-registration, cross-instance tolerance, shutdown dispose) and the
// python3 preflight paths in print mode.
//
// Load the extension with a mock ExtensionAPI ({registerTool, on}); no real
// pi runtime and no model are needed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const EXT = join(REPO, "extensions", "pi-security-analysis.mjs");

let instanceCount = 0;

// Load a fresh extension instance; returns the mock API state: registered
// tools, event handlers, and a way to fire session_start.
async function loadInstance(sessionId) {
  instanceCount += 1;
  const mod = await import(`${pathToFileURL(EXT).href}?tool-instance=${instanceCount}`);
  const tools = {};
  const handlers = {};
  mod.default({
    registerCommand: () => {},
    events: { on: () => () => {}, emit: () => {} },
    registerTool: (def) => {
      tools[def.name] = def;
    },
    on: (event, handler) => {
      handlers[event] = handler;
    },
  });
  const ctx = {
    mode: "tui",
    sessionManager: { getSessionId: () => sessionId ?? `tool-test-${instanceCount}` },
    ui: { notify: () => {} },
  };
  return { tools, handlers, ctx, sessionId };
}

// --- ask_user.execute ----------------------------------------------------

function uiCtx(overrides = {}) {
  return { hasUI: true, ui: { confirm: async () => true, select: async () => null }, ...overrides };
}

test("ask_user registers with the expected shape", async () => {
  const { tools } = await loadInstance();
  const def = tools.ask_user;
  assert.ok(def, "ask_user tool is not registered");
  assert.equal(def.label, "Ask user");
  assert.deepEqual(def.parameters.required, ["question", "kind"]);
});

test("ask_user confirm with a UI answers Yes/No", async () => {
  const { tools } = await loadInstance();
  const ask = tools.ask_user.execute;
  const yes = await ask("t1", { question: "Apply?", kind: "confirm", default: true }, null, null, uiCtx());
  assert.match(yes.content[0].text, /answered: Yes/);
  const noCtx = uiCtx({ ui: { confirm: async () => false, select: async () => null } });
  const no = await ask("t2", { question: "Apply?", kind: "confirm" }, null, null, noCtx);
  assert.match(no.content[0].text, /answered: No/);
});

test("ask_user menu with a UI returns the choice or the cancel", async () => {
  const { tools } = await loadInstance();
  const ask = tools.ask_user.execute;
  const params = { question: "Pick one", kind: "menu", options: ["alpha", "beta"] };
  const chosen = await ask("t1", params, null, null, uiCtx({ ui: { confirm: async () => false, select: async () => "beta" } }));
  assert.match(chosen.content[0].text, /chose: beta/);
  const cancelled = await ask("t2", params, null, null, uiCtx()); // select resolves null
  assert.match(cancelled.content[0].text, /cancelled/);
});

test("ask_user menu with no options falls back to a plain-text prompt", async () => {
  const { tools } = await loadInstance();
  const res = await tools.ask_user.execute(
    "t",
    { question: "What now?", kind: "menu", options: [] },
    null,
    null,
    uiCtx(),
  );
  assert.match(res.content[0].text, /no options/i);
  assert.match(res.content[0].text, /What now\?/);
});

test("ask_user without a UI poses a numbered menu in plain text", async () => {
  const { tools } = await loadInstance();
  const res = await tools.ask_user.execute(
    "t",
    { question: "Pick one", kind: "menu", options: ["alpha", "beta"] },
    null,
    null,
    { hasUI: false },
  );
  const text = res.content[0].text;
  assert.match(text, /No interactive UI/);
  assert.match(text, /1\) alpha/);
  assert.match(text, /2\) beta/);
  assert.match(text, /Reply with the number/);
});

test("ask_user without a UI poses a confirm with its default", async () => {
  const { tools } = await loadInstance();
  const res = await tools.ask_user.execute(
    "t",
    { question: "Apply?", kind: "confirm", default: true },
    null,
    null,
    undefined, // no ctx at all
  );
  const text = res.content[0].text;
  assert.match(text, /No interactive UI/);
  assert.match(text, /Reply Yes or No; default: Yes/);
});

// --- session_start lifecycle ---------------------------------------------

function registryFor(sessionId) {
  return globalThis[Symbol.for("pi-subagents.workflow-resources.v1")]?.bySession?.get(sessionId);
}

test("session_start registers the workflow; a second run re-registers cleanly", async () => {
  const { handlers, ctx, sessionId } = await loadInstance("lifecycle-restart");
  await handlers.session_start({}, ctx);
  let reg = registryFor(sessionId);
  assert.ok(reg?.has("pi-security-analysis.scan"), "first session_start did not register the workflow");
  // Resume/fork/reload re-runs session_start on the same instance: the prior
  // registration is disposed first, so this must not throw.
  await handlers.session_start({}, ctx);
  reg = registryFor(sessionId);
  assert.ok(reg?.has("pi-security-analysis.scan"), "re-registration after dispose failed");
});

test("a second extension instance tolerates an already-registered workflow", async () => {
  const first = await loadInstance("lifecycle-dual");
  await first.handlers.session_start({}, first.ctx);
  // A fresh module instance (cache-busting import) shares the session but not
  // the registration handle; the real registry throws "already registered",
  // which the extension must swallow rather than crash the session.
  const second = await loadInstance("lifecycle-dual");
  await second.handlers.session_start({}, second.ctx);
  const reg = registryFor("lifecycle-dual");
  assert.ok(reg?.has("pi-security-analysis.scan"), "workflow missing after dual load");
});

test("session_shutdown disposes the registration and a later start works", async () => {
  const { handlers, ctx, sessionId } = await loadInstance("lifecycle-shutdown");
  await handlers.session_start({}, ctx);
  assert.ok(registryFor(sessionId)?.has("pi-security-analysis.scan"));
  handlers.session_shutdown({}, ctx);
  assert.ok(!registryFor(sessionId)?.has("pi-security-analysis.scan"), "registration survived shutdown");
  await handlers.session_start({}, ctx);
  assert.ok(registryFor(sessionId)?.has("pi-security-analysis.scan"), "restart after shutdown failed");
});

// --- python3 preflight (print mode) ---------------------------------------

function fakePython3(body) {
  const dir = mkdtempSync(join(tmpdir(), "pi-sec-fakepy-"));
  const path = join(dir, "python3");
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
  return dir;
}

// Run session_start in print mode with a controlled PATH, in a child process
// whose stdout is captured. (In-process stdout patching desynchronizes the
// node:test reporter under `node --test`; a child process is also closer to
// how the extension really runs.)
function printSessionStart(pathDir) {
  const script = `
    import { pathToFileURL } from "node:url";
    const mod = await import(pathToFileURL(process.env.PI_EXT_PATH).href);
    const handlers = {};
    mod.default({ registerTool: () => {}, registerCommand: () => {}, events: { on: () => () => {}, emit: () => {} }, on: (event, handler) => { handlers[event] = handler; } });
    await handlers.session_start({}, {
      mode: "print",
      sessionManager: { getSessionId: () => "preflight-child" },
      ui: { notify: () => {} },
    });
  `;
  return execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    env: { ...process.env, PATH: pathDir, PI_EXT_PATH: EXT },
    encoding: "utf8",
    timeout: 30000,
  });
}

test("preflight warns on an old python3 and shows the banner in print mode", async () => {
  const out = printSessionStart(fakePython3('echo "Python 3.8.10"'));
  assert.match(out, /Launching Pi Security/);
  assert.match(out, /python3 3\.9 or newer/);
});

test("preflight is silent on a healthy python3", async () => {
  const out = printSessionStart(fakePython3('echo "Python 3.12.1"'));
  assert.match(out, /Launching Pi Security/);
  assert.doesNotMatch(out, /3\.9 or newer|could not run one/);
});

test("preflight warns when python3 is missing", async () => {
  const empty = mkdtempSync(join(tmpdir(), "pi-sec-nopy-"));
  const out = printSessionStart(empty);
  assert.match(out, /could not run one/);
});