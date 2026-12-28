import extension from "../extensions/pi-security-analysis.mjs";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";

test("registers the scan workflow on session_start", async () => {
  const handlers = {};
  const pi = {
    registerTool: () => {},
    registerCommand: () => {},
    events: { on: () => () => {}, emit: () => {} },
    on: (event, handler) => {
      handlers[event] = handler;
    },
  };

  extension(pi);

  const ctx = {
    mode: "print",
    sessionManager: { getSessionId: () => "test-session-id" },
    ui: { notify: () => {} },
  };

  await handlers.session_start({}, ctx);

  const reg = globalThis[Symbol.for("pi-subagents.workflow-resources.v1")]?.bySession?.get("test-session-id");
  assert.ok(reg, "the pi-security-analysis.scan workflow is not registered for the session");
  assert.ok(reg.has("pi-security-analysis.scan"), "registry has no pi-security-analysis.scan entry");
  const expectedScript = readFileSync(new URL("../workflows/scan.js", import.meta.url), "utf8");
  // resolve() bakes the caller's args into the script as a piSecurityScanArgs
  // literal (named-resource launches never receive args through the runner)
  // followed by the workflows/scan.js source.
  const resolved = reg.get("pi-security-analysis.scan").resolve({});
  assert.equal(typeof resolved.script, "string");
  assert.ok(
    resolved.script.startsWith("const piSecurityScanArgs = {};"),
    "resolve() did not prepend the baked-args literal",
  );
  assert.ok(
    resolved.script.endsWith(expectedScript),
    "resolve() did not embed the workflows/scan.js script",
  );
});

test("resolve() bakes the caller's args into the script", async () => {
  const handlers = {};
  const pi = {
    registerTool: () => {},
    registerCommand: () => {},
    events: { on: () => () => {}, emit: () => {} },
    on: (event, handler) => {
      handlers[event] = handler;
    },
  };

  extension(pi);

  const ctx = {
    mode: "print",
    sessionManager: { getSessionId: () => "test-session-id-args" },
    ui: { notify: () => {} },
  };

  await handlers.session_start({}, ctx);

  const reg = globalThis[Symbol.for("pi-subagents.workflow-resources.v1")]?.bySession?.get("test-session-id-args");
  const resolved = reg.get("pi-security-analysis.scan").resolve({ effort: "low", scanRoot: "/tmp/x" });
  assert.ok(
    resolved.script.startsWith('const piSecurityScanArgs = {"effort":"low","scanRoot":"/tmp/x"};'),
    "resolve() did not bake the args literal into the script",
  );
});