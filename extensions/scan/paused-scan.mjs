// What a paused scan leaves behind: its settings and the answers its finished
// agents gave, keyed by the agent keys workflows/scan.js builds from each
// agent's exact task.
//
// Records live under ~/.pi, never in the scanned repository: a repository
// could otherwise ship a "paused scan" whose answers say there is nothing to
// find. pi-subagents' own copy is in the temp directory, which a reboot clears.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

const RECORD_VERSION = 1;
const RECORD_NAME = /^([0-9a-f]{64})\.(\d+)\.json$/;
const MAX_REUSE_LINKS = 16;

export function sha256(data) {
  return createHash("sha256").update(data).digest("hex");
}

function storeDir() {
  return join(homedir(), ".pi", "pi-security-paused");
}

function recordPath(runDir, pause) {
  return join(storeDir(), `${sha256(resolve(runDir))}.${pause}.json`);
}

export function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

// The scanned code's exact state: the commit, plus every uncommitted change
// and untracked file. null when git cannot say.
export function codeState(scanRoot) {
  const git = (...args) =>
    execFileSync("git", ["-C", scanRoot, "-c", "core.fsmonitor=false", ...args], {
      env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" },
      maxBuffer: 1024 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"],
    });
  try {
    const commit = git("rev-parse", "HEAD").toString().trim();
    const hash = createHash("sha256").update(git("diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv"));
    for (const name of git("ls-files", "--others", "--exclude-standard", "-z").toString().split("\0").filter(Boolean)) {
      const path = join(scanRoot, name);
      const stat = lstatSync(path);
      const content = stat.isSymbolicLink() ? readlinkSync(path) : stat.isFile() ? readFileSync(path) : "";
      hash.update(JSON.stringify([name, sha256(content)]));
    }
    return { commit, changes: hash.digest("hex") };
  } catch {
    return null;
  }
}

// The workflow run's directory, then those of the runs it was auto-resumed from.
export function runChain(asyncDir) {
  const dirs = [asyncDir];
  while (dirs.length < MAX_REUSE_LINKS) {
    const earlier = readJson(join(dirs.at(-1), "status.json"))?.workflow?.reusedFrom;
    if (typeof earlier !== "string" || !/^[\w-]+$/.test(earlier)) break;
    dirs.push(join(dirname(asyncDir), earlier));
  }
  return dirs;
}

// The answers of a workflow's successful agents, by agent key, from
// pi-subagents' journals. A key names one exact task, so any run's answer
// serves.
export function finishedAnswers(asyncDir) {
  const answers = {};
  for (const dir of runChain(asyncDir)) {
    let text = "";
    try {
      text = readFileSync(join(dir, "workflow-children.jsonl"), "utf8");
    } catch {
      // No agent of this run has settled.
    }
    for (const line of text.split("\n")) {
      let record;
      try {
        record = JSON.parse(line);
      } catch {
        continue; // blank, or cut short by a crash
      }
      const answer = record?.type === "settle" && record.result?.ok === true ? record.result.structuredOutput : undefined;
      if (answer && typeof answer === "object") answers[record.key] ??= answer;
    }
  }
  return answers;
}

// The saved record for one pause of a run directory; null when there is none.
export function readPaused(runDir, pause) {
  const record = readJson(recordPath(runDir, pause));
  return record?.version === RECORD_VERSION && record.args?.runDir === runDir ? record : null;
}

// Every run directory's newest record. Records whose run directory is gone
// (its report was delivered, or the user deleted it) are removed on the way.
export function listPaused() {
  let names;
  try {
    names = readdirSync(storeDir());
  } catch {
    return [];
  }
  const newest = new Map();
  for (const name of names) {
    if (!RECORD_NAME.test(name)) continue;
    const record = readJson(join(storeDir(), name));
    if (record?.version !== RECORD_VERSION || typeof record.args?.runDir !== "string") continue;
    if (!existsSync(record.args.runDir)) {
      rmSync(join(storeDir(), name), { force: true });
    } else if (!(newest.get(record.args.runDir)?.pause > record.pause)) {
      newest.set(record.args.runDir, record);
    }
  }
  return [...newest.values()].sort((a, b) => b.pausedAt - a.pausedAt);
}

// Save one more pause of a scan. A resumed scan's own journal lacks the
// answers it was resumed with, so those are carried over, as are its earlier
// runs, whose leftovers a cancel may be asked to delete.
export function savePaused({ args, answers, code, runs, workflowDigest }) {
  const { resume, ...settings } = args;
  const earlier = resume ? readPaused(args.runDir, resume) : undefined;
  const pause = (listPaused().find((record) => record.args.runDir === args.runDir)?.pause ?? 0) + 1;
  const record = {
    version: RECORD_VERSION,
    pause,
    pausedAt: Date.now(),
    args: settings,
    code,
    workflowDigest,
    answers: { ...earlier?.answers, ...answers },
    runs: [...(earlier?.runs ?? []), ...runs],
  };
  mkdirSync(storeDir(), { recursive: true, mode: 0o700 });
  writeFileSync(recordPath(args.runDir, pause), JSON.stringify(record), { mode: 0o600, flag: "wx" });
  return record;
}

// Forget every pause of a run directory: a cancelled scan must not come back.
export function discardPaused(runDir) {
  const prefix = sha256(resolve(runDir)) + ".";
  let names = [];
  try {
    names = readdirSync(storeDir());
  } catch {
    // Nothing was ever paused.
  }
  for (const name of names) {
    if (name.startsWith(prefix) && RECORD_NAME.test(name)) rmSync(join(storeDir(), name), { force: true });
  }
}
