// What a cancelled scan leaves on disk, and deleting it when the user asks.
//
// Leftovers are the report folder (working files, no report), each agent's
// transcript and output files, and pi-subagents' temporary run records. Only
// paths that carry the scan's own names are ever deleted: a run's UUID, or a
// PI-SECURITY-<time> folder holding nothing but the scan's working files.

import { existsSync, lstatSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { readJson, runChain, sha256 } from "./paused-scan.mjs";

const RUN_ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const REPORT_DIR = /^PI-SECURITY-\d{8}-\d{6}$/;
const RUN_DIR = ".pi-security-analysis-run";

function storeDir() {
  return join(homedir(), ".pi", "pi-security-cancelled");
}

function recordPath(runDir) {
  return join(storeDir(), `${sha256(runDir)}.json`);
}

function list(dir) {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

// The workflow's runs and their agents, with where each keeps its files.
// Read while pi-subagents' records exist; they do not outlive a reboot.
export function scanRuns(asyncDir) {
  const runs = [];
  for (const dir of runChain(asyncDir)) {
    runs.push({ id: basename(dir), asyncDir: dir });
    for (const step of readJson(join(dir, "status.json"))?.steps ?? []) {
      if (typeof step?.runId !== "string") continue;
      const childDir = join(dirname(dir), step.runId);
      const child = readJson(join(childDir, "status.json"));
      runs.push({ id: step.runId, asyncDir: childDir, artifactsDir: child?.artifactsDir, sessionDir: child?.sessionDir });
    }
  }
  return [...new Map(runs.map((run) => [run.id, run])).values()].filter((run) => RUN_ID.test(run.id));
}

// The report folder when it is the scan's to delete, else why it is not.
function reportFolder(runDir) {
  const dir = dirname(runDir);
  if (basename(runDir) !== RUN_DIR || !REPORT_DIR.test(basename(dir)) || !existsSync(dir)) return {};
  if (lstatSync(dir).isSymbolicLink()) return { kept: `${dir} is a link` };
  const others = list(dir).filter((name) => name !== RUN_DIR && name !== ".gitignore");
  if (others.length > 0) return { kept: `${dir} also holds ${others.slice(0, 5).join(", ")}${others.length > 5 ? ", ..." : ""}` };
  return { dir };
}

function transcripts({ id, artifactsDir, sessionDir }) {
  const paths = [];
  if (typeof artifactsDir === "string") {
    paths.push(...list(artifactsDir).filter((name) => name.startsWith(`${id}_`)).map((name) => join(artifactsDir, name)));
    paths.push(join(artifactsDir, "outputs", id));
  }
  // pi-subagents nests it: <session>/<run id>/async-<run id>.
  if (typeof sessionDir === "string") paths.push(...[sessionDir, dirname(sessionDir)].filter((dir) => basename(dir) === id));
  return paths.filter((path) => existsSync(path));
}

function runRecords({ id, asyncDir }) {
  const runsDir = dirname(asyncDir);
  if (basename(runsDir) !== "async-subagent-runs" || basename(asyncDir) !== id) return [];
  const root = dirname(runsDir);
  const events = join(root, "nested-subagent-events");
  return [
    asyncDir,
    join(root, "async-subagent-launches", id),
    join(root, "async-subagent-results", "output-archives", `${id}.json`),
    join(root, "nested-subagent-runs", id),
    ...list(events).filter((name) => name.startsWith(`${id}-`)).map((name) => join(events, name)),
  ].filter((path) => existsSync(path));
}

function sizeOf(path) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat) return 0;
  if (!stat.isDirectory()) return stat.size;
  return list(path).reduce((sum, name) => sum + sizeOf(join(path, name)), 0);
}

// What is there to delete right now.
export function findLeftovers({ runDir, runs }) {
  const report = reportFolder(runDir);
  const files = runs.flatMap(transcripts);
  const records = runs.flatMap(runRecords);
  const paths = [...(report.dir ? [report.dir] : []), ...files, ...records];
  return {
    kept: report.kept,
    reportDir: report.dir,
    agents: runs.filter((run) => transcripts(run).length > 0).length,
    empty: paths.length === 0,
    bytes: paths.reduce((sum, path) => sum + sizeOf(path), 0),
  };
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}

// pi-subagents polls a finished run for another 10 seconds, and writes a
// record that vanishes meanwhile back as a "failed" run. So a record may go
// only once its process is gone and it has not changed for `quietMs`.
function settling({ asyncDir }, quietMs) {
  const path = join(asyncDir, "status.json");
  const changed = statSync(path, { throwIfNoEntry: false })?.mtimeMs;
  if (changed === undefined) return false;
  const status = readJson(path);
  if (status?.processTerminal?.state === "pending" && Number.isInteger(status.pid) && alive(status.pid)) return true;
  return Date.now() - changed < quietMs;
}

function remove(paths, problems) {
  for (const path of paths) {
    try {
      rmSync(path, { recursive: true, force: true });
    } catch (error) {
      problems.push(`could not delete ${path}: ${error.message}`);
    }
  }
}

// Delete a cancelled scan's leftovers: its files at once, the run records when
// pi-subagents is done with them. Resolves to what could not be deleted.
export async function deleteLeftovers({ runDir, runs }, { settleMs, pollMs, quietMs }) {
  const problems = [];
  const report = reportFolder(runDir);
  if (report.kept) problems.push(`kept the report folder: ${report.kept}`);
  // The transcripts' places are in `runs`, not read back from the records.
  remove([...(report.dir ? [report.dir] : []), ...runs.flatMap(transcripts)], problems);
  const deadline = Date.now() + quietMs + settleMs;
  const unsettled = () => runs.filter((run) => settling(run, quietMs));
  while (unsettled().length > 0 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, pollMs));
  const open = unsettled();
  if (open.length > 0) problems.push(`kept the run records of ${open.length} agent(s) that pi-subagents has not closed yet`);
  remove(runs.filter((run) => !open.includes(run)).flatMap(runRecords), problems);
  if (problems.length === 0) rmSync(recordPath(runDir), { force: true });
  return problems;
}

// Remember a cancelled scan, so its leftovers can still be deleted later.
export function saveCancelled(scan) {
  mkdirSync(storeDir(), { recursive: true, mode: 0o700 });
  writeFileSync(recordPath(scan.runDir), JSON.stringify(scan), { mode: 0o600 });
}

// Cancelled scans that still have leftovers; records of the others are dropped.
export function listCancelled() {
  const scans = [];
  for (const name of list(storeDir())) {
    const path = join(storeDir(), name);
    const scan = readJson(path);
    if (typeof scan?.runDir !== "string" || !Array.isArray(scan.runs)) continue;
    if (findLeftovers(scan).empty) rmSync(path, { force: true });
    else scans.push(scan);
  }
  return scans;
}
