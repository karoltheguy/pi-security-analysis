// The commands that control a running scan as a whole: /pi-security-stop,
// /pi-security-pause, /pi-security-resume and /pi-security-clean.
//
// A scan is a pi-subagents async workflow, so three things keep it alive when
// a user tries to stop it by hand: Esc ends only the parent turn; stopping one
// child just makes the workflow move on to its next agent; and quitting or
// reloading Pi marks the workflow "interrupted", which pi-subagents
// auto-resumes under a new run id. Stopping the workflow run itself avoids all
// three: it launches nothing more, takes its children with it, and is not
// eligible for auto-resume.
//
// For the same reason pi-subagents will not continue a stopped workflow, so a
// pause saves the finished agents' answers itself (see paused-scan.mjs) and a
// resume launches a new workflow that is given them.

import { randomUUID } from "node:crypto";
import { accessSync, constants, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { codeState, discardPaused, finishedAnswers, listPaused, readPaused, savePaused, sha256 } from "./paused-scan.mjs";
import { deleteLeftovers, findLeftovers, listCancelled, saveCancelled, scanRuns } from "./scan-leftovers.mjs";

export const SCAN_RESOURCE = "pi-security-analysis.scan";
const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const STARTED_EVENT = "subagent:async-started";
const RPC_REQUEST = "subagents:rpc:v1:request";
const RPC_REPLY = "subagents:rpc:v1:reply:";
const LIVE = new Set(["running", "queued", "pending"]);

// The run's status.json; null when it is missing or unreadable.
function readStatus(asyncDir) {
  try {
    return JSON.parse(readFileSync(join(asyncDir, "status.json"), "utf8"));
  } catch {
    return null;
  }
}

function isLive(asyncDir) {
  return LIVE.has(readStatus(asyncDir)?.state);
}

// The run ids of a workflow's children that are still live.
function liveChildren(asyncDir) {
  const steps = readStatus(asyncDir)?.steps ?? [];
  const ids = new Set(steps.map((step) => step?.runId).filter((id) => typeof id === "string" && id));
  return [...ids].filter((id) => isLive(join(dirname(asyncDir), id)));
}

// One pi-subagents RPC call; resolves to null on success, else to the reason.
function request(events, method, params, timeoutMs) {
  return new Promise((resolve) => {
    const requestId = randomUUID();
    let timer;
    const unsubscribe = events.on(RPC_REPLY + requestId, (reply) => {
      clearTimeout(timer);
      unsubscribe();
      resolve(reply?.success ? null : String(reply?.error?.message ?? `the ${method} request was refused`));
    });
    timer = setTimeout(() => {
      unsubscribe();
      resolve(`pi-subagents did not answer the ${method} request`);
    }, timeoutMs);
    events.emit(RPC_REQUEST, { version: 1, requestId, method, params });
  });
}

// Poll until done() holds; false when it still does not at the deadline.
async function settles(done, { settleMs, pollMs }) {
  const deadline = Date.now() + settleMs;
  while (!done()) {
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, pollMs));
  }
  return true;
}

// Stop one scan and whatever children outlive it. Resolves to the problems
// that remain, none when the workflow and every child have ended.
async function stopScan(events, id, asyncDir, timing) {
  const ended = () => !isLive(asyncDir) && liveChildren(asyncDir).length === 0;
  const errors = [];
  if (isLive(asyncDir)) errors.push(await request(events, "stop", { id }, timing.replyMs));
  if (!(await settles(ended, timing))) {
    for (const child of liveChildren(asyncDir)) {
      errors.push(await request(events, "stop", { id: child }, timing.replyMs));
    }
    await settles(ended, timing);
  }
  if (ended()) return [];
  const live = [isLive(asyncDir) ? id : null, ...liveChildren(asyncDir)].filter(Boolean);
  return [`still running: ${live.join(", ")}`, ...errors.filter(Boolean)];
}

function minutes(ms) {
  return ms < 60000 ? "under a minute" : `${Math.round(ms / 60000)} min`;
}

// What pausing right now would throw away: the agents still running.
function runningAgents(asyncDir) {
  return (readStatus(asyncDir)?.steps ?? [])
    .filter((step) => LIVE.has(step?.status))
    .map((step) => ({ id: step.runId, name: step.label ?? step.workflowKey, ms: Date.now() - (step.startedAt ?? Date.now()) }));
}

const PAUSE_FINISH = "Let the running agents finish first, then pause";
const PAUSE_NOW = "Pause now and lose the running agents' work";
const PAUSE_NO = "Keep scanning";

// The warning every pause starts with.
function pauseWarning(running) {
  const lost =
    running.length === 0
      ? "No agent is running, so no work is lost."
      : `${running.length} agent(s) are still running. Pausing now throws away their work and the tokens they have used; they start over on resume:\n` +
        running.map((agent) => `  - ${agent.name} (${minutes(agent.ms)})`).join("\n");
  return `Pause the security scan?\n\n${lost}\n\nFinished agents are kept. Do not change the code while the scan is paused: it can only resume on exactly the same code.`;
}

const KEEP_FILES = "Keep them, so I can look first";
const DELETE_FILES = "Delete them for good";

function leftoversText({ agents, bytes, kept, reportDir }) {
  const size = bytes < 1e6 ? `${Math.ceil(bytes / 1e3)} kB` : `${(bytes / 1e6).toFixed(1)} MB`;
  return [
    `The cancelled scan left ${size} of files:`,
    ...(reportDir ? [`  - its folder ${reportDir}, which has working files but no report`] : []),
    `  - the transcripts and outputs of ${agents} agent(s), and their run records`,
    ...(kept ? [`Not included: ${kept}.`] : []),
  ].join("\n");
}

// Whether `cwd` is in the tree a scan covered.
function covers(scanRoot, cwd) {
  return !relative(scanRoot, cwd).startsWith("..");
}

// Why a paused scan may not continue; null when it may.
function resumeRefusal(record, workflowDigest) {
  if (record.workflowDigest !== workflowDigest) return "Pi Security was updated since the scan was paused";
  const now = codeState(record.args.scanRoot);
  if (now === null) return "git cannot tell whether the code is unchanged";
  if (now.commit !== record.code.commit) return `the repository is at another commit (${now.commit.slice(0, 12)}, was ${record.code.commit.slice(0, 12)})`;
  if (now.changes !== record.code.changes) return "uncommitted changes or untracked files differ from when it was paused";
  return null;
}

// Register the commands. Returns { resolveScan, track, untrack }. Tracking
// follows the extension's session lifecycle, and starts here so no early
// launch is missed.
export function registerScanControl(pi, { settleMs = 10000, pollMs = 200, replyMs = 5000, launchMs = 30000, quietMs = 15000 } = {}) {
  const timing = { settleMs, pollMs, replyMs, quietMs };
  const launches = new Map(); // digest of a resolved script -> the scan's args
  const scans = new Map(); // workflow run id -> { dir, args }
  const pausing = new Map(); // workflow run id -> the pause waiting on its agents
  let workflowDigest;
  let unsubscribe;

  // The script for one launch. Named launches never receive args through the
  // runner, so they are baked in, with a resumed scan's saved answers.
  // The same args must give the same script: pi-subagents' auto-resume
  // resolves again and refuses a script that differs.
  function resolveScan(source, args) {
    workflowDigest = sha256(source);
    let replay = "";
    if (args?.resume !== undefined) {
      const record = readPaused(args.runDir, args.resume);
      if (record === null) return { error: "the paused scan's saved answers were not found" };
      replay = `const piSecurityScanReplay = ${JSON.stringify(record.answers)};\n`;
    }
    const script = `const piSecurityScanArgs = ${JSON.stringify(args ?? {})};\n${replay}${source}`;
    launches.set(sha256(script), args);
    return { script };
  }

  function track() {
    // An auto-resumed scan announces itself here too, under its new run id.
    unsubscribe ??= pi.events.on(STARTED_EVENT, (run) => {
      if (run?.mode !== "workflow" || typeof run.id !== "string" || typeof run.asyncDir !== "string") return;
      const workflow = readStatus(run.asyncDir)?.workflow;
      if (workflow?.resource?.name === SCAN_RESOURCE) scans.set(run.id, { dir: run.asyncDir, args: launches.get(workflow.scriptDigest) });
    });
  }

  function untrack() {
    unsubscribe?.();
    unsubscribe = undefined;
    scans.clear();
    pausing.clear();
  }

  function activeScans() {
    return [...scans].filter(([, scan]) => isLive(scan.dir) || liveChildren(scan.dir).length > 0);
  }

  function tellAgent(customType, content) {
    pi.sendMessage({ customType, content, display: true }, { triggerTurn: false });
  }

  async function stop(_args, ctx) {
    const active = activeScans();
    if (active.length === 0) {
      ctx.ui.notify("No security scan is running in this session.", "info");
      return;
    }
    // Said before the stop, so it is in context when pi-subagents' own
    // "stopped" notice wakes the agent and invites it to resume the task.
    tellAgent(
      "pi-security-scan-cancelled",
      `The user cancelled the security scan (workflow ${active.map(([id]) => id).join(", ")}). ` +
        "This is final: do not relaunch or resume it or any of its agents, and do not run save_result.py or render_report.py for it. " +
        "Do not delete its files: the user is asked about that separately. " +
        "Say in one line that the scan was cancelled and no report was written, then wait for the user.",
    );
    ctx.ui.notify("Stopping the security scan...", "info");
    const results = await Promise.all(
      active.map(([id, { dir }]) => {
        pausing.delete(id);
        return stopScan(pi.events, id, dir, timing);
      }),
    );
    const runDirs = new Set(active.map(([, { args }]) => args?.runDir).filter(Boolean));
    const cancelled = [...runDirs].map(rememberCancelled);
    const problems = results.flat();
    if (problems.length > 0) {
      ctx.ui.notify(`The security scan did not stop completely (${problems.join("; ")}). Run /pi-security-stop again.`, "error");
      return;
    }
    ctx.ui.notify("Security scan cancelled; all of its agents have stopped.", "info");
    for (const scan of cancelled) await offerDelete(scan, ctx);
  }

  // Record a cancelled scan's leftovers, including those of the runs before
  // each pause, and drop its saved progress: it must not come back.
  function rememberCancelled(runDir) {
    const same = [...scans.values()].filter((scan) => scan.args?.runDir === runDir);
    const paused = listPaused().find((record) => record.args.runDir === runDir);
    const runs = [...(paused?.runs ?? []), ...same.flatMap(({ dir }) => scanRuns(dir))];
    const scan = { runDir, scanRoot: same[0].args.scanRoot, runs: [...new Map(runs.map((run) => [run.id, run])).values()] };
    saveCancelled(scan);
    discardPaused(runDir);
    return scan;
  }

  // Ask whether to delete one cancelled scan's leftovers; keeping is the default.
  async function offerDelete(scan, ctx, confirmed = false) {
    const text = leftoversText(findLeftovers(scan));
    if (!confirmed && !ctx.hasUI) {
      ctx.ui.notify(`${text}\nThey are kept. /pi-security-clean yes deletes them.`, "info");
      return;
    }
    if (!confirmed && (await ctx.ui.select(`${text}\n\nDelete them?`, [KEEP_FILES, DELETE_FILES])) !== DELETE_FILES) {
      ctx.ui.notify("The cancelled scan's files are kept. /pi-security-clean deletes them later.", "info");
      return;
    }
    ctx.ui.notify("Deleting the cancelled scan's files; its run records take a few seconds more...", "info");
    const problems = await deleteLeftovers(scan, timing);
    if (problems.length > 0) ctx.ui.notify(`Deleted the cancelled scan's files, except: ${problems.join("; ")}.`, "warning");
    else ctx.ui.notify("Deleted the cancelled scan's files.", "info");
  }

  async function clean(input, ctx) {
    const live = new Set(activeScans().map(([, { args }]) => args?.runDir));
    const cancelled = listCancelled().filter((scan) => covers(scan.scanRoot, ctx.cwd) && !live.has(scan.runDir));
    if (cancelled.length === 0) ctx.ui.notify("No cancelled security scan has files left for this directory.", "info");
    for (const scan of cancelled) await offerDelete(scan, ctx, input.trim() === "yes");
  }

  async function pauseNow(id, { dir, args }, ctx) {
    if (!isLive(dir)) {
      ctx.ui.notify("The security scan ended before it could be paused.", "info");
      return;
    }
    tellAgent(
      "pi-security-scan-paused",
      `The user paused the security scan (workflow ${id}). Its finished work is saved. ` +
        "Do not relaunch or resume it or any of its agents, and do not run save_result.py or render_report.py for it: only the user's /pi-security-resume continues it. " +
        "Say in one line that the scan is paused, then wait for the user.",
    );
    const problems = await stopScan(pi.events, id, dir, timing);
    if (readStatus(dir)?.state === "complete") {
      tellAgent("pi-security-scan-paused", `Correction: workflow ${id} completed before the pause took effect. Handle its result as the scan job says.`);
      ctx.ui.notify("The security scan finished before the pause took effect; its report follows.", "info");
      return;
    }
    let record;
    try {
      const code = codeState(args.scanRoot);
      if (code === null) throw new Error("git could not read the repository's state");
      record = savePaused({ args, answers: finishedAnswers(dir), code, runs: scanRuns(dir), workflowDigest });
    } catch (error) {
      ctx.ui.notify(`The security scan stopped, but its progress could not be saved: ${error.message}. The agents' answers are still in ${dir} until pi-subagents or a reboot clears it.`, "error");
      return;
    }
    const kept = `Security scan paused; ${Object.keys(record.answers).length} finished agent(s) kept. Continue with /pi-security-resume, on unchanged code.`;
    if (problems.length > 0) ctx.ui.notify(`${kept} Some agents did not stop (${problems.join("; ")}).`, "warning");
    else ctx.ui.notify(kept, "info");
  }

  // Wait for the agents that were running when the user chose, then pause.
  // Ones the workflow starts meanwhile have only just begun.
  async function pauseWhenFinished(id, scan, running, ctx) {
    const token = {};
    pausing.set(id, token);
    const root = dirname(scan.dir);
    const waiting = () => pausing.get(id) === token && isLive(scan.dir);
    while (waiting() && running.some((agent) => agent.id && isLive(join(root, agent.id)))) {
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
    if (pausing.get(id) !== token) return; // cancelled, or paused at once instead
    pausing.delete(id);
    await pauseNow(id, scan, ctx);
  }

  async function pause(input, ctx) {
    const active = activeScans().filter(([, scan]) => isLive(scan.dir));
    if (active.length === 0) {
      ctx.ui.notify("No security scan is running in this session.", "info");
      return;
    }
    const [id, scan] = active.at(-1);
    if (!scan.args || codeState(scan.args.scanRoot) === null) {
      ctx.ui.notify("This scan cannot be paused: resuming needs a git commit to check that the code is unchanged. /pi-security-stop cancels it.", "error");
      return;
    }
    const running = runningAgents(scan.dir);
    const warning = pauseWarning(running);
    let choice = { now: PAUSE_NOW, finish: PAUSE_FINISH }[input.trim()];
    if (choice) {
      ctx.ui.notify(warning.replace("Pause the security scan?\n\n", ""), "warning");
    } else if (ctx.hasUI) {
      const options = running.length > 0 ? [PAUSE_FINISH, PAUSE_NOW, PAUSE_NO] : ["Pause", PAUSE_NO];
      choice = await ctx.ui.select(warning, options);
    } else {
      ctx.ui.notify(`${warning}\n\nRun /pi-security-pause finish or /pi-security-pause now.`, "warning");
    }
    if (!choice || choice === PAUSE_NO) return;
    if (choice === PAUSE_FINISH && running.length > 0) {
      ctx.ui.notify(`The scan will pause when ${running.length} running agent(s) finish. /pi-security-pause now pauses at once.`, "info");
      // Not awaited: this can take many minutes and must not hold the prompt.
      pauseWhenFinished(id, scan, running, ctx).catch((error) => ctx.ui.notify(`The security scan could not be paused: ${error.message}`, "error"));
      return;
    }
    pausing.delete(id);
    await pauseNow(id, scan, ctx);
  }

  async function resume(_args, ctx) {
    if (activeScans().length > 0) {
      ctx.ui.notify("A security scan is already running in this session.", "warning");
      return;
    }
    const paused = listPaused().filter((record) => covers(record.args.scanRoot, ctx.cwd));
    if (paused.length === 0) {
      ctx.ui.notify("No paused security scan was found for this directory.", "info");
      return;
    }
    let record = paused[0];
    if (paused.length > 1 && ctx.hasUI) {
      const labels = paused.map((entry) => `${dirname(entry.args.runDir)} (paused ${new Date(entry.pausedAt).toLocaleString()})`);
      const picked = await ctx.ui.select("Which paused security scan should continue?", labels);
      if (!picked) return;
      record = paused[labels.indexOf(picked)];
    }
    const { runDir } = record.args;
    const refusal = workflowDigest === undefined ? "the scan workflow is not loaded" : resumeRefusal(record, workflowDigest);
    if (refusal) {
      ctx.ui.notify(`The paused security scan cannot resume: ${refusal}. Its results would mix two versions. Restore that state and try again, or start a new scan.`, "error");
      return;
    }
    try {
      accessSync(runDir, constants.W_OK);
    } catch {
      ctx.ui.notify(`The paused security scan cannot resume: ${runDir} is not writable.`, "error");
      return;
    }
    const error = await request(pi.events, "spawn", { workflow: SCAN_RESOURCE, args: { ...record.args, resume: record.pause } }, launchMs);
    if (error) {
      ctx.ui.notify(`The paused security scan did not resume: ${error}. Its progress is still saved.`, "error");
      return;
    }
    const job = join(REPO_ROOT, "jobs", record.args.mode === "scan" ? "scan-codebase.md" : "scan-changes.md");
    tellAgent(
      "pi-security-scan-resumed",
      `The user resumed the paused security scan; its workflow (${[...scans.keys()].at(-1)}) is already running, so do not launch it. ` +
        `Its run directory is ${runDir}. When its completion notice arrives, carry on with the job in ${job} from the point where the workflow's result arrives: ` +
        `run save_result.py (in ${join(REPO_ROOT, "scripts")}) on it, follow the line it prints, then deliver the report.`,
    );
    ctx.ui.notify(`Security scan resumed; ${Object.keys(record.answers).length} finished agent(s) reused.`, "info");
  }

  pi.registerCommand("pi-security-stop", { description: "Cancel the running security scan and all of its agents", handler: stop });
  pi.registerCommand("pi-security-clean", { description: "Delete the files a cancelled security scan left, after asking (yes: without asking)", handler: clean });
  pi.registerCommand("pi-security-pause", { description: "Pause the running security scan, keeping its finished agents' work (now | finish)", handler: pause });
  pi.registerCommand("pi-security-resume", { description: "Continue a paused security scan on unchanged code", handler: resume });

  track();
  return { resolveScan, track, untrack };
}
